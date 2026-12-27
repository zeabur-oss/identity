#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod cli;
mod docs;
mod failure;
mod output;

use std::process::ExitCode;

use clap::Parser as _;
use clap::error::{ContextKind, ContextValue, ErrorKind as ClapErrorKind};
use zeabur_identity_api::user::AccountType;
use zeabur_identity_core::clock::Clock as _;
use zeabur_identity_core::config::{ConfigError, duration};

use crate::cli::{
    AccountTypeArg, AccountTypeArgs, Cli, ClientCommand, ClientCreateArgs, ClientGrantType,
    ClientKind, Command, InviteArgs, KubeConfigArgs, OutputFormat, SetupLinkArgs, SigningAlg,
};
use crate::failure::{Failure, Kind};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage_failure(&error, json_requested(std::env::args_os())),
    };
    let format = cli.output;
    let page = docs_of(&cli.command);
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.with_docs(page).report(format),
    }
}

/// Whether clap rejects the command line for a missing value: a required argument that is left
/// out, or a flag that is given without its operand (clap's empty value error).
fn needs_a_value(error: &clap::Error) -> bool {
    let empty_operand = matches!(
        error.get(ContextKind::InvalidValue),
        Some(ContextValue::String(value)) if value.is_empty()
    );
    error.kind() == ClapErrorKind::MissingRequiredArgument
        || (error.kind() == ClapErrorKind::InvalidValue && empty_operand)
}

/// Reports a command line clap rejects. Help and version go to stdout with exit code 0; a missing
/// required value needs the person (exit code 4); anything else is an invalid command line.
fn usage_failure(error: &clap::Error, json: bool) -> ExitCode {
    if !error.use_stderr() {
        error.exit();
    }
    let kind = if needs_a_value(error) {
        Kind::NeedsInput
    } else {
        Kind::InvalidCommandLine
    };
    if !json {
        drop(output::stderr(error.to_string().trim_end()));
        return ExitCode::from(kind.exit_code());
    }
    let message = error.to_string();
    let detail = message
        .lines()
        .take_while(|line| !line.is_empty())
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");
    let detail = detail.strip_prefix("error: ").unwrap_or(&detail);
    let mut failure = Failure::new(kind, detail);
    failure.next.push(docs::OUTPUT.to_owned());
    failure.report(OutputFormat::Json)
}

/// Whether the arguments ask for `--output json`; clap cannot say when parsing failed.
fn json_requested(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    let mut previous_is_output = false;
    for arg in args {
        if arg == "--output=json" || (previous_is_output && arg == "json") {
            return true;
        }
        previous_is_output = arg == "--output";
    }
    false
}

/// The documentation page that covers `command`.
const fn docs_of(command: &Command) -> &'static str {
    match command {
        Command::Crds
        | Command::Rbac { .. }
        | Command::Manifests(_)
        | Command::Resources
        | Command::KubeConfig(_)
        | Command::SetupLink(_) => docs::INSTALL,
        Command::Invite(_) | Command::AccountType(_) => docs::INVITE,
        Command::Client { .. } => docs::CLIENT,
    }
}

async fn run(cli: Cli) -> Result<(), Failure> {
    match cli.command {
        Command::SetupLink(args) => setup_link(&args).await,
        Command::Crds => print_json(zeabur_identity_api::definitions_json()),
        Command::Rbac { namespace } => {
            print_json(zeabur_identity_k8s::rbac::manifests_json(&namespace))
        }
        Command::Manifests(args) => {
            use clap::{CommandFactory as _, FromArgMatches as _};
            use zeabur_identity_k8s::config::{INTERNAL_LISTEN, LISTEN, ServeArgs};

            // The pod does not inherit the operator's environment.
            let matches = ServeArgs::command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(
                    std::iter::once("zeabur-identity")
                        .chain(args.serve_args.iter().map(String::as_str)),
                )
                .map_err(|error| Failure::new(Kind::InvalidCommandLine, error.to_string()))?;
            let mut serve = ServeArgs::from_arg_matches(&matches)
                .map_err(|error| Failure::new(Kind::InvalidCommandLine, error.to_string()))?;
            let matches_port = |addr: std::net::SocketAddr, port| {
                addr.ip().is_unspecified() && addr.port() == port
            };
            let issuer = serve.issuer.get_or_insert_with(|| args.issuer.clone());
            let namespace = serve.namespace.as_ref().unwrap_or(&args.namespace);
            for (flag, matches) in [
                ("--issuer", *issuer == args.issuer),
                ("--namespace", namespace == &args.namespace),
                ("--listen", matches_port(serve.listen, LISTEN.port())),
                (
                    "--internal-listen",
                    matches_port(serve.internal_listen, INTERNAL_LISTEN.port()),
                ),
            ] {
                if !matches {
                    return Err(Failure::new(
                        Kind::InvalidCommandLine,
                        format!("the deployment sets {flag}. Remove its --serve-arg override."),
                    ));
                }
            }
            serve
                .config()
                .map_err(|error| Failure::new(Kind::InvalidCommandLine, error.to_string()))?;
            print_json(zeabur_identity_k8s::deployment::manifests_json(
                &args.namespace,
                &args.issuer,
                &zeabur_identity_k8s::deployment::Options {
                    image: args.image.clone(),
                    serve_args: args.serve_args.clone(),
                    config_secret: args.config_secret.clone(),
                },
            ))
        }
        Command::Resources => resources(),
        Command::KubeConfig(args) => kube_config(&args).await,
        Command::Invite(args) => invite(&args).await,
        Command::AccountType(args) => account_type(&args).await,
        Command::Client {
            command: ClientCommand::Create(args),
        } => client_create(args, cli.output),
    }
}

async fn kube_client() -> Result<kube::Client, Failure> {
    kube::Client::try_default()
        .await
        .map_err(|error| Failure::from_error(&error))
}

fn resources() -> Result<(), Failure> {
    let request_memory_mib = zeabur_identity_k8s::deployment::default_request_memory_mib()
        .ok_or_else(|| {
            Failure::failed("the Deployment's memory request is not a whole number of Mi")
        })?;
    print_json(serde_json::to_string(&Resources { request_memory_mib }))
}

/// `resources` output, read by CI.
#[derive(serde::Serialize)]
struct Resources {
    #[serde(rename = "requestMemoryMiB")]
    request_memory_mib: u64,
}

fn client_create(args: ClientCreateArgs, format: OutputFormat) -> Result<(), Failure> {
    use zeabur_identity_api::client::{ClientType, GrantType};
    let new = zeabur_identity_api::registration::NewClient {
        kind: match args.kind {
            ClientKind::Public => ClientType::Public,
            ClientKind::Confidential => ClientType::Confidential,
        },
        id_token_signing_alg: args.id_token_signing_alg.map(|alg| match alg {
            SigningAlg::Es384 => zeabur_identity_keys::Algorithm::Es384,
            SigningAlg::Rs256 => zeabur_identity_keys::Algorithm::Rs256,
        }),
        grant_types: args
            .grant_types
            .iter()
            .map(|grant| match grant {
                ClientGrantType::AuthorizationCode => GrantType::AuthorizationCode,
                ClientGrantType::DeviceCode => GrantType::DeviceCode,
            })
            .collect(),
        client_id: args.client_id,
        display_name: args.display_name,
        redirect_uris: args.redirect_uris,
        audiences: args.audiences,
        home_url: args.home_url,
    };
    if new.redirect_uris.is_empty() && new.grant_types.contains(&GrantType::AuthorizationCode) {
        return Err(Failure::new(
            Kind::NeedsInput,
            "the authorization_code grant needs a redirect URI; give one with --redirect-uri",
        ));
    }
    let registration = zeabur_identity_api::registration::register(new, &args.namespace)
        .map_err(|error| Failure::new(Kind::InvalidCommandLine, error.to_string()))?;
    if format == OutputFormat::Json {
        return print_json(serde_json::to_string_pretty(&registration));
    }
    print_json(serde_json::to_string_pretty(&registration.manifest))?;
    if let Some(secret) = registration.secret {
        output::stderr(
            "Client secret (shown only once; the cluster keeps only its hash, so a lost secret has to be replaced):",
        )?;
        output::stderr(&secret)?;
    }
    Ok(())
}

async fn invite(args: &InviteArgs) -> Result<(), Failure> {
    let valid_for = flag_duration("--valid-for", args.valid_for)?;
    let invitee = zeabur_identity_k8s::invitations::Invitee {
        username: args.username.clone(),
        display_name: args.display_name.clone(),
        groups: args.groups.clone(),
        account_type: if args.admin {
            AccountType::Admin
        } else {
            AccountType::Regular
        },
    };
    let client = kube_client().await?;
    let created = zeabur_identity_k8s::invitations::invite(
        client,
        &args.namespace,
        &args.issuer,
        &invitee,
        valid_for,
        args.reset,
        zeabur_identity_core::clock::SystemClock.now(),
    )
    .await
    .map_err(|error| Failure::from_error(&error))?;
    if !created.created_user {
        output::stderr(&format!(
            "User {} already exists; this command left its groups and account type unchanged.",
            args.username
        ))?;
    }
    output::stdout(&created.url)?;
    output::stderr(&format!(
        "Send this link to {}. It works once and expires in {}.",
        args.username,
        span(valid_for)
    ))
}

async fn account_type(args: &AccountTypeArgs) -> Result<(), Failure> {
    let account_type = match args.account_type {
        AccountTypeArg::Admin => AccountType::Admin,
        AccountTypeArg::Regular => AccountType::Regular,
    };
    let client = kube_client().await?;
    zeabur_identity_k8s::users::set_account_type(
        client,
        &args.namespace,
        &args.username,
        account_type,
    )
    .await
    .map_err(|error| Failure::from_error(&error))?;
    let note = match account_type {
        AccountType::Admin => {
            "is now an admin account. The cluster's admin sign-in settings apply. Sessions that no longer qualify end at their next refresh."
        }
        AccountType::Regular => {
            "is now a regular account. New tokens no longer carry the admins group. Existing tokens keep it until they expire."
        }
    };
    output::stderr(&format!("{} {note}", args.username))
}

async fn kube_config(args: &KubeConfigArgs) -> Result<(), Failure> {
    let max_token_lifetime = flag_duration("--max-token-lifetime", args.max_token_lifetime)?;
    let request = zeabur_identity_k8s::kube_config::Request {
        namespace: args.namespace.clone(),
        distro: args.distro,
        issuer: args.issuer.clone(),
        discovery: args.discovery,
        audiences: args.audiences.clone(),
        max_token_lifetime,
    };
    let client = kube_client().await?;
    let configuration = zeabur_identity_k8s::kube_config::prepare(client, &request)
        .await
        .map_err(|error| Failure::from_error(&error))?;
    output::stdout(configuration.trim_end())?;
    output::stderr(
        zeabur_identity_k8s::kube_config::instructions(args.distro, args.discovery).trim_end(),
    )
}

async fn setup_link(args: &SetupLinkArgs) -> Result<(), Failure> {
    let valid_for = flag_duration("--valid-for", args.valid_for)?;
    let client = kube_client().await?;
    let now = zeabur_identity_core::clock::SystemClock.now();
    let link = zeabur_identity_k8s::setup::issue_setup_link(
        client,
        &args.namespace,
        &args.issuer,
        &args.username,
        valid_for,
        args.reset,
        now,
    )
    .await
    .map_err(|error| Failure::from_error(&error))?;
    output::stdout(&link.url)?;
    output::stderr(&format!(
        "Open this link in a browser to set up sign-in for {}. It works once and expires in {}.",
        args.username,
        span(valid_for)
    ))
}

/// A flag value the command cannot use.
fn flag_duration(flag: &'static str, value: jiff::Span) -> Result<std::time::Duration, Failure> {
    duration(flag, value)
        .map_err(|error: ConfigError| Failure::new(Kind::InvalidCommandLine, error.to_string()))
}

/// A duration in the largest whole unit that states it exactly: `7 days`, `12 hours`, `90
/// minutes`, `45 seconds`.
fn span(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let (count, unit) = [(86_400, "day"), (3_600, "hour"), (60, "minute")]
        .into_iter()
        .find(|(size, _)| secs >= *size && secs.is_multiple_of(*size))
        .map_or((secs, "second"), |(size, unit)| (secs / size, unit));
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

fn print_json(json: serde_json::Result<String>) -> Result<(), Failure> {
    output::stdout(&json.map_err(|error| Failure::failed(error.to_string()))?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{json_requested, span};

    #[test]
    fn spans_use_the_largest_exact_unit() {
        assert_eq!(span(Duration::from_hours(7 * 24)), "7 days");
        assert_eq!(span(Duration::from_hours(24)), "1 day");
        assert_eq!(span(Duration::from_hours(12)), "12 hours");
        assert_eq!(span(Duration::from_mins(90)), "90 minutes");
        assert_eq!(span(Duration::from_secs(45)), "45 seconds");
        assert_eq!(span(Duration::from_secs(0)), "0 seconds");
    }

    #[test]
    fn json_output_is_found_in_the_raw_arguments() {
        let args = |list: &[&str]| {
            list.iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>()
        };
        assert!(json_requested(
            args(&["ctl", "invite", "--output", "json"]).into_iter()
        ));
        assert!(json_requested(
            args(&["ctl", "--output=json", "invite"]).into_iter()
        ));
        assert!(!json_requested(
            args(&["ctl", "--output", "text", "json"]).into_iter()
        ));
        assert!(!json_requested(args(&["ctl", "invite"]).into_iter()));
    }
}
