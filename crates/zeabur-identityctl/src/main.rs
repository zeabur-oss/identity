#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod cli;
mod output;

use std::process::ExitCode;

use clap::Parser as _;
use zeabur_identity_api::user::AccountType;
use zeabur_identity_core::clock::Clock as _;
use zeabur_identity_core::config::{ConfigError, duration};

use crate::cli::{
    AccountTypeArg, AccountTypeArgs, Cli, ClientCommand, ClientCreateArgs, ClientGrantType,
    ClientKind, ClientOutput, Command, InviteArgs, KubeConfigArgs, SetupLinkArgs, SigningAlg,
};

#[tokio::main]
async fn main() -> ExitCode {
    match Cli::parse().command {
        Command::SetupLink(args) => setup_link(&args).await,
        Command::Crds => print_json(zeabur_identity_api::definitions_json()),
        Command::Rbac { namespace } => {
            print_json(zeabur_identity_k8s::rbac::manifests_json(&namespace))
        }
        Command::Manifests(args) => print_json(zeabur_identity_k8s::deployment::manifests_json(
            &args.namespace,
            &args.issuer,
            &zeabur_identity_k8s::deployment::Options {
                image: args.image.clone(),
                serve_args: args.serve_args.clone(),
                config_secret: args.config_secret.clone(),
            },
        )),
        Command::Resources => resources(),
        Command::KubeConfig(args) => kube_config(&args).await,
        Command::Invite(args) => invite(&args).await,
        Command::AccountType(args) => account_type(&args).await,
        Command::Client {
            command: ClientCommand::Create(args),
        } => client_create(args),
    }
}

fn resources() -> ExitCode {
    let Some(request_memory_mib) = zeabur_identity_k8s::deployment::default_request_memory_mib()
    else {
        output::stderr("error: the Deployment's memory request is not a whole number of Mi");
        return ExitCode::FAILURE;
    };
    print_json(serde_json::to_string(&Resources { request_memory_mib }))
}

/// `resources` output, read by CI.
#[derive(serde::Serialize)]
struct Resources {
    #[serde(rename = "requestMemoryMiB")]
    request_memory_mib: u64,
}

fn client_create(args: ClientCreateArgs) -> ExitCode {
    use kube::ResourceExt as _;
    use zeabur_identity_api::client::{ClientRegistration, ClientType, GrantType};
    let new = zeabur_identity_k8s::clients::NewClient {
        kind: match args.kind {
            ClientKind::Public => ClientType::Public,
            ClientKind::Confidential => ClientType::Confidential,
        },
        id_token_signing_alg: args.id_token_signing_alg.map(|alg| match alg {
            SigningAlg::Es256 => zeabur_identity_keys::Algorithm::Es256,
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
    let registration = match zeabur_identity_k8s::clients::register(new, &args.namespace) {
        Ok(registration) => registration,
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            return ExitCode::FAILURE;
        }
    };
    if args.output == ClientOutput::Json {
        return print_json(serde_json::to_string_pretty(&ClientRegistration {
            client_id: registration.client.name_any(),
            secret: registration.secret,
            manifest: registration.client,
        }));
    }
    let code = print_json(serde_json::to_string_pretty(&registration.client));
    if let Some(secret) = registration.secret {
        output::stderr(
            "Client secret (shown only once; the cluster keeps only its hash, so a lost secret has to be replaced):",
        );
        output::stderr(&secret);
    }
    code
}

async fn invite(args: &InviteArgs) -> ExitCode {
    let valid_for = match duration("--valid-for", args.valid_for) {
        Ok(length) => length,
        Err(error) => return flag_error(&error),
    };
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
    let result = async {
        let client = kube::Client::try_default().await?;
        zeabur_identity_k8s::invitations::invite(
            client,
            &args.namespace,
            &args.issuer,
            &invitee,
            valid_for,
            args.reset,
            zeabur_identity_core::clock::SystemClock.now(),
        )
        .await
        .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
    }
    .await;
    match result {
        Ok(created) => {
            if !created.created_user {
                output::stderr(&format!(
                    "User {} already exists; this command left its groups and account type unchanged.",
                    args.username
                ));
            }
            output::stdout(&created.url);
            output::stderr(&format!(
                "Send this link to {}. It works once and expires in {}.",
                args.username,
                span(valid_for)
            ));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn account_type(args: &AccountTypeArgs) -> ExitCode {
    let account_type = match args.account_type {
        AccountTypeArg::Admin => AccountType::Admin,
        AccountTypeArg::Regular => AccountType::Regular,
    };
    let result = async {
        let client = kube::Client::try_default().await?;
        zeabur_identity_k8s::users::set_account_type(
            client,
            &args.namespace,
            &args.username,
            account_type,
        )
        .await
    }
    .await;
    match result {
        Ok(_) => {
            let note = match account_type {
                AccountType::Admin => {
                    "is now an admin account. It signs in with a passkey only; sessions from GitHub or Google end at their next refresh."
                }
                AccountType::Regular => {
                    "is now a regular account. Its tokens lose the admins group at the next refresh, within 5 minutes."
                }
            };
            output::stderr(&format!("{} {note}", args.username));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn kube_config(args: &KubeConfigArgs) -> ExitCode {
    let max_token_lifetime = match duration("--max-token-lifetime", args.max_token_lifetime) {
        Ok(length) => length,
        Err(error) => return flag_error(&error),
    };
    let request = zeabur_identity_k8s::kube_config::Request {
        namespace: args.namespace.clone(),
        distro: args.distro,
        issuer: args.issuer.clone(),
        discovery: args.discovery,
        audiences: args.audiences.clone(),
        max_token_lifetime,
    };
    let result = async {
        let client = kube::Client::try_default().await?;
        zeabur_identity_k8s::kube_config::prepare(client, &request)
            .await
            .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
    }
    .await;
    match result {
        Ok(configuration) => {
            output::stdout(configuration.trim_end());
            output::stderr(
                zeabur_identity_k8s::kube_config::instructions(args.distro, args.discovery)
                    .trim_end(),
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn setup_link(args: &SetupLinkArgs) -> ExitCode {
    let valid_for = match duration("--valid-for", args.valid_for) {
        Ok(length) => length,
        Err(error) => return flag_error(&error),
    };
    let result = async {
        let client = kube::Client::try_default().await?;
        let now = zeabur_identity_core::clock::SystemClock.now();
        zeabur_identity_k8s::setup::issue_setup_link(
            client,
            &args.namespace,
            &args.issuer,
            &args.username,
            valid_for,
            args.reset,
            now,
        )
        .await
        .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
    }
    .await;
    match result {
        Ok(link) => {
            output::stdout(&link.url);
            output::stderr(&format!(
                "Open this link in a browser to enroll a passkey for {}. It works once and expires in {}.",
                args.username,
                span(valid_for)
            ));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}

/// A duration in the largest whole unit that states it exactly: `7 days`, `12 hours`, `90
/// minutes`, `45 seconds`.
/// A flag value the command cannot use: exit code 2, as for clap's own errors.
fn flag_error(error: &ConfigError) -> ExitCode {
    output::stderr(&format!("error: {error}"));
    ExitCode::from(2)
}

fn span(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let (count, unit) = [(86_400, "day"), (3_600, "hour"), (60, "minute")]
        .into_iter()
        .find(|(size, _)| secs >= *size && secs.is_multiple_of(*size))
        .map_or((secs, "second"), |(size, unit)| (secs / size, unit));
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

fn print_json(json: serde_json::Result<String>) -> ExitCode {
    match json {
        Ok(json) => {
            output::stdout(&json);
            ExitCode::SUCCESS
        }
        Err(error) => {
            output::stderr(&format!("error: {error}"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::span;

    #[test]
    fn spans_use_the_largest_exact_unit() {
        assert_eq!(span(Duration::from_hours(7 * 24)), "7 days");
        assert_eq!(span(Duration::from_hours(24)), "1 day");
        assert_eq!(span(Duration::from_hours(12)), "12 hours");
        assert_eq!(span(Duration::from_mins(90)), "90 minutes");
        assert_eq!(span(Duration::from_secs(45)), "45 seconds");
        assert_eq!(span(Duration::from_secs(0)), "0 seconds");
    }
}
