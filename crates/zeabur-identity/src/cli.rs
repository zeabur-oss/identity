//! Command-line flags of the `zeabur-identity` server.

use clap::{Args, Parser, Subcommand};
use jiff::Span;
pub use zeabur_identity_k8s::config::{LogFormat, METADATA_MAX_AGE, ServeArgs};

/// Passkey-first OpenID Connect issuer for Kubernetes. Every flag can also be set through its
/// environment variable.
#[derive(Debug, Parser)]
#[command(
    name = "zeabur-identity",
    version,
    about,
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
pub struct Cli {
    /// Without a command, the server runs.
    #[command(subcommand)]
    pub command: Option<Command>,
    /// The server's flags. None is required here: their environment variables, set in the pod,
    /// would otherwise make clap ask for them under a command too.
    #[command(flatten)]
    pub serve: ServeArgs,
}

/// One-off commands, run with the pod's service account.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Store the setup token whose hash is given, for a token the caller made, such as a Helm
    /// chart that prints the link in its notes. Creates the `User` as an admin account if it does
    /// not exist. Changes nothing when the user can already sign in.
    SetupLink(SetupLinkArgs),
    /// Update Zeabur Identity's custom resource definitions to this version. The Helm chart runs it
    /// before an upgrade, because Helm never updates them itself.
    ApplyCrds,
}

/// `zeabur-identity setup-link`.
#[derive(Debug, Args)]
pub struct SetupLinkArgs {
    /// The `User` the token enrols.
    #[arg(long, default_value = "admin")]
    pub user: String,
    /// `sha256:` and the lowercase hex SHA-256 of the token.
    #[arg(long, value_parser = parse_token_hash)]
    pub token_hash: String,
    /// How long the token stays valid, at most 7 days.
    #[arg(long, default_value = "24h")]
    pub valid_for: Span,
    /// Namespace Zeabur Identity runs in.
    #[arg(long, env = "ZEABUR_IDENTITY_NAMESPACE")]
    pub namespace: String,
}

fn parse_token_hash(input: &str) -> Result<String, String> {
    let hex = input.strip_prefix("sha256:").filter(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    hex.map(|_| input.to_owned())
        .ok_or_else(|| "expected sha256: and 64 lowercase hex digits".to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::CommandFactory as _;
    use zeabur_identity_core::config::{ConfigError, DurationRule};

    use super::*;

    fn cli(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("zeabur-identity").chain(args.iter().copied()))
    }

    fn parse(args: &[&str]) -> Result<ServeArgs, clap::Error> {
        cli(args).map(|cli| cli.serve)
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn setup_link_needs_no_issuer_and_a_well_formed_hash() {
        let hash = format!("sha256:{}", "0a".repeat(32));
        let parsed = cli(&["setup-link", "--token-hash", &hash, "--namespace", "id"]).unwrap();
        let Some(Command::SetupLink(args)) = parsed.command else {
            panic!("expected setup-link");
        };
        assert_eq!((args.user.as_str(), args.token_hash), ("admin", hash));
        for bad in [
            "0a".repeat(32),
            format!("sha256:{}", "0A".repeat(32)),
            format!("sha256:{}", "0a".repeat(31)),
        ] {
            assert!(cli(&["setup-link", "--token-hash", &bad, "--namespace", "id"]).is_err());
        }
    }

    #[test]
    fn server_flags_do_not_mix_with_a_command() {
        let hash = format!("sha256:{}", "0a".repeat(32));
        let mixed = ["--issuer", "https://login.example.com", "setup-link"];
        assert!(cli(&mixed).is_err());
        assert!(cli(&["--token-hash", &hash]).is_err());
    }

    /// The defaults keep their values, and a flag that is not a positive, fixed length names
    /// itself in the error.
    #[test]
    fn lifetimes_are_jiff_spans() {
        let issuer = ["--issuer", "https://login.example.com"];
        let lifetimes = parse(&issuer).unwrap().config().unwrap().lifetimes;
        assert_eq!(lifetimes.access_token, Duration::from_mins(10));
        assert_eq!(lifetimes.refresh_idle, Duration::from_hours(1));
        assert_eq!(lifetimes.refresh_absolute, Duration::from_hours(12));
        assert_eq!(lifetimes.admin_access_token, Duration::from_mins(5));
        assert_eq!(lifetimes.admin_refresh_idle, Duration::from_mins(15));

        let config = |flag, value| {
            parse(&[issuer[0], issuer[1], flag, value])
                .unwrap()
                .config()
        };
        let lifetimes = config("--refresh-absolute", "1d").unwrap().lifetimes;
        assert_eq!(lifetimes.refresh_absolute, Duration::from_hours(24));
        assert_eq!(
            config("--refresh-idle", "0s").unwrap_err(),
            ConfigError::BadDuration {
                field: "--refresh-idle",
                reason: DurationRule::Positive
            }
        );
        assert_eq!(
            config("--refresh-absolute", "1mo").unwrap_err(),
            ConfigError::BadDuration {
                field: "--refresh-absolute",
                reason: DurationRule::FixedLength
            }
        );
        assert!(parse(&[issuer[0], issuer[1], "--token-lifetime", "10"]).is_err());
    }

    #[test]
    fn rejects_bad_issuers_and_inconsistent_timings() {
        assert!(parse(&[]).unwrap().config().is_err());
        assert!(parse(&["--issuer", "http://login.example.com"]).is_err());
        let args = parse(&[
            "--issuer",
            "https://login.example.com",
            "--token-lifetime",
            "2h",
        ])
        .unwrap();
        assert!(args.config().is_err());
    }
}
