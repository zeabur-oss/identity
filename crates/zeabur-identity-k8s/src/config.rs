//! Validated configuration of `zeabur-identity`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use clap::ValueEnum;
use jiff::Span;
use zeabur_identity_core::config::{BaseUrl, ConfigError, Lifetimes, duration};
use zeabur_identity_keys::rotation::RotationPolicy;

/// Where long-term state is kept: Kubernetes objects, custom resources and Secrets in one
/// namespace (`zeabur_identity_k8s`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// Namespace; defaults to the client's (in-cluster: the pod's).
    pub namespace: Option<String>,
    /// Name of the signing-key Secret.
    pub key_secret: String,
}

/// Configuration for `zeabur-identity`.
#[derive(Debug, Clone)]
pub struct ServeConfig {
    /// The issuer identifier, also the public base URL.
    pub issuer: BaseUrl,
    /// Where the public HTTP listener binds. TLS is terminated in front of it.
    pub listen: SocketAddr,
    /// Signing-key rotation timings.
    pub rotation: RotationPolicy,
    /// `Cache-Control: max-age` for the discovery documents and the JWK set.
    pub metadata_max_age: Duration,
    /// Whether invitations are accepted.
    pub invitations: bool,
    /// Where the internal TLS listener binds (Kubernetes store only).
    pub internal_listen: SocketAddr,
    /// Overrides the internal base URL recorded in the certificate Secret.
    pub internal_url: Option<BaseUrl>,
    /// Where state is kept.
    pub store: Store,
    /// Token and grant lifetimes.
    pub lifetimes: Lifetimes,
}

impl ServeConfig {
    /// Checks relations between fields.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::BadRotationPolicy`] if verifiers could see a signing key later
    /// than it is used, or stop seeing it before its tokens expire.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.rotation.validate()?;
        if self.rotation.retain_after < self.lifetimes.longest_signed_token() {
            return Err(ConfigError::BadRotationPolicy(
                "keys must stay published at least as long as the longest token lifetime",
            ));
        }
        let token_lifetimes = [
            self.lifetimes.access_token,
            self.lifetimes.admin_access_token,
        ];
        if token_lifetimes
            .iter()
            .any(|t| *t > Duration::from_hours(1) || *t < Duration::from_mins(1))
        {
            // RFC 6750 §5.3: short-lived bearer tokens, one hour or less.
            return Err(ConfigError::BadRotationPolicy(
                "access token lifetime must be between 1m and 1h",
            ));
        }
        if self.lifetimes.refresh_idle > self.lifetimes.refresh_absolute
            || self.lifetimes.admin_refresh_idle > self.lifetimes.refresh_absolute
        {
            return Err(ConfigError::BadRotationPolicy(
                "refresh idle lifetime cannot exceed the absolute lifetime",
            ));
        }
        if self.metadata_max_age >= self.rotation.publish_ahead {
            return Err(ConfigError::BadRotationPolicy(
                "metadata max-age must be shorter than the publish-ahead time, or verifiers \
                 that cache the JWK set may not see a new key before it signs",
            ));
        }
        Ok(())
    }
}

/// `Cache-Control: max-age` for discovery documents and the JWK set.
pub const METADATA_MAX_AGE: Duration = Duration::from_mins(5);

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// One JSON object per line.
    Json,
    /// Human-readable text.
    Text,
}

/// Public listener used by the Deployment and its probes.
pub const LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
/// Internal listener used by the Service.
pub const INTERNAL_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8443);

/// The server's flags.
#[derive(Debug, clap::Parser)]
#[command(name = "zeabur-identity")]
pub struct ServeArgs {
    /// Issuer identifier: an https URL with no path and no trailing slash. It must match
    /// kube-apiserver's `issuer.url` byte for byte. Required.
    #[arg(long, env = "ZEABUR_IDENTITY_ISSUER", value_parser = parse_issuer)]
    pub issuer: Option<BaseUrl>,

    /// Address of the public HTTP listener. TLS is terminated in front of it.
    #[arg(long, env = "ZEABUR_IDENTITY_LISTEN", default_value_t = LISTEN)]
    pub listen: SocketAddr,

    /// Log format.
    #[arg(long, env = "ZEABUR_IDENTITY_LOG_FORMAT", value_enum, default_value_t = LogFormat::Json)]
    pub log_format: LogFormat,

    /// Kubernetes namespace for state; defaults to the pod's namespace (or the kubeconfig
    /// context's).
    #[arg(long, env = "ZEABUR_IDENTITY_NAMESPACE")]
    pub namespace: Option<String>,

    /// Lifetime of a regular account's access and ID tokens. kube-apiserver cannot revoke them,
    /// so this is also how long a revoked session can still call the cluster.
    #[arg(long, env = "ZEABUR_IDENTITY_TOKEN_LIFETIME", default_value = "10m")]
    pub token_lifetime: Span,

    /// A refresh-token family ends if unused this long.
    #[arg(long, env = "ZEABUR_IDENTITY_REFRESH_IDLE", default_value = "1h")]
    pub refresh_idle: Span,

    /// A refresh-token family ends this long after sign-in.
    #[arg(long, env = "ZEABUR_IDENTITY_REFRESH_ABSOLUTE", default_value = "12h")]
    pub refresh_absolute: Span,

    /// Accept invitations (`zeabur-identityctl invite`) as enrolment links.
    #[arg(long, env = "ZEABUR_IDENTITY_INVITATIONS")]
    pub invitations: bool,

    /// Lifetime of an admin account's access and ID tokens. They carry `cluster-admin`.
    #[arg(
        long,
        env = "ZEABUR_IDENTITY_ADMIN_TOKEN_LIFETIME",
        default_value = "5m"
    )]
    pub admin_token_lifetime: Span,

    /// An admin account's refresh-token family ends if unused this long, when several teams share
    /// the cluster or admins need a device-bound passkey. Otherwise `--refresh-idle` applies.
    #[arg(
        long,
        env = "ZEABUR_IDENTITY_ADMIN_REFRESH_IDLE",
        default_value = "15m"
    )]
    pub admin_refresh_idle: Span,

    /// Address of the internal TLS listener kube-apiserver fetches discovery and keys from.
    /// Binds at startup; TLS handshakes fail until `zeabur-identityctl kube-config` issues its
    /// certificate (Kubernetes store only).
    #[arg(
        long,
        env = "ZEABUR_IDENTITY_INTERNAL_LISTEN",
        default_value_t = INTERNAL_LISTEN
    )]
    pub internal_listen: SocketAddr,

    /// Base URL kube-apiserver uses for the internal listener; by default the one recorded in
    /// the certificate Secret.
    #[arg(long, env = "ZEABUR_IDENTITY_INTERNAL_URL", value_parser = parse_internal_url)]
    pub internal_url: Option<BaseUrl>,
}

/// Parses the issuer used by the server and the CLI.
///
/// # Errors
///
/// Returns a configuration error if the URL cannot identify the issuer.
pub fn parse_issuer(input: &str) -> Result<BaseUrl, ConfigError> {
    BaseUrl::parse("issuer", input)
}

fn parse_internal_url(input: &str) -> Result<BaseUrl, ConfigError> {
    BaseUrl::parse("internal URL", input)
}

impl ServeArgs {
    /// Builds and validates the server configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the issuer is missing or the values are inconsistent.
    pub fn config(&self) -> Result<ServeConfig, ConfigError> {
        let issuer = self.issuer.clone().ok_or(ConfigError::Incomplete(
            "--issuer (ZEABUR_IDENTITY_ISSUER) is required",
        ))?;
        let config = ServeConfig {
            issuer,
            listen: self.listen,
            rotation: RotationPolicy::DEFAULT,
            metadata_max_age: METADATA_MAX_AGE,
            invitations: self.invitations,
            internal_listen: self.internal_listen,
            internal_url: self.internal_url.clone(),
            store: Store {
                namespace: self.namespace.clone(),
                key_secret: crate::KEY_SECRET.to_owned(),
            },
            lifetimes: Lifetimes {
                access_token: duration("--token-lifetime", self.token_lifetime)?,
                refresh_idle: duration("--refresh-idle", self.refresh_idle)?,
                refresh_absolute: duration("--refresh-absolute", self.refresh_absolute)?,
                admin_access_token: duration("--admin-token-lifetime", self.admin_token_lifetime)?,
                admin_refresh_idle: duration("--admin-refresh-idle", self.admin_refresh_idle)?,
                ..Lifetimes::DEFAULT
            },
        };
        config.validate()?;
        Ok(config)
    }
}
