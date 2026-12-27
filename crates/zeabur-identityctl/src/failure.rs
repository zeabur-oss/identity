//! How a failed command is reported: one line of text, or one JSON object, and an exit code.

use std::error::Error;
use std::process::ExitCode;

use serde::Serialize;

use crate::cli::OutputFormat;

/// What went wrong, for the `kind` field and the exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// The command ran and failed.
    Failed,
    /// A flag or value is wrong.
    InvalidCommandLine,
    /// The cluster cannot be reached.
    Unreachable,
    /// The cluster or the kubeconfig is reached, but the check cannot run: the kubeconfig cannot
    /// be read or names no usable context, or the cluster forbids a read.
    CannotCheck,
    /// A required value is missing; the person has to supply it.
    NeedsInput,
}

impl Kind {
    /// The process exit code.
    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            Self::Failed | Self::InvalidCommandLine => 2,
            Self::Unreachable | Self::CannotCheck => 3,
            Self::NeedsInput => 4,
        }
    }
}

/// A failed command. As JSON on stderr it is `{"kind", "detail", "next"}`; `next` never holds a
/// secret or a link.
#[derive(Debug, Serialize)]
pub(crate) struct Failure {
    /// What went wrong.
    pub kind: Kind,
    /// The message for the person or the agent.
    pub detail: String,
    /// Commands to run next.
    pub next: Vec<String>,
}

impl Failure {
    pub(crate) fn new(kind: Kind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            next: Vec::new(),
        }
    }

    pub(crate) fn failed(detail: impl Into<String>) -> Self {
        Self::new(Kind::Failed, detail)
    }

    /// Classifies an error by the Kubernetes client error in its chain: no connection is
    /// `unreachable`; no usable kubeconfig or an HTTP `401` or `403` is `cannot_check`; every other
    /// error is `failed`.
    pub(crate) fn from_error(error: &(dyn Error + 'static)) -> Self {
        let mut current = Some(error);
        while let Some(error) = current {
            if let Some(kube_error) = error.downcast_ref::<kube::Error>() {
                if is_unreachable(kube_error) {
                    let mut failure = Self::new(Kind::Unreachable, error_text(error));
                    failure.next.push("kubectl cluster-info".to_owned());
                    return failure;
                }
                if is_cannot_check(kube_error) {
                    let mut failure = Self::new(Kind::CannotCheck, error_text(error));
                    failure.next.push("kubectl config view".to_owned());
                    return failure;
                }
            }
            current = error.source();
        }
        Self::failed(error_text(error))
    }

    /// Adds the documentation page that covers the command that failed.
    pub(crate) fn with_docs(mut self, page: &str) -> Self {
        self.next.push(page.to_owned());
        self
    }

    /// Writes the failure to stderr in `format`.
    pub(crate) fn report(&self, format: OutputFormat) -> ExitCode {
        let diagnostic = match format {
            OutputFormat::Text => crate::output::stderr(&format!("error: {}", self.detail)),
            OutputFormat::Json => match serde_json::to_string(self) {
                Ok(json) => crate::output::stderr(&json),
                Err(error) => crate::output::stderr(&format!("error: {error}")),
            },
        };
        // No other diagnostic channel is available if stderr fails.
        drop(diagnostic);
        ExitCode::from(self.kind.exit_code())
    }
}

const fn is_unreachable(error: &kube::Error) -> bool {
    matches!(error, kube::Error::HyperError(_) | kube::Error::Service(_))
}

/// A kubeconfig that cannot be used, or an API authentication or authorization refusal.
fn is_cannot_check(error: &kube::Error) -> bool {
    matches!(error, kube::Error::InferConfig(_) | kube::Error::Auth(_))
        || matches!(error, kube::Error::Api(status) if matches!(status.code, 401 | 403))
}

fn error_text(error: &(dyn Error + 'static)) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_follow_the_shared_table() {
        assert_eq!(Kind::Failed.exit_code(), 2);
        assert_eq!(Kind::InvalidCommandLine.exit_code(), 2);
        assert_eq!(Kind::Unreachable.exit_code(), 3);
        assert_eq!(Kind::CannotCheck.exit_code(), 3);
        assert_eq!(Kind::NeedsInput.exit_code(), 4);
    }

    #[test]
    fn a_failure_is_one_object_with_kind_detail_and_next() {
        let failure =
            Failure::new(Kind::NeedsInput, "missing --image").with_docs(crate::docs::INSTALL);
        assert_eq!(
            serde_json::to_string(&failure).unwrap(),
            r#"{"kind":"needs_input","detail":"missing --image","next":["https://oss.zeabur.com/docs/identity/get-started/existing-cluster.md"]}"#
        );
    }

    #[test]
    fn a_connection_error_is_unreachable_and_other_errors_are_failed() {
        let refused = kube::Error::Service("connection refused".into());
        let failure = Failure::from_error(&refused);
        assert_eq!(failure.kind, Kind::Unreachable);
        assert_eq!(failure.next, ["kubectl cluster-info"]);

        let unauthorized = kube::Error::Api(Box::new(
            kube::core::Status::failure("authentication required", "Unauthorized").with_code(401),
        ));
        assert_eq!(Failure::from_error(&unauthorized).kind, Kind::CannotCheck);

        let forbidden = kube::Error::Api(Box::new(
            kube::core::Status::failure("pods is forbidden", "Forbidden").with_code(403),
        ));
        let failure = Failure::from_error(&forbidden);
        assert_eq!(failure.kind, Kind::CannotCheck);
        assert_eq!(failure.next, ["kubectl config view"]);

        let denied = std::io::Error::other("forbidden");
        assert_eq!(Failure::from_error(&denied).kind, Kind::Failed);
    }
}
