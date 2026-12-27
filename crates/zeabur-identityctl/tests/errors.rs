//! Errors of `zeabur-identityctl` as a process: the JSON object on stderr and the exit code.

#[cfg(test)]
mod tests {
    use std::process::{Command, Output};

    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    struct Report {
        kind: String,
        detail: String,
        next: Vec<String>,
    }

    fn run(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_zeabur-identityctl"))
            .args(args)
            .env_remove("ZEABUR_IDENTITY_ISSUER")
            .env_remove("ZEABUR_IDENTITY_NAMESPACE")
            .env("KUBECONFIG", "/nonexistent/kubeconfig")
            .env_remove("KUBERNETES_SERVICE_HOST")
            .output()
            .unwrap()
    }

    fn report(output: &Output) -> Report {
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8(output.stderr.clone()).unwrap();
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        serde_json::from_str(&stderr).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn output_errors_follow_the_cli_contract() {
        let binary = env!("CARGO_BIN_EXE_zeabur-identityctl");
        let closed = || {
            let (writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
            drop(reader);
            std::os::fd::OwnedFd::from(writer)
        };
        let output = Command::new(binary)
            .args(["resources", "--output=json"])
            .stdout(closed())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let failure = report(&output);
        assert_eq!(failure.kind, "failed");
        assert!(failure.detail.contains("stdout"));

        let output = Command::new(binary)
            .args([
                "client",
                "create",
                "example",
                "--type",
                "confidential",
                "--redirect-uri",
                "https://example.com/callback",
            ])
            .stderr(closed())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_argument_encoding_has_a_json_diagnostic() {
        use std::os::unix::ffi::OsStrExt as _;
        let output = Command::new(env!("CARGO_BIN_EXE_zeabur-identityctl"))
            .args(["manifests", "--image"])
            .arg(std::ffi::OsStr::from_bytes(b"\xff"))
            .args(["--issuer=https://login.example.com", "--output=json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(report(&output).kind, "invalid_command_line");
    }

    #[test]
    fn deployment_settings_have_one_source() {
        for setting in [
            "--listen=0.0.0.0:8081",
            "--internal-listen=127.0.0.1:8443",
            "--issuer=https://old.example.com",
            "--namespace=other",
        ] {
            let output = run(&[
                "manifests",
                "--issuer=https://login.example.com",
                "--image=identity",
                "--output=json",
                "--serve-arg",
                setting,
            ]);
            assert_eq!(output.status.code(), Some(2), "{setting}");
            let failure = report(&output);
            assert_eq!(failure.kind, "invalid_command_line");
            assert!(
                failure.detail.contains(setting.split_once('=').unwrap().0),
                "{}",
                failure.detail
            );
        }
    }

    #[test]
    fn unusable_server_settings_fail_before_rendering() {
        for setting in ["--refresh-idle=13h", "--token-lifetime=20s", "--unknown"] {
            let output = run(&[
                "manifests",
                "--issuer=https://login.example.com",
                "--image=identity",
                "--output=json",
                "--serve-arg",
                setting,
            ]);
            assert!(!output.status.success(), "{setting}");
            assert_eq!(report(&output).kind, "invalid_command_line");
        }
    }

    #[test]
    fn server_settings_are_checked_together() {
        let output = run(&[
            "manifests",
            "--issuer=https://login.example.com",
            "--image=identity",
            "--serve-arg=--refresh-idle=13h",
            "--serve-arg=--refresh-absolute=24h",
            "--serve-arg=--listen=[::]:8080",
            "--serve-arg=--internal-listen=[::]:8443",
        ]);
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn a_missing_value_exits_4_and_names_the_flag() {
        let output = run(&["manifests", "--output", "json"]);
        assert_eq!(output.status.code(), Some(4));
        let report = report(&output);
        assert_eq!(report.kind, "needs_input");
        assert!(report.detail.contains("--image"), "{}", report.detail);
        assert_eq!(
            report.next,
            ["https://oss.zeabur.com/docs/identity/reference/cli.md"]
        );
    }

    #[test]
    fn a_flag_without_its_operand_exits_4() {
        let args = [
            "manifests",
            "--issuer",
            "https://login.example.com",
            "--image",
            "--output=json",
        ];
        let output = run(&args);
        assert_eq!(output.status.code(), Some(4));
        let report = report(&output);
        assert_eq!(report.kind, "needs_input");
        assert!(report.detail.contains("--image"), "{}", report.detail);
    }

    #[test]
    fn an_authorization_code_client_without_a_redirect_uri_exits_4() {
        let output = run(&[
            "client",
            "create",
            "grafana",
            "--type",
            "confidential",
            "--output",
            "json",
        ]);
        assert_eq!(output.status.code(), Some(4));
        let report = report(&output);
        assert_eq!(report.kind, "needs_input");
        assert!(
            report.detail.contains("--redirect-uri"),
            "{}",
            report.detail
        );
    }

    #[test]
    fn an_unknown_command_exits_2() {
        let output = run(&["nothing", "--output", "json"]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(report(&output).kind, "invalid_command_line");
    }

    #[test]
    fn an_unusable_kubeconfig_is_cannot_check_and_exits_3() {
        let output = run(&["account-type", "alice", "admin", "--output=json"]);
        assert_eq!(output.status.code(), Some(3));
        let report = report(&output);
        assert_eq!(report.kind, "cannot_check");
        assert_eq!(
            report.next,
            [
                "kubectl config view",
                "https://oss.zeabur.com/docs/identity/users/manage-users.md"
            ]
        );
    }

    #[test]
    fn text_mode_keeps_one_error_line() {
        let output = run(&["account-type", "alice", "admin"]);
        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.starts_with("error: "), "{stderr}");
    }
}
