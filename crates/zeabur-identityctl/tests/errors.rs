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

    #[test]
    fn a_missing_value_exits_4_and_names_the_flag() {
        let output = run(&["manifests", "--output", "json"]);
        assert_eq!(output.status.code(), Some(4));
        let report = report(&output);
        assert_eq!(report.kind, "needs_input");
        assert!(report.detail.contains("--image"), "{}", report.detail);
        assert_eq!(report.next, ["zeabur-identityctl guide"]);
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
    fn an_unknown_topic_exits_2_and_lists_the_topics() {
        let output = run(&["guide", "nothing", "--output", "json"]);
        assert_eq!(output.status.code(), Some(2));
        let report = report(&output);
        assert_eq!(report.kind, "invalid_command_line");
        assert!(report.detail.contains("setup-link"), "{}", report.detail);
    }

    #[test]
    fn an_unusable_kubeconfig_is_cannot_check_and_exits_3() {
        let output = run(&["account-type", "alice", "admin", "--output=json"]);
        assert_eq!(output.status.code(), Some(3));
        let report = report(&output);
        assert_eq!(report.kind, "cannot_check");
        assert_eq!(
            report.next,
            ["kubectl config view", "zeabur-identityctl guide invite"]
        );
    }

    #[test]
    fn text_mode_keeps_one_error_line() {
        let output = run(&["account-type", "alice", "admin"]);
        assert_eq!(output.status.code(), Some(3));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.starts_with("error: "), "{stderr}");
    }

    #[test]
    fn the_guide_prints_to_stdout_and_exits_0() {
        let output = run(&["guide"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("Rules for every task:"), "{stdout}");
    }
}
