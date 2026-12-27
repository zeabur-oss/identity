//! `helm upgrade` and `helm rollback` between a released chart and this checkout's, and a first
//! installation of this checkout's.
//!
//! Needs `KUBECONFIG` of a disposable cluster, `helm`, `kubectl`, and `ZEABUR_IDENTITY_E2E_IMAGE`,
//! the image name inside the cluster. It deletes Zeabur Identity's definitions, so it runs alone:
//! `cargo nextest run --run-ignored only -E 'binary(chart)'`.

#[cfg(test)]
mod tests {
    use std::process::Command;

    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::{
        CustomResourceDefinition, CustomResourceDefinitionVersion,
    };
    use kube::api::Api;
    use kube::{Client, ResourceExt as _};
    use zeabur_identity_api::definitions;

    const CHART: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/chart/identity");
    /// Its `Credential` refuses every change of a password.
    const RELEASED: [&str; 3] = [
        "oci://ghcr.io/zeabur-oss/charts/identity",
        "--version",
        "0.3.17",
    ];
    const RELEASE: &str = "chart-test";
    const NAMESPACE: &str = "zeabur-identity";
    /// How `docs/operations/upgrade.mdx` removes the keys that the released version can't read.
    const REMOVE_NEW_KEYS: &str = r#"set -eu
kubectl -n "$NS" scale deployment/zeabur-identity --replicas=0
kubectl -n "$NS" wait --for=delete pod -l app.kubernetes.io/name=zeabur-identity --timeout=180s
kubectl -n "$NS" get secret "$KEYS" -o json |
  jq -e '.data["keyset.json"] |= (@base64d | fromjson |
      .keys |= map(select(.alg != "ES384")) | tojson | @base64)' |
  kubectl -n "$NS" replace -f -"#;

    fn run(program: &str, args: &[&str]) {
        let output = Command::new(program).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn helm(args: &[&str]) {
        let common = ["--namespace", "default", "--wait", "--timeout", "5m"];
        run("helm", &[args, &common].concat());
    }

    /// The versions, with their schemas, of each definition in the cluster.
    async fn stored(
        api: &Api<CustomResourceDefinition>,
    ) -> Vec<Vec<CustomResourceDefinitionVersion>> {
        let mut versions = Vec::new();
        for definition in definitions() {
            versions.push(api.get(&definition.name_any()).await.unwrap().spec.versions);
        }
        versions
    }

    #[tokio::test]
    #[ignore = "needs a disposable k3s cluster and the image (see the file comment)"]
    async fn an_upgrade_updates_the_definitions_and_a_rollback_keeps_them() {
        let image = std::env::var("ZEABUR_IDENTITY_E2E_IMAGE").unwrap();
        let (repository, tag) = image.rsplit_once(':').unwrap();
        let api: Api<CustomResourceDefinition> = Api::all(Client::try_default().await.unwrap());
        // What the other tests leave.
        let binding = "clusterrolebinding/zeabur-identity-cluster-admins".to_owned();
        let leftovers: Vec<_> = definitions()
            .iter()
            .map(|definition| format!("crd/{}", definition.name_any()))
            .chain([binding])
            .collect();
        let delete = ["delete", "--ignore-not-found"];
        let leftovers = leftovers.iter().map(String::as_str);
        run(
            "kubectl",
            &delete.into_iter().chain(leftovers).collect::<Vec<_>>(),
        );
        let current: Vec<_> = definitions()
            .into_iter()
            .map(|definition| definition.spec.versions)
            .collect();

        let values = [
            "--set",
            "issuer=https://identity.chart.invalid,ingress.enabled=false,admin.setupLink=false",
        ];
        helm(&[&["install", RELEASE], RELEASED.as_slice(), &values].concat());
        assert_ne!(stored(&api).await, current);

        let image = format!("image.repository={repository},image.tag={tag}");
        helm(
            &[
                &["upgrade", RELEASE, CHART, "--set", &image],
                values.as_slice(),
            ]
            .concat(),
        );
        assert_eq!(stored(&api).await, current);

        let names = format!("NS={NAMESPACE} KEYS=zeabur-identity-signing-keys");
        let script = format!("export {names}\n{REMOVE_NEW_KEYS}");
        run("bash", &["-o", "pipefail", "-c", &script]);
        helm(&["rollback", RELEASE, "1"]);
        assert_eq!(stored(&api).await, current);
        helm(&["uninstall", RELEASE]);

        // Helm waits for the Job that makes the administrator and the setup link.
        let values = "issuer=https://identity.chart.invalid,ingress.enabled=false";
        helm(&["install", RELEASE, CHART, "--set", values, "--set", &image]);
        let made = ["zbuser/admin", "secret/zeabur-identity-setup"];
        run("kubectl", &["-n", NAMESPACE, "get", made[0], made[1]]);
        helm(&["uninstall", RELEASE]);
        run(
            "kubectl",
            &[
                "-n",
                NAMESPACE,
                "delete",
                "--ignore-not-found",
                made[0],
                made[1],
            ],
        );
    }
}
