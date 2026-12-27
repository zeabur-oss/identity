//! `helm upgrade` and `helm rollback` between a released chart and this checkout's, and a first
//! installation of this checkout's.
//!
//! Needs `KUBECONFIG` of a disposable cluster, `helm`, `kubectl`, and `ZEABUR_IDENTITY_E2E_IMAGE`,
//! the image name inside the cluster. It deletes Zeabur Identity's definitions, so it runs alone:
//! `cargo nextest run --run-ignored only -E 'binary(chart)'`.

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use axum::http::{Request, header};
    use http_body_util::BodyExt as _;
    use k8s_openapi::api::core::v1::Pod;
    use k8s_openapi::api::discovery::v1::EndpointSlice;
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::{
        CustomResourceDefinition, CustomResourceDefinitionVersion,
    };
    use kube::api::Api;
    use kube::{Client, ResourceExt as _};
    use passkey::client::DefaultClientData;
    use passkey::types::webauthn::{CredentialCreationOptions, CredentialRequestOptions};
    use serde::Serialize;
    use url::Url;
    use zeabur_identity_api::definitions;
    use zeabur_identity_api::user::User;
    use zeabur_identity_test_support::{Device, device};

    use super::common::{CredentialBody, Empty, SetupBody, TokenBody};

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

    const ISSUER: &str = "https://identity.chart.invalid";
    const SERVICE: &str = "services/http:zeabur-identity:http";

    // Use the installed Service without an Ingress or a second Service.
    async fn post(
        client: &Client,
        target: &str,
        path: &str,
        cookie: &str,
        body: &(impl Serialize + Sync),
    ) -> (String, axum::body::Bytes) {
        let mut request = Request::post(format!(
            "/api/v1/namespaces/{NAMESPACE}/{target}/proxy/{path}"
        ))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, ISSUER);
        if !cookie.is_empty() {
            request = request.header(header::COOKIE, cookie);
        }
        let response = client
            .send(
                request
                    .body(serde_json::to_vec(body).unwrap().into())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "{target}/{path}: {}",
            response.status()
        );
        let cookie = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|h| h.to_str().ok()?.split(';').next())
            .find(|pair| !pair.ends_with('='))
            .unwrap_or_default()
            .to_owned();
        (
            cookie,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    async fn enrol(client: &Client, token: &str) -> Device {
        let mut device = device();
        let (cookie, body) = post(client, SERVICE, "setup/options", "", &TokenBody { token }).await;
        let options: CredentialCreationOptions = serde_json::from_slice(&body).unwrap();
        let credential = device
            .register(&Url::parse(ISSUER).unwrap(), options, DefaultClientData)
            .await
            .unwrap();
        post(
            client,
            SERVICE,
            "setup",
            &cookie,
            &SetupBody {
                token,
                credential: &credential,
                label: "chart",
            },
        )
        .await;
        device
    }

    async fn sign_in(client: &Client, device: &mut Device) {
        let slices: Api<EndpointSlice> = Api::namespaced(client.clone(), NAMESPACE);
        let pods: Api<Pod> = Api::namespaced(client.clone(), NAMESPACE);
        let selector =
            kube::api::ListParams::default().labels("kubernetes.io/service-name=zeabur-identity");
        let ready = slices
            .list(&selector)
            .await
            .unwrap()
            .items
            .into_iter()
            .flat_map(|slice| slice.endpoints)
            .filter(|endpoint| endpoint.conditions.as_ref().and_then(|c| c.ready) == Some(true));
        let mut ready = ready.peekable();
        assert!(ready.peek().is_some(), "the Service has no Ready endpoint");
        for endpoint in ready {
            let name = endpoint.target_ref.unwrap().name.unwrap();
            let pod = pods.get(&name).await.unwrap();
            assert_eq!(
                pod.spec.unwrap().service_account_name.as_deref(),
                Some("zeabur-identity")
            );
            let target = format!("pods/http:{name}:8080");
            let (_, options) = post(
                client,
                &target,
                "account/session/options",
                "",
                &Empty::new(),
            )
            .await;
            serde_json::from_slice::<CredentialRequestOptions>(&options).unwrap();
        }
        let (cookie, body) = post(
            client,
            SERVICE,
            "account/session/options",
            "",
            &Empty::new(),
        )
        .await;
        let options: CredentialRequestOptions = serde_json::from_slice(&body).unwrap();
        let credential = device
            .authenticate(&Url::parse(ISSUER).unwrap(), options, DefaultClientData)
            .await
            .unwrap();
        let (session, _) = post(
            client,
            SERVICE,
            "account/session",
            &cookie,
            &CredentialBody {
                credential: &credential,
            },
        )
        .await;
        assert!(session.starts_with(zeabur_identity_signin::account::SESSION_COOKIE));
    }

    #[tokio::test]
    #[ignore = "needs a disposable k3s cluster and the image (see the file comment)"]
    async fn an_upgrade_updates_the_definitions_and_a_rollback_keeps_them() {
        let image = std::env::var("ZEABUR_IDENTITY_E2E_IMAGE").unwrap();
        let (repository, tag) = image.rsplit_once(':').unwrap();
        let client = Client::try_default().await.unwrap();
        let users: Api<User> = Api::namespaced(client.clone(), NAMESPACE);
        let api: Api<CustomResourceDefinition> = Api::all(client.clone());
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
        let issuer = zeabur_identity_core::config::BaseUrl::parse("issuer", ISSUER).unwrap();
        let link = zeabur_identity_k8s::setup::issue_setup_link(
            client.clone(),
            NAMESPACE,
            &issuer,
            "alice",
            Duration::from_mins(10),
            false,
            zeabur_identity_core::clock::Clock::now(&zeabur_identity_core::clock::SystemClock),
        )
        .await
        .unwrap();
        let mut existing = enrol(&client, link.url.split_once("#token=").unwrap().1).await;
        let uid = users.get("alice").await.unwrap().uid().unwrap();

        let image = format!("image.repository={repository},image.tag={tag}");
        helm(
            &[
                &["upgrade", RELEASE, CHART, "--set", &image],
                values.as_slice(),
            ]
            .concat(),
        );
        assert_eq!(stored(&api).await, current);

        assert_eq!(users.get("alice").await.unwrap().uid().unwrap(), uid);
        sign_in(&client, &mut existing).await;
        let names = format!("NS={NAMESPACE} KEYS=zeabur-identity-signing-keys");
        let script = format!("export {names}\n{REMOVE_NEW_KEYS}");
        run("bash", &["-o", "pipefail", "-c", &script]);
        helm(&["rollback", RELEASE, "1"]);
        assert_eq!(stored(&api).await, current);
        helm(&["uninstall", RELEASE]);

        run(
            "kubectl",
            &["delete", "namespace", NAMESPACE, "--ignore-not-found"],
        );
        for definition in definitions() {
            run("kubectl", &["delete", "crd", &definition.name_any()]);
        }
        // Helm waits for the Job that makes the administrator and the setup link.
        let values = "issuer=https://identity.chart.invalid,ingress.enabled=false";
        helm(&["install", RELEASE, CHART, "--set", values, "--set", &image]);
        let made = ["zbuser/admin", "secret/zeabur-identity-setup"];
        run("kubectl", &["-n", NAMESPACE, "get", made[0], made[1]]);
        let notes = Command::new("helm")
            .args(["get", "notes", RELEASE, "--namespace", "default"])
            .output()
            .unwrap();
        assert!(notes.status.success());
        let notes = String::from_utf8(notes.stdout).unwrap();
        let token = notes
            .split_once("/setup#token=")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        let mut admin = enrol(&client, token).await;
        sign_in(&client, &mut admin).await;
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
