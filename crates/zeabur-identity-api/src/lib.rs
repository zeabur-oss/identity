#![doc = include_str!("../README.md")]
//! # Custom resources
//!
//! Zeabur Identity's long-term state lives in six namespaced kinds. Private key material lives in
//! Secrets. Short-lived state (pre-login flows, WebAuthn challenges, authorization codes) never
//! reaches the API server.
//!
//! - [`user::User`]: admins or GitOps own `spec`. Zeabur Identity only reads it.
//! - [`credential::Credential`]: the name derives from the credential's unique key, so a duplicate
//!   `create` fails with `409` across replicas.
//! - [`client::OAuthClient`]: the API server rejects a client that breaks [RFC 9700] (non-loopback
//!   `http`, fragments, plaintext secrets) at `kubectl apply`.
//! - [`grant::Grant`]: a grant holds only hashes. As Secrets, grants would need namespace-wide
//!   `create`, `list` and `delete` on Secrets (`create` cannot be limited to a name, [RBAC]), which
//!   would also reach the signing keys.
//! - [`invitation::Invitation`]: written by an admin, redeemed by Zeabur Identity.
//! - [`upstream_provider::UpstreamProvider`]: written by admins or GitOps. A provider's client
//!   secret is a key of one Secret with a fixed name, so Zeabur Identity reads that Secret by name
//!   and no other Secret.
//!
//! Format rules (lengths, patterns, list sizes) are `OpenAPI` `maxLength`, `pattern` and
//! `maxItems`, which cost nothing against the CEL cost budget. CEL rules
//! (`x-kubernetes-validations`) are used only for immutability and cross-field checks. Every string
//! and list is bounded, because the API server rejects a definition whose estimated rule cost
//! exceeds the budget ([CRD validation]). The API server validates GitOps-authored objects at
//! admission, and Zeabur Identity validates them again when it reads them.
//!
//! Custom resources are not covered by k3s Secret encryption at rest. They hold only hashes of
//! high-entropy secrets, public keys and metadata.
//!
//! # References
//!
//! - [RFC 9700] T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, "Best Current Practice for
//!   OAuth 2.0 Security," RFC 9700, BCP 240, IETF, Jan. 2025.
//! - [RBAC] The Kubernetes Authors, "Using RBAC Authorization: Referring to resources," Kubernetes
//!   documentation.
//! - [CRD validation] The Kubernetes Authors, "Extend the Kubernetes API with
//!   `CustomResourceDefinitions`: Validation rules," Kubernetes documentation.
//!
//! [RFC 9700]: https://www.rfc-editor.org/rfc/rfc9700
//! [RBAC]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/
//! [CRD validation]: https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/

pub mod client;
pub mod credential;
pub mod grant;
pub mod invitation;
pub mod registration;
pub mod upstream;
pub mod upstream_provider;
pub mod user;

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::CustomResourceExt as _;

/// The API group.
pub const GROUP: &str = "identity.zeabur.com";

/// Prefix kube-apiserver puts before every Zeabur Identity username and group.
pub const IDENTITY_PREFIX: &str = "zeabur:";

/// The group every token of an admin account carries, and no other token. Kubernetes sees it as
/// `zeabur:admins`, which the install binds to `cluster-admin`. A `User` gets it only from
/// `accountType: Admin`.
pub const ADMIN_GROUP: &str = "admins";

/// Key of the Kubernetes user `extra` entry that holds the person's display name, the access
/// token's `name` claim. Absent when the `User` has no display name.
pub const NAME_EXTRA_KEY: &str = "identity.zeabur.com/name";

/// Label naming the `User` object a record belongs to.
pub const USER_LABEL: &str = "identity.zeabur.com/user";

/// Label naming the `OAuthClient` a record belongs to.
pub const CLIENT_LABEL: &str = "identity.zeabur.com/client";

/// Annotation holding the expiry time of a short-lived object, in Unix seconds.
pub const EXPIRES_AT_ANNOTATION: &str = "identity.zeabur.com/expires-at";

/// Label holding the expiry hour (Unix seconds / 3600). Its presence selects objects for garbage
/// collection; its value lets a list-based collector select only past hours.
pub const EXPIRY_BUCKET_LABEL: &str = "identity.zeabur.com/expiry-bucket";

/// The stored form of a high-entropy secret: `sha256:` and the 64 lowercase hex digits of the
/// SHA-256 of `token`.
///
/// Zeabur Identity stores invitation and setup tokens (`Invitation` `spec.tokenHash`), client
/// secrets (`OAuthClient` `spec.secretHash`) and refresh tokens in this form, and compares a
/// presented value by this hash. Unsalted SHA-256 is enough only because every hashed value
/// carries at least 256 bits of entropy. Never hash a password or another value a person chose.
#[must_use]
pub fn token_hash(token: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, token);
    format!("sha256:{}", hex(digest.as_ref()))
}

/// Lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0F])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
        .collect()
}

/// Every custom resource definition, in a stable order.
#[must_use]
pub fn definitions() -> Vec<CustomResourceDefinition> {
    vec![
        user::User::crd(),
        credential::Credential::crd(),
        client::OAuthClient::crd(),
        grant::Grant::crd(),
        invitation::Invitation::crd(),
        upstream_provider::UpstreamProvider::crd(),
    ]
}

/// Renders all definitions as a Kubernetes `List`, ready for `kubectl apply -f -`, without a
/// trailing newline.
///
/// # Errors
///
/// Returns an error if serialization fails.
pub fn definitions_json() -> serde_json::Result<String> {
    serde_json::to_string_pretty(&DefinitionList {
        api_version: "v1".to_owned(),
        kind: "List".to_owned(),
        items: definitions(),
    })
}

/// A Kubernetes `List` of the definitions.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct DefinitionList {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    items: Vec<CustomResourceDefinition>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_hash_is_sha256_in_lowercase_hex() {
        // FIPS 180-2 appendix B.1 test vector: SHA-256("abc").
        assert_eq!(
            token_hash(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn new_client_names_must_fit_the_grant_label() {
        let crd = client::OAuthClient::crd();
        let root = crd.spec.versions[0]
            .schema
            .as_ref()
            .unwrap()
            .open_api_v3_schema
            .as_ref()
            .unwrap();
        let limit = registration::MAX_CLIENT_ID;
        assert!(root.x_kubernetes_validations.iter().flatten().any(|rule| {
            rule.optional_old_self == Some(true)
                && rule.rule == format!("oldSelf.hasValue() || size(self.metadata.name) <= {limit}")
        }));
    }

    #[test]
    fn new_users_must_have_their_username_as_their_name() {
        let crd = user::User::crd();
        let root = crd.spec.versions[0]
            .schema
            .as_ref()
            .unwrap()
            .open_api_v3_schema
            .as_ref()
            .unwrap();
        assert!(root.x_kubernetes_validations.iter().flatten().any(|rule| {
            rule.optional_old_self == Some(true)
                && rule.rule == "oldSelf.hasValue() || self.metadata.name == self.spec.username"
                && rule.message.as_deref()
                    == Some("metadata.name must be the same as spec.username")
        }));
    }

    /// The chart's CRDs must match the code, one JSON document each. Regenerate with
    /// `cargo run -q -- crds | jq -r '.items[] | "---", tojson' >
    /// deploy/chart/identity/crds/crds.yaml`.
    #[test]
    fn committed_chart_crds_are_current() {
        let committed = include_str!("../../../deploy/chart/identity/crds/crds.yaml");
        // Compare parsed JSON: test builds may enable serde_json features (such as
        // `preserve_order`, through dev-dependencies) that change key order but not
        // content.
        let parsed: Vec<CustomResourceDefinition> = committed
            .split("---\n")
            .filter(|doc| !doc.is_empty())
            .map(|doc| serde_json::from_str(doc).unwrap())
            .collect();
        assert!(
            committed.ends_with('\n') && parsed == definitions(),
            "deploy/chart/identity/crds/crds.yaml is stale: run `cargo run -q -- crds | jq -r '.items[] | \"---\", tojson' > deploy/chart/identity/crds/crds.yaml`"
        );
    }
}
