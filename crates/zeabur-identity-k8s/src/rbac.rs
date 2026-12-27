//! The namespace-scoped objects Zeabur Identity needs: its namespace, service account,
//! least-privilege Role, and the empty signing-key Secret.
//!
//! The deployment manifest and the integration tests use the same rules. The tests act as the
//! service account through impersonation. They show that it cannot list Secrets, read or create
//! other Secrets, bind `cluster-admin`, create `User`s, or read grants in another namespace.
//!
//! - **Secrets by name only.** `get` and `update` on the signing and password keys, `get` and
//!   `delete` on the setup token (redeeming is deleting), `get` on the internal certificate and on
//!   the upstream client secrets ([`upstream_provider::SECRET`]). RBAC cannot limit `create` or
//!   `deletecollection` to a name, and `list` or `watch` on Secrets reveals their contents ([RBAC],
//!   [RBAC good practices]). Zeabur Identity has none of these on Secrets. The installer creates
//!   the empty key Secrets.
//! - **Configuration is read-only.** Zeabur Identity reads users, credentials, clients and upstream
//!   providers. It creates or deletes credentials when a passkey is enrolled or removed or an
//!   account is linked. On credentials it writes `status` (the label of a passkey and when it was
//!   last used). It has no write access to users or upstream providers.
//! - **Account settings.** It reads one `ConfigMap`, [`SETTINGS_CONFIG_MAP`], by name.
//! - **Account events.** It creates core `Event`s about users who change their own passkeys or
//!   sessions or redeem a setup link or invitation. It cannot read, change or delete events.
//! - **Runtime state.** It creates, reads and deletes grants and updates their status. It reads and
//!   redeems (`delete`) invitations but does not create them.
//! - **Nothing else.** No cluster-scoped rights, nothing in other namespaces, no RBAC objects, no
//!   `impersonate`. The admin binding ([`ADMINS_BINDING`]) is applied at install with the cluster
//!   admin's rights. Zeabur Identity cannot change it.
//!
//! # References
//!
//! - [RBAC] The Kubernetes Authors, "Using RBAC Authorization: Referring to resources," Kubernetes
//!   documentation.
//! - [RBAC good practices] The Kubernetes Authors, "Role Based Access Control Good Practices,"
//!   Kubernetes documentation.
//!
//! [RBAC]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/
//! [RBAC good practices]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Namespace, Secret, ServiceAccount};
use k8s_openapi::api::rbac::v1::{
    ClusterRoleBinding, PolicyRule, Role, RoleBinding, RoleRef, Subject,
};
use kube::api::ObjectMeta;
use zeabur_identity_api::{ADMIN_GROUP, GROUP, IDENTITY_PREFIX, upstream_provider};
use zeabur_identity_core::account::SETTINGS_CONFIG_MAP;

use super::keys::SECRET_TYPE;
use super::manifest::{Manifest, ManifestList};
use super::setup::SETUP_SECRET;
use super::{KEY_SECRET, MANAGED_BY, internal_tls, password_key};

/// Name of the service account, `Role` and `RoleBinding`.
pub const NAME: &str = "zeabur-identity";

/// Name of the `ClusterRoleBinding` that binds `zeabur:admins` (the admin accounts) to
/// `cluster-admin`.
pub const ADMINS_BINDING: &str = "zeabur-identity-cluster-admins";

/// Default namespace.
pub const DEFAULT_NAMESPACE: &str = "zeabur-identity";

fn rule(groups: &[&str], resources: &[&str], names: &[&str], verbs: &[&str]) -> PolicyRule {
    let strings = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    PolicyRule {
        api_groups: Some(strings(groups)),
        resources: Some(strings(resources)),
        resource_names: (!names.is_empty()).then(|| strings(names)),
        verbs: strings(verbs),
        ..PolicyRule::default()
    }
}

/// The rules of Zeabur Identity's Role. There is no `list`, `watch` or `create` on Secrets, and
/// nothing outside the namespace.
#[must_use]
pub fn rules() -> Vec<PolicyRule> {
    vec![
        // Signing keys: read and compare-and-swap one Secret.
        rule(&[""], &["secrets"], &[KEY_SECRET], &["get", "update"]),
        // Password key: read and fill one Secret once.
        rule(
            &[""],
            &["secrets"],
            &[password_key::SECRET],
            &["get", "update"],
        ),
        // Setup token: read and consume (delete) one Secret; only the cluster admin creates it.
        rule(&[""], &["secrets"], &[SETUP_SECRET], &["get", "delete"]),
        // Internal listener certificate: read one Secret; the cluster admin writes it.
        rule(&[""], &["secrets"], &[internal_tls::SECRET], &["get"]),
        // Upstream client secrets: read one Secret at each use; the cluster admin writes it.
        rule(&[""], &["secrets"], &[upstream_provider::SECRET], &["get"]),
        // Configuration and identities, written by admins or GitOps.
        rule(
            &[GROUP],
            &["users", "oauthclients"],
            &[],
            &["get", "list", "watch"],
        ),
        rule(&[GROUP], &["upstreamproviders"], &[], &["list", "watch"]),
        // Runtime state Zeabur Identity owns.
        rule(
            &[GROUP],
            &["credentials"],
            &[],
            &["get", "list", "create", "update", "delete"],
        ),
        rule(&[GROUP], &["credentials/status"], &[], &["update", "patch"]),
        rule(
            &[GROUP],
            &["grants"],
            &[],
            &["get", "list", "watch", "create", "delete"],
        ),
        rule(&[GROUP], &["grants/status"], &[], &["update"]),
        // Invitations: the admin creates them; Zeabur Identity redeems (deletes) and collects
        // expired ones.
        rule(
            &[GROUP],
            &["invitations"],
            &[],
            &["get", "list", "watch", "delete"],
        ),
        // Account settings, written by admins.
        rule(&[""], &["configmaps"], &[SETTINGS_CONFIG_MAP], &["get"]),
        // Account changes users make themselves and redeemed links, as events on the User.
        rule(&[""], &["events"], &[], &["create"]),
    ]
}

/// Binds the `ClusterRole` `role` to the Kubernetes group `zeabur:<group>`.
fn group_binding(name: &str, role: &str, group: &str) -> ClusterRoleBinding {
    ClusterRoleBinding {
        metadata: meta(name, None),
        role_ref: RoleRef {
            api_group: "rbac.authorization.k8s.io".to_owned(),
            kind: "ClusterRole".to_owned(),
            name: role.to_owned(),
        },
        subjects: Some(vec![Subject {
            api_group: Some("rbac.authorization.k8s.io".to_owned()),
            kind: "Group".to_owned(),
            name: format!("{IDENTITY_PREFIX}{group}"),
            ..Subject::default()
        }]),
    }
}

fn meta(name: &str, namespace: Option<&str>) -> ObjectMeta {
    ObjectMeta {
        name: Some(name.to_owned()),
        namespace: namespace.map(str::to_owned),
        labels: Some(BTreeMap::from([(
            MANAGED_BY.0.to_owned(),
            MANAGED_BY.1.to_owned(),
        )])),
        ..ObjectMeta::default()
    }
}

/// The objects to install in `namespace`, in apply order.
#[must_use]
pub fn manifests(namespace: &str) -> Vec<Manifest> {
    let ns = Some(namespace);
    vec![
        Manifest::Namespace(Box::new(Namespace {
            metadata: meta(namespace, None),
            ..Namespace::default()
        })),
        Manifest::ServiceAccount(Box::new(ServiceAccount {
            metadata: meta(NAME, ns),
            automount_service_account_token: Some(true),
            ..ServiceAccount::default()
        })),
        Manifest::Role(Box::new(Role {
            metadata: meta(NAME, ns),
            rules: Some(rules()),
        })),
        Manifest::RoleBinding(Box::new(RoleBinding {
            metadata: meta(NAME, ns),
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".to_owned(),
                kind: "Role".to_owned(),
                name: NAME.to_owned(),
            },
            subjects: Some(vec![Subject {
                kind: "ServiceAccount".to_owned(),
                name: NAME.to_owned(),
                namespace: Some(namespace.to_owned()),
                ..Subject::default()
            }]),
        })),
        // Only admin accounts carry `zeabur:admins`. Applied
        // by the installer with the cluster admin's own rights; Zeabur Identity's service account
        // cannot create bindings.
        Manifest::ClusterRoleBinding(Box::new(group_binding(
            ADMINS_BINDING,
            "cluster-admin",
            ADMIN_GROUP,
        ))),
        // Created empty by the installer; Zeabur Identity fills it.
        Manifest::Secret(Box::new(Secret {
            metadata: meta(KEY_SECRET, ns),
            type_: Some(SECRET_TYPE.to_owned()),
            ..Secret::default()
        })),
        Manifest::Secret(Box::new(Secret {
            metadata: meta(password_key::SECRET, ns),
            type_: Some(password_key::SECRET_TYPE.to_owned()),
            ..Secret::default()
        })),
    ]
}

/// Renders [`manifests`] as a Kubernetes `List` without a trailing newline.
///
/// # Errors
///
/// Returns an error if serialization fails.
pub fn manifests_json(namespace: &str) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&ManifestList::new(manifests(namespace)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regenerate with `cargo run -q -- rbac > deploy/chart/identity/files/rbac.json`.
    #[test]
    fn committed_manifest_is_current() {
        let committed = include_str!("../../../deploy/chart/identity/files/rbac.json");
        // Compare parsed JSON: test builds may enable serde_json features (such as
        // `preserve_order`, through dev-dependencies) that change key order but not
        // content.
        let parse = |s: &str| serde_json::from_str::<ManifestList>(s).unwrap();
        assert!(
            committed.ends_with('\n')
                && parse(committed) == parse(&manifests_json(DEFAULT_NAMESPACE).unwrap()),
            "deploy/chart/identity/files/rbac.json is stale: run `cargo run -q -- rbac > deploy/chart/identity/files/rbac.json`"
        );
    }

    #[test]
    fn storage_permissions_match_the_api_operations() {
        let verbs = |resource: &str| {
            rules()
                .into_iter()
                .filter(|rule| rule.resources.iter().flatten().any(|r| r == resource))
                .flat_map(|rule| rule.verbs)
                .collect::<std::collections::BTreeSet<_>>()
        };
        for (resource, expected) in [
            ("grants", &["get", "list", "watch", "create", "delete"][..]),
            ("grants/status", &["update"]),
            (
                "credentials",
                &["get", "list", "create", "update", "delete"],
            ),
            ("upstreamproviders", &["list", "watch"]),
        ] {
            assert_eq!(
                verbs(resource),
                expected.iter().copied().map(String::from).collect(),
                "{resource}"
            );
        }
    }

    #[test]
    fn secrets_are_reachable_only_by_name() {
        for rule in rules() {
            if rule
                .resources
                .as_deref()
                .is_some_and(|r| r.iter().any(|r| r == "secrets"))
            {
                let names = rule.resource_names.clone().unwrap_or_default();
                assert!(
                    names == [KEY_SECRET]
                        || names == [password_key::SECRET]
                        || names == [SETUP_SECRET]
                        || names == [internal_tls::SECRET]
                        || names == [upstream_provider::SECRET],
                    "{names:?}"
                );
                assert!(
                    rule.verbs
                        .iter()
                        .all(|v| ["get", "update", "delete"].contains(&v.as_str())),
                    "{:?}",
                    rule.verbs
                );
            }
        }
    }

    #[test]
    fn no_privilege_escalation_verbs() {
        for rule in rules() {
            for verb in &rule.verbs {
                assert!(!["*", "bind", "escalate", "impersonate"].contains(&verb.as_str()));
            }
            assert!(
                rule.api_groups
                    .iter()
                    .flatten()
                    .all(|g| g != "rbac.authorization.k8s.io")
            );
        }
    }
}
