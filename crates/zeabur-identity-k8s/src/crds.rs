//! Updates the custom resource definitions of a cluster that Zeabur Identity runs in already.
//!
//! Helm creates the definitions of a chart's `crds/` directory once and never changes them, so the
//! chart runs this before an upgrade.

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, Patch, PatchParams};
use kube::{Client, ResourceExt as _};
use zeabur_identity_api::definitions;

const FIELD_MANAGER: &str = "zeabur-identity";

/// Applies this version's definitions. It takes over the fields that Helm or a person set. The API
/// server treats `spec.versions` as one value, so no part of an older schema stays.
///
/// # Errors
///
/// Returns the first error of the API server. The definitions after it are not applied.
pub async fn apply(client: Client) -> kube::Result<()> {
    let api: Api<CustomResourceDefinition> = Api::all(client);
    let params = PatchParams::apply(FIELD_MANAGER).force();
    for definition in definitions() {
        api.patch(&definition.name_any(), &params, &Patch::Apply(&definition))
            .await?;
    }
    Ok(())
}
