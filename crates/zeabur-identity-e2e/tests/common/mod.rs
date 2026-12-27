use serde::Serialize;

/// A JSON body with no members.
pub(crate) type Empty = std::collections::BTreeMap<String, String>;

#[derive(Serialize)]
pub(crate) struct TokenBody<'a> {
    pub(crate) token: &'a str,
}

#[derive(Serialize)]
pub(crate) struct SetupBody<'a, C> {
    pub(crate) token: &'a str,
    pub(crate) credential: &'a C,
    pub(crate) label: &'a str,
}

#[derive(Serialize)]
pub(crate) struct CredentialBody<'a, C> {
    pub(crate) credential: &'a C,
}
