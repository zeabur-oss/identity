//! Refresh tokens contain a grant name, a session secret and a rotating token secret.
//!
//! Both secrets have 256 random bits (RFC 6749 §10.10). The session secret proves
//! possession for revocation (RFC 7009 §2.1) and reuse detection (RFC 9700 §4.14.2).
//! A concurrent rotation that loses the compare-and-swap counts as reuse.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeabur_identity_api::token_hash;
use zeabur_identity_core::crypto::{CryptoError, ct_eq, random};
use zeabur_identity_store::Grant;

/// A parsed refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshToken {
    /// The family (`Grant` object name).
    grant: String,
    session: String,
    secret: String,
}

impl RefreshToken {
    /// A new token for `grant`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if randomness fails.
    pub fn generate(grant: &str) -> Result<Self, CryptoError> {
        Ok(Self {
            grant: grant.to_owned(),
            session: URL_SAFE_NO_PAD.encode(random::<32>()?),
            secret: URL_SAFE_NO_PAD.encode(random::<32>()?),
        })
    }

    /// Rotates the token within this session.
    pub(crate) fn rotate(&self) -> Result<Self, CryptoError> {
        Ok(Self {
            secret: URL_SAFE_NO_PAD.encode(random::<32>()?),
            ..self.clone()
        })
    }

    /// Parses a presented token. Anything malformed is `None`.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        let (grant, rest) = token.split_once('.')?;
        let (session, secret) = rest.split_once('.')?;
        let valid_grant = grant.len() == 66
            && grant.starts_with("g-")
            && grant
                .bytes()
                .skip(2)
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let valid_secret = |secret: &str| {
            secret.len() == 43 && URL_SAFE_NO_PAD.decode(secret).is_ok_and(|s| s.len() == 32)
        };
        (valid_grant && valid_secret(session) && valid_secret(secret)).then(|| Self {
            grant: grant.to_owned(),
            session: session.to_owned(),
            secret: secret.to_owned(),
        })
    }

    /// The family (`Grant` object name).
    #[must_use]
    pub fn grant(&self) -> &str {
        &self.grant
    }

    /// Hash of the full token.
    #[must_use]
    pub fn hash(&self) -> String {
        token_hash(self.encode().as_bytes())
    }

    /// Hash shared by every token in the session.
    #[must_use]
    pub fn session_hash(&self) -> String {
        token_hash(self.session.as_bytes())
    }

    /// Whether the token carries the session secret.
    #[must_use]
    pub fn proves_possession(&self, grant: &Grant) -> bool {
        ct_eq(
            self.session_hash().as_bytes(),
            grant.spec.session_hash.as_bytes(),
        )
    }

    /// The token as sent to the client.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}.{}.{}", self.grant, self.session, self.secret)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::code::grant_name;

    #[test]
    fn round_trip() {
        let token = RefreshToken::generate(&grant_name("abc")).unwrap();
        let parsed = RefreshToken::parse(&token.encode()).unwrap();
        assert_eq!(parsed, token);
        assert_eq!(parsed.hash(), token.hash());
        assert_ne!(
            RefreshToken::generate(&grant_name("abc")).unwrap().hash(),
            token.hash()
        );
    }

    proptest! {
        #[test]
        fn parse_never_panics(input in "\\PC{0,200}") {
            drop(RefreshToken::parse(&input));
        }
    }
}
