//! The signing-key schedule.
//!
//! Each signing algorithm has a [`KeyRing`]. A key moves through three phases that derive from two
//! timestamps. No phase is stored.
//!
//! - **Pending:** published in the JWK set but not yet signing (`now < activates_at`).
//! - **Active:** the newest key with `activates_at <= now`. It signs everything.
//! - **Retired:** a newer key has become active. The old key stays published for `retain_after`, or
//!   for the longest token lifetime if it is an ES256 key.
//!
//! A published successor takes over on schedule even if the reconcile loop runs late.
//! [`KeyRing::tick`] is a pure function of the ring, the time and the policy (plus a key
//! generator), so tests need no clock or storage.
//!
//! # Why keys are published ahead
//!
//! Verifiers cache the JWK set. kube-apiserver 1.34 to 1.37 use go-oidc v2. It re-fetches the set
//! on an unknown `kid` only when the cached copy's `Cache-Control` lifetime ends within 30 s
//! ([kube-apiserver OIDC], [go-oidc v2]). An issuer that signs with a new key at once therefore
//! breaks kube-apiserver for up to that lifetime. Zeabur Identity publishes each key
//! [`RotationPolicy::publish_ahead`] (24 h) before it signs, far longer than the JWK set's
//! `max-age` (5 min). The server refuses to start unless `max-age` is shorter. A verifier that
//! caches the JWK set for longer than the publish-ahead time fails after a rotation.
//!
//! Routine rotation keeps retired keys for [`RotationPolicy::retain_after`], as [OIDC Core] §10.1.1
//! recommends ("retain recently decommissioned signing keys for a reasonable period of time").
//!
//! With the default policy the JWK set holds one or two keys per algorithm. A third key appears
//! only if `retain_after` exceeds `rotation_period - publish_ahead`.
//!
//! # Clock errors
//!
//! A forward clock step can shorten the actual time a key is published before it signs.
//! A clock that jumps backwards can leave no active key. [`KeyRing::tick`] then creates a key that
//! is active at once, which a verifier may not have cached yet. Hosts must run NTP.
//!
//! [kube-apiserver OIDC]: https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/plugin/pkg/authenticator/token/oidc/oidc.go
//! [go-oidc v2]: https://github.com/coreos/go-oidc/blob/v2.5.0/jwks.go
//! [OIDC Core]: https://openid.net/specs/openid-connect-core-1_0.html

use std::sync::Arc;
use std::time::Duration;

use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::config::ConfigError;

use super::Algorithm;
use super::signing::{KeyError, SigningKey};

/// Rotation timings.
///
/// [`Self::validate`] checks the constraints between these values. Two more are checked by the
/// server at startup because they involve other settings: the JWK set `max-age` must be shorter
/// than `publish_ahead`, and `retain_after` must be at least the longest token lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationPolicy {
    /// How long each key is the active signing key.
    pub rotation_period: Duration,
    /// How long a new key is published before it signs anything. Must exceed every verifier's
    /// JWK set cache lifetime (kube-apiserver re-fetches only after `Cache-Control` expiry).
    pub publish_ahead: Duration,
    /// How long a key stays published after it stops signing. Must exceed the longest lifetime
    /// of any token it signed.
    pub retain_after: Duration,
    /// Longest signed token lifetime, for retiring ES256 keys during an upgrade.
    pub token_lifetime: Duration,
}

impl RotationPolicy {
    /// Seven-day rotation, 24 h publish-ahead and 24 h retention.
    ///
    /// 24 h of publish-ahead covers kube-apiserver and clients that cache the JWK set for up to a
    /// day; 24 h of retention covers every token lifetime Zeabur Identity issues by default.
    pub const DEFAULT: Self = Self {
        rotation_period: Duration::from_hours(7 * 24),
        publish_ahead: Duration::from_hours(24),
        retain_after: Duration::from_hours(24),
        token_lifetime: Duration::from_mins(10),
    };

    /// Checks that the timings are usable.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::BadRotationPolicy`] if a value is below one minute or the
    /// publish-ahead time is not shorter than the rotation period.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let minute = Duration::from_mins(1);
        if self.rotation_period < minute
            || self.publish_ahead < minute
            || self.retain_after < minute
        {
            return Err(ConfigError::BadRotationPolicy(
                "every timing must be at least one minute",
            ));
        }
        if self.publish_ahead >= self.rotation_period {
            return Err(ConfigError::BadRotationPolicy(
                "the publish-ahead time must be shorter than the rotation period",
            ));
        }
        Ok(())
    }
}

/// One key and its schedule.
#[derive(Debug, Clone)]
pub struct KeyRecord {
    /// The key.
    pub key: Arc<SigningKey>,
    /// When the key was generated and first published.
    pub created_at: UnixTime,
    /// When the key starts signing.
    pub activates_at: UnixTime,
}

/// An ordered schedule of signing keys.
#[derive(Debug, Clone)]
pub struct KeyRing {
    alg: Algorithm,
    keys: Vec<KeyRecord>,
}

impl KeyRing {
    /// An empty ring.
    #[must_use]
    pub const fn new(alg: Algorithm) -> Self {
        Self {
            alg,
            keys: Vec::new(),
        }
    }

    // Put ES256 keys from v0.3 and v0.4.0 on the ES384 schedule.
    pub(crate) fn accepts(alg: Algorithm, key: Algorithm) -> bool {
        key == alg || (alg == Algorithm::Es384 && key == Algorithm::Es256)
    }

    /// A ring holding the keys for this schedule.
    #[must_use]
    pub fn from_records(alg: Algorithm, mut keys: Vec<KeyRecord>) -> Self {
        keys.retain(|record| Self::accepts(alg, record.key.alg()));
        keys.sort_by_key(|record| record.activates_at);
        Self { alg, keys }
    }

    /// The algorithm for new keys.
    #[must_use]
    pub const fn alg(&self) -> Algorithm {
        self.alg
    }

    /// Every key that must be published: pending, active and retained keys, oldest first.
    #[must_use]
    pub fn published(&self) -> &[KeyRecord] {
        &self.keys
    }

    /// The key that signs at `now`, if any.
    #[must_use]
    pub fn active(&self, now: UnixTime) -> Option<&KeyRecord> {
        self.keys
            .iter()
            .rev()
            .find(|record| record.activates_at <= now)
    }

    /// Brings the ring up to date at `now`: bootstraps the first key, schedules the next key
    /// early enough, and drops keys that no verifier needs any more. Returns whether anything
    /// changed.
    ///
    /// # Errors
    ///
    /// Returns an error from `generate`; the ring is then unchanged.
    pub fn tick(
        &mut self,
        now: UnixTime,
        policy: &RotationPolicy,
        mut generate: impl FnMut(Algorithm) -> Result<SigningKey, KeyError>,
    ) -> Result<bool, KeyError> {
        let mut changed = false;

        let Some(active) = self.active(now) else {
            // No usable key. Either the ring is empty (first start: no token has been issued, so
            // nothing can fail verification) or every key is still pending (only possible if the
            // clock moved backwards). Sign immediately with a new key.
            self.push(generate(self.alg)?, now, now);
            return Ok(true);
        };
        let next = now.saturating_add(policy.publish_ahead);
        let schedule = if active.key.alg() == self.alg {
            // A late rotation still gets the full publish-ahead time.
            let rotate_at = active.activates_at.saturating_add(policy.rotation_period);
            next >= rotate_at && !self.keys.iter().any(|r| r.activates_at > now)
        } else {
            // An ES256 key may have a pending ES256 successor.
            !self.keys.iter().any(|r| r.key.alg() == self.alg)
        };
        if schedule {
            self.push(generate(self.alg)?, now, next);
            changed = true;
        }

        // Retention starts when the next key takes over.
        let before = self.keys.len();
        let activations: Vec<UnixTime> = self.keys.iter().map(|r| r.activates_at).collect();
        let mut index = 0;
        self.keys.retain(|record| {
            let stopped_signing = activations.get(index + 1).copied();
            index += 1;
            let retention = if record.key.alg() == Algorithm::Es256 {
                policy.token_lifetime
            } else {
                policy.retain_after
            };
            stopped_signing
                .is_none_or(|stopped| stopped > now || stopped.saturating_add(retention) > now)
        });
        changed |= self.keys.len() != before;

        Ok(changed)
    }

    fn push(&mut self, key: SigningKey, created_at: UnixTime, activates_at: UnixTime) {
        // A pending ES256 key must never take over from ES384.
        self.keys
            .retain(|record| record.key.alg() == self.alg || record.activates_at < activates_at);
        self.keys.push(KeyRecord {
            key: Arc::new(key),
            created_at,
            activates_at,
        });
        self.keys.sort_by_key(|record| record.activates_at);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use proptest::prelude::*;

    use super::*;

    const HOUR: u64 = 3_600;
    const DAY: u64 = 86_400;

    fn policy() -> RotationPolicy {
        RotationPolicy::DEFAULT
    }

    fn at(secs: u64) -> UnixTime {
        UnixTime::from_secs(secs)
    }

    #[test]
    fn bootstraps_with_an_immediately_active_key() {
        let mut ring = KeyRing::new(Algorithm::Es384);
        assert!(
            ring.tick(at(1_000), &policy(), SigningKey::generate)
                .unwrap()
        );
        assert_eq!(ring.active(at(1_000)).unwrap().activates_at, at(1_000));
        assert!(
            !ring
                .tick(at(1_001), &policy(), SigningKey::generate)
                .unwrap(),
            "idempotent"
        );
    }

    #[test]
    fn follows_the_schedule() {
        let p = policy();
        let mut ring = KeyRing::new(Algorithm::Es384);
        ring.tick(at(0), &p, SigningKey::generate).unwrap();
        let first = ring.active(at(0)).unwrap().key.kid().to_owned();

        // Six days in: successor published, activating at day 7.
        ring.tick(at(6 * DAY), &p, SigningKey::generate).unwrap();
        let next = ring.published().last().unwrap();
        assert_ne!(next.key.kid(), first);
        assert_eq!(next.activates_at, at(7 * DAY));
        assert_eq!(ring.active(at(7 * DAY - 1)).unwrap().key.kid(), first);
        assert_ne!(ring.active(at(7 * DAY)).unwrap().key.kid(), first);

        // The first key stays published for a day after it stopped signing.
        ring.tick(at(8 * DAY - 1), &p, SigningKey::generate)
            .unwrap();
        assert!(ring.published().iter().any(|r| r.key.kid() == first));
        ring.tick(at(8 * DAY), &p, SigningKey::generate).unwrap();
        assert!(ring.published().iter().all(|r| r.key.kid() != first));
    }

    #[test]
    fn late_rotation_still_publishes_ahead() {
        let p = policy();
        let mut ring = KeyRing::new(Algorithm::Es384);
        ring.tick(at(0), &p, SigningKey::generate).unwrap();
        // Down for 30 days, then back.
        ring.tick(at(30 * DAY), &p, SigningKey::generate).unwrap();
        let next = ring.published().last().unwrap();
        assert_eq!(next.activates_at, at(31 * DAY));
        assert_eq!(ring.active(at(30 * DAY)).unwrap().activates_at, at(0));
    }

    #[test]
    fn pending_es256_rotation_never_delays_the_upgrade() {
        let policy = RotationPolicy {
            token_lifetime: Duration::from_mins(5),
            ..policy()
        };
        let record = |secs| KeyRecord {
            key: Arc::new(SigningKey::generate(Algorithm::Es256).unwrap()),
            created_at: at(0),
            activates_at: at(secs),
        };
        let old = record(0);
        let switch = DAY + 1;
        for pending in [switch - 1, switch, switch + 1] {
            let mut ring =
                KeyRing::from_records(Algorithm::Es384, vec![old.clone(), record(pending)]);
            ring.tick(at(1), &policy, SigningKey::generate).unwrap();
            assert_eq!(ring.active(at(1)).unwrap().key.kid(), old.key.kid());
            assert_eq!(
                ring.active(at(switch - 1)).unwrap().key.alg(),
                Algorithm::Es256
            );
            let next = &ring.active(at(switch)).unwrap().key;
            assert_eq!(next.alg(), Algorithm::Es384);
            assert_eq!(ring.active(at(switch + 1)).unwrap().key.kid(), next.kid());
            ring.tick(at(switch + 299), &policy, SigningKey::generate)
                .unwrap();
            assert!(
                ring.published()
                    .iter()
                    .any(|r| r.key.alg() == Algorithm::Es256)
            );
            ring.tick(at(switch + 300), &policy, SigningKey::generate)
                .unwrap();
            assert!(
                ring.published()
                    .iter()
                    .all(|r| r.key.alg() == Algorithm::Es384)
            );
        }
    }

    #[test]
    fn a_future_legacy_key_cannot_replace_an_active_es384_key() {
        let pending = KeyRecord {
            key: Arc::new(SigningKey::generate(Algorithm::Es256).unwrap()),
            created_at: at(0),
            activates_at: at(DAY),
        };
        let mut ring = KeyRing::from_records(Algorithm::Es384, vec![pending]);
        ring.tick(at(1), &policy(), SigningKey::generate).unwrap();
        let first = ring.active(at(1)).unwrap();
        assert_eq!(first.key.alg(), Algorithm::Es384);
        assert_eq!(ring.active(at(DAY)).unwrap().key.kid(), first.key.kid());
    }

    #[test]
    fn generator_failure_leaves_ring_unchanged() {
        let mut ring = KeyRing::new(Algorithm::Es384);
        let error = ring
            .tick(at(0), &policy(), |_| {
                Err(KeyError::Generate(aws_lc_rs::error::Unspecified))
            })
            .unwrap_err();
        assert!(matches!(error, KeyError::Generate(_)));
        assert!(ring.published().is_empty());
    }

    #[test]
    fn rejects_bad_policies() {
        let mut p = policy();
        p.publish_ahead = p.rotation_period;
        assert!(p.validate().is_err());
        let mut p = policy();
        p.retain_after = Duration::from_secs(1);
        assert!(p.validate().is_err());
        assert!(policy().validate().is_ok());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Simulates the service ticking at arbitrary, increasing times (including long
        /// outages) and checks the invariants verifiers depend on.
        #[test]
        fn schedule_invariants(
            gaps in proptest::collection::vec(1_u64..=10 * DAY, 1..80),
            rotation_days in 1_u64..=30,
            ahead_hours in 1_u64..=23,
            retain_hours in 1_u64..=72,
        ) {
            let p = RotationPolicy {
                rotation_period: Duration::from_secs(rotation_days * DAY),
                publish_ahead: Duration::from_secs(ahead_hours * HOUR),
                retain_after: Duration::from_secs(retain_hours * HOUR),
                ..RotationPolicy::DEFAULT
            };
            prop_assume!(p.validate().is_ok());

            let mut ring = KeyRing::new(Algorithm::Es384);
            let mut now = 1_000_000_u64;
            let mut first_seen: HashMap<String, u64> = HashMap::new();
            // kid -> last time it was the active key.
            let mut last_signed: HashMap<String, u64> = HashMap::new();
            let mut bootstrap_kid: Option<String> = None;

            for gap in gaps {
                ring.tick(at(now), &p, SigningKey::generate).unwrap();

                let kids: Vec<&str> = ring.published().iter().map(|r| r.key.kid()).collect();
                let unique: HashSet<&str> = kids.iter().copied().collect();
                prop_assert_eq!(unique.len(), kids.len(), "kids are unique");
                // Pending + active + retired keys; more than one retired key only when keys are
                // retained longer than a rotation period.
                let bound = 3 + usize::try_from(retain_hours / (rotation_days * 24)).unwrap();
                prop_assert!(ring.published().len() <= bound, "ring stays small: {}", ring.published().len());

                for record in ring.published() {
                    first_seen.entry(record.key.kid().to_owned()).or_insert(now);
                }

                let active = ring.active(at(now));
                prop_assert!(active.is_some(), "a key is always active");
                let active = active.unwrap();
                let kid = active.key.kid().to_owned();
                if bootstrap_kid.is_none() {
                    bootstrap_kid = Some(kid.clone());
                }
                // Published ahead: every key except the bootstrap key was visible in the JWK set
                // for at least `publish_ahead` before it became active.
                if Some(&kid) != bootstrap_kid.as_ref() {
                    let seen = first_seen[&kid];
                    prop_assert!(active.activates_at.as_secs() >= seen + p.publish_ahead.as_secs());
                }
                last_signed.insert(kid, now);

                // Retained: a key that signed within `retain_after` of now is still published.
                for (signed_kid, signed_at) in &last_signed {
                    if now < signed_at + p.retain_after.as_secs() {
                        prop_assert!(
                            ring.published().iter().any(|r| r.key.kid() == signed_kid),
                            "key that signed at {} dropped at {}", signed_at, now
                        );
                    }
                }

                now += gap;
            }
        }
    }
}
