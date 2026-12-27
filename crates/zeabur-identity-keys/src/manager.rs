//! Keeps the signing keys current and publishes them.
//!
//! [`KeyManager::reconcile`] reads the stored keys, advances every [`KeyRing`] to the current
//! time, writes the result back with compare-and-swap, and only then publishes it. A key is
//! never used for signing before it has been stored, so a restart cannot lose a key that signed
//! live tokens, and two writers (for example two replicas) cannot both install different
//! successors. A conflict restarts the read before publication.
//!
//! Each [`Published`] snapshot is immutable and carries the pre-serialized JWK set, so request
//! handlers serve bytes without locking or serializing. If reconciliation keeps failing, the last
//! published keys stay in use and the active key keeps signing past its period; it is still
//! published, so its tokens still verify.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use zeabur_identity_core::clock::{Clock, UnixTime};
use zeabur_identity_core::store::retry_on_conflict;

use super::Algorithm;
use super::jwk::JwkSet;
use super::rotation::{KeyRing, RotationPolicy};
use super::signing::{KeyError, SigningKey};
use super::store::{self, DecodeError, KeyStore, StoreError};
use super::verify::VerificationKey;

/// Why a reconciliation failed. The previously published keys stay in use.
#[derive(Debug, Error)]
pub enum ManagerError {
    /// Storage failed or another writer won the race.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The stored keys cannot be used. They are left untouched.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// Key generation or export failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The JWK set could not be serialized.
    #[error("serializing the JWK set failed")]
    Serialize(#[source] serde_json::Error),
}

/// A consistent snapshot of the published keys.
#[derive(Debug)]
pub struct Published {
    rings: Vec<KeyRing>,
    jwks: Bytes,
    // A replica can miss the reconcile at the end of the upgrade.
    without_legacy: Option<(UnixTime, Bytes)>,
}

impl Published {
    /// Whether the JWK set still includes ES256 during an upgrade.
    #[must_use]
    pub fn publishes_es256(&self, now: UnixTime) -> bool {
        self.without_legacy
            .as_ref()
            .is_some_and(|(expires, _)| now < *expires)
    }

    /// The serialized JWK set.
    #[must_use]
    pub fn jwks(&self, now: UnixTime) -> Bytes {
        match &self.without_legacy {
            Some((_, keys)) if !self.publishes_es256(now) => keys.clone(),
            _ => self.jwks.clone(),
        }
    }

    /// The signer on this schedule. During publish-ahead the ES384 schedule still uses ES256.
    #[must_use]
    pub fn signer(&self, alg: Algorithm, now: UnixTime) -> Option<Arc<SigningKey>> {
        self.rings
            .iter()
            .find(|ring| ring.alg() == alg)
            .and_then(|ring| ring.active(now))
            .map(|record| Arc::clone(&record.key))
    }

    /// Every published key, for verifying tokens this issuer signed.
    #[must_use]
    pub fn verification_keys(&self, now: UnixTime) -> Vec<VerificationKey> {
        let es256 = self.publishes_es256(now);
        self.rings
            .iter()
            .flat_map(KeyRing::published)
            .filter(|r| es256 || r.key.alg() != Algorithm::Es256)
            .map(|record| VerificationKey {
                kid: Some(record.key.kid().to_owned()),
                key: record.key.public().clone(),
            })
            .collect()
    }

    fn new(rings: Vec<KeyRing>, token_lifetime: Duration) -> Result<Self, ManagerError> {
        let mut records = rings.iter().flat_map(KeyRing::published);
        let mut set = JwkSet {
            keys: records.clone().map(|record| record.key.jwk()).collect(),
        };
        let encode = |set: &JwkSet| {
            serde_json::to_vec(set)
                .map(Bytes::from)
                .map_err(ManagerError::Serialize)
        };
        let jwks = encode(&set)?;
        let without_legacy = if set.keys.iter().any(|key| key.alg == Algorithm::Es256)
            && let Some(next) = records.find(|r| r.key.alg() == Algorithm::Es384)
        {
            set.keys.retain(|key| key.alg != Algorithm::Es256);
            Some((
                next.activates_at.saturating_add(token_lifetime),
                encode(&set)?,
            ))
        } else {
            None
        };
        Ok(Self {
            rings,
            jwks,
            without_legacy,
        })
    }
}

/// Receives the latest [`Published`] snapshot; `None` until the first successful reconcile.
pub type PublishedKeys = watch::Receiver<Option<Arc<Published>>>;

/// Owns key rotation for one issuer.
#[derive(Debug)]
pub struct KeyManager<S, C> {
    store: S,
    clock: C,
    policy: RotationPolicy,
    sender: watch::Sender<Option<Arc<Published>>>,
}

impl<S: KeyStore, C: Clock> KeyManager<S, C> {
    /// Creates a manager. Nothing is published until [`Self::reconcile`] succeeds.
    pub fn new(store: S, clock: C, policy: RotationPolicy) -> Self {
        let (sender, _) = watch::channel(None);
        Self {
            store,
            clock,
            policy,
            sender,
        }
    }

    /// Subscribes to published snapshots.
    #[must_use]
    pub fn subscribe(&self) -> PublishedKeys {
        self.sender.subscribe()
    }

    /// Loads, advances, stores and publishes the keys. Retries concurrent writes.
    ///
    /// # Errors
    ///
    /// Returns [`ManagerError`] if storage, decoding or key generation fails, or if another
    /// writer changed the keys concurrently. Nothing new is published in that case.
    pub async fn reconcile(&self) -> Result<(), ManagerError> {
        retry_on_conflict(async || match self.reconcile_once().await {
            Err(ManagerError::Store(StoreError::Conflict)) => Ok(None),
            result => result.map(Some),
        })
        .await
    }

    async fn reconcile_once(&self) -> Result<(), ManagerError> {
        let loaded = self.store.load().await?;
        let (mut rings, revision) = match loaded {
            Some(loaded) => (store::decode(&loaded.keyset)?, Some(loaded.revision)),
            None => (Algorithm::SIGNING.map(KeyRing::new).to_vec(), None),
        };

        let now = self.clock.now();
        let mut changed = false;
        for ring in &mut rings {
            changed |= ring.tick(now, &self.policy, SigningKey::generate)?;
        }
        if changed {
            self.store
                .save(&store::encode(&rings)?, revision.as_ref())
                .await?;
            for ring in &rings {
                for record in ring.published() {
                    tracing::debug!(
                        alg = record.key.alg().as_str(),
                        kid = record.key.kid(),
                        activates_at = record.activates_at.as_secs(),
                        "published signing key"
                    );
                }
            }
            tracing::info!(
                keys = rings.iter().map(|r| r.published().len()).sum::<usize>(),
                "signing keys updated"
            );
        }

        let published = Arc::new(Published::new(rings, self.policy.token_lifetime)?);
        self.sender.send_replace(Some(published));
        Ok(())
    }

    /// Reconciles every `interval` until `shutdown` changes. Failures are logged and retried at
    /// the next interval; the last published keys stay in use meanwhile.
    pub async fn run(&self, interval: Duration, mut shutdown: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(error) = self.reconcile().await {
                        tracing::warn!(%error, reason = "key_reconciliation_failed", "signing key reconciliation failed; will retry");
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::store::{Loaded, MemoryKeyStore, Revision, StoredKeyset};

    /// A clock tests move by hand.
    #[derive(Debug, Default)]
    pub(crate) struct TestClock(pub(crate) AtomicU64);

    impl Clock for TestClock {
        fn now(&self) -> UnixTime {
            UnixTime::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    fn kids(published: &Published) -> Vec<String> {
        #[derive(serde::Deserialize)]
        struct Key {
            kid: String,
        }
        #[derive(serde::Deserialize)]
        struct Set {
            keys: Vec<Key>,
        }
        let set: Set = serde_json::from_slice(&published.jwks(UnixTime::default())).unwrap();
        set.keys.into_iter().map(|key| key.kid).collect()
    }

    #[test]
    fn upgrade_survives_restarts_and_replica_clock_steps() {
        use base64::Engine as _;
        use serde_json::json;

        use crate::jws::sign_compact;
        use crate::verify::{parse_jwk_set, verify_compact};

        let policy = RotationPolicy::DEFAULT;
        let at = UnixTime::from_secs;
        let start = 1_000_000;
        let switch = start + policy.publish_ahead.as_secs();
        let expiry = switch + 600;
        let old = SigningKey::generate(Algorithm::Es256).unwrap();
        let old_token = sign_compact(&old, "at+jwt", &json!({"sub":"alice"})).unwrap();
        let rsa = SigningKey::generate(Algorithm::Rs256).unwrap();
        let legacy: StoredKeyset = serde_json::from_value(json!({
            "version": 1, "keys": [{
                "alg": "ES256", "created_at": 1, "activates_at": 1,
                "pkcs8": base64::engine::general_purpose::STANDARD.encode(old.to_pkcs8().unwrap())
            }, {
                "alg": "RS256", "created_at": start - 60, "activates_at": start - 60,
                "pkcs8": base64::engine::general_purpose::STANDARD.encode(rsa.to_pkcs8().unwrap())
            }]
        }))
        .unwrap();
        let restart = |stored: &StoredKeyset, now| {
            let mut rings = store::decode(stored).unwrap();
            for ring in &mut rings {
                ring.tick(at(now), &policy, SigningKey::generate).unwrap();
            }
            let saved = store::encode(&rings).unwrap();
            (saved, Published::new(rings, policy.token_lifetime).unwrap())
        };
        let (saved, first) = restart(&legacy, start);
        let signer =
            |snapshot: &Published, now| snapshot.signer(Algorithm::Es384, at(now)).unwrap();
        assert_eq!(signer(&first, start).kid(), old.kid());
        let next = signer(&first, switch);
        assert_eq!(next.alg(), Algorithm::Es384);
        let published = parse_jwk_set(&first.jwks(at(start))).unwrap();
        let new_token = sign_compact(&next, "at+jwt", &json!({"sub":"alice"})).unwrap();
        verify_compact(&new_token, &published, &Algorithm::ALL).unwrap();

        let (_, peer) = restart(&saved, start + 1);
        for now in [
            start - 1,
            start,
            start + 1,
            switch - 1,
            switch,
            switch + 1,
            switch - 1,
            expiry - 1,
        ] {
            let (again, restarted) = restart(&saved, now);
            assert_eq!(again, saved);
            for replica in [&first, &peer, &restarted] {
                let expected = if now < switch { old.kid() } else { next.kid() };
                assert_eq!(signer(replica, now).kid(), expected);
                let keys = parse_jwk_set(&replica.jwks(at(now))).unwrap();
                verify_compact(&old_token, &keys, &Algorithm::ALL).unwrap();
                verify_compact(&new_token, &keys, &Algorithm::ALL).unwrap();
            }
        }
        let stale = parse_jwk_set(&peer.jwks(at(expiry))).unwrap();
        assert!(verify_compact(&old_token, &stale, &Algorithm::ALL).is_err());
        verify_compact(&new_token, &stale, &Algorithm::ALL).unwrap();
        assert_eq!(peer.verification_keys(at(expiry)), stale);
        let (retired, after) = restart(&saved, expiry);
        assert!(!kids(&after).contains(&old.kid().to_owned()));
        for now in [expiry - 1, expiry, expiry + 1] {
            let (again, replica) = restart(&retired, now);
            assert_eq!(again, retired);
            assert_eq!(signer(&replica, now).kid(), next.kid());
            assert!(!kids(&replica).contains(&old.kid().to_owned()));
        }
    }

    #[tokio::test]
    async fn publishes_after_first_reconcile_and_survives_reload() {
        let clock = Arc::new(TestClock::default());
        clock.0.store(1_000_000, Ordering::SeqCst);
        let manager = KeyManager::new(
            MemoryKeyStore::default(),
            Arc::clone(&clock),
            RotationPolicy::DEFAULT,
        );
        let mut published = manager.subscribe();
        assert!(published.borrow().is_none());

        manager.reconcile().await.unwrap();
        assert!(published.has_changed().unwrap());
        let first = published.borrow_and_update().clone().unwrap();
        let signer = first.signer(Algorithm::Es384, clock.now()).unwrap();
        assert!(kids(&first).contains(&signer.kid().to_owned()));

        // Reconciling again without time passing keeps the same keys.
        manager.reconcile().await.unwrap();
        let again = published.borrow().clone().unwrap();
        assert_eq!(kids(&again), kids(&first));
        assert_eq!(
            again.signer(Algorithm::Es384, clock.now()).unwrap().kid(),
            signer.kid()
        );
    }

    #[tokio::test]
    async fn rotation_publishes_the_next_key_before_using_it() {
        let clock = Arc::new(TestClock::default());
        let manager = KeyManager::new(
            MemoryKeyStore::default(),
            Arc::clone(&clock),
            RotationPolicy::DEFAULT,
        );
        let published = manager.subscribe();
        manager.reconcile().await.unwrap();
        let old = published
            .borrow()
            .clone()
            .unwrap()
            .signer(Algorithm::Es384, clock.now())
            .unwrap();

        clock.0.store(6 * 86_400, Ordering::SeqCst);
        manager.reconcile().await.unwrap();
        let snapshot = published.borrow().clone().unwrap();
        assert_eq!(
            snapshot
                .signer(Algorithm::Es384, clock.now())
                .unwrap()
                .kid(),
            old.kid()
        );
        let successor = snapshot
            .signer(Algorithm::Es384, UnixTime::from_secs(7 * 86_400))
            .unwrap();
        assert_ne!(
            successor.kid(),
            old.kid(),
            "the published successor takes over on schedule, even before the next reconcile"
        );
        assert!(
            kids(&snapshot).contains(&successor.kid().to_owned()),
            "the successor is published before it signs"
        );
    }

    #[tokio::test]
    async fn concurrent_initialization_publishes_the_stored_keys() {
        struct ConcurrentInit(KeyManager<MemoryKeyStore, SystemClockForTest>);

        impl KeyStore for ConcurrentInit {
            async fn load(&self) -> Result<Option<Loaded>, StoreError> {
                let snapshot = self.0.store.load().await?;
                if snapshot.is_none() {
                    self.0.reconcile().await.unwrap();
                }
                Ok(snapshot)
            }

            async fn save(
                &self,
                keys: &StoredKeyset,
                expected: Option<&Revision>,
            ) -> Result<Revision, StoreError> {
                self.0.store.save(keys, expected).await
            }
        }

        let first = KeyManager::new(
            MemoryKeyStore::default(),
            SystemClockForTest,
            RotationPolicy::DEFAULT,
        );
        let stored = first.subscribe();
        let second = KeyManager::new(
            ConcurrentInit(first),
            SystemClockForTest,
            RotationPolicy::DEFAULT,
        );
        second.reconcile().await.unwrap();
        assert_eq!(
            kids(second.subscribe().borrow().as_ref().unwrap()),
            kids(stored.borrow().as_ref().unwrap())
        );
    }

    /// A store that always reports a concurrent write.
    #[derive(Debug, Default)]
    struct ConflictingStore;

    impl KeyStore for ConflictingStore {
        fn load(&self) -> impl Future<Output = Result<Option<Loaded>, StoreError>> + Send {
            std::future::ready(Ok(None))
        }

        fn save(
            &self,
            _: &StoredKeyset,
            _: Option<&Revision>,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            std::future::ready(Err(StoreError::Conflict))
        }
    }

    #[tokio::test]
    async fn never_publishes_keys_it_could_not_store() {
        let manager = KeyManager::new(
            ConflictingStore,
            SystemClockForTest,
            RotationPolicy::DEFAULT,
        );
        let published = manager.subscribe();
        assert!(matches!(
            manager.reconcile().await,
            Err(ManagerError::Store(StoreError::Conflict))
        ));
        assert!(published.borrow().is_none());
    }

    #[derive(Debug)]
    struct SystemClockForTest;
    impl Clock for SystemClockForTest {
        fn now(&self) -> UnixTime {
            UnixTime::from_secs(42)
        }
    }

    #[tokio::test]
    async fn refuses_to_overwrite_undecodable_keys() {
        let store = MemoryKeyStore::default();
        let bad = StoredKeyset {
            version: 99,
            keys: Vec::new(),
        };
        store.save(&bad, None).await.unwrap();
        let manager = KeyManager::new(store, SystemClockForTest, RotationPolicy::DEFAULT);
        assert!(matches!(
            manager.reconcile().await,
            Err(ManagerError::Decode(DecodeError::Version(99)))
        ));
        assert_eq!(
            manager.store.load().await.unwrap().unwrap().keyset,
            bad,
            "left untouched"
        );
    }
}
