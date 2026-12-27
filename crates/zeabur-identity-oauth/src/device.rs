//! The device authorization grant ([RFC 8628]): a client without a browser, such as kubectl on a
//! remote machine, gets tokens after the user approves on another device.
//!
//! The client asks the device authorization endpoint for a `device_code` and a `user_code`
//! (§3.1, §3.2). The user opens the verification page, enters or confirms the `user_code`, signs
//! in as for the authorization code grant, sees the client and the audience, and approves or
//! denies (§3.3, §5.4). Meanwhile the client polls the token endpoint with the `device_code`
//! (§3.4, §3.5).
//!
//! Pending grants live in [`DeviceGrants`], in this process's memory, like the key that seals flows
//! and codes: the server runs as one replica, and a restart ends every pending grant (fail
//! closed, the client gets `invalid_grant`). Nothing is written to storage before an approved
//! grant is redeemed. The table holds at most [`MAX_GRANTS`] grants, and at most
//! [`MAX_CLIENT_GRANTS`] for one client.
//!
//! - The `device_code` is 256 random bits (§5.2). The table keys a grant by the SHA-256 of it.
//! - The `user_code` is 8 characters from the base-20 set of §6.1, shown as `WDJB-MJHT`: about 34.5
//!   bits. Input is uppercased, and every character outside the set is dropped (§6.1).
//! - `user_code` entry is limited (§5.1): at most [`SOURCE_FAILURES`] failed entries per client
//!   address (an IPv6 `/64`) and [`GLOBAL_FAILURES`] in all, per [`FAILURE_WINDOW`]. With the table
//!   full, one window gives a guess a chance of at most `GLOBAL_FAILURES * MAX_GRANTS / 20^8`,
//!   about 2^-14.6; with ten pending grants, about 2^-21.3. A user who signs in still has to
//!   approve, so a guessed code alone issues nothing.
//! - A poll sooner than the interval gets `slow_down`, and the interval grows by 5 seconds (§3.5).
//!   [`POLL_SLACK`] allows for network jitter, because times are whole seconds.
//! - An approved grant is removed from the table by the poll that redeems it, under the table's
//!   lock, before any token is issued. A second poll gets `invalid_grant`. A denied grant is
//!   removed by the poll that reports `access_denied`.
//!
//! [RFC 8628]: https://www.rfc-editor.org/rfc/rfc8628

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::crypto::{CryptoError, hex, random, sha256};

use super::authorize::Authentication;

/// The `grant_type` of a device access token request (RFC 8628 §3.4).
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The polling interval the device authorization response gives (RFC 8628 §3.2: clients use 5
/// seconds when none is given).
pub const INTERVAL: Duration = Duration::from_secs(5);
/// How much `slow_down` adds to the interval (RFC 8628 §3.5).
pub const SLOW_DOWN: Duration = Duration::from_secs(5);
/// How much sooner than the interval a poll may arrive before it is too fast.
pub const POLL_SLACK: Duration = Duration::from_secs(1);
/// Most grants in the table, pending or recently ended.
pub const MAX_GRANTS: usize = 1024;
/// Most grants in the table for one client, pending or recently ended.
///
/// Device clients are usually public (RFC 8628 §5.6), so anyone who knows a client's ID can start
/// grants for it; this keeps one such client from filling the table for every other client.
pub const MAX_CLIENT_GRANTS: usize = 64;
/// How long an expired grant stays in the table, so a late poll gets `expired_token`.
pub const KEEP_EXPIRED: Duration = Duration::from_mins(10);
/// Failed `user_code` entries allowed per client address in one [`FAILURE_WINDOW`].
pub const SOURCE_FAILURES: u32 = 10;
/// Failed `user_code` entries allowed in all in one [`FAILURE_WINDOW`].
pub const GLOBAL_FAILURES: u32 = 1000;
/// How long failed `user_code` entries are counted together.
pub const FAILURE_WINDOW: Duration = Duration::from_mins(10);
/// Most client addresses whose failures are counted at one time.
pub const MAX_SOURCES: usize = 4096;

/// The `user_code` character set (RFC 8628 §6.1): consonants only, no digits, no vowels.
const ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Characters in a `user_code`, without the dash.
const USER_CODE_LENGTH: usize = 8;

/// A validated device authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRequest {
    /// `client_id`.
    pub client_id: String,
    /// UID of the client at the start of the request.
    pub client_uid: String,
    /// Recognised scopes, in request order, without duplicates.
    pub scopes: Vec<String>,
    /// Access-token audience.
    pub audience: String,
}

/// A grant that [`DeviceGrants::start`] created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The `device_code`.
    pub device_code: String,
    /// The `user_code`, with a dash for reading.
    pub user_code: String,
    /// When both codes expire.
    pub expires_at: UnixTime,
    /// The polling interval.
    pub interval: Duration,
}

/// A pending grant found by its `user_code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingGrant {
    /// The grant's key in the table.
    pub id: String,
    /// What the client asked for.
    pub request: DeviceRequest,
    /// The `user_code`, with a dash.
    pub user_code: String,
    /// When the grant expires.
    pub expires_at: UnixTime,
}

/// The outcome of a `user_code` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// A pending grant has this code.
    Found(PendingGrant),
    /// No pending grant has this code. Counted as a failure.
    NotFound,
    /// Too many failures; the code was not looked up.
    Held,
}

/// What the user decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Approve, as the user who signed in.
    Approve(Authentication),
    /// Deny.
    Deny,
}

/// The grant is no longer pending: expired, decided, or gone with a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotPending;

/// The outcome of a poll (RFC 8628 §3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "returned once per poll and never stored"
)]
pub enum Poll {
    /// `authorization_pending`.
    Pending,
    /// `slow_down`.
    SlowDown,
    /// `access_denied`.
    Denied,
    /// `expired_token`.
    Expired,
    /// `invalid_grant`: not issued by this process, issued to another client, or already redeemed.
    Unknown,
    /// Approved. The grant is gone from the table.
    Approved {
        /// The grant's key, from which the `Grant` name derives.
        id: String,
        /// What the client asked for.
        request: DeviceRequest,
        /// Who approved.
        authentication: Authentication,
    },
}

#[derive(Debug)]
enum Status {
    Pending,
    Approved(Authentication),
    Denied,
}

#[derive(Debug)]
struct Entry {
    request: DeviceRequest,
    user_code: String,
    expires_at: UnixTime,
    interval: Duration,
    last_poll: Option<UnixTime>,
    status: Status,
}

#[derive(Debug, Clone, Copy, Default)]
struct Failures {
    since: UnixTime,
    count: u32,
}

impl Failures {
    fn current(&mut self, now: UnixTime) -> u32 {
        if self.since.saturating_add(FAILURE_WINDOW) <= now {
            *self = Self {
                since: now,
                count: 0,
            };
        }
        self.count
    }
}

#[derive(Debug, Default)]
struct Table {
    grants: HashMap<String, Entry>,
    user_codes: HashMap<String, String>,
    sources: HashMap<String, Failures>,
    global: Failures,
}

/// The pending device grants of this process.
#[derive(Debug, Default)]
pub struct DeviceGrants {
    table: Mutex<Table>,
}

/// The table key of a `device_code`.
fn grant_id(device_code: &str) -> String {
    hex(&sha256(device_code.as_bytes()))
}

/// A `user_code` without its dash, or `None` if the input cannot be one.
fn normalize(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| u8::try_from(*c).is_ok_and(|b| ALPHABET.contains(&b)))
        .collect();
    (code.len() == USER_CODE_LENGTH).then_some(code)
}

/// `code` with a dash in the middle.
fn display(code: &str) -> String {
    let (first, second) = code.split_at(USER_CODE_LENGTH / 2);
    format!("{first}-{second}")
}

/// A uniformly random `user_code`, without its dash.
fn new_user_code() -> Result<String, CryptoError> {
    let mut code = String::with_capacity(USER_CODE_LENGTH);
    while code.len() < USER_CODE_LENGTH {
        // 240 is the largest multiple of 20 below 256: rejecting larger bytes keeps every
        // character equally likely.
        for byte in random::<32>()? {
            if let Some(&c) = ALPHABET.get(usize::from(byte % 20))
                && byte < 240
                && code.len() < USER_CODE_LENGTH
            {
                code.push(char::from(c));
            }
        }
    }
    Ok(code)
}

/// Whose failures a `user_code` entry counts against: an IPv4 address, or the `/64` of an IPv6
/// address, since one host commonly has a whole `/64`.
fn source(ip: Option<IpAddr>) -> String {
    match ip {
        None => "unknown".to_owned(),
        Some(IpAddr::V4(ip)) => ip.to_string(),
        Some(IpAddr::V6(ip)) => {
            let segments = ip.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
    }
}

/// Why [`DeviceGrants::start`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// The table holds [`MAX_GRANTS`] grants, or [`MAX_CLIENT_GRANTS`] for this client.
    Full,
    /// Randomness failed.
    Crypto,
}

impl DeviceGrants {
    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a grant for `request` that expires `lifetime` after `now`.
    ///
    /// # Errors
    ///
    /// [`StartError::Full`] when the table or the client's share of it is full,
    /// [`StartError::Crypto`] when randomness fails.
    pub fn start(
        &self,
        request: DeviceRequest,
        lifetime: Duration,
        now: UnixTime,
    ) -> Result<Started, StartError> {
        let device_code = hex(&random::<32>().map_err(|_crypto| StartError::Crypto)?);
        self.lock()
            .start(request, device_code, now.saturating_add(lifetime), now)
    }

    /// Finds the pending grant whose `user_code` the user entered, from the client address `ip`.
    /// A miss counts as a failure for `ip` and for all.
    pub fn lookup(&self, input: &str, ip: Option<IpAddr>, now: UnixTime) -> Lookup {
        self.lock().lookup(input, &source(ip), now)
    }

    /// The pending grant `id`, if it is still pending at `now`.
    #[must_use]
    pub fn pending(&self, id: &str, now: UnixTime) -> Option<PendingGrant> {
        self.lock().pending(id, now)
    }

    /// Records the user's decision on the pending grant `id`. Only the first decision counts.
    ///
    /// # Errors
    ///
    /// [`NotPending`] when the grant expired, was decided already, or is unknown.
    pub fn decide(&self, id: &str, decision: Decision, now: UnixTime) -> Result<(), NotPending> {
        self.lock().decide(id, decision, now)
    }

    /// Answers a poll by `client_id` with `device_code` at `now`.
    pub fn poll(&self, device_code: &str, client_id: &str, now: UnixTime) -> Poll {
        self.lock().poll(grant_id(device_code), client_id, now)
    }
}

impl Table {
    fn forget_expired(&mut self, now: UnixTime) {
        let user_codes = &mut self.user_codes;
        self.grants.retain(|_, entry| {
            let keep = entry.expires_at.saturating_add(KEEP_EXPIRED) > now;
            if !keep {
                user_codes.remove(&entry.user_code);
            }
            keep
        });
        self.sources
            .retain(|_, failures| failures.since.saturating_add(FAILURE_WINDOW) > now);
    }

    fn remove(&mut self, id: &str) {
        if let Some(entry) = self.grants.remove(id) {
            self.user_codes.remove(&entry.user_code);
        }
    }

    fn start(
        &mut self,
        request: DeviceRequest,
        device_code: String,
        expires_at: UnixTime,
        now: UnixTime,
    ) -> Result<Started, StartError> {
        self.forget_expired(now);
        let client_grants = self
            .grants
            .values()
            .filter(|entry| entry.request.client_id == request.client_id)
            .count();
        if self.grants.len() >= MAX_GRANTS || client_grants >= MAX_CLIENT_GRANTS {
            return Err(StartError::Full);
        }
        let user_code = loop {
            let code = new_user_code().map_err(|_crypto| StartError::Crypto)?;
            if !self.user_codes.contains_key(&code) {
                break code;
            }
        };
        let id = grant_id(&device_code);
        self.user_codes.insert(user_code.clone(), id.clone());
        self.grants.insert(
            id,
            Entry {
                request,
                user_code: user_code.clone(),
                expires_at,
                interval: INTERVAL,
                last_poll: None,
                status: Status::Pending,
            },
        );
        Ok(Started {
            device_code,
            user_code: display(&user_code),
            expires_at,
            interval: INTERVAL,
        })
    }

    fn lookup(&mut self, input: &str, source: &str, now: UnixTime) -> Lookup {
        self.forget_expired(now);
        if self.global.current(now) >= GLOBAL_FAILURES {
            return Lookup::Held;
        }
        let tracked = self.sources.len();
        let failures = match self.sources.get_mut(source) {
            Some(failures) => failures.current(now),
            // A new address that does not fit is refused, as if it had failed too often.
            None if tracked >= MAX_SOURCES => return Lookup::Held,
            None => 0,
        };
        if failures >= SOURCE_FAILURES {
            return Lookup::Held;
        }
        let found = normalize(input)
            .and_then(|code| self.user_codes.get(&code))
            .and_then(|id| self.pending(id, now));
        if let Some(grant) = found {
            return Lookup::Found(grant);
        }
        self.global.count = self.global.count.saturating_add(1);
        let failures = self.sources.entry(source.to_owned()).or_insert(Failures {
            since: now,
            count: 0,
        });
        failures.count = failures.count.saturating_add(1);
        Lookup::NotFound
    }

    fn pending(&self, id: &str, now: UnixTime) -> Option<PendingGrant> {
        let entry = self.grants.get(id)?;
        (matches!(entry.status, Status::Pending) && entry.expires_at > now).then(|| PendingGrant {
            id: id.to_owned(),
            request: entry.request.clone(),
            user_code: display(&entry.user_code),
            expires_at: entry.expires_at,
        })
    }

    fn decide(&mut self, id: &str, decision: Decision, now: UnixTime) -> Result<(), NotPending> {
        let entry = self.grants.get_mut(id).ok_or(NotPending)?;
        if !matches!(entry.status, Status::Pending) || entry.expires_at <= now {
            return Err(NotPending);
        }
        entry.status = match decision {
            Decision::Approve(authentication) => Status::Approved(authentication),
            Decision::Deny => Status::Denied,
        };
        Ok(())
    }

    fn poll(&mut self, id: String, client_id: &str, now: UnixTime) -> Poll {
        let Some(entry) = self.grants.get_mut(&id) else {
            return Poll::Unknown;
        };
        if entry.request.client_id != client_id {
            return Poll::Unknown;
        }
        if entry.expires_at <= now {
            self.remove(&id);
            return Poll::Expired;
        }
        let too_fast = entry.last_poll.is_some_and(|last| {
            now < last.saturating_add(entry.interval.saturating_sub(POLL_SLACK))
        });
        entry.last_poll = Some(now);
        if too_fast {
            entry.interval = entry.interval.saturating_add(SLOW_DOWN);
            return Poll::SlowDown;
        }
        match entry.status {
            Status::Pending => Poll::Pending,
            Status::Denied => {
                self.remove(&id);
                Poll::Denied
            }
            Status::Approved(_) => {
                let Some(Entry {
                    request,
                    user_code,
                    status: Status::Approved(authentication),
                    ..
                }) = self.grants.remove(&id)
                else {
                    return Poll::Unknown;
                };
                self.user_codes.remove(&user_code);
                Poll::Approved {
                    id,
                    request,
                    authentication,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    const T0: UnixTime = UnixTime::from_secs(1_000_000);
    const LIFETIME: Duration = Duration::from_mins(10);

    fn at(secs: u64) -> UnixTime {
        UnixTime::from_secs(T0.as_secs() + secs)
    }

    fn request(client: &str) -> DeviceRequest {
        DeviceRequest {
            client_uid: "uid-client".into(),
            client_id: client.into(),
            scopes: vec!["openid".into()],
            audience: "kubernetes".into(),
        }
    }

    fn alice() -> Authentication {
        Authentication {
            user: "alice".into(),
            subject: "uid-alice".into(),
            auth_time: T0,
            amr: vec!["swk".into(), "mfa".into()],
            credential: Some("c-1".into()),
            credential_version: Some("uid/1".into()),
            user_verified: true,
            device_bound: false,
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    fn found(lookup: Lookup) -> PendingGrant {
        match lookup {
            Lookup::Found(grant) => grant,
            other @ (Lookup::NotFound | Lookup::Held) => {
                panic!("expected a pending grant, got {other:?}")
            }
        }
    }

    #[test]
    fn codes_have_the_documented_form() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        assert_eq!(started.device_code.len(), 64, "256 bits, hex");
        assert_eq!(started.user_code.len(), 9);
        assert_eq!(started.user_code.as_bytes()[4], b'-');
        assert!(
            started
                .user_code
                .bytes()
                .all(|b| b == b'-' || ALPHABET.contains(&b))
        );
        assert_eq!(started.expires_at, T0.saturating_add(LIFETIME));
        assert_eq!(started.interval, INTERVAL);
    }

    #[test]
    fn user_code_entry_is_forgiving_about_case_dashes_and_spaces() {
        assert_eq!(normalize(" wdjb mjht "), Some("WDJBMJHT".into()));
        assert_eq!(normalize("WDJB-MJHT"), Some("WDJBMJHT".into()));
        assert_eq!(normalize("WDJB-MJH"), None);
        assert_eq!(normalize("WDJB-MJHTB"), None);
        assert_eq!(
            normalize("ÀDJB-MJHT"),
            None,
            "non-ASCII is dropped, not folded"
        );
    }

    #[test]
    fn approval_is_redeemed_once() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(0)),
            Poll::Pending
        );
        let pending = found(grants.lookup(&started.user_code.to_lowercase(), Some(ip(1)), at(1)));
        assert_eq!(pending.request, request("kubectl"));
        grants
            .decide(&pending.id, Decision::Approve(alice()), at(2))
            .unwrap();
        assert_eq!(
            grants.decide(&pending.id, Decision::Deny, at(3)),
            Err(NotPending),
            "only the first decision counts"
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(5)),
            Poll::Approved {
                id: pending.id,
                request: request("kubectl"),
                authentication: alice(),
            }
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(10)),
            Poll::Unknown,
            "a device code is redeemed once"
        );
        assert_eq!(
            grants.lookup(&started.user_code, Some(ip(1)), at(11)),
            Lookup::NotFound,
            "the user code is gone too"
        );
    }

    #[test]
    fn denial_is_reported_once() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        let pending = found(grants.lookup(&started.user_code, None, T0));
        grants.decide(&pending.id, Decision::Deny, T0).unwrap();
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(5)),
            Poll::Denied
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(10)),
            Poll::Unknown
        );
    }

    #[test]
    fn another_client_cannot_poll_or_disturb_the_grant() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        assert_eq!(
            grants.poll(&started.device_code, "other", at(0)),
            Poll::Unknown
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(0)),
            Poll::Pending,
            "the other client's poll did not count as this client's"
        );
        assert_eq!(
            grants.poll("not-a-device-code", "kubectl", at(5)),
            Poll::Unknown
        );
    }

    #[test]
    fn polling_too_fast_slows_the_client_down() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        let code = &started.device_code;
        assert_eq!(grants.poll(code, "kubectl", at(0)), Poll::Pending);
        assert_eq!(grants.poll(code, "kubectl", at(1)), Poll::SlowDown);
        // The interval is now 10 seconds, from the last poll at 1.
        assert_eq!(grants.poll(code, "kubectl", at(6)), Poll::SlowDown);
        // 15 seconds, from 6; one second of slack.
        assert_eq!(grants.poll(code, "kubectl", at(20)), Poll::Pending);
        assert_eq!(grants.poll(code, "kubectl", at(34)), Poll::Pending);
    }

    #[test]
    fn expired_grants_answer_expired_token_then_nothing() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        let expiry = LIFETIME.as_secs();
        assert_eq!(
            grants.lookup(&started.user_code, None, at(expiry)),
            Lookup::NotFound,
            "an expired user code cannot be entered"
        );
        assert_eq!(
            grants.decide(
                &grant_id(&started.device_code),
                Decision::Approve(alice()),
                at(expiry)
            ),
            Err(NotPending)
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(expiry)),
            Poll::Expired
        );
        assert_eq!(
            grants.poll(&started.device_code, "kubectl", at(expiry + 5)),
            Poll::Unknown
        );
    }

    #[test]
    fn expired_grants_are_forgotten_and_the_table_is_bounded() {
        let grants = DeviceGrants::default();
        for i in 0..MAX_GRANTS {
            let client = format!("client-{}", i / MAX_CLIENT_GRANTS);
            grants.start(request(&client), LIFETIME, T0).unwrap();
        }
        assert_eq!(
            grants.start(request("kubectl"), LIFETIME, T0),
            Err(StartError::Full)
        );
        let later = at(LIFETIME.as_secs() + KEEP_EXPIRED.as_secs());
        assert!(grants.start(request("kubectl"), LIFETIME, later).is_ok());
        assert_eq!(grants.lock().grants.len(), 1);
        assert_eq!(grants.lock().user_codes.len(), 1);
    }

    #[test]
    fn one_client_cannot_fill_the_table_for_others() {
        let grants = DeviceGrants::default();
        for _ in 0..MAX_CLIENT_GRANTS {
            grants.start(request("public"), LIFETIME, T0).unwrap();
        }
        assert_eq!(
            grants.start(request("public"), LIFETIME, T0),
            Err(StartError::Full)
        );
        assert!(grants.start(request("kubectl"), LIFETIME, T0).is_ok());
        let later = at(LIFETIME.as_secs() + KEEP_EXPIRED.as_secs());
        assert!(grants.start(request("public"), LIFETIME, later).is_ok());
    }

    #[test]
    fn one_address_is_held_after_its_failures() {
        let grants = DeviceGrants::default();
        let lifetime = FAILURE_WINDOW.saturating_mul(2);
        let started = grants.start(request("kubectl"), lifetime, T0).unwrap();
        for _ in 0..SOURCE_FAILURES {
            assert_eq!(
                grants.lookup("BBBB-BBBB", Some(ip(1)), T0),
                Lookup::NotFound
            );
        }
        assert_eq!(
            grants.lookup(&started.user_code, Some(ip(1)), T0),
            Lookup::Held,
            "even the right code is not looked up"
        );
        found(grants.lookup(&started.user_code, Some(ip(2)), T0));
        let next_window = at(FAILURE_WINDOW.as_secs());
        found(grants.lookup(&started.user_code, Some(ip(1)), next_window));
    }

    #[test]
    fn ipv6_addresses_count_by_their_64() {
        let host = |last| {
            Some(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xDB8, 1, 2, 0, 0, 0, last,
            )))
        };
        let grants = DeviceGrants::default();
        for last in 0..u16::try_from(SOURCE_FAILURES).unwrap() {
            assert_eq!(grants.lookup("BBBB-BBBB", host(last), T0), Lookup::NotFound);
        }
        assert_eq!(grants.lookup("BBBB-BBBB", host(999), T0), Lookup::Held);
        assert_eq!(
            source(host(1)),
            "2001:db8:1:2::/64",
            "the source names only the network"
        );
    }

    #[test]
    fn failures_from_many_addresses_hold_entry_for_everyone() {
        let grants = DeviceGrants::default();
        let started = grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        for i in 0..GLOBAL_FAILURES {
            let addr = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
            assert_eq!(grants.lookup("BBBB-BBBB", Some(addr), T0), Lookup::NotFound);
        }
        assert_eq!(
            grants.lookup(&started.user_code, Some(ip(1)), T0),
            Lookup::Held
        );
    }

    /// A brute force from one address over the whole lifetime of a code tries at most
    /// `SOURCE_FAILURES` codes per window, and never finds one by enumeration.
    #[test]
    fn brute_force_from_one_address_stops_at_the_limit() {
        let grants = DeviceGrants::default();
        grants.start(request("kubectl"), LIFETIME, T0).unwrap();
        let mut tried = 0;
        let mut held = 0;
        for i in 0..1000_u32 {
            let guess: String = (0..USER_CODE_LENGTH)
                .map(|k| char::from(ALPHABET[(i as usize + k) % 20]))
                .collect();
            match grants.lookup(&guess, Some(ip(9)), at(u64::from(i % 60))) {
                Lookup::NotFound => tried += 1,
                Lookup::Held => held += 1,
                Lookup::Found(_) => {}
            }
        }
        assert_eq!(tried, SOURCE_FAILURES);
        assert_eq!(held, 1000 - SOURCE_FAILURES);
    }

    #[test]
    fn the_address_table_is_bounded() {
        let grants = DeviceGrants::default();
        for i in 0..u32::try_from(MAX_SOURCES).unwrap() {
            let addr = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
            grants.lookup("BBBB-BBBB", Some(addr), T0);
        }
        // The global limit is lower than the address table, so it holds first.
        assert_eq!(grants.lookup("BBBB-BBBB", Some(ip(1)), T0), Lookup::Held);
        assert!(grants.lock().sources.len() <= MAX_SOURCES);
    }

    proptest! {
        #[test]
        fn lookup_never_panics(input in ".{0,64}") {
            let grants = DeviceGrants::default();
            drop(grants.lookup(&input, None, T0));
        }
    }
}
