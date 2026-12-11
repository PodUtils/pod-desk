//! The one-time password of the local account `agent` (spec §3.1, M7).
//!
//! * The page gets `{"user":"agent","password":"<one-time>"}` with a `desk`
//!   ticket, for CredSSP in the browser.
//! * **Rotation is a user change, not an administrator reset**:
//!   `NetUserChangePassword(agent, old, new)` with the password that the
//!   front set last, so `agent`'s DPAPI master keys are protected again under
//!   the new password (an administrator reset would lose them).
//! * **Crash-safe**: the new password goes to the LSA secret `pending`,
//!   then the change, then `pending` becomes `current` and `pending` is
//!   cleared. At start the front tries `current`, then `pending`.
//! * **Serialised**: one password for each 5-minute window. Two tabs that ask
//!   within the window get the same password, so one CredSSP never races
//!   another. A rotation waits while a login is in flight.
//! * The password rotates 5 min after issue and at disconnect (the next
//!   [`Otp::tick`] after [`Otp::disconnected`]).
//!
//! The engine is generic over [`Account`] and [`Secrets`]; the Windows parts
//! are `account_windows.rs` (NetUserChangePassword, LogonUserW) and
//! `lsa_windows.rs` (LsaStorePrivateData). Each call blocks: the front calls
//! them from `spawn_blocking`. No password goes to a log, a file or a
//! command line.

use std::fmt;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// How long an issued password stays valid.
pub const VALIDITY: Duration = Duration::from_secs(5 * 60);
/// How long a login (the browser's CredSSP) may use the password after the
/// gateway answered: a rotation waits this long.
pub const LOGIN_WINDOW: Duration = Duration::from_secs(30);

/// A password in memory that is wiped when dropped.
pub type Secret = Zeroizing<String>;

/// The two LSA secrets of the rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slot {
    Current,
    Pending,
}

/// The store of the two secrets.
pub trait Secrets: Send + Sync {
    fn get(&self, slot: Slot) -> io::Result<Option<Secret>>;
    /// `None` deletes the secret.
    fn put(&self, slot: Slot, value: Option<&str>) -> io::Result<()>;
}

/// The account whose password rotates.
pub trait Account: Send + Sync {
    /// True when `password` logs the account on (a network logon: no
    /// profile, no session). A wrong password counts toward a lockout.
    fn verify(&self, password: &str) -> io::Result<bool>;
    /// The user's own change (`NetUserChangePassword`).
    fn change(&self, old: &str, new: &str) -> io::Result<()>;
    /// The administrator's reset (`NetUserSetInfo` 1003): at install only.
    fn reset(&self, new: &str) -> io::Result<()>;
}

/// Why the front has no password for the account.
#[derive(Debug)]
pub enum OtpError {
    /// Neither `current` nor `pending` logs the account on: the password was
    /// changed outside the front. Only the install step may reset it.
    Lost,
    /// The secret store or the account failed.
    Io(io::Error),
    /// A login is in flight: the rotation waits.
    Busy,
}

impl fmt::Display for OtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lost => {
                f.write_str("neither the current nor the pending password logs agent on: run the install step's reset")
            }
            Self::Io(e) => write!(f, "agent's password: {e}"),
            Self::Busy => f.write_str("a login is in flight; the rotation waits"),
        }
    }
}

impl std::error::Error for OtpError {}

impl From<io::Error> for OtpError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// A password for the page.
pub struct Issued {
    pub password: Secret,
    /// When it stops being valid (it can rotate sooner, at a disconnect).
    pub expires: Instant,
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

struct State {
    current: Secret,
    /// When the current password was given to a page.
    issued: Option<Instant>,
    /// A rotation is due (a disconnect, or the end of the window).
    wanted: bool,
    /// The current password was made by a rotation and given to no page
    /// yet. False at start: a page may have had it before a restart.
    fresh: bool,
    /// No rotation before this instant (a login in flight).
    login_until: Option<Instant>,
    /// The number of rotations since the start (for /api/stats).
    rotations: u64,
}

/// The rotation engine.
pub struct Otp<A, S> {
    account: A,
    secrets: S,
    gen_password: fn() -> io::Result<Secret>,
    state: Mutex<State>,
}

impl<A: Account, S: Secrets> Otp<A, S> {
    /// The start of the front: `current` if it logs on, else `pending` (a
    /// crash between the change and the promotion), else [`OtpError::Lost`].
    pub fn recover(account: A, secrets: S, gen_password: fn() -> io::Result<Secret>) -> Result<Self, OtpError> {
        let current = match secrets.get(Slot::Current)? {
            Some(c) if account.verify(&c)? => c,
            _ => match secrets.get(Slot::Pending)? {
                Some(p) if account.verify(&p)? => {
                    secrets.put(Slot::Current, Some(&p))?;
                    p
                }
                _ => return Err(OtpError::Lost),
            },
        };
        if secrets.get(Slot::Pending)?.is_some() {
            secrets.put(Slot::Pending, None)?;
        }
        let state = State {
            current,
            issued: None,
            wanted: false,
            fresh: false,
            login_until: None,
            rotations: 0,
        };
        Ok(Self {
            account,
            secrets,
            gen_password,
            state: Mutex::new(state),
        })
    }

    /// The install step: the one administrator reset (`agent` has no DPAPI
    /// data yet, or none that matters: spec §3.1). Crash-safe the same way.
    pub fn install(account: &A, secrets: &S, gen_password: fn() -> io::Result<Secret>) -> io::Result<()> {
        let new = gen_password()?;
        secrets.put(Slot::Pending, Some(&new))?;
        account.reset(&new)?;
        secrets.put(Slot::Current, Some(&new))?;
        secrets.put(Slot::Pending, None)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The password for a page. Within the window of the last issue, the
    /// same password; else (or when a rotation is due and no login is in
    /// flight) a new one first.
    pub fn issue(&self, now: Instant) -> Result<Issued, OtpError> {
        let mut st = self.lock();
        let valid = st.issued.is_some_and(|at| now < at + VALIDITY);
        let busy = st.login_until.is_some_and(|t| now < t);
        if !valid || (st.wanted && !busy) {
            // The fresh password of the last rotation, which no page saw, or
            // a rotation now.
            if !st.fresh {
                self.rotate_locked(&mut st)?;
            }
            st.fresh = false;
            st.issued = Some(now);
        }
        let at = st.issued.unwrap_or(now);
        Ok(Issued {
            password: st.current.clone(),
            expires: at + VALIDITY,
        })
    }

    /// The gateway answered a client: its CredSSP uses the password now.
    pub fn login_started(&self, now: Instant) {
        let mut st = self.lock();
        let until = now + LOGIN_WINDOW;
        st.login_until = Some(st.login_until.map_or(until, |t| t.max(until)));
    }

    /// A desktop connection ended: rotate at the next tick.
    pub fn disconnected(&self) {
        let mut st = self.lock();
        if st.issued.is_some() {
            st.wanted = true;
        }
    }

    /// The periodic step: rotate when due and no login is in flight.
    /// Returns true when it rotated.
    pub fn tick(&self, now: Instant) -> Result<bool, OtpError> {
        let mut st = self.lock();
        let expired = st.issued.is_some_and(|at| now >= at + VALIDITY);
        if !(st.wanted || expired) {
            return Ok(false);
        }
        if st.login_until.is_some_and(|t| now < t) {
            return Err(OtpError::Busy);
        }
        self.rotate_locked(&mut st)?;
        st.issued = None;
        st.fresh = true;
        Ok(true)
    }

    /// Runs `f` with the current password, under the lock (no rotation
    /// meanwhile): the logon of the terminal (`LogonUserW`).
    pub fn with_current<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        let st = self.lock();
        f(&st.current)
    }

    /// The number of rotations since the start.
    pub fn rotations(&self) -> u64 {
        self.lock().rotations
    }

    fn rotate_locked(&self, st: &mut State) -> Result<(), OtpError> {
        let new = (self.gen_password)()?;
        self.secrets.put(Slot::Pending, Some(&new))?;
        if let Err(e) = self.account.change(&st.current, &new) {
            // An error can come after the SAM committed the change (an RPC
            // failure on the way back): ask the account which password logs
            // on before `pending`, the only copy of the new one, goes.
            match self.account.verify(&st.current) {
                Ok(true) => {
                    // The change did not happen: `current` stands.
                    let _ = self.secrets.put(Slot::Pending, None);
                    return Err(OtpError::Io(e));
                }
                _ if self.account.verify(&new).unwrap_or(false) => {
                    tracing::warn!(error = %e, "NetUserChangePassword failed after the change: keeping the new password");
                }
                // Neither logs on now: keep `pending`; the next start tries both.
                _ => return Err(OtpError::Io(e)),
            }
        }
        st.current = new;
        st.wanted = false;
        st.login_until = None;
        st.rotations += 1;
        // After the change: a crash here leaves `pending` = the account's
        // password, which the next start promotes.
        self.secrets.put(Slot::Current, Some(&st.current))?;
        self.secrets.put(Slot::Pending, None)?;
        Ok(())
    }
}

/// A new password: 32 characters of `A-Z a-z 0-9` (about 190 bits), with
/// each of the three classes present (Windows' complexity rule asks for
/// three of four classes). No symbol, so no quoting anywhere.
pub fn new_password(fill: impl Fn(&mut [u8]) -> io::Result<()>) -> io::Result<Secret> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const LEN: usize = 32;
    loop {
        let mut out = Zeroizing::new(String::with_capacity(LEN));
        let mut raw = Zeroizing::new([0u8; 64]);
        while out.len() < LEN {
            fill(&mut raw[..])?;
            // 248 = 4 * 62: no bias.
            for &b in raw.iter().filter(|&&b| b < 248) {
                if out.len() == LEN {
                    break;
                }
                out.push(CHARS[usize::from(b) % CHARS.len()] as char);
            }
        }
        let has = |f: fn(&u8) -> bool| out.as_bytes().iter().any(f);
        if has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_digit) {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

    /// A fake account with a password, and a crash switch for each step.
    #[derive(Default)]
    struct FakeAccount {
        password: Mutex<String>,
        changes: AtomicUsize,
        resets: AtomicUsize,
        bad_logons: AtomicUsize,
        /// The change commits, then reports an error (an RPC failure after the SAM wrote).
        commit_then_fail: std::sync::atomic::AtomicBool,
        /// The change is refused (a policy) and nothing changes.
        refuse: std::sync::atomic::AtomicBool,
    }

    impl Account for &FakeAccount {
        fn verify(&self, p: &str) -> io::Result<bool> {
            let ok = *self.password.lock().unwrap() == p;
            if !ok {
                self.bad_logons.fetch_add(1, SeqCst);
            }
            Ok(ok)
        }
        fn change(&self, old: &str, new: &str) -> io::Result<()> {
            let mut p = self.password.lock().unwrap();
            if self.refuse.load(SeqCst) {
                return Err(io::Error::other("refused by a policy"));
            }
            if *p != old {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "wrong old password"));
            }
            *p = new.to_owned();
            self.changes.fetch_add(1, SeqCst);
            if self.commit_then_fail.load(SeqCst) {
                return Err(io::Error::other("RPC failed after the commit"));
            }
            Ok(())
        }
        fn reset(&self, new: &str) -> io::Result<()> {
            *self.password.lock().unwrap() = new.to_owned();
            self.resets.fetch_add(1, SeqCst);
            Ok(())
        }
    }

    /// A fake LSA: the n-th put fails (a crash), when set.
    #[derive(Default)]
    struct FakeLsa {
        map: Mutex<HashMap<&'static str, String>>,
        puts: AtomicUsize,
        crash_at_put: AtomicUsize,
    }

    fn key(s: Slot) -> &'static str {
        match s {
            Slot::Current => "current",
            Slot::Pending => "pending",
        }
    }

    impl Secrets for &FakeLsa {
        fn get(&self, slot: Slot) -> io::Result<Option<Secret>> {
            Ok(self
                .map
                .lock()
                .unwrap()
                .get(key(slot))
                .map(|v| Zeroizing::new(v.clone())))
        }
        fn put(&self, slot: Slot, value: Option<&str>) -> io::Result<()> {
            let n = self.puts.fetch_add(1, SeqCst) + 1;
            if self.crash_at_put.load(SeqCst) == n {
                return Err(io::Error::other("crash"));
            }
            let mut m = self.map.lock().unwrap();
            match value {
                Some(v) => m.insert(key(slot), v.to_owned()),
                None => m.remove(key(slot)),
            };
            Ok(())
        }
    }

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn gen_pw() -> io::Result<Secret> {
        Ok(Zeroizing::new(format!("Pw{}x", COUNTER.fetch_add(1, SeqCst))))
    }

    fn installed() -> (FakeAccount, FakeLsa) {
        let (a, s) = (FakeAccount::default(), FakeLsa::default());
        Otp::install(&&a, &&s, gen_pw).unwrap();
        assert_eq!(a.resets.load(SeqCst), 1);
        assert!(s.map.lock().unwrap().get("pending").is_none());
        (a, s)
    }

    #[test]
    fn two_issues_in_the_window_get_the_same_password() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        let t0 = Instant::now();
        let p1 = otp.issue(t0).unwrap();
        let p2 = otp.issue(t0 + Duration::from_secs(60)).unwrap();
        assert_eq!(*p1.password, *p2.password);
        assert_eq!(*p1.password, *a.password.lock().unwrap());
        // After the window: a new one, by a user change.
        let p3 = otp.issue(t0 + VALIDITY + Duration::from_secs(1)).unwrap();
        assert_ne!(*p1.password, *p3.password);
        assert_eq!(a.resets.load(SeqCst), 1, "rotations are changes, never resets");
        assert_eq!(a.changes.load(SeqCst), 2);
    }

    #[test]
    fn the_password_rotates_5_min_after_issue_and_at_disconnect() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        let t0 = Instant::now();
        let p1 = otp.issue(t0).unwrap();
        assert!(!otp.tick(t0 + Duration::from_secs(10)).unwrap());
        assert!(otp.tick(t0 + VALIDITY).unwrap());
        assert_ne!(*a.password.lock().unwrap(), *p1.password);
        // At disconnect.
        let t1 = t0 + VALIDITY + Duration::from_secs(5);
        let p2 = otp.issue(t1).unwrap();
        otp.disconnected();
        assert!(otp.tick(t1 + Duration::from_secs(1)).unwrap());
        assert_ne!(*a.password.lock().unwrap(), *p2.password);
        // Nothing issued: no rotation.
        otp.disconnected();
        assert!(!otp.tick(t1 + Duration::from_secs(2)).unwrap());
        assert_eq!(otp.rotations(), 3);
    }

    #[test]
    fn a_rotation_waits_while_a_login_is_in_flight() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        let t0 = Instant::now();
        let p1 = otp.issue(t0).unwrap();
        otp.login_started(t0);
        otp.disconnected();
        assert!(matches!(otp.tick(t0 + Duration::from_secs(5)), Err(OtpError::Busy)));
        // A second tab in the window gets the same password while the first logs in.
        assert_eq!(*otp.issue(t0 + Duration::from_secs(6)).unwrap().password, *p1.password);
        assert!(otp.tick(t0 + LOGIN_WINDOW).unwrap());
        assert_ne!(*a.password.lock().unwrap(), *p1.password);
    }

    #[test]
    fn a_crash_between_pending_and_current_keeps_the_password() {
        // Puts of one rotation: 1 pending, (change), 2 current, 3 pending cleared.
        for crash in 1..=3 {
            let (a, s) = installed();
            let base = s.puts.load(SeqCst);
            let otp = Otp::recover(&a, &s, gen_pw).unwrap();
            s.crash_at_put.store(base + crash, SeqCst);
            let _ = otp.issue(Instant::now());
            drop(otp);
            s.crash_at_put.store(0, SeqCst);
            // The next start finds a password that logs on, and pending is gone.
            let otp = Otp::recover(&a, &s, gen_pw).expect("recover");
            otp.with_current(|c| assert_eq!(c, *a.password.lock().unwrap(), "crash at put {crash}"));
            assert!(s.map.lock().unwrap().get("pending").is_none(), "crash at put {crash}");
            assert_eq!(a.resets.load(SeqCst), 1, "no reset after a crash");
            // And it rotates again.
            assert!(otp.issue(Instant::now()).is_ok());
        }
    }

    #[test]
    fn a_failed_change_keeps_the_current_password() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        *a.password.lock().unwrap() = "changed-outside".into();
        assert!(matches!(otp.issue(Instant::now()), Err(OtpError::Io(_))));
        // Neither password logs on: `pending` stays for the next start.
        assert!(s.map.lock().unwrap().get("pending").is_some());
        drop(otp);
        assert!(matches!(Otp::recover(&a, &s, gen_pw), Err(OtpError::Lost)));
    }

    #[test]
    fn the_start_tries_current_first() {
        let (a, s) = installed();
        let _otp = Otp::recover(&a, &s, gen_pw).unwrap();
        assert_eq!(a.bad_logons.load(SeqCst), 0);
    }

    #[test]
    fn new_passwords_have_three_classes_and_32_characters() {
        let os = |b: &mut [u8]| getrandom::fill(b).map_err(io::Error::other);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let p = new_password(os).unwrap();
            assert_eq!(p.len(), 32);
            assert!(p.bytes().all(|c| c.is_ascii_alphanumeric()));
            assert!(p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_uppercase()));
            assert!(seen.insert(p.to_string()));
        }
    }

    #[test]
    fn an_error_after_the_commit_keeps_the_new_password() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        a.commit_then_fail.store(true, SeqCst);
        let p = otp.issue(Instant::now()).expect("the change happened");
        assert_eq!(*p.password, *a.password.lock().unwrap());
        assert!(s.map.lock().unwrap().get("pending").is_none());
        a.commit_then_fail.store(false, SeqCst);
        drop(otp);
        let otp = Otp::recover(&a, &s, gen_pw).expect("recover");
        otp.with_current(|c| assert_eq!(c, *a.password.lock().unwrap()));
        assert_eq!(a.resets.load(SeqCst), 1);
    }

    #[test]
    fn a_refused_change_clears_pending_and_keeps_current() {
        let (a, s) = installed();
        let otp = Otp::recover(&a, &s, gen_pw).unwrap();
        let before = a.password.lock().unwrap().clone();
        a.refuse.store(true, SeqCst);
        assert!(matches!(otp.issue(Instant::now()), Err(OtpError::Io(_))));
        assert!(s.map.lock().unwrap().get("pending").is_none());
        otp.with_current(|c| assert_eq!(c, before));
        a.refuse.store(false, SeqCst);
        assert!(otp.issue(Instant::now()).is_ok());
    }
}
