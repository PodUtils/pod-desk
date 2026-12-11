//! V12 through the real front's code (spec §13.1 V12, M7), on a Hyper-V VM
//! of the Windows bed only, never on the bed itself. Run as SYSTEM (a
//! scheduled task) with the test binary:
//!
//! ```text
//! desk_front-HASH.exe --ignored --nocapture --test-threads 1 m7live
//! ```
//!
//! It resets `agent`'s password once (the install step), then, as `agent`
//! through the ConPTY terminal: stores a Credential Manager entry and a DPAPI
//! blob; then three rotations, a front restart, and a crash between `pending`
//! and `current`; after each step `cmdkey /list` must show the entry and the
//! blob must decrypt. No password is printed: the lines show the step, the
//! rotation count and the checks. A FreeRDP login after each step is run
//! from outside (B5's V12 driver), with the password from the front's
//! ticket.

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::time::{Duration, Instant};

    use desk_term::conpty_windows::{Spawn, Terminal};

    use crate::account_windows::LocalAccount;
    use crate::lsa_windows::LsaSecrets;
    use crate::otp_windows::{Account as _, Otp, Secrets as _, Slot, VALIDITY};
    use crate::rdp_windows::{AgentOtp, install_agent_password, os_password};

    const USER: &str = "agent";
    /// A made-up value for the test entry; not a password of any account.
    const ENTRY: &str = "cmdkey /generic:ra-m7-test /user:ra-test /pass:ra-test-not-a-secret";
    const BLOB: &str = "$env:USERPROFILE\\ra-m7-blob.txt";

    /// Runs a PowerShell line as `agent` in a pseudo console and gives its
    /// output (VT sequences included).
    fn as_agent(otp: &AgentOtp, line: &str) -> String {
        let cmd = format!("powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"{line}\"");
        let mut t = otp
            .with_current(|pw| {
                Terminal::spawn(&Spawn {
                    user: Some(USER),
                    password: pw,
                    command: &cmd,
                    cols: 200,
                    rows: 50,
                    elevated: false,
                    desktop: None,
                })
            })
            .expect("spawn as agent");
        let mut out = t.output().unwrap();
        let _in = t.input();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = out.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut all = Vec::new();
        let end = Instant::now() + Duration::from_secs(60);
        while t.wait(0).is_none() && Instant::now() < end {
            if let Ok(c) = rx.recv_timeout(Duration::from_millis(200)) {
                all.extend(c);
            }
        }
        while let Ok(c) = rx.recv_timeout(Duration::from_millis(500)) {
            all.extend(c);
        }
        String::from_utf8_lossy(&all).into_owned()
    }

    /// cmdkey lists the entry as `Target: ra-m7-test`; with no entry it says
    /// `* NONE *` (and still names the filter).
    fn has_entry(list: &str) -> bool {
        let l = list.to_ascii_lowercase();
        l.contains("target: ra-m7-test") && !l.contains("* none *")
    }

    /// The text of a pseudo console's output without its escape sequences.
    fn plain(s: &str) -> String {
        let mut out = String::new();
        let mut esc = false;
        for c in s.chars() {
            match (esc, c) {
                (false, '\u{1b}') => esc = true,
                (true, c) if c.is_ascii_alphabetic() => esc = false,
                (true, _) => {}
                (false, c) if c.is_control() => out.push(' '),
                (false, c) => out.push(c),
            }
        }
        out.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(240)
            .collect()
    }

    fn check(otp: &AgentOtp, step: &str) {
        let list = as_agent(otp, "cmdkey /list:ra-m7-test");
        let entry = has_entry(&list);
        let blob = as_agent(
            otp,
            &format!(
                "$s = Get-Content {BLOB} | ConvertTo-SecureString; \
                 [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"
            ),
        );
        let dpapi = blob.contains("ra-m7-dpapi-value");
        println!(
            "m7live {step}: rotations {} cmdkey_entry {entry} dpapi_blob {dpapi}",
            otp.rotations()
        );
        assert!(
            entry && dpapi,
            "{step}: the entry or the blob is lost; cmdkey: {}",
            plain(&list)
        );
    }

    fn start() -> AgentOtp {
        Otp::recover(
            LocalAccount::new(USER).unwrap(),
            LsaSecrets::for_user(USER),
            os_password,
        )
        .expect("recover")
    }

    #[test]
    #[ignore]
    fn m7live_rotations_restart_and_crash_keep_dpapi() {
        install_agent_password(USER).expect("install");
        let otp = start();
        let set = as_agent(
            &otp,
            &format!(
                "{ENTRY}; ConvertTo-SecureString 'ra-m7-dpapi-value' -AsPlainText -Force | \
                 ConvertFrom-SecureString | Set-Content {BLOB}; 'stored'"
            ),
        );
        assert!(set.contains("stored"), "could not store the entry and the blob");
        check(&otp, "after install");

        // Three rotations: issue, then the window ends.
        let mut now = Instant::now();
        for i in 1..=3 {
            otp.issue(now).expect("issue");
            now += VALIDITY;
            assert!(otp.tick(now).expect("tick"));
            check(&otp, &format!("rotation {i}"));
        }

        // A front restart.
        drop(otp);
        let otp = start();
        check(&otp, "front restart");

        // A crash between `pending` and `current`: the change done, `current`
        // not written.
        let (account, secrets) = (LocalAccount::new(USER).unwrap(), LsaSecrets::for_user(USER));
        let old = secrets.get(Slot::Current).unwrap().expect("current");
        let new = os_password().unwrap();
        secrets.put(Slot::Pending, Some(&new)).unwrap();
        account.change(&old, &new).expect("change");
        drop(otp);
        let otp = start();
        assert!(
            secrets.get(Slot::Pending).unwrap().is_none(),
            "pending is cleared at start"
        );
        check(&otp, "crash between pending and current");
        // And one more rotation after the recovery.
        otp.issue(Instant::now()).expect("issue");
        assert!(otp.tick(Instant::now() + VALIDITY).expect("tick"));
        check(&otp, "rotation after recovery");
        let _ = as_agent(&otp, &format!("cmdkey /delete:ra-m7-test; Remove-Item {BLOB}"));
    }

    // Step by step, for a driver on the PC that logs agent on with FreeRDP
    // (+auth-only) between the steps (B5's image ra-b5-freerdp). Run as an
    // elevated Administrator over SSH: `--ignored --exact m7live_step_NAME`.

    #[test]
    #[ignore]
    fn m7live_step_install() {
        install_agent_password(USER).expect("install");
        let otp = start();
        let set = as_agent(
            &otp,
            &format!(
                "{ENTRY}; ConvertTo-SecureString 'ra-m7-dpapi-value' -AsPlainText -Force | \
                 ConvertFrom-SecureString | Set-Content {BLOB}; 'stored'"
            ),
        );
        assert!(set.contains("stored"), "could not store the entry and the blob");
        check(&otp, "step install");
    }

    #[test]
    #[ignore]
    fn m7live_step_rotate() {
        let otp = start();
        let now = Instant::now();
        otp.issue(now).expect("issue");
        assert!(otp.tick(now + VALIDITY).expect("tick"));
        check(&otp, "step rotate");
    }

    #[test]
    #[ignore]
    fn m7live_step_restart() {
        check(&start(), "step restart");
    }

    #[test]
    #[ignore]
    fn m7live_step_crash() {
        let (account, secrets) = (LocalAccount::new(USER).unwrap(), LsaSecrets::for_user(USER));
        let old = secrets.get(Slot::Current).unwrap().expect("current");
        let new = os_password().unwrap();
        secrets.put(Slot::Pending, Some(&new)).unwrap();
        account.change(&old, &new).expect("change");
        println!("m7live step crash: pending written, password changed, current not written");
    }

    #[test]
    #[ignore]
    fn m7live_step_cleanup() {
        let otp = start();
        let _ = as_agent(&otp, &format!("cmdkey /delete:ra-m7-test; Remove-Item {BLOB}"));
        println!("m7live step cleanup: done");
    }

    /// The control: an administrator reset loses what DPAPI protects (KB
    /// 309408), so the checks above can fail. Prints, asserts nothing.
    #[test]
    #[ignore]
    fn m7live_step_control_reset() {
        install_agent_password(USER).expect("reset");
        let otp = start();
        let list = as_agent(&otp, "cmdkey /list:ra-m7-test");
        let blob = as_agent(
            &otp,
            &format!(
                "$s = Get-Content {BLOB} | ConvertTo-SecureString; \
                 [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"
            ),
        );
        println!(
            "m7live control (administrator reset): cmdkey_entry {} dpapi_blob {}",
            has_entry(&list),
            blob.contains("ra-m7-dpapi-value")
        );
    }

    /// The current password on stdout, one line `PW:...`, for a pipe into
    /// FreeRDP's stdin on the PC. Never redirect this into a file.
    #[test]
    #[ignore]
    fn m7live_pw_to_stdout_pipe_only() {
        let s = LsaSecrets::for_user(USER);
        let pw = s.get(Slot::Current).unwrap().expect("current");
        println!("PW:{}", pw.as_str());
    }
}
