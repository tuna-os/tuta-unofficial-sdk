//! The read-only trial of contacts and calendars (#135) against a real
//! account, ignored by default. It signs in, reads one own contact and one
//! calendar event, and closes its session. It prints nothing of the account.
//!
//! The account needs a contact, and an event within a year of the run.
//!
//! ```sh
//! TUTA_LIVE=1 TUTA_LIVE_EMAIL=... TUTA_LIVE_PASSWORD=... TUTA_LIVE_TOTP=... \
//!     cargo test -p tuta-unofficial-sdk --test live_probe -- --ignored --nocapture
//! ```
//!
//! `TUTA_LIVE_TOTP` is only needed for an account with a second factor.

use secrecy::SecretString;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tuta_unofficial_sdk::{probe, Client, Session};

async fn run(session: &Session) -> Result<(), String> {
    let contact = probe::own_contact(session)
        .await
        .map_err(|error| format!("contact: {error}"))?;
    if contact.is_none() {
        return Err("no own contact was read".into());
    }
    let year = Duration::from_secs(365 * 24 * 60 * 60);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let millis = |time: Duration| u64::try_from(time.as_millis()).unwrap();
    let event = probe::calendar_event(session, millis(now - year), millis(now + year))
        .await
        .map_err(|error| format!("calendar event: {error}"))?;
    if event.is_none() {
        return Err("no calendar event was read".into());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs a real account: TUTA_LIVE=1"]
async fn live_probe_contacts_calendar() {
    if std::env::var("TUTA_LIVE").as_deref() != Ok("1") {
        eprintln!("skipped: set TUTA_LIVE=1 and TUTA_LIVE_EMAIL/PASSWORD[/TOTP]");
        return;
    }
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let email = var("TUTA_LIVE_EMAIL");
    let password = SecretString::from(var("TUTA_LIVE_PASSWORD"));
    let totp = std::env::var("TUTA_LIVE_TOTP")
        .ok()
        .filter(|code| !code.is_empty());

    let client = Client::new().expect("a client");
    let session = client
        .login(&email, &password, totp.as_deref())
        .await
        .expect("sign-in");
    let outcome = run(&session).await;
    session.revoke().await.expect("the session is closed");
    outcome.expect("the probe");
}
