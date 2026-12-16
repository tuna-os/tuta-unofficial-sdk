//! `serve`: many requests on one helper run.
//!
//! A one-shot run resumes the session for its one request, and a resume is
//! several round trips plus the type model's download: seconds per request.
//! A caller that makes many requests for one account (a mail client's
//! folder syncs and message opens) starts the helper once with
//! `{"version":1,"op":"serve"}` and a newline, keeps stdin open, and then
//! writes one request per line. The helper answers the first line with
//! `{"version":1,"result":{"serving":true}}` and then each request with one
//! line, the reply a one-shot run of it would print, in order. It stops at
//! EOF.
//!
//! The client keeps the session it last resumed
//! ([`Client::keep_sessions`]), so a request on the same saved session
//! skips the sign-in, for at most
//! [`tuta_unofficial_sdk::KEPT_SESSION_LIFETIME`]. Any failed request drops
//! it, so a session the server refused, or one in a state nobody predicted,
//! is signed in afresh next time.
//!
//! Requests on a line must not contain a raw newline, which JSON never
//! needs. `watch` is not served here: it keeps a run of its own.
use crate::{protocol::VERSION, respond};
use serde::Deserialize;
use serde_json::{json, Value};
use tuta_unofficial_sdk::Client;

/// Just enough of a request to tell a serve request from the rest.
#[derive(Deserialize)]
struct Peek {
    version: Option<Value>,
    op: Option<String>,
}

/// Whether a newline-terminated first line asks for `serve`.
pub fn is_serve(line: &[u8]) -> bool {
    line.ends_with(b"\n")
        && serde_json::from_slice::<Peek>(line)
            .is_ok_and(|p| p.op.as_deref() == Some("serve") && p.version == Some(json!(VERSION)))
}

/// The line that says the helper is serving.
pub fn ready() -> Value {
    json!({"version": VERSION, "result": {"serving": true}})
}

/// The reply to one served request (its line, newline removed). A failure
/// drops the kept session.
pub async fn answer(client: &Client, request: &[u8]) -> Value {
    let reply = respond(client, request).await;
    if reply.get("error").is_some() {
        client.forget_sessions();
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    #[test]
    fn only_a_newline_terminated_serve_line_serves() {
        assert!(is_serve(b"{\"version\":1,\"op\":\"serve\"}\n"));
        assert!(!is_serve(b"{\"version\":1,\"op\":\"serve\"}"));
        assert!(!is_serve(b"{\"version\":2,\"op\":\"serve\"}\n"));
        assert!(!is_serve(b"{\"op\":\"serve\"}\n"));
        assert!(!is_serve(b"{\"version\":1,\"op\":\"watch\"}\n"));
        assert!(!is_serve(b"garbage\n"));
    }

    #[tokio::test]
    async fn a_served_request_answers_as_a_one_shot_run_does() {
        let client = Identity::HELPER.client().unwrap().keep_sessions();
        for body in [
            &b"garbage"[..],
            br#"{"version":1,"op":"star"}"#,
            br#"{"version":2,"op":"revoke"}"#,
        ] {
            assert_eq!(
                answer(&client, body).await,
                respond(&client, body).await,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[tokio::test]
    async fn serve_is_not_an_operation_of_its_own() {
        let client = Identity::HELPER.client().unwrap();
        assert_eq!(
            answer(&client, br#"{"version":1,"op":"serve"}"#).await,
            json!({"version": 1, "error": {"code": "invalid_request"}})
        );
    }
}
