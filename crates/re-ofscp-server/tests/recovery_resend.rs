//! The Resend transport against a local HTTPS stub (docs/decisions/0033):
//! the request it builds and how it reads the answer. No real network.

mod common;

use std::sync::Arc;

use common::remote_peer::{RemotePeer, Reply};
use re_ofscp_server::config::Redacted;
use re_ofscp_server::mail::resend::ResendSender;
use re_ofscp_server::mail::{Mail, MailError, MailSender};
use serde_json::{Value, json};

fn mail() -> Mail {
    Mail {
        to: "alice@mail.example".to_owned(),
        subject: "Reset your password on providera.com".to_owned(),
        text: "Your token:\n\nrt_secret\n".to_owned(),
    }
}

fn sender(peer: &RemotePeer, key: &str) -> ResendSender {
    ResendSender::new(
        Arc::new(peer.allowed_client()),
        peer.authority(),
        &Redacted(key.to_owned()),
        "re-ofscp <no-reply@m.jkbase.app>".parse().unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn it_posts_the_mail_as_json_with_the_bearer_key() {
    let peer = RemotePeer::start().await;
    peer.set("/emails", Reply::json(200, &json!({"id": "4ef9a417"})));
    let sender = sender(&peer, "re_test_key");
    assert_eq!(sender.transport(), "resend");
    assert!(!format!("{sender:?}").contains("re_test_key"));
    sender.send(&mail()).await.unwrap();

    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    let req = &requests[0];
    assert_eq!(
        (req.method.as_str(), req.path.as_str()),
        ("POST", "/emails")
    );
    assert_eq!(req.headers["authorization"], "Bearer re_test_key");
    assert!(
        req.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(
        body,
        json!({
            "from": "re-ofscp <no-reply@m.jkbase.app>",
            "to": ["alice@mail.example"],
            "subject": "Reset your password on providera.com",
            "text": "Your token:\n\nrt_secret\n",
        })
    );
}

/// Any non-2xx answer is a refusal with its status alone; the body is not
/// read back to the caller.
#[tokio::test]
async fn a_refusal_carries_only_its_status() {
    let peer = RemotePeer::start().await;
    peer.set(
        "/emails",
        Reply::json(422, &json!({"message": "domain is not verified"})),
    );
    let err = sender(&peer, "re_test_key")
        .send(&mail())
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::Refused(422)), "{err:?}");
    assert!(!err.to_string().contains("verified"), "{err}");
}
