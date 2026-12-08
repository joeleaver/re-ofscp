//! A mail sender that keeps what it is given (tests/recovery*.rs).

use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use re_ofscp_server::mail::{Mail, MailError, MailSender};

/// A sent mail, as the fake saw it.
#[derive(Debug, Clone)]
pub struct Sent {
    pub to: String,
    pub subject: String,
    pub text: String,
}

impl Sent {
    /// The recovery token the mail carries (its `rt_…` line).
    pub fn token(&self) -> String {
        self.text
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("rt_"))
            .unwrap_or_else(|| panic!("no token in {:?}", self.text))
            .to_owned()
    }
}

/// Keeps every mail; fails them all once [`FakeSender::fail`] is set.
#[derive(Debug, Default)]
pub struct FakeSender {
    sent: Mutex<Vec<Sent>>,
    failing: Mutex<bool>,
}

impl FakeSender {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    /// Refuse every later mail (as a transport answering `5xx`).
    pub fn fail(&self) {
        *self.failing.lock().unwrap() = true;
    }
}

impl MailSender for FakeSender {
    fn send<'a>(&'a self, mail: &'a Mail) -> BoxFuture<'a, Result<(), MailError>> {
        Box::pin(async move {
            if *self.failing.lock().unwrap() {
                return Err(MailError::Refused(503));
            }
            self.sent.lock().unwrap().push(Sent {
                to: mail.to.clone(),
                subject: mail.subject.clone(),
                text: mail.text.clone(),
            });
            Ok(())
        })
    }

    fn transport(&self) -> &'static str {
        "fake"
    }
}
