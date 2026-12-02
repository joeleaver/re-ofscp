//! A provider whose database link loses what a test says: the answer to a
//! query (after it took effect), the query itself, or the query until
//! later (it takes effect after its caller gave up on it). Every query it
//! lets through is counted, so a test can say that a write was sent once.
//! Used to check what a change answers, and announces, when its outcome is
//! unknown (docs/decisions/0014, "Outcomes").

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use re_ofscp_server::{AppState, router};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::groups::Env;

/// What becomes of the next query containing a given text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// It reaches the database and takes effect; its answer does not come
    /// back, and its connection closes.
    Answer,
    /// Its connection closes before it reaches the database.
    Request,
    /// Its connection closes at once, and it reaches the database only
    /// when [`Proxy::deliver_late`] is called.
    Late,
}

/// A loopback proxy to the database (see the module docs).
pub struct Proxy {
    addr: String,
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Shared {
    /// Armed losses, each for the next query containing its text.
    losses: Mutex<Vec<(String, Loss)>>,
    /// The text of every query passed on to the database.
    sent: Mutex<Vec<String>>,
    /// Queries lost until later.
    late: Mutex<Vec<LateQuery>>,
    /// An armed positional loss.
    nth: Mutex<Option<Nth>>,
    /// The text of the query the positional loss took.
    taken: Mutex<Option<String>>,
}

/// A loss of the `left`-th query still to come of those `counts` says
/// count, a query the same as one already counted not counting again.
#[derive(Debug, Clone)]
struct Nth {
    left: usize,
    loss: Loss,
    counts: fn(&str) -> bool,
    counted: Vec<String>,
}

/// One connection's way back to its client.
struct Link {
    /// `None` once the client's side is closed: answers are then dropped.
    client: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    /// Told when the next answer arrives.
    answered: Mutex<Option<oneshot::Sender<()>>>,
}

impl Link {
    fn expect_answer(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        *self.answered.lock().unwrap() = Some(tx);
        rx
    }
}

struct LateQuery {
    server: OwnedWriteHalf,
    bytes: Vec<u8>,
    link: Arc<Link>,
}

impl Proxy {
    /// A proxy to `upstream`, letting everything through until told
    /// otherwise.
    pub async fn new(upstream: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shared = Arc::new(Shared::default());
        let upstream = upstream.to_owned();
        let accepting = shared.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = TcpStream::connect(&upstream).await.unwrap();
                tokio::spawn(forward(client, server, accepting.clone()));
            }
        });
        Self { addr, shared }
    }

    /// Where it listens.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Lose the next query containing `needle` as `loss` says.
    pub fn lose(&self, needle: &str, loss: Loss) {
        let mut losses = self.shared.losses.lock().unwrap();
        losses.push((needle.to_owned(), loss));
    }

    /// Lose the `n`-th distinct query (from 1) clients send from now on
    /// of those `counts` says count, as `loss` says. Counting only some
    /// (writes, say) keeps the count the same whether or not a connection
    /// is opened on the way; a query sent again unchanged (a write
    /// repeated after the database refused it for contention) is not
    /// counted again. So the query lost is the first of its text since
    /// now: every copy of that text from now on is it or a copy sent
    /// after it.
    pub fn lose_nth(&self, n: usize, loss: Loss, counts: fn(&str) -> bool) {
        *self.shared.nth.lock().unwrap() = Some(Nth {
            left: n,
            loss,
            counts,
            counted: Vec::new(),
        });
        *self.shared.taken.lock().unwrap() = None;
    }

    /// The text of the query [`Self::lose_nth`] lost, once it came.
    pub fn taken(&self) -> Option<String> {
        self.shared.taken.lock().unwrap().clone()
    }

    /// How many queries have reached the database.
    pub fn sent_count(&self) -> usize {
        self.shared.sent.lock().unwrap().len()
    }

    /// The text of every query that reached the database, from the
    /// `from`-th (from 0) on, in order.
    pub fn sent_from(&self, from: usize) -> Vec<String> {
        let sent = self.shared.sent.lock().unwrap();
        sent.get(from..).unwrap_or_default().to_vec()
    }

    /// How many queries containing `needle` reached the database.
    pub fn copies(&self, needle: &str) -> usize {
        let sent = self.shared.sent.lock().unwrap();
        sent.iter().filter(|q| q.contains(needle)).count()
    }

    /// Let every query lost until later reach the database, each on the
    /// connection it came on, and wait for their answers (which go
    /// nowhere).
    pub async fn deliver_late(&self) {
        let late: Vec<LateQuery> = std::mem::take(&mut *self.shared.late.lock().unwrap());
        for LateQuery {
            mut server,
            bytes,
            link,
        } in late
        {
            let answered = link.expect_answer();
            self.shared.record(&bytes);
            server.write_all(&bytes).await.unwrap();
            let answer = tokio::time::timeout(Duration::from_secs(10), answered).await;
            answer.expect("a late query was never answered").unwrap();
        }
    }
}

impl Shared {
    fn record(&self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes).into_owned();
        self.sent.lock().unwrap().push(text);
    }

    /// Count `bytes` as sent; the positional loss, if it is its turn.
    fn take_nth(&self, bytes: &[u8]) -> Option<Loss> {
        let mut nth = self.nth.lock().unwrap();
        let armed = nth.as_mut()?;
        let text = String::from_utf8_lossy(bytes);
        if !(armed.counts)(&text) || armed.counted.iter().any(|c| *c == text) {
            return None;
        }
        armed.counted.push(text.clone().into_owned());
        armed.left -= 1;
        if armed.left > 0 {
            return None;
        }
        let loss = armed.loss;
        *nth = None;
        *self.taken.lock().unwrap() = Some(text.into_owned());
        Some(loss)
    }

    /// The loss armed for `bytes`, disarmed now it is taken.
    fn take_loss(&self, bytes: &[u8]) -> Option<Loss> {
        let text = String::from_utf8_lossy(bytes);
        let mut losses = self.losses.lock().unwrap();
        let at = losses.iter().position(|(n, _)| text.contains(n.as_str()))?;
        Some(losses.remove(at).1)
    }
}

/// Copy both ways, losing what [`Shared::losses`] names.
async fn forward(client: TcpStream, server: TcpStream, shared: Arc<Shared>) {
    let (mut client_read, client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let link = Arc::new(Link {
        client: tokio::sync::Mutex::new(Some(client_write)),
        answered: Mutex::new(None),
    });
    let back = link.clone();
    tokio::spawn(async move {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = server_read.read(&mut buf).await {
            if let Some(told) = back.answered.lock().unwrap().take() {
                let _ = told.send(());
            }
            let mut client = back.client.lock().await;
            if let Some(w) = client.as_mut()
                && w.write_all(&buf[..n]).await.is_err()
            {
                *client = None;
            }
        }
    });
    let mut buf = vec![0; 64 * 1024];
    while let Ok(n @ 1..) = client_read.read(&mut buf).await {
        let bytes = &buf[..n];
        let nth = shared.take_nth(bytes);
        match shared.take_loss(bytes).or(nth) {
            None => {}
            // Dropping every half closes both connections.
            Some(Loss::Request) => return,
            Some(Loss::Answer) => {
                // Taken first, so the answer is dropped, and closed only
                // once it came: the query took effect before its caller
                // learns of anything.
                let client = link.client.lock().await.take();
                let answered = link.expect_answer();
                shared.record(bytes);
                if server_write.write_all(bytes).await.is_ok() {
                    let _ = tokio::time::timeout(Duration::from_secs(10), answered).await;
                }
                drop(client);
                return;
            }
            Some(Loss::Late) => {
                // Kept before the client learns of anything, so a caller
                // that gives up at once still finds it to deliver.
                let client = link.client.lock().await.take();
                let late = LateQuery {
                    server: server_write,
                    bytes: bytes.to_vec(),
                    link,
                };
                shared.late.lock().unwrap().push(late);
                drop(client);
                return;
            }
        }
        shared.record(bytes);
        if server_write.write_all(bytes).await.is_err() {
            return;
        }
    }
}

/// A second provider process over `env`'s database, reached through
/// `proxy`, on `env`'s clock, its replay store restored from the ledger
/// (as at startup): its state, and its router.
pub async fn provider_through(env: &Env, proxy: &Proxy) -> (AppState, Router) {
    let mut config = (*env.state.config).clone();
    config.rhypedb_addr = proxy.addr().to_owned();
    let state = AppState::builder(config)
        .clock(env.clock.clone())
        .build()
        .unwrap();
    state.restore_replay().await.unwrap();
    state.load_federation().await.unwrap();
    let app = router(state.clone());
    (state, app)
}
