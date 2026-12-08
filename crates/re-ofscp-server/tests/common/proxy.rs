//! A provider whose database link loses what a test says: the answer to a
//! query (after it took effect), the query itself, or the query until
//! later (it takes effect after its caller gave up on it); or it answers
//! for the database that a write conflicted, as rhypedb does when a write
//! lost a race (`DbError::Contended`: known to have had no effect). Every
//! query it lets through is counted, so a test can say that a write was
//! sent once.
//! Used to check what a change answers, and announces, when its outcome is
//! unknown (docs/decisions/0014, "Outcomes").

use std::sync::atomic::{AtomicUsize, Ordering};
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
    /// An armed contention.
    contention: Mutex<Option<Contention>>,
    /// How many copies contention refused.
    refused: AtomicUsize,
    /// How many distinct statements contention refused (a statement and
    /// the copies of it sent again back to back count once).
    statements_refused: AtomicUsize,
}

/// The next query containing `needle` refused as a write conflict, and
/// every copy of it sent again back to back (`copy`, once it came); or,
/// `until_stopped`, every query containing `needle` until
/// [`Proxy::stop_contending`] (`copy` then holds the last one refused).
struct Contention {
    needle: String,
    copy: Option<Vec<u8>>,
    until_stopped: bool,
}

/// rhypedb's message for a write that lost a race (`src/db/mod.rs`
/// classifies it; tests/db.rs pins it against a real server).
const WRITE_CONFLICT: &str = "engine error: write conflict";
/// A frame's length, request id and kind, before its payload.
const FRAME_HEAD: usize = 9;
/// rhypedb's `Error` response kind.
const RESP_ERROR: u8 = 0x83;

/// The database's answer to the request framed in `request`: that it
/// conflicted.
fn conflict_frame(request: &[u8]) -> Vec<u8> {
    let msg = WRITE_CONFLICT.as_bytes();
    // Request id, kind, the message's length, the message.
    let len = u32::try_from(4 + 1 + 4 + msg.len()).unwrap();
    let mut frame = len.to_be_bytes().to_vec();
    frame.extend_from_slice(&request[4..8]);
    frame.push(RESP_ERROR);
    frame.extend_from_slice(&u32::try_from(msg.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(msg);
    frame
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

    /// Answer the next query containing `needle` for the database: a write
    /// conflict, the query never reaching it. Each copy its sender sends
    /// again back to back (as `write_one_object` does on a conflict) is
    /// answered so too, until the sender sends anything else: the write is
    /// then known to have had no effect, every time.
    pub fn contend(&self, needle: &str) {
        *self.shared.contention.lock().unwrap() = Some(Contention {
            needle: needle.to_owned(),
            copy: None,
            until_stopped: false,
        });
    }

    /// Answer every query containing `needle` for the database as a write
    /// conflict, the query never reaching it, until
    /// [`Self::stop_contending`]: a write that loses every race.
    pub fn contend_always(&self, needle: &str) {
        *self.shared.contention.lock().unwrap() = Some(Contention {
            needle: needle.to_owned(),
            copy: None,
            until_stopped: true,
        });
    }

    /// Disarm any contention.
    pub fn stop_contending(&self) {
        *self.shared.contention.lock().unwrap() = None;
    }

    /// How many distinct statements contention has refused: copies sent
    /// again back to back count once.
    pub fn statements_refused(&self) -> usize {
        self.shared.statements_refused.load(Ordering::SeqCst)
    }

    /// How many copies [`Self::contend`] has refused.
    pub fn refused(&self) -> usize {
        self.shared.refused.load(Ordering::SeqCst)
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

    /// The conflict to answer for `bytes` instead of passing it on, if
    /// contention is armed for it; anything else disarms contention that
    /// has refused a copy.
    fn contend(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut armed = self.contention.lock().unwrap();
        let contention = armed.as_mut()?;
        let body = bytes.get(FRAME_HEAD..)?;
        if contention.until_stopped {
            if !String::from_utf8_lossy(body).contains(contention.needle.as_str()) {
                return None;
            }
            if contention.copy.as_deref() != Some(body) {
                contention.copy = Some(body.to_vec());
                self.statements_refused.fetch_add(1, Ordering::SeqCst);
            }
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Some(conflict_frame(bytes));
        }
        match &contention.copy {
            None if String::from_utf8_lossy(body).contains(contention.needle.as_str()) => {
                contention.copy = Some(body.to_vec());
                self.statements_refused.fetch_add(1, Ordering::SeqCst);
            }
            None => return None,
            Some(copy) if copy.as_slice() == body => {}
            Some(_) => {
                *armed = None;
                return None;
            }
        }
        self.refused.fetch_add(1, Ordering::SeqCst);
        Some(conflict_frame(bytes))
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
        if let Some(refusal) = shared.contend(bytes) {
            let mut client = link.client.lock().await;
            let Some(w) = client.as_mut() else { return };
            if w.write_all(&refusal).await.is_err() {
                return;
            }
            continue;
        }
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
