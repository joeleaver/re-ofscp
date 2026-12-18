//! Groups over a database behind a proxy that holds chosen queries, so a
//! test can make a change (through the real database) between two
//! statements of one operation: the interleaving is forced, not raced. A
//! whole provider can run through it too ([`Gated::provider`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use re_ofscp_server::{AppState, router};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use super::groups::Env;
use super::ws::fast_config;

/// The provider's groups, read through a proxy that holds every query
/// containing any of the given texts until it is released.
pub struct Gated {
    pub groups: Arc<Groups>,
    /// The database as they read it, through the proxy.
    pub db: Arc<Db>,
    addr: String,
    gate: Arc<Mutex<Gate>>,
    held: mpsc::UnboundedReceiver<Held>,
}

/// Which queries the proxy holds.
#[derive(Default)]
struct Gate {
    /// A query containing any of these is held.
    needles: Vec<&'static str>,
    /// Hold only the first: the query that matches also clears `needles`,
    /// in the same step, so an operation that sends several matching
    /// queries at once has exactly one held ([`Gated::hold_once`]).
    once: bool,
}

/// A held query: dropping this lets it through.
pub struct Held(oneshot::Sender<Fault>, String);

/// What becomes of a held query that is not simply let through.
enum Fault {
    Cut,
    LoseAnswer,
}

impl Held {
    /// What the client sent, as text (the query is legible in it).
    pub fn text(&self) -> &str {
        &self.1
    }

    /// Close the query's connection instead: the query fails, never having
    /// reached the database.
    pub fn cut(self) {
        let _ = self.0.send(Fault::Cut);
    }

    /// Let the query reach the database and take effect, then close its
    /// connection instead of passing its answer on.
    pub fn lose_answer(self) {
        let _ = self.0.send(Fault::LoseAnswer);
    }
}

impl Gated {
    pub async fn new(env: &Env, needle: &'static str) -> Self {
        Self::through(env, &env.state.config.rhypedb_addr, needle).await
    }

    /// As [`Self::new`], to the database at `upstream`: another proxy of
    /// it, so that what this one lets through can then be lost there.
    pub async fn through(env: &Env, upstream: &str, needle: &'static str) -> Self {
        let upstream = upstream.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let gate = Arc::new(Mutex::new(Gate {
            needles: vec![needle],
            once: false,
        }));
        let (tx, held) = mpsc::unbounded_channel();
        let proxy_gate = gate.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = TcpStream::connect(&upstream).await.unwrap();
                tokio::spawn(forward(client, server, proxy_gate.clone(), tx.clone()));
            }
        });
        let db = Arc::new(Db::new(DbConfig::new(
            addr.clone(),
            env.state.config.domain.clone(),
        )));
        let groups = Arc::new(Groups::new(
            env.state.config.domain.clone(),
            db.clone(),
            env.clock.clone(),
        ));
        Self {
            groups,
            db,
            addr,
            gate,
            held,
        }
    }

    /// Where the proxy listens, for another client of the same database.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// A second provider process over `env`'s database, with `env`'s
    /// configuration (calls included) and the test WebSocket timings, whose
    /// every query goes through this proxy: an operation that runs inside
    /// it, such as live delivery's access check, can be held or failed.
    pub async fn provider(&self, env: &Env) -> (AppState, Router) {
        let mut config = (*env.state.config).clone();
        config.rhypedb_addr = self.addr.clone();
        let state = AppState::builder(config)
            .clock(env.clock.clone())
            .ws_config(fast_config())
            .build()
            .unwrap();
        state.restore_replay().await.unwrap();
        state.load_federation().await.unwrap();
        let app = router(state.clone());
        (state, app)
    }

    /// From now on hold the queries containing `needle`, or none. One held
    /// already stays held.
    pub fn hold(&self, needle: Option<&'static str>) {
        self.hold_any(needle.as_slice());
    }

    /// From now on hold the queries containing any of `needles` (none if
    /// it is empty). One held already stays held.
    pub fn hold_any(&self, needles: &[&'static str]) {
        *self.gate.lock().unwrap() = Gate {
            needles: needles.to_vec(),
            once: false,
        };
    }

    /// From now on hold only the first query containing `needle`; every
    /// later one goes through. Use it where the operation may send several
    /// matching queries concurrently (a move's writes, `buffer_unordered`):
    /// with [`Self::hold`] and then `hold(None)` after [`Self::held`],
    /// another may be held in between and never let through.
    pub fn hold_once(&self, needle: &'static str) {
        *self.gate.lock().unwrap() = Gate {
            needles: vec![needle],
            once: true,
        };
    }

    /// Whether no query is held that [`Self::held`] has not answered.
    pub fn none_held(&self) -> bool {
        self.held.is_empty()
    }

    /// The next held query within `wait`, if one comes.
    pub async fn try_held(&mut self, wait: Duration) -> Option<Held> {
        tokio::time::timeout(wait, self.held.recv())
            .await
            .ok()
            .flatten()
    }

    /// The next held query: drop the result to release it.
    pub async fn held(&mut self) -> Held {
        tokio::time::timeout(Duration::from_secs(10), self.held.recv())
            .await
            .expect("the operation never ran the query")
            .unwrap()
    }
}

/// Copy both ways, holding what the client sends when it has a needle.
async fn forward(
    client: TcpStream,
    server: TcpStream,
    gate: Arc<Mutex<Gate>>,
    held: mpsc::UnboundedSender<Held>,
) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let losing = Arc::new(AtomicBool::new(false));
    let lose = losing.clone();
    let answers = tokio::spawn(async move {
        let mut buf = vec![0; 64 * 1024];
        while let Ok(n @ 1..) = server_read.read(&mut buf).await {
            // An answer to lose: dropping the client's half closes it.
            if lose.load(Ordering::SeqCst) || client_write.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    let mut buf = vec![0; 64 * 1024];
    while let Ok(n @ 1..) = client_read.read(&mut buf).await {
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let hit = {
            let mut gate = gate.lock().unwrap();
            let hit = gate.needles.iter().any(|n| text.contains(n));
            if hit && gate.once {
                gate.needles.clear();
            }
            hit
        };
        if hit {
            let (release, released) = oneshot::channel();
            if held.send(Held(release, text.clone())).is_ok() {
                match released.await {
                    // Let through.
                    Err(_) => {}
                    // Dropping both halves closes the connection.
                    Ok(Fault::Cut) => return,
                    Ok(Fault::LoseAnswer) => {
                        losing.store(true, Ordering::SeqCst);
                        if server_write.write_all(&buf[..n]).await.is_ok() {
                            // It came, so the query is done.
                            let _ = answers.await;
                        }
                        return;
                    }
                }
            }
        }
        if server_write.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}
