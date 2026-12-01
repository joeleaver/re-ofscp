//! Groups over a database behind a proxy that holds chosen queries, so a
//! test can make a change (through the real database) between two
//! statements of one operation: the interleaving is forced, not raced.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use super::groups::Env;

/// The provider's groups, read through a proxy that holds every query
/// containing a given text until it is released.
pub struct Gated {
    pub groups: Arc<Groups>,
    /// The database as they read it, through the proxy.
    pub db: Arc<Db>,
    needle: Arc<Mutex<Option<&'static str>>>,
    held: mpsc::UnboundedReceiver<Held>,
}

/// A held query: dropping this lets it through.
pub struct Held(oneshot::Sender<Fault>);

/// What becomes of a held query that is not simply let through.
enum Fault {
    Cut,
    LoseAnswer,
}

impl Held {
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
        let upstream = env.state.config.rhypedb_addr.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let needle = Arc::new(Mutex::new(Some(needle)));
        let (tx, held) = mpsc::unbounded_channel();
        let gate = needle.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = TcpStream::connect(&upstream).await.unwrap();
                tokio::spawn(forward(client, server, gate.clone(), tx.clone()));
            }
        });
        let db = Arc::new(Db::new(DbConfig::new(addr)));
        let groups = Arc::new(Groups::new(
            env.state.config.domain.clone(),
            db.clone(),
            env.clock.clone(),
        ));
        Self {
            groups,
            db,
            needle,
            held,
        }
    }

    /// From now on hold the queries containing `needle`, or none. One held
    /// already stays held.
    pub fn hold(&self, needle: Option<&'static str>) {
        *self.needle.lock().unwrap() = needle;
    }

    /// Whether no query is held that [`Self::held`] has not answered.
    pub fn none_held(&self) -> bool {
        self.held.is_empty()
    }

    /// The next held query: drop the result to release it.
    pub async fn held(&mut self) -> Held {
        tokio::time::timeout(Duration::from_secs(10), self.held.recv())
            .await
            .expect("the operation never ran the query")
            .unwrap()
    }
}

/// Copy both ways, holding what the client sends when it has the needle.
async fn forward(
    client: TcpStream,
    server: TcpStream,
    needle: Arc<Mutex<Option<&'static str>>>,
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
        let needle = *needle.lock().unwrap();
        if needle.is_some_and(|text| String::from_utf8_lossy(&buf[..n]).contains(text)) {
            let (release, released) = oneshot::channel();
            if held.send(Held(release)).is_ok() {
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
