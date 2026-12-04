// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mycroft Technologies Inc.

// the long running daemon. accepts rdp connections, checks the token that arrives before tls
// (routing token or preconnection blob), makes sure the user has a session, and splices the
// connection through to that session's krdpserver. krdpserver then checks the same token as
// the rdp password, via pam_exec calling back into us over the auth socket.
//
// with `routing = "insecure-username"` it also routes plain clients by the username in their
// mstshash cookie, without authenticating them; krdp checks the unix password itself.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::{ChildStdin, Command};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::config::{Config, Routing};
use crate::routing::Route;
use crate::{net, pcb, routing, status, token, users};

const TICKET_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Starting,
    Ready,
    Dead,
}

struct Session {
    id: u64,
    port: u16,
    state: watch::Receiver<State>,
    // dropping this closes the worker's stdin, which ends the session
    _stdin: ChildStdin,
}

struct Ticket {
    uid: u32,
    expiry: Instant,
}

pub struct Broker {
    cfg: Config,
    cfg_path: Option<PathBuf>,
    // none in insecure-username mode without a key file: tokens are then refused
    key: Option<Vec<u8>>,
    sessions: Mutex<HashMap<String, Session>>,
    tickets: Mutex<HashMap<String, Ticket>>,
    nonces: Mutex<HashMap<String, u64>>,
    next_id: AtomicU64,
    // one useradd at a time: guacamole can open two connections for a new user at once
    creating: tokio::sync::Mutex<()>,
}

pub async fn serve(cfg: Config, cfg_path: Option<PathBuf>) -> Result<()> {
    let key = cfg.broker_key()?;
    if cfg.routing == Routing::InsecureUsername {
        eprintln!(
            "WARNING: routing = \"insecure-username\". anyone who can reach {} can start a session \
             for any user with uid >= {}. only run this on a trusted network or behind a vpn",
            cfg.listen, cfg.min_uid
        );
        if key.is_none() {
            eprintln!("no key file at {}, token logins are disabled", cfg.key_file.display());
        }
    }
    let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("binding {}", cfg.listen))?;
    let auth = bind_auth_socket(&cfg)?;
    eprintln!("listening on {}, auth socket {}", cfg.listen, cfg.auth_socket.display());

    let b = Arc::new(Broker {
        cfg,
        cfg_path,
        key,
        sessions: Mutex::default(),
        tickets: Mutex::default(),
        nonces: Mutex::default(),
        next_id: AtomicU64::new(1),
        creating: tokio::sync::Mutex::new(()),
    });

    let ab = b.clone();
    tokio::spawn(async move {
        loop {
            match auth.accept().await {
                Ok((s, _)) => {
                    let ab = ab.clone();
                    tokio::spawn(async move {
                        if let Err(e) = ab.handle_auth(s).await {
                            eprintln!("auth: {e:#}");
                        }
                    });
                }
                Err(e) => eprintln!("auth accept: {e}"),
            }
        }
    });

    if let (Some(key), false) = (&b.key, b.cfg.status_listen.is_empty()) {
        match TcpListener::bind(&b.cfg.status_listen).await {
            Ok(l) => {
                eprintln!("status on http://{}/status", b.cfg.status_listen);
                tokio::spawn(status::serve(l, b.clone(), token::subkey(key, "status")));
            }
            // health reporting is optional, sessions aren't
            Err(e) => eprintln!("status: binding {}: {e}", b.cfg.status_listen),
        }
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            r = listener.accept() => {
                let (sock, peer) = match r {
                    Ok(x) => x,
                    Err(e) => { eprintln!("accept: {e}"); continue; }
                };
                let b = b.clone();
                tokio::spawn(async move {
                    if let Err(e) = b.handle(sock, peer).await {
                        eprintln!("{peer}: {e:#}");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
    eprintln!("shutting down, ending all sessions");
    let _ = std::fs::remove_file(&b.cfg.auth_socket);
    Ok(())
}

fn bind_auth_socket(cfg: &Config) -> Result<UnixListener> {
    let path = &cfg.auth_socket;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    // any user's krdpserver has to reach it, the peer uid check does the gatekeeping
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

// the token is either in a preconnection pdu or the routing token of the connection request,
// or there's only a username cookie. also returns what to send to the session first: the
// connection request minus any token.
async fn read_route(sock: &mut TcpStream) -> Result<(Route, Vec<u8>)> {
    let mut first = [0u8; 2];
    while sock.peek(&mut first).await? < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if first == routing::TPKT {
        routing::read_request(sock).await
    } else {
        Ok((Route::Token(pcb::read_blob(sock).await?), Vec::new()))
    }
}

impl Broker {
    async fn handle(self: Arc<Self>, mut sock: TcpStream, peer: SocketAddr) -> Result<()> {
        let (route, request) = timeout(Duration::from_secs(10), read_route(&mut sock)).await.context("timed out")??;
        let (name, ticket) = match route {
            Route::Token(blob) => {
                let key = self.key.as_ref().context("got a token, but token logins are disabled (no key file)")?;
                let claims = token::verify(key, &blob)?;
                self.burn_nonce(&claims)?;
                (claims.user, Some(blob))
            }
            Route::Username(name) if self.cfg.routing == Routing::InsecureUsername => {
                if !token::valid_username(&name) {
                    bail!("invalid username {name:?} in cookie");
                }
                (name, None)
            }
            Route::Username(_) => bail!("connection request has no routing token (username routing is off)"),
        };

        let user = match users::lookup(&name) {
            Some(u) => u,
            // only a signed token can create an account, never an unauthenticated username cookie
            None if ticket.is_some() && self.cfg.create_users => self.create_user(&name).await?,
            None => bail!("unknown user {name}"),
        };
        if user.uid < self.cfg.min_uid {
            bail!("refusing session for system user {}", user.name);
        }

        let port = self.ensure_session(&user, &peer.ip().to_string()).await?;
        if net::listener_uid(port) != Some(user.uid) {
            bail!("port {port} isn't held by {}", user.name);
        }
        let how = match ticket {
            Some(t) => {
                self.add_ticket(t, user.uid);
                "token"
            }
            None => "username, unauthenticated",
        };

        let mut upstream = TcpStream::connect(("127.0.0.1", port)).await?;
        upstream.write_all(&request).await?;
        eprintln!("{peer}: {} connected (port {port}, {how})", user.name);
        let r = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
        eprintln!("{peer}: {} disconnected", user.name);
        r.map(|_| ()).or_else(|e| if e.kind() == std::io::ErrorKind::ConnectionReset { Ok(()) } else { Err(e.into()) })
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().values().filter(|s| *s.state.borrow() == State::Ready).count()
    }

    async fn create_user(&self, name: &str) -> Result<users::User> {
        let _guard = self.creating.lock().await;
        if let Some(u) = users::lookup(name) {
            return Ok(u);
        }
        let passwd = std::fs::read_to_string("/etc/passwd").context("reading /etc/passwd")?;
        let existing = users::count_with_prefix(&passwd, &self.cfg.create_prefix);
        users::may_create(name, &self.cfg.create_prefix, existing, self.cfg.max_created_users)?;
        let u = users::create(&self.cfg.useradd, name).await?;
        eprintln!("created user {} (uid {})", u.name, u.uid);
        Ok(u)
    }

    fn burn_nonce(&self, c: &token::Claims) -> Result<()> {
        let now = token::now();
        let mut nonces = self.nonces.lock().unwrap();
        nonces.retain(|_, exp| *exp > now);
        if nonces.insert(format!("{}.{}", c.user, c.nonce), c.expiry).is_some() {
            bail!("token for {} was already used", c.user);
        }
        Ok(())
    }

    fn add_ticket(&self, tok: String, uid: u32) {
        let now = Instant::now();
        let mut t = self.tickets.lock().unwrap();
        t.retain(|_, v| v.expiry > now);
        t.insert(tok, Ticket { uid, expiry: now + TICKET_TTL });
    }

    // single use. only the user the token was minted for can redeem it so that
    // another user's krdpserver can't be talked into accepting it
    fn redeem_ticket(&self, user: &str, tok: &str, peer_uid: u32) -> bool {
        let Some(pw) = users::lookup(user) else { return false };
        if pw.uid != peer_uid {
            return false;
        }
        let mut t = self.tickets.lock().unwrap();
        match t.get(tok) {
            Some(v) if v.uid == peer_uid && v.expiry > Instant::now() => {
                t.remove(tok);
                true
            }
            _ => false,
        }
    }

    async fn handle_auth(self: Arc<Self>, mut s: UnixStream) -> Result<()> {
        let uid = s.peer_cred()?.uid();
        let mut buf = Vec::new();
        timeout(Duration::from_secs(5), (&mut s).take(4096).read_to_end(&mut buf)).await??;
        let msg = String::from_utf8(buf)?;
        let (user, tok) = msg.trim_end().split_once('\n').context("bad auth request")?;
        let ok = self.redeem_ticket(user, tok, uid);
        eprintln!("auth for {user} from uid {uid}: {}", if ok { "accepted" } else { "rejected" });
        s.write_all(if ok { b"ok\n" } else { b"no\n" }).await?;
        Ok(())
    }

    async fn ensure_session(self: &Arc<Self>, user: &users::User, rhost: &str) -> Result<u16> {
        let (port, mut state) = {
            let mut sessions = self.sessions.lock().unwrap();
            match sessions.get(&user.name) {
                Some(s) if *s.state.borrow() != State::Dead => (s.port, s.state.clone()),
                _ => {
                    let s = self.spawn_worker(user, rhost, &sessions)?;
                    let r = (s.port, s.state.clone());
                    sessions.insert(user.name.clone(), s);
                    r
                }
            }
        };
        let wait = Duration::from_secs(self.cfg.ready_timeout_secs + 5);
        let st = *timeout(wait, state.wait_for(|s| *s != State::Starting)).await.context("session start timed out")??;
        if st != State::Ready {
            bail!("session for {} failed to start", user.name);
        }
        Ok(port)
    }

    fn spawn_worker(self: &Arc<Self>, user: &users::User, rhost: &str, sessions: &HashMap<String, Session>) -> Result<Session> {
        let port = (0..self.cfg.max_sessions)
            .map(|i| self.cfg.port_base + i)
            .find(|p| sessions.values().all(|s| s.port != *p))
            .context("no free session slots")?;

        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(["worker", "--user", &user.name, "--port", &port.to_string(), "--rhost", rhost]);
        if let Some(p) = &self.cfg_path {
            cmd.arg("--config").arg(p);
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(State::Starting);
        eprintln!("starting session for {} on port {port}", user.name);

        let b = self.clone();
        let name = user.name.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line == "ready" {
                    eprintln!("session for {name} is ready");
                    let _ = tx.send(State::Ready);
                }
            }
            let status = child.wait().await;
            eprintln!("session for {name} ended: {status:?}");
            let _ = tx.send(State::Dead);
            let mut sessions = b.sessions.lock().unwrap();
            if sessions.get(&name).is_some_and(|s| s.id == id) {
                sessions.remove(&name);
            }
        });

        Ok(Session { id, port, state: rx, _stdin: stdin })
    }
}
