//! Network listeners and per-connection protocol handling.

use crate::ber::{Tlv, frame_len};
use crate::dn::{Dn, key_depth};
use crate::entry::{Attribute, Entry};
use crate::error::{LdapError, Res, rc};
use crate::filter::Filter;
use crate::proto::{
    self, BindAuth, BindRequest, Control, EntryChangeNotification, LdapResult, Message, Op,
    PagedResults, PersistentSearch, Scope, SearchRequest,
};
use crate::server::{Identity, Server};
use crate::store::Change;
use crate::{schema, sshsig};
use anyhow::Result;
use bytes::BytesMut;
use rand::RngCore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{debug, info, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs the listeners until one of them fails.
pub async fn serve(
    srv: Arc<Server>,
    ldap: Option<TcpListener>,
    ldaps: Option<TcpListener>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(srv.cfg.limits.max_connections));
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(l) = ldap {
        tasks.spawn(accept_loop(srv.clone(), l, false, permits.clone()));
    }
    if let Some(l) = ldaps {
        anyhow::ensure!(
            srv.tls.is_some(),
            "an ldaps listener requires [tls] to be configured"
        );
        tasks.spawn(accept_loop(srv.clone(), l, true, permits.clone()));
    }
    anyhow::ensure!(!tasks.is_empty(), "no listeners configured");
    match tasks.join_next().await {
        Some(r) => r?,
        None => Ok(()),
    }
}

async fn accept_loop(
    srv: Arc<Server>,
    listener: TcpListener,
    implicit_tls: bool,
    permits: Arc<Semaphore>,
) -> Result<()> {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                warn!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            warn!("connection limit reached; refusing {peer}");
            continue;
        };
        let srv = srv.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tcp.set_nodelay(true);
            let (stream, tls) = if implicit_tls {
                let Some(cfg) = srv.tls.clone() else { return };
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(cfg).accept(tcp))
                    .await
                {
                    Ok(Ok(s)) => {
                        let info = TlsInfo::of(&s);
                        (Stream::Tls(Box::new(s)), Some(info))
                    }
                    Ok(Err(e)) => {
                        debug!("{peer}: TLS handshake failed: {e}");
                        return;
                    }
                    Err(_) => return,
                }
            } else {
                (Stream::Plain(tcp), None)
            };
            Conn::new(srv, stream, tls, peer).run().await;
        });
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Closed,
}

impl Stream {
    async fn read_buf(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read_buf(buf).await,
            Stream::Tls(s) => s.read_buf(buf).await,
            Stream::Closed => Ok(0),
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.write_all(data).await,
            Stream::Tls(s) => {
                s.write_all(data).await?;
                s.flush().await
            }
            Stream::Closed => Err(std::io::ErrorKind::NotConnected.into()),
        }
    }
}

/// What authentication needs to know about the TLS session.
struct TlsInfo {
    peer_cert: Option<Vec<u8>>,
    /// RFC 9266 `tls-exporter` channel binding.
    exporter: Vec<u8>,
}

impl TlsInfo {
    fn of(s: &TlsStream<TcpStream>) -> TlsInfo {
        let (_, conn) = s.get_ref();
        let peer_cert = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        let exporter = conn
            .export_keying_material(
                [0u8; sshsig::EXPORTER_LEN],
                sshsig::EXPORTER_LABEL,
                Some(&[]),
            )
            .map(|k| k.to_vec())
            .unwrap_or_default();
        TlsInfo {
            peer_cert,
            exporter,
        }
    }
}

/// An X-SSHSIG bind awaiting the client's signature.
struct PendingSshsig {
    identity: String,
    nonce: [u8; sshsig::NONCE_LEN],
}

struct Conn {
    srv: Arc<Server>,
    stream: Stream,
    tls: Option<TlsInfo>,
    peer: SocketAddr,
    buf: BytesMut,
    ident: Identity,
    pending: Option<PendingSshsig>,
    /// Running persistent searches by message ID.
    psearches: HashMap<i64, AbortHandle>,
    out_tx: mpsc::Sender<Vec<u8>>,
    out_rx: mpsc::Receiver<Vec<u8>>,
}

/// Everything a search needs once the request has been validated.
struct SearchPlan {
    base: Dn,
    scope: Scope,
    filter: Filter,
    attrs: Vec<String>,
    types_only: bool,
}

struct SearchOutput {
    entries: Vec<Entry>,
    /// More entries matched than the limit allowed.
    truncated: bool,
    timed_out: bool,
    last_key: Option<Vec<u8>>,
}

impl Conn {
    fn new(srv: Arc<Server>, stream: Stream, tls: Option<TlsInfo>, peer: SocketAddr) -> Conn {
        let (out_tx, out_rx) = mpsc::channel(64);
        Conn {
            srv,
            stream,
            tls,
            peer,
            buf: BytesMut::with_capacity(4096),
            ident: Identity::default(),
            pending: None,
            psearches: HashMap::new(),
            out_tx,
            out_rx,
        }
    }

    async fn run(mut self) {
        debug!("{}: connected", self.peer);
        if let Err(e) = self.serve().await {
            debug!("{}: {e}", self.peer);
        }
        self.abort_psearches();
        debug!("{}: closed", self.peer);
    }

    fn abort_psearches(&mut self) {
        for (_, h) in self.psearches.drain() {
            h.abort();
        }
    }

    async fn serve(&mut self) -> Result<()> {
        let max = self.srv.cfg.limits.max_message_bytes;
        let idle = Duration::from_secs(self.srv.cfg.limits.idle_timeout_secs);
        loop {
            loop {
                let msg = match frame_len(&self.buf, max) {
                    Ok(Some(n)) if self.buf.len() >= n => {
                        let frame = self.buf.split_to(n);
                        Tlv::parse(&frame).and_then(|(t, _)| Message::decode(&t))
                    }
                    Ok(_) => break,
                    Err(e) => Err(e),
                };
                match msg {
                    Ok(msg) => {
                        if !self.handle(msg).await? {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        // Undecodable input: say why, then drop the connection.
                        let notice = Op::ExtendedResponse {
                            result: LdapResult::new(rc::PROTOCOL_ERROR, e.to_string()),
                            name: Some(proto::OID_NOTICE_OF_DISCONNECTION.into()),
                            value: None,
                        };
                        self.send(0, notice).await?;
                        return Ok(());
                    }
                }
            }
            self.psearches.retain(|_, h| !h.is_finished());
            let may_idle_out = !idle.is_zero() && self.psearches.is_empty();
            tokio::select! {
                n = self.stream.read_buf(&mut self.buf) => {
                    if n? == 0 {
                        return Ok(());
                    }
                }
                Some(bytes) = self.out_rx.recv() => self.stream.write_all(&bytes).await?,
                _ = tokio::time::sleep(idle), if may_idle_out => return Ok(()),
            }
        }
    }

    async fn send(&mut self, id: i64, op: Op) -> Result<()> {
        self.stream
            .write_all(&Message::new(id, op).encode())
            .await?;
        Ok(())
    }

    /// Runs directory work on the blocking pool.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Server) -> Res<T> + Send + 'static,
    ) -> Res<T> {
        let srv = self.srv.clone();
        match tokio::task::spawn_blocking(move || f(&srv)).await {
            Ok(r) => r,
            Err(e) => Err(LdapError::internal(e)),
        }
    }

    /// Handles one request. Returns false when the connection should close.
    async fn handle(&mut self, msg: Message) -> Result<bool> {
        let id = msg.id;
        let is_search = matches!(msg.op, Op::SearchRequest(_));
        let unsupported = msg.controls.iter().find(|c| {
            c.critical
                && !(is_search
                    && matches!(
                        c.oid.as_str(),
                        proto::OID_PERSISTENT_SEARCH | proto::OID_PAGED_RESULTS
                    ))
        });
        if let Some(c) = unsupported {
            let result = LdapResult::new(
                rc::UNAVAILABLE_CRITICAL_EXTENSION,
                format!(
                    "critical control {} is not supported for this operation",
                    c.oid
                ),
            );
            if let Some(resp) = msg.op.response(result) {
                self.send(id, resp).await?;
                return Ok(true);
            }
        }
        let ident = self.ident.clone();
        match msg.op {
            Op::BindRequest(req) => self.bind(id, req).await?,
            Op::UnbindRequest => return Ok(false),
            Op::SearchRequest(req) => self.search(id, req, &msg.controls).await?,
            Op::AddRequest { dn, attrs } => {
                let r = self.blocking(move |s| s.add(&ident, &dn, attrs)).await;
                self.send(id, Op::AddResponse(r.into())).await?;
            }
            Op::ModifyRequest(req) => {
                let r = self.blocking(move |s| s.modify(&ident, req)).await;
                self.send(id, Op::ModifyResponse(r.into())).await?;
            }
            Op::DelRequest(dn) => {
                let r = self.blocking(move |s| s.delete(&ident, &dn)).await;
                self.send(id, Op::DelResponse(r.into())).await?;
            }
            Op::ModifyDnRequest(req) => {
                let r = self.blocking(move |s| s.rename(&ident, req)).await;
                self.send(id, Op::ModifyDnResponse(r.into())).await?;
            }
            Op::CompareRequest { dn, attr, value } => {
                let result = match self
                    .blocking(move |s| s.compare(&ident, &dn, &attr, &value))
                    .await
                {
                    Ok(true) => LdapResult::new(rc::COMPARE_TRUE, ""),
                    Ok(false) => LdapResult::new(rc::COMPARE_FALSE, ""),
                    Err(e) => e.into(),
                };
                self.send(id, Op::CompareResponse(result)).await?;
            }
            Op::AbandonRequest(target) => {
                if let Some(h) = self.psearches.remove(&target) {
                    h.abort();
                }
            }
            Op::ExtendedRequest { name, value } => return self.extended(id, &name, value).await,
            _ => {
                let notice = Op::ExtendedResponse {
                    result: LdapResult::new(rc::PROTOCOL_ERROR, "unexpected message"),
                    name: Some(proto::OID_NOTICE_OF_DISCONNECTION.into()),
                    value: None,
                };
                self.send(0, notice).await?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ---- bind ----

    async fn bind(&mut self, id: i64, req: BindRequest) -> Result<()> {
        // A bind abandons outstanding operations and, until it succeeds,
        // leaves the connection anonymous.
        self.abort_psearches();
        let pending = self.pending.take();
        self.ident = Identity::default();
        let (result, sasl_creds) = self.authenticate(req, pending).await;
        self.send(id, Op::BindResponse { result, sasl_creds }).await
    }

    async fn authenticate(
        &mut self,
        req: BindRequest,
        pending: Option<PendingSshsig>,
    ) -> (LdapResult, Option<Vec<u8>>) {
        let fail = |code, msg: &str| (LdapResult::new(code, msg), None);
        if req.version != 3 {
            return fail(rc::PROTOCOL_ERROR, "only LDAPv3 is supported");
        }
        let protected = self.tls.is_some() || self.srv.cfg.auth.allow_insecure_bind;
        let (method, outcome) = match req.auth {
            BindAuth::Simple(pw) => {
                if pw.is_empty() {
                    if req.name.is_empty() {
                        return (LdapResult::success(), None);
                    }
                    return fail(
                        rc::UNWILLING_TO_PERFORM,
                        "unauthenticated bind (a DN without a password) is not allowed",
                    );
                }
                if !protected {
                    return fail(
                        rc::CONFIDENTIALITY_REQUIRED,
                        "TLS is required for password binds",
                    );
                }
                let name = req.name;
                (
                    "simple",
                    self.blocking(move |s| s.bind_simple(&name, &pw)).await,
                )
            }
            BindAuth::Sasl {
                mechanism,
                credentials,
            } => match mechanism.to_ascii_uppercase().as_str() {
                "EXTERNAL" => {
                    let Some(cert) = self.tls.as_ref().and_then(|t| t.peer_cert.clone()) else {
                        return fail(
                            rc::INAPPROPRIATE_AUTHENTICATION,
                            "SASL EXTERNAL requires a TLS client certificate",
                        );
                    };
                    (
                        "EXTERNAL",
                        self.blocking(move |s| s.bind_external(&cert, credentials.as_deref()))
                            .await,
                    )
                }
                sshsig::MECHANISM if self.srv.cfg.auth.sshsig => {
                    if !protected {
                        return fail(
                            rc::CONFIDENTIALITY_REQUIRED,
                            "TLS is required for X-SSHSIG binds",
                        );
                    }
                    let Some(p) = pending else {
                        let identity = credentials
                            .and_then(|c| String::from_utf8(c).ok())
                            .filter(|s| !s.is_empty());
                        let Some(identity) = identity else {
                            return fail(
                                rc::INVALID_CREDENTIALS,
                                "X-SSHSIG needs an initial identity: dn:<DN> or u:<name>",
                            );
                        };
                        // The challenge is issued whether or not the identity
                        // exists, so the exchange does not reveal valid names.
                        let mut nonce = [0u8; sshsig::NONCE_LEN];
                        rand::rngs::OsRng.fill_bytes(&mut nonce);
                        self.pending = Some(PendingSshsig { identity, nonce });
                        return (
                            LdapResult::new(rc::SASL_BIND_IN_PROGRESS, ""),
                            Some(nonce.to_vec()),
                        );
                    };
                    let binding = self
                        .tls
                        .as_ref()
                        .map(|t| t.exporter.clone())
                        .unwrap_or_default();
                    let signature = credentials.unwrap_or_default();
                    let outcome = self
                        .blocking(move |s| {
                            s.bind_sshsig(&p.identity, &p.nonce, &binding, &signature)
                        })
                        .await;
                    (sshsig::MECHANISM, outcome)
                }
                _ => return fail(rc::AUTH_METHOD_NOT_SUPPORTED, "unsupported SASL mechanism"),
            },
        };
        match outcome {
            Ok(ident) => {
                info!(
                    "{}: bound as {} via {method}{}",
                    self.peer,
                    ident.name(),
                    if ident.admin { " (admin)" } else { "" }
                );
                self.ident = ident;
                (LdapResult::success(), None)
            }
            Err(e) => {
                info!("{}: {method} bind failed", self.peer);
                (e.into(), None)
            }
        }
    }

    // ---- extended operations ----

    async fn extended(&mut self, id: i64, name: &str, value: Option<Vec<u8>>) -> Result<bool> {
        let respond = |result: LdapResult, value: Option<Vec<u8>>| Op::ExtendedResponse {
            result,
            name: None,
            value,
        };
        match name {
            proto::OID_WHOAMI => {
                let authzid = match &self.ident.dn {
                    Some(dn) => format!("dn:{dn}"),
                    None => String::new(),
                };
                self.send(
                    id,
                    respond(LdapResult::success(), Some(authzid.into_bytes())),
                )
                .await?;
            }
            proto::OID_PASSWORD_MODIFY => {
                let ident = self.ident.clone();
                let protected = self.tls.is_some() || self.srv.cfg.auth.allow_insecure_bind;
                let r = if protected {
                    self.blocking(move |s| s.password_modify(&ident, value.as_deref()))
                        .await
                } else {
                    Err(LdapError::new(
                        rc::CONFIDENTIALITY_REQUIRED,
                        "TLS is required to change passwords",
                    ))
                };
                self.send(id, respond(r.into(), None)).await?;
            }
            proto::OID_START_TLS => return self.start_tls(id).await,
            _ => {
                let r = LdapResult::new(rc::PROTOCOL_ERROR, "unsupported extended operation");
                self.send(id, respond(r, None)).await?;
            }
        }
        Ok(true)
    }

    async fn start_tls(&mut self, id: i64) -> Result<bool> {
        let reply = |result| Op::ExtendedResponse {
            result,
            name: Some(proto::OID_START_TLS.into()),
            value: None,
        };
        let Some(cfg) = self.srv.tls.clone() else {
            self.send(
                id,
                reply(LdapResult::new(rc::PROTOCOL_ERROR, "TLS is not configured")),
            )
            .await?;
            return Ok(true);
        };
        if self.tls.is_some() || !self.psearches.is_empty() {
            let msg = "TLS is already active or operations are outstanding";
            self.send(id, reply(LdapResult::new(rc::OPERATIONS_ERROR, msg)))
                .await?;
            return Ok(true);
        }
        // Anything the client sent after the StartTLS request in the clear
        // must not be interpreted once TLS is up (plaintext injection).
        if !self.buf.is_empty() {
            self.send(
                id,
                reply(LdapResult::new(
                    rc::PROTOCOL_ERROR,
                    "data received after StartTLS request",
                )),
            )
            .await?;
            return Ok(false);
        }
        self.send(id, reply(LdapResult::success())).await?;
        let Stream::Plain(tcp) = std::mem::replace(&mut self.stream, Stream::Closed) else {
            return Ok(false);
        };
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(cfg).accept(tcp)).await {
            Ok(Ok(s)) => {
                self.tls = Some(TlsInfo::of(&s));
                self.stream = Stream::Tls(Box::new(s));
                self.ident = Identity::default();
                self.pending = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    // ---- search ----

    async fn search(&mut self, id: i64, req: SearchRequest, controls: &[Control]) -> Result<()> {
        let done = |code, msg: &str| Op::SearchResultDone(LdapResult::new(code, msg));
        let mut persistent = None;
        let mut paged = None;
        for c in controls {
            let value = c.value.as_deref().unwrap_or_default();
            match c.oid.as_str() {
                proto::OID_PERSISTENT_SEARCH => match PersistentSearch::decode(value) {
                    Ok(ps) => persistent = Some(ps),
                    Err(e) => {
                        debug!(
                            "{}: malformed persistent search control {value:02x?}: {e}",
                            self.peer
                        );
                        return self
                            .send(
                                id,
                                done(rc::PROTOCOL_ERROR, "malformed persistent search control"),
                            )
                            .await;
                    }
                },
                proto::OID_PAGED_RESULTS => match PagedResults::decode(value) {
                    Ok(p) => paged = Some(p),
                    Err(_) => {
                        return self
                            .send(
                                id,
                                done(rc::PROTOCOL_ERROR, "malformed paged results control"),
                            )
                            .await;
                    }
                },
                _ => {}
            }
        }

        if req.base.trim().is_empty() && req.scope == Scope::Base {
            let dse = self.srv.root_dse();
            if req.filter.matches(&dse) == Some(true) {
                let attrs = select_attrs(&dse, &req.attrs, req.types_only);
                self.send(
                    id,
                    Op::SearchResultEntry {
                        dn: String::new(),
                        attrs,
                    },
                )
                .await?;
            }
            return self
                .send(id, Op::SearchResultDone(LdapResult::success()))
                .await;
        }
        if !self.srv.can_read(&self.ident) {
            return self
                .send(
                    id,
                    done(
                        rc::INSUFFICIENT_ACCESS_RIGHTS,
                        "bind to search this directory",
                    ),
                )
                .await;
        }
        let base = match Dn::parse(&req.base) {
            Ok(dn) => dn,
            Err(e) => return self.send(id, Op::SearchResultDone(e.into())).await,
        };
        if persistent.is_some() {
            if paged.is_some() {
                return self
                    .send(
                        id,
                        done(
                            rc::UNWILLING_TO_PERFORM,
                            "persistent search cannot be paged",
                        ),
                    )
                    .await;
            }
            self.psearches.retain(|_, h| !h.is_finished());
            if self.psearches.contains_key(&id) {
                return self
                    .send(id, done(rc::PROTOCOL_ERROR, "message ID is already in use"))
                    .await;
            }
            if self.psearches.len() >= self.srv.cfg.limits.max_persistent_searches_per_connection {
                return self
                    .send(
                        id,
                        done(rc::BUSY, "too many persistent searches on this connection"),
                    )
                    .await;
            }
        }

        let limits = &self.srv.cfg.limits;
        let server_limit = if self.ident.admin {
            0
        } else {
            limits.size_limit
        };
        let mut limit = [req.size_limit.max(0) as usize, server_limit]
            .into_iter()
            .filter(|n| *n > 0)
            .min();
        if let Some(p) = &paged {
            if p.size <= 0 {
                // A zero page size abandons the paged search.
                return self
                    .send(id, Op::SearchResultDone(LdapResult::success()))
                    .await;
            }
            limit = Some(limit.map_or(p.size as usize, |l| l.min(p.size as usize)));
        }
        let time_limit = [req.time_limit.max(0) as u64, limits.time_limit_secs]
            .into_iter()
            .filter(|n| *n > 0)
            .min();
        let deadline = time_limit.map(|s| Instant::now() + Duration::from_secs(s));
        let plan = Arc::new(SearchPlan {
            base,
            scope: req.scope,
            filter: req.filter,
            attrs: req.attrs,
            types_only: req.types_only,
        });

        // Subscribe before the initial search so no change falls in the gap
        // between it and the notification phase.
        let changes = persistent.map(|_| self.srv.store.subscribe());

        let mut result = LdapResult::success();
        let mut response_controls = Vec::new();
        if !persistent.is_some_and(|ps| ps.changes_only) {
            let ident = self.ident.clone();
            let p = plan.clone();
            let after = paged
                .as_ref()
                .map(|p| p.cookie.clone())
                .filter(|c| !c.is_empty());
            let out = self
                .blocking(move |srv| {
                    let mut out = SearchOutput {
                        entries: Vec::new(),
                        truncated: false,
                        timed_out: false,
                        last_key: None,
                    };
                    srv.store
                        .scan(&p.base, p.scope, after.as_deref(), |key, entry| {
                            if deadline.is_some_and(|d| Instant::now() > d) {
                                out.timed_out = true;
                                return Ok(false);
                            }
                            let entry = srv.view(entry, &ident);
                            if p.filter.matches(&entry) == Some(true) {
                                if limit.is_some_and(|l| out.entries.len() >= l) {
                                    out.truncated = true;
                                    return Ok(false);
                                }
                                out.last_key = Some(key.to_vec());
                                out.entries.push(entry);
                            }
                            Ok(true)
                        })?;
                    Ok(out)
                })
                .await;
            let out = match out {
                Ok(out) => out,
                Err(e) => return self.send(id, Op::SearchResultDone(e.into())).await,
            };
            let mut bytes = Vec::new();
            for e in &out.entries {
                let attrs = select_attrs(e, &plan.attrs, plan.types_only);
                bytes.extend(
                    Message::new(
                        id,
                        Op::SearchResultEntry {
                            dn: e.dn.clone(),
                            attrs,
                        },
                    )
                    .encode(),
                );
            }
            self.stream.write_all(&bytes).await?;
            if out.timed_out {
                result = LdapResult::new(rc::TIME_LIMIT_EXCEEDED, "time limit exceeded");
            } else if paged.is_some() {
                let cookie = if out.truncated {
                    out.last_key.unwrap_or_default()
                } else {
                    Vec::new()
                };
                response_controls.push(PagedResults { size: 0, cookie }.to_control(false));
            } else if out.truncated {
                result = LdapResult::new(rc::SIZE_LIMIT_EXCEEDED, "size limit exceeded");
            }
        }

        if let (Some(ps), Some(changes)) = (persistent, changes)
            && result.code == rc::SUCCESS
        {
            // No SearchResultDone: the search stays open until it is
            // abandoned or the connection closes.
            let task = notify(
                id,
                ps,
                changes,
                plan,
                self.srv.clone(),
                self.ident.clone(),
                self.out_tx.clone(),
            );
            self.psearches.insert(id, tokio::spawn(task).abort_handle());
            return Ok(());
        }
        let msg = Message {
            id,
            op: Op::SearchResultDone(result),
            controls: response_controls,
        };
        self.stream.write_all(&msg.encode()).await?;
        Ok(())
    }
}

/// The notification phase of a persistent search: forwards matching changes
/// to the client until cancelled.
async fn notify(
    id: i64,
    ps: PersistentSearch,
    mut changes: broadcast::Receiver<Arc<Change>>,
    plan: Arc<SearchPlan>,
    srv: Arc<Server>,
    ident: Identity,
    out: mpsc::Sender<Vec<u8>>,
) {
    let base_key = plan.base.key();
    let base_depth = key_depth(&base_key);
    loop {
        let change = match changes.recv().await {
            Ok(c) => c,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                // Changes were dropped; end the search rather than leave the
                // client with a silently incomplete view.
                warn!("persistent search {id} fell {missed} changes behind; ending it");
                let done = Op::SearchResultDone(LdapResult::new(
                    rc::BUSY,
                    "persistent search fell behind and missed changes; search again",
                ));
                let _ = out.send(Message::new(id, done).encode()).await;
                return;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if ps.change_types & change.kind as i64 == 0 {
            continue;
        }
        let in_scope = change.key.starts_with(&base_key)
            && match plan.scope {
                Scope::Base => change.key == base_key,
                Scope::One => key_depth(&change.key) == base_depth + 1,
                Scope::Sub => true,
            };
        if !in_scope {
            continue;
        }
        let entry = srv.view(change.entry.clone(), &ident);
        if plan.filter.matches(&entry) != Some(true) {
            continue;
        }
        let controls = if ps.return_ecs {
            let ecn = EntryChangeNotification {
                change_type: change.kind as i64,
                previous_dn: change.previous_dn.clone(),
                change_number: Some(change.number as i64),
            };
            vec![ecn.to_control()]
        } else {
            Vec::new()
        };
        let attrs = select_attrs(&entry, &plan.attrs, plan.types_only);
        let msg = Message {
            id,
            op: Op::SearchResultEntry {
                dn: entry.dn,
                attrs,
            },
            controls,
        };
        if out.send(msg.encode()).await.is_err() {
            return;
        }
    }
}

/// Applies the requested attribute list: empty or `*` selects user
/// attributes, `+` operational ones, `1.1` none.
fn select_attrs(e: &Entry, requested: &[String], types_only: bool) -> Vec<Attribute> {
    let all_user = requested.is_empty() || requested.iter().any(|a| a == "*");
    let all_operational = requested.iter().any(|a| a == "+");
    let named: Vec<String> = requested.iter().map(|a| schema::canonical(a)).collect();
    let mut out: Vec<Attribute> = e
        .attrs
        .iter()
        .filter(|a| {
            let canon = schema::canonical(&a.name);
            named.contains(&canon)
                || if schema::is_operational(&canon) {
                    all_operational
                } else {
                    all_user
                }
        })
        .cloned()
        .collect();
    if (all_operational || named.iter().any(|n| n == "entrydn")) && !e.dn.is_empty() {
        out.push(Attribute {
            name: "entryDN".into(),
            values: vec![e.dn.clone().into_bytes()],
        });
    }
    if types_only {
        for a in &mut out {
            a.values.clear();
        }
    }
    out
}
