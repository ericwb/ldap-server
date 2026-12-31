//! A minimal LDAP client. It exists because no stock client speaks the
//! X-SSHSIG mechanism, and it doubles as the test harness.

use crate::ber::{Tlv, frame_len};
use crate::entry::Attribute;
use crate::filter::Filter;
use crate::proto::{
    self, BindAuth, BindRequest, Control, LdapResult, Message, Op, Scope, SearchRequest,
};
use crate::sshsig;
use anyhow::{Context, Result, anyhow, bail};
use bytes::BytesMut;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use ssh_key::PrivateKey;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const MAX_MESSAGE: usize = 64 << 20;

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Closed,
}

pub struct Client {
    stream: Stream,
    buf: BytesMut,
    next_id: i64,
}

async fn handshake(tcp: TcpStream, server_name: &str, cfg: Arc<ClientConfig>) -> Result<Stream> {
    let name = ServerName::try_from(server_name.to_owned()).context("invalid TLS server name")?;
    let tls = TlsConnector::from(cfg)
        .connect(name, tcp)
        .await
        .context("TLS handshake failed")?;
    Ok(Stream::Tls(Box::new(tls)))
}

impl Client {
    fn new(stream: Stream) -> Client {
        Client {
            stream,
            buf: BytesMut::new(),
            next_id: 1,
        }
    }

    pub async fn connect(addr: &str) -> Result<Client> {
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        Ok(Client::new(Stream::Plain(tcp)))
    }

    /// Connects with TLS from the first byte (ldaps).
    pub async fn connect_tls(
        addr: &str,
        server_name: &str,
        cfg: Arc<ClientConfig>,
    ) -> Result<Client> {
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        Ok(Client::new(handshake(tcp, server_name, cfg).await?))
    }

    /// Upgrades a plain connection with the StartTLS extended operation.
    pub async fn start_tls(&mut self, server_name: &str, cfg: Arc<ClientConfig>) -> Result<()> {
        let resp = self
            .request(Op::ExtendedRequest {
                name: proto::OID_START_TLS.into(),
                value: None,
            })
            .await?;
        let Op::ExtendedResponse { result, .. } = resp.op else {
            bail!("unexpected response to StartTLS")
        };
        if result.code != 0 {
            bail!("StartTLS refused: {} {}", result.code, result.message);
        }
        if !self.buf.is_empty() {
            bail!("unexpected data after StartTLS response");
        }
        let Stream::Plain(tcp) = std::mem::replace(&mut self.stream, Stream::Closed) else {
            bail!("connection is not plain TCP");
        };
        self.stream = handshake(tcp, server_name, cfg).await?;
        Ok(())
    }

    /// The RFC 9266 `tls-exporter` channel binding; empty without TLS.
    fn channel_binding(&self) -> Vec<u8> {
        match &self.stream {
            Stream::Tls(s) => s
                .get_ref()
                .1
                .export_keying_material(
                    [0u8; sshsig::EXPORTER_LEN],
                    sshsig::EXPORTER_LABEL,
                    Some(&[]),
                )
                .map(|k| k.to_vec())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub async fn send(&mut self, op: Op, controls: Vec<Control>) -> Result<i64> {
        let id = self.next_id;
        self.next_id += 1;
        let bytes = Message { id, op, controls }.encode();
        match &mut self.stream {
            Stream::Plain(s) => s.write_all(&bytes).await?,
            Stream::Tls(s) => {
                s.write_all(&bytes).await?;
                s.flush().await?;
            }
            Stream::Closed => bail!("connection is closed"),
        }
        Ok(id)
    }

    pub async fn recv(&mut self) -> Result<Message> {
        loop {
            if let Some(n) = frame_len(&self.buf, MAX_MESSAGE)?
                && self.buf.len() >= n
            {
                let frame = self.buf.split_to(n);
                let (tlv, _) = Tlv::parse(&frame)?;
                return Message::decode(&tlv);
            }
            let n = match &mut self.stream {
                Stream::Plain(s) => s.read_buf(&mut self.buf).await?,
                Stream::Tls(s) => s.read_buf(&mut self.buf).await?,
                Stream::Closed => 0,
            };
            if n == 0 {
                bail!("connection closed by server");
            }
        }
    }

    async fn request(&mut self, op: Op) -> Result<Message> {
        self.send(op, Vec::new()).await?;
        self.recv().await
    }

    /// Sends a request that has a single response and returns its result.
    pub async fn op(&mut self, op: Op) -> Result<LdapResult> {
        match self.request(op).await?.op {
            Op::BindResponse { result, .. }
            | Op::ExtendedResponse { result, .. }
            | Op::SearchResultDone(result)
            | Op::ModifyResponse(result)
            | Op::AddResponse(result)
            | Op::DelResponse(result)
            | Op::ModifyDnResponse(result)
            | Op::CompareResponse(result) => Ok(result),
            other => bail!("unexpected response: {other:?}"),
        }
    }

    pub async fn simple_bind(&mut self, dn: &str, password: &str) -> Result<LdapResult> {
        let auth = BindAuth::Simple(password.as_bytes().to_vec());
        self.op(Op::BindRequest(BindRequest {
            version: 3,
            name: dn.into(),
            auth,
        }))
        .await
    }

    /// SASL EXTERNAL: authenticate as the TLS client certificate.
    pub async fn sasl_external(&mut self) -> Result<LdapResult> {
        let auth = BindAuth::Sasl {
            mechanism: "EXTERNAL".into(),
            credentials: None,
        };
        self.op(Op::BindRequest(BindRequest {
            version: 3,
            name: String::new(),
            auth,
        }))
        .await
    }

    /// X-SSHSIG: authenticate as `identity` (`dn:<DN>` or `u:<name>`) by
    /// signing the server's challenge with an SSH private key.
    pub async fn sshsig_bind(&mut self, identity: &str, key: &PrivateKey) -> Result<LdapResult> {
        let bind = |credentials: Vec<u8>| {
            let auth = BindAuth::Sasl {
                mechanism: sshsig::MECHANISM.into(),
                credentials: Some(credentials),
            };
            Op::BindRequest(BindRequest {
                version: 3,
                name: String::new(),
                auth,
            })
        };
        let Op::BindResponse { result, sasl_creds } =
            self.request(bind(identity.as_bytes().to_vec())).await?.op
        else {
            bail!("unexpected response to bind");
        };
        if result.code != crate::error::rc::SASL_BIND_IN_PROGRESS {
            return Ok(result);
        }
        let nonce = sasl_creds.ok_or_else(|| anyhow!("server sent no challenge"))?;
        let signature = sshsig::sign(key, identity, &nonce, &self.channel_binding())?;
        self.op(bind(signature)).await
    }

    pub async fn whoami(&mut self) -> Result<String> {
        let resp = self
            .request(Op::ExtendedRequest {
                name: proto::OID_WHOAMI.into(),
                value: None,
            })
            .await?;
        match resp.op {
            Op::ExtendedResponse { result, value, .. } if result.code == 0 => {
                Ok(String::from_utf8_lossy(&value.unwrap_or_default()).into_owned())
            }
            Op::ExtendedResponse { result, .. } => {
                bail!("whoami failed: {} {}", result.code, result.message)
            }
            other => bail!("unexpected response: {other:?}"),
        }
    }

    pub fn search_request(base: &str, scope: Scope, filter: &str, attrs: &[&str]) -> Result<Op> {
        Ok(Op::SearchRequest(SearchRequest {
            base: base.into(),
            scope,
            deref: 0,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: Filter::parse(filter)?,
            attrs: attrs.iter().map(|a| a.to_string()).collect(),
        }))
    }

    /// Runs a search to completion, returning the entries and final result.
    pub async fn search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[&str],
    ) -> Result<(Vec<(String, Vec<Attribute>)>, LdapResult)> {
        self.send(
            Self::search_request(base, scope, filter, attrs)?,
            Vec::new(),
        )
        .await?;
        let mut entries = Vec::new();
        loop {
            match self.recv().await?.op {
                Op::SearchResultEntry { dn, attrs } => entries.push((dn, attrs)),
                Op::SearchResultDone(result) => return Ok((entries, result)),
                other => bail!("unexpected response: {other:?}"),
            }
        }
    }
}
