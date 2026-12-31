//! Server configuration (TOML).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Naming contexts served, e.g. `["dc=example,dc=com"]`.
    pub suffixes: Vec<String>,
    /// Directory holding the database file.
    pub data_dir: PathBuf,
    #[serde(default)]
    pub listen: Listen,
    pub tls: Option<Tls>,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub access: Access,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Plain LDAP listener (StartTLS available when `[tls]` is set).
    pub ldap: Option<String>,
    /// LDAP over TLS listener.
    pub ldaps: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientAuth {
    /// Client certificates are not requested.
    #[default]
    None,
    /// Certificates must chain to `client_ca`.
    Ca,
    /// Any certificate is accepted at the TLS layer (proof of key possession
    /// only); it authenticates only if it is stored in an entry's
    /// `userCertificate`.
    Pinned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalIdentity {
    /// The certificate's subject DN names the entry.
    #[default]
    SubjectDn,
    /// The entry whose `userCertificate` holds this exact certificate.
    Certificate,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
    #[serde(default)]
    pub client_auth: ClientAuth,
    pub client_ca: Option<PathBuf>,
    /// How SASL EXTERNAL maps a CA-validated certificate to an entry.
    /// `pinned` mode always uses `certificate`.
    #[serde(default)]
    pub external_identity: ExternalIdentity,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Auth {
    /// Permit password and SSH-key binds on connections without TLS.
    pub allow_insecure_bind: bool,
    /// Offer the X-SSHSIG SASL mechanism.
    pub sshsig: bool,
    /// Attribute matched by `u:<name>` identities.
    pub uid_attribute: String,
}

impl Default for Auth {
    fn default() -> Self {
        Auth {
            allow_insecure_bind: false,
            sshsig: true,
            uid_attribute: "uid".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Access {
    /// Let unauthenticated clients search the directory.
    pub anonymous_read: bool,
    /// DNs with full read and write access.
    pub admins: Vec<String>,
    /// A group entry whose `member` values are also administrators.
    pub admin_group: Option<String>,
    /// Attributes users may change on their own entry.
    pub self_write: Vec<String>,
}

impl Default for Access {
    fn default() -> Self {
        Access {
            anonymous_read: false,
            admins: Vec::new(),
            admin_group: None,
            self_write: vec![
                "userPassword".into(),
                "sshPublicKey".into(),
                "userCertificate".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Most entries a non-admin search returns (0 = unlimited).
    pub size_limit: usize,
    /// Longest a search may run, in seconds (0 = unlimited).
    pub time_limit_secs: u64,
    pub max_message_bytes: usize,
    /// Idle connections are closed after this long (0 = never). Connections
    /// with a persistent search running are exempt.
    pub idle_timeout_secs: u64,
    pub max_connections: usize,
    pub max_persistent_searches_per_connection: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            size_limit: 1000,
            time_limit_secs: 60,
            max_message_bytes: 4 << 20,
            idle_timeout_secs: 900,
            max_connections: 1024,
            max_persistent_searches_per_connection: 8,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        // Relative paths are relative to the config file.
        let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        let fix = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = dir.join(&*p);
            }
        };
        fix(&mut cfg.data_dir);
        if let Some(tls) = &mut cfg.tls {
            fix(&mut tls.cert);
            fix(&mut tls.key);
            if let Some(ca) = &mut tls.client_ca {
                fix(ca);
            }
        }
        Ok(cfg)
    }
}
