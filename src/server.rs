//! Directory logic: authentication, access control and the write
//! operations. Everything here is synchronous; connections run it on the
//! blocking pool.

use crate::ber::{Class, Tlv};
use crate::config::{ClientAuth, Config, ExternalIdentity};
use crate::dn::Dn;
use crate::entry::{Attribute, Entry, generalized_time};
use crate::error::{LdapError, Res, rc};
use crate::proto::{self, ModOp, ModifyDnRequest, ModifyRequest, Scope};
use crate::store::Store;
use crate::{password, schema, sshsig, tls};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::SystemTime;

/// Who a connection is bound as. `dn: None` is anonymous.
#[derive(Debug, Clone, Default)]
pub struct Identity {
    pub dn: Option<Dn>,
    pub admin: bool,
}

impl Identity {
    pub fn name(&self) -> String {
        self.dn.as_ref().map(|d| d.to_string()).unwrap_or_default()
    }

    fn is(&self, dn: &Dn) -> bool {
        self.dn.as_ref().is_some_and(|d| d.key() == dn.key())
    }
}

pub struct Server {
    pub cfg: Config,
    pub store: Store,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    suffixes: Vec<Dn>,
    admins: Vec<Vec<u8>>,
    admin_group: Option<Dn>,
    self_write: HashSet<String>,
}

fn denied() -> LdapError {
    LdapError::new(rc::INVALID_CREDENTIALS, "invalid credentials")
}

fn forbidden() -> LdapError {
    LdapError::new(rc::INSUFFICIENT_ACCESS_RIGHTS, "insufficient access rights")
}

fn stamp_modified(e: &mut Entry, who: &str) {
    e.set_str("modifyTimestamp", &generalized_time(SystemTime::now()));
    e.set_str("modifiersName", who);
}

impl Server {
    pub fn new(cfg: Config) -> anyhow::Result<Arc<Server>> {
        let parse = |s: &String| Dn::parse(s).map_err(|e| anyhow::anyhow!("{s:?}: {}", e.message));
        let suffixes = cfg
            .suffixes
            .iter()
            .map(parse)
            .collect::<anyhow::Result<Vec<_>>>()?;
        if suffixes.is_empty() || suffixes.iter().any(|s| s.is_root()) {
            anyhow::bail!("at least one non-empty suffix is required");
        }
        let admins = cfg
            .access
            .admins
            .iter()
            .map(|a| parse(a).map(|d| d.key()))
            .collect::<anyhow::Result<_>>()?;
        let admin_group = cfg.access.admin_group.as_ref().map(parse).transpose()?;
        let self_write = cfg
            .access
            .self_write
            .iter()
            .map(|a| schema::canonical(a))
            .collect();
        let tls = cfg.tls.as_ref().map(tls::server_config).transpose()?;
        std::fs::create_dir_all(&cfg.data_dir)?;
        let store = Store::open(&cfg.data_dir.join("directory.redb"))?;
        Ok(Arc::new(Server {
            cfg,
            store,
            tls,
            suffixes,
            admins,
            admin_group,
            self_write,
        }))
    }

    pub fn suffixes(&self) -> &[Dn] {
        &self.suffixes
    }

    fn under_suffix(&self, dn: &Dn) -> bool {
        self.suffixes.iter().any(|s| dn.is_under(s))
    }

    fn is_suffix(&self, dn: &Dn) -> bool {
        let key = dn.key();
        self.suffixes.iter().any(|s| s.key() == key)
    }

    // ---- authentication ----

    fn identity(&self, dn: Dn) -> Res<Identity> {
        let mut admin = self.admins.contains(&dn.key());
        if !admin
            && let Some(group) = &self.admin_group
            && let Some(g) = self.store.get(group)?
        {
            let name = dn.to_string();
            admin = g.has_value("member", name.as_bytes())
                || g.has_value("uniqueMember", name.as_bytes());
        }
        Ok(Identity {
            dn: Some(dn),
            admin,
        })
    }

    /// Entries anywhere in the directory matching `pred`, up to `max`.
    fn find(&self, max: usize, pred: impl Fn(&Entry) -> bool) -> Res<Vec<Entry>> {
        let mut out = Vec::new();
        for suffix in &self.suffixes {
            let r = self.store.scan(suffix, Scope::Sub, None, |_, e| {
                if pred(&e) {
                    out.push(e);
                }
                Ok(out.len() < max)
            });
            match r {
                Err(e) if e.code != rc::NO_SUCH_OBJECT => return Err(e),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn bind_simple(&self, name: &str, pw: &[u8]) -> Res<Identity> {
        let found = match Dn::parse(name) {
            Ok(dn) if !dn.is_root() => self.store.get(&dn)?,
            _ => None,
        };
        match found {
            Some(e) if !e.values("userPassword").is_empty() => {
                if e.values("userPassword")
                    .iter()
                    .any(|stored| password::verify(stored, pw))
                {
                    self.identity(Dn::parse(&e.dn)?)
                } else {
                    Err(denied())
                }
            }
            _ => {
                password::verify_dummy(pw);
                Err(denied())
            }
        }
    }

    /// SASL EXTERNAL: maps the TLS client certificate to an entry.
    pub fn bind_external(&self, cert: &[u8], authzid: Option<&[u8]>) -> Res<Identity> {
        let Some(cfg) = &self.cfg.tls else {
            return Err(denied());
        };
        let info = tls::inspect_certificate(cert).map_err(|e| {
            tracing::debug!("EXTERNAL bind: {e}");
            denied()
        })?;
        let by_certificate = cfg.client_auth == ClientAuth::Pinned
            || cfg.external_identity == ExternalIdentity::Certificate;
        let dn = if by_certificate {
            // A pinned certificate has not been through path validation, so
            // its validity period is enforced here.
            if !info.currently_valid {
                return Err(denied());
            }
            let owners = self.find(2, |e| e.values("userCertificate").iter().any(|v| v == cert))?;
            match owners.as_slice() {
                [one] => Dn::parse(&one.dn)?,
                _ => return Err(denied()),
            }
        } else {
            match self.store.get(&info.subject)? {
                Some(e) if !info.subject.is_root() => Dn::parse(&e.dn)?,
                _ => return Err(denied()),
            }
        };
        if let Some(authzid) = authzid.filter(|a| !a.is_empty()) {
            let requested = std::str::from_utf8(authzid)
                .ok()
                .and_then(|s| s.strip_prefix("dn:"))
                .map(Dn::parse);
            match requested {
                Some(Ok(r)) if r.key() == dn.key() => {}
                _ => {
                    return Err(LdapError::new(
                        rc::INVALID_CREDENTIALS,
                        "authorization identity not permitted",
                    ));
                }
            }
        }
        self.identity(dn)
    }

    fn resolve_identity(&self, identity: &str) -> Res<Option<Entry>> {
        if let Some(dn) = identity.strip_prefix("dn:") {
            match Dn::parse(dn) {
                Ok(dn) if !dn.is_root() => self.store.get(&dn),
                _ => Ok(None),
            }
        } else if let Some(uid) = identity.strip_prefix("u:") {
            let attr = &self.cfg.auth.uid_attribute;
            let mut found = self.find(2, |e| e.has_value(attr, uid.as_bytes()))?;
            Ok(if found.len() == 1 { found.pop() } else { None })
        } else {
            Ok(None)
        }
    }

    /// Final step of X-SSHSIG: checks the signature over the challenge.
    pub fn bind_sshsig(
        &self,
        identity: &str,
        nonce: &[u8],
        channel_binding: &[u8],
        signature: &[u8],
    ) -> Res<Identity> {
        match self.resolve_identity(identity)? {
            Some(e)
                if sshsig::verify(
                    e.values("sshPublicKey"),
                    signature,
                    identity,
                    nonce,
                    channel_binding,
                ) =>
            {
                self.identity(Dn::parse(&e.dn)?)
            }
            _ => Err(denied()),
        }
    }

    // ---- access control ----

    pub fn can_read(&self, ident: &Identity) -> bool {
        ident.dn.is_some() || self.cfg.access.anonymous_read
    }

    /// The entry as `ident` may see it. Password hashes are for
    /// administrators only; filters are evaluated against this view, so they
    /// cannot be used to probe hidden values.
    pub fn view(&self, mut e: Entry, ident: &Identity) -> Entry {
        if !ident.admin {
            e.remove_attr("userPassword");
        }
        e
    }

    fn check_write<'a>(
        &self,
        ident: &Identity,
        dn: &Dn,
        attrs: impl Iterator<Item = &'a str>,
    ) -> Res<()> {
        if ident.admin {
            return Ok(());
        }
        let mut any = false;
        let mut all_allowed = true;
        for a in attrs {
            any = true;
            all_allowed &= self.self_write.contains(&schema::canonical(a));
        }
        if ident.is(dn) && any && all_allowed {
            Ok(())
        } else {
            Err(forbidden())
        }
    }

    // ---- operations ----

    /// Adds an entry on behalf of `who` (already authorized by the caller).
    pub fn add_entry(&self, dn: &str, attrs: Vec<Attribute>, who: &str) -> Res<()> {
        let dn = Dn::parse(dn)?;
        if dn.is_root() || !self.under_suffix(&dn) {
            return Err(LdapError::new(
                rc::NO_SUCH_OBJECT,
                "entry is not within a suffix served here",
            ));
        }
        let mut entry = Entry {
            dn: dn.to_string(),
            attrs: Vec::new(),
        };
        for a in attrs {
            let canon = schema::canonical(&a.name);
            if canon.is_empty() || a.values.is_empty() {
                return Err(LdapError::new(
                    rc::PROTOCOL_ERROR,
                    "attribute without a name or values",
                ));
            }
            if schema::is_operational(&canon) {
                return Err(LdapError::new(
                    rc::CONSTRAINT_VIOLATION,
                    format!("{}: no user modification allowed", a.name),
                ));
            }
            for v in a.values {
                let v = if canon == "userpassword" {
                    self.hash_password(v)?
                } else {
                    v
                };
                if !entry.add_value(&a.name, v) {
                    return Err(LdapError::new(
                        rc::ATTRIBUTE_OR_VALUE_EXISTS,
                        format!("{}: duplicate value", a.name),
                    ));
                }
            }
        }
        if entry.get("objectClass").is_none() {
            return Err(LdapError::new(
                rc::OBJECT_CLASS_VIOLATION,
                "entry has no objectClass",
            ));
        }
        if !dn.rdn().is_some_and(|rdn| entry.has_rdn(rdn)) {
            return Err(LdapError::new(
                rc::NAMING_VIOLATION,
                "naming attribute value is not present in the entry",
            ));
        }
        let now = generalized_time(SystemTime::now());
        entry.set_str("entryUUID", &uuid::Uuid::new_v4().to_string());
        entry.set_str("createTimestamp", &now);
        entry.set_str("creatorsName", who);
        entry.set_str("modifyTimestamp", &now);
        entry.set_str("modifiersName", who);
        self.store.add(&dn, entry, !self.is_suffix(&dn))
    }

    pub fn add(&self, ident: &Identity, dn: &str, attrs: Vec<Attribute>) -> Res<()> {
        if !ident.admin {
            return Err(forbidden());
        }
        self.add_entry(dn, attrs, &ident.name())
    }

    fn hash_password(&self, value: Vec<u8>) -> Res<Vec<u8>> {
        if password::is_hashed(&value) {
            return Ok(value);
        }
        if value.is_empty() {
            return Err(LdapError::new(rc::CONSTRAINT_VIOLATION, "empty password"));
        }
        password::hash(&value).map_err(LdapError::internal)
    }

    pub fn modify(&self, ident: &Identity, req: ModifyRequest) -> Res<()> {
        let dn = Dn::parse(&req.dn)?;
        self.check_write(ident, &dn, req.changes.iter().map(|c| c.attr.name.as_str()))?;
        let mut changes = req.changes;
        for c in &mut changes {
            let canon = schema::canonical(&c.attr.name);
            if canon.is_empty() {
                return Err(LdapError::new(
                    rc::PROTOCOL_ERROR,
                    "modification without an attribute",
                ));
            }
            if schema::is_operational(&canon) {
                return Err(LdapError::new(
                    rc::CONSTRAINT_VIOLATION,
                    format!("{}: no user modification allowed", c.attr.name),
                ));
            }
            // Hash new passwords before taking the write lock.
            if canon == "userpassword" && c.op != ModOp::Delete {
                for v in &mut c.attr.values {
                    *v = self.hash_password(std::mem::take(v))?;
                }
            }
        }
        let who = ident.name();
        self.store.modify(&dn, |e| {
            for c in &changes {
                apply_modification(e, c.op, &c.attr)?;
            }
            if e.get("objectClass").is_none() {
                return Err(LdapError::new(
                    rc::OBJECT_CLASS_VIOLATION,
                    "entry would have no objectClass",
                ));
            }
            if !dn.rdn().is_some_and(|rdn| e.has_rdn(rdn)) {
                return Err(LdapError::new(
                    rc::NOT_ALLOWED_ON_RDN,
                    "cannot remove a naming attribute value",
                ));
            }
            stamp_modified(e, &who);
            Ok(())
        })
    }

    pub fn delete(&self, ident: &Identity, dn: &str) -> Res<()> {
        if !ident.admin {
            return Err(forbidden());
        }
        self.store.delete(&Dn::parse(dn)?)
    }

    pub fn rename(&self, ident: &Identity, req: ModifyDnRequest) -> Res<()> {
        if !ident.admin {
            return Err(forbidden());
        }
        let old = Dn::parse(&req.dn)?;
        let new_rdn = match Dn::parse(&req.new_rdn)?.0.as_slice() {
            [one] => one.clone(),
            _ => {
                return Err(LdapError::new(
                    rc::INVALID_DN_SYNTAX,
                    "newrdn must be a single RDN",
                ));
            }
        };
        if old.is_root() || self.is_suffix(&old) {
            return Err(LdapError::new(
                rc::UNWILLING_TO_PERFORM,
                "cannot rename a suffix entry",
            ));
        }
        let parent = match &req.new_superior {
            Some(s) => Dn::parse(s)?,
            None => old.parent().unwrap_or_default(),
        };
        if parent.is_root() || !self.under_suffix(&parent) {
            return Err(LdapError::new(
                rc::NO_SUCH_OBJECT,
                "new superior is not within a suffix served here",
            ));
        }
        let new = parent.child(new_rdn.clone());
        let who = ident.name();
        self.store.rename(&old, &new, |e, old_rdn| {
            e.apply_rename(old_rdn, &new_rdn, req.delete_old);
            stamp_modified(e, &who);
        })
    }

    pub fn compare(&self, ident: &Identity, dn: &str, attr: &str, value: &[u8]) -> Res<bool> {
        if !self.can_read(ident) {
            return Err(forbidden());
        }
        let dn = Dn::parse(dn)?;
        let Some(e) = self.store.get(&dn)? else {
            return Err(LdapError::new(rc::NO_SUCH_OBJECT, "no such object"));
        };
        if schema::canonical(attr) == "userpassword" {
            if !(ident.admin || ident.is(&dn)) {
                return Err(forbidden());
            }
            return Ok(e
                .values(attr)
                .iter()
                .any(|stored| password::verify(stored, value)));
        }
        if e.get(attr).is_none() {
            return Err(LdapError::new(rc::NO_SUCH_ATTRIBUTE, "no such attribute"));
        }
        Ok(e.has_value(attr, value))
    }

    /// Password Modify extended operation (RFC 3062).
    pub fn password_modify(&self, ident: &Identity, value: Option<&[u8]>) -> Res<()> {
        let (mut user, mut old, mut new) = (None, None, None);
        if let Some(v) = value {
            let bad = || LdapError::new(rc::PROTOCOL_ERROR, "malformed password modify request");
            let (tlv, _) = Tlv::parse(v).map_err(|_| bad())?;
            for part in tlv.items().map_err(|_| bad())? {
                let bytes = part.bytes().map_err(|_| bad())?.to_vec();
                match (part.class, part.tag) {
                    (Class::Context, 0) => {
                        user = Some(String::from_utf8(bytes).map_err(|_| bad())?)
                    }
                    (Class::Context, 1) => old = Some(bytes),
                    (Class::Context, 2) => new = Some(bytes),
                    _ => return Err(bad()),
                }
            }
        }
        let target = match &user {
            Some(u) => Dn::parse(u.strip_prefix("dn:").unwrap_or(u))?,
            None => ident.dn.clone().ok_or_else(forbidden)?,
        };
        if !(ident.admin || ident.is(&target)) {
            return Err(forbidden());
        }
        let Some(new) = new.filter(|n| !n.is_empty()) else {
            return Err(LdapError::new(
                rc::UNWILLING_TO_PERFORM,
                "a new password must be supplied; the server does not generate passwords",
            ));
        };
        if let Some(old) = old {
            let current = self.store.get(&target)?;
            let ok = current.is_some_and(|e| {
                e.values("userPassword")
                    .iter()
                    .any(|s| password::verify(s, &old))
            });
            if !ok {
                return Err(denied());
            }
        }
        let hashed = password::hash(&new).map_err(LdapError::internal)?;
        let who = ident.name();
        self.store.modify(&target, |e| {
            e.set("userPassword", vec![hashed]);
            stamp_modified(e, &who);
            Ok(())
        })
    }

    /// The root DSE, describing what this server supports.
    pub fn root_dse(&self) -> Entry {
        let mut e = Entry {
            dn: String::new(),
            attrs: Vec::new(),
        };
        let strs = |v: Vec<String>| v.into_iter().map(String::into_bytes).collect::<Vec<_>>();
        e.set_str("objectClass", "top");
        e.set(
            "namingContexts",
            strs(self.suffixes.iter().map(|s| s.to_string()).collect()),
        );
        e.set_str("supportedLDAPVersion", "3");
        let mut mechs = Vec::new();
        if self
            .cfg
            .tls
            .as_ref()
            .is_some_and(|t| t.client_auth != ClientAuth::None)
        {
            mechs.push("EXTERNAL".to_owned());
        }
        if self.cfg.auth.sshsig {
            mechs.push(sshsig::MECHANISM.to_owned());
        }
        e.set("supportedSASLMechanisms", strs(mechs));
        e.set(
            "supportedControl",
            strs(vec![
                proto::OID_PERSISTENT_SEARCH.into(),
                proto::OID_PAGED_RESULTS.into(),
            ]),
        );
        let mut ext = vec![
            proto::OID_WHOAMI.to_owned(),
            proto::OID_PASSWORD_MODIFY.to_owned(),
        ];
        if self.tls.is_some() {
            ext.push(proto::OID_START_TLS.to_owned());
        }
        e.set("supportedExtension", strs(ext));
        e.set_str("supportedFeatures", proto::OID_ALL_OPERATIONAL_ATTRS);
        e.set_str("vendorName", env!("CARGO_PKG_NAME"));
        e.set_str("vendorVersion", env!("CARGO_PKG_VERSION"));
        e
    }
}

fn apply_modification(e: &mut Entry, op: ModOp, attr: &Attribute) -> Res<()> {
    let name = attr.name.as_str();
    match op {
        ModOp::Add => {
            if attr.values.is_empty() {
                return Err(LdapError::new(
                    rc::PROTOCOL_ERROR,
                    format!("{name}: add without values"),
                ));
            }
            for v in &attr.values {
                if !e.add_value(name, v.clone()) {
                    return Err(LdapError::new(
                        rc::ATTRIBUTE_OR_VALUE_EXISTS,
                        format!("{name}: value already exists"),
                    ));
                }
            }
        }
        ModOp::Delete => {
            let missing = || {
                LdapError::new(
                    rc::NO_SUCH_ATTRIBUTE,
                    format!("{name}: no such attribute or value"),
                )
            };
            if attr.values.is_empty() {
                if !e.remove_attr(name) {
                    return Err(missing());
                }
            } else if schema::canonical(name) == "userpassword" {
                // Stored passwords are hashes; a delete names the old
                // password in clear (or the exact stored hash).
                for v in &attr.values {
                    if e.remove_values(name, |stored| {
                        stored == v.as_slice() || password::verify(stored, v)
                    }) == 0
                    {
                        return Err(missing());
                    }
                }
            } else {
                for v in &attr.values {
                    if !e.remove_value(name, v) {
                        return Err(missing());
                    }
                }
            }
        }
        ModOp::Replace => {
            e.remove_attr(name);
            for v in &attr.values {
                e.add_value(name, v.clone());
            }
        }
    }
    Ok(())
}
