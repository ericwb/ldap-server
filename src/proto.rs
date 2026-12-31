//! LDAPv3 messages (RFC 4511), encoded and decoded in both directions so the
//! same types serve the server and the bundled client.

use crate::ber::{Class, Cursor, TAG_SEQ, Tlv};
use crate::entry::Attribute;
use crate::error::LdapError;
use crate::filter::Filter;
use anyhow::{Result, bail};

pub const OID_START_TLS: &str = "1.3.6.1.4.1.1466.20037";
pub const OID_WHOAMI: &str = "1.3.6.1.4.1.4203.1.11.3";
pub const OID_PASSWORD_MODIFY: &str = "1.3.6.1.4.1.4203.1.11.1";
pub const OID_NOTICE_OF_DISCONNECTION: &str = "1.3.6.1.4.1.1466.20036";
pub const OID_PERSISTENT_SEARCH: &str = "2.16.840.1.113730.3.4.3";
pub const OID_ENTRY_CHANGE_NOTIFICATION: &str = "2.16.840.1.113730.3.4.7";
pub const OID_PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";
pub const OID_ALL_OPERATIONAL_ATTRS: &str = "1.3.6.1.4.1.4203.1.5.1";

const APP: Class = Class::Application;
const CTX: Class = Class::Context;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    pub oid: String,
    pub critical: bool,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LdapResult {
    pub code: u32,
    pub matched_dn: String,
    pub message: String,
}

impl LdapResult {
    pub fn success() -> Self {
        LdapResult::default()
    }

    pub fn new(code: u32, message: impl Into<String>) -> Self {
        LdapResult {
            code,
            matched_dn: String::new(),
            message: message.into(),
        }
    }
}

impl From<LdapError> for LdapResult {
    fn from(e: LdapError) -> Self {
        LdapResult {
            code: e.code,
            matched_dn: e.matched_dn,
            message: e.message,
        }
    }
}

impl<T> From<Result<T, LdapError>> for LdapResult {
    fn from(r: Result<T, LdapError>) -> Self {
        match r {
            Ok(_) => LdapResult::success(),
            Err(e) => e.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindAuth {
    Simple(Vec<u8>),
    Sasl {
        mechanism: String,
        credentials: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindRequest {
    pub version: i64,
    pub name: String,
    pub auth: BindAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Base = 0,
    One = 1,
    Sub = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRequest {
    pub base: String,
    pub scope: Scope,
    pub deref: i64,
    pub size_limit: i64,
    pub time_limit: i64,
    pub types_only: bool,
    pub filter: Filter,
    pub attrs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModOp {
    Add = 0,
    Delete = 1,
    Replace = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modification {
    pub op: ModOp,
    pub attr: Attribute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModifyRequest {
    pub dn: String,
    pub changes: Vec<Modification>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModifyDnRequest {
    pub dn: String,
    pub new_rdn: String,
    pub delete_old: bool,
    pub new_superior: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    BindRequest(BindRequest),
    BindResponse {
        result: LdapResult,
        sasl_creds: Option<Vec<u8>>,
    },
    UnbindRequest,
    SearchRequest(SearchRequest),
    SearchResultEntry {
        dn: String,
        attrs: Vec<Attribute>,
    },
    SearchResultDone(LdapResult),
    ModifyRequest(ModifyRequest),
    ModifyResponse(LdapResult),
    AddRequest {
        dn: String,
        attrs: Vec<Attribute>,
    },
    AddResponse(LdapResult),
    DelRequest(String),
    DelResponse(LdapResult),
    ModifyDnRequest(ModifyDnRequest),
    ModifyDnResponse(LdapResult),
    CompareRequest {
        dn: String,
        attr: String,
        value: Vec<u8>,
    },
    CompareResponse(LdapResult),
    AbandonRequest(i64),
    ExtendedRequest {
        name: String,
        value: Option<Vec<u8>>,
    },
    ExtendedResponse {
        result: LdapResult,
        name: Option<String>,
        value: Option<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: i64,
    pub op: Op,
    pub controls: Vec<Control>,
}

fn result_parts(r: &LdapResult) -> Vec<Tlv> {
    vec![
        Tlv::enumerated(r.code as i64),
        Tlv::octets(r.matched_dn.as_str()),
        Tlv::octets(r.message.as_str()),
    ]
}

fn read_result(c: &mut Cursor) -> Result<LdapResult> {
    let code = c.take()?.int_value()? as u32;
    let matched_dn = c.take()?.string()?;
    let message = String::from_utf8_lossy(c.take()?.bytes()?).into_owned();
    // Referrals ([3]) are never sent by this server; skip them if present.
    c.next_if(CTX, 3);
    Ok(LdapResult {
        code,
        matched_dn,
        message,
    })
}

fn attrs_to_tlv(attrs: &[Attribute]) -> Tlv {
    Tlv::seq(attrs.iter().map(attr_to_tlv).collect())
}

fn attr_to_tlv(a: &Attribute) -> Tlv {
    Tlv::seq(vec![
        Tlv::octets(a.name.as_str()),
        Tlv::set(a.values.iter().map(|v| Tlv::octets(v.clone())).collect()),
    ])
}

fn read_attr(t: &Tlv) -> Result<Attribute> {
    let mut c = Cursor::new(t)?;
    let name = c.take()?.string()?;
    let values = c
        .take()?
        .items()?
        .iter()
        .map(|v| Ok(v.bytes()?.to_vec()))
        .collect::<Result<_>>()?;
    Ok(Attribute { name, values })
}

fn read_attrs(t: &Tlv) -> Result<Vec<Attribute>> {
    t.items()?.iter().map(read_attr).collect()
}

impl Op {
    fn to_tlv(&self) -> Tlv {
        let simple = |tag: u32, r: &LdapResult| Tlv::cons(APP, tag, result_parts(r));
        match self {
            Op::BindRequest(b) => {
                let auth = match &b.auth {
                    BindAuth::Simple(pw) => Tlv::prim(CTX, 0, pw.clone()),
                    BindAuth::Sasl {
                        mechanism,
                        credentials,
                    } => {
                        let mut parts = vec![Tlv::octets(mechanism.as_str())];
                        if let Some(c) = credentials {
                            parts.push(Tlv::octets(c.clone()));
                        }
                        Tlv::cons(CTX, 3, parts)
                    }
                };
                Tlv::cons(
                    APP,
                    0,
                    vec![Tlv::int(b.version), Tlv::octets(b.name.as_str()), auth],
                )
            }
            Op::BindResponse { result, sasl_creds } => {
                let mut parts = result_parts(result);
                if let Some(c) = sasl_creds {
                    parts.push(Tlv::prim(CTX, 7, c.clone()));
                }
                Tlv::cons(APP, 1, parts)
            }
            Op::UnbindRequest => Tlv::prim(APP, 2, vec![]),
            Op::SearchRequest(s) => Tlv::cons(
                APP,
                3,
                vec![
                    Tlv::octets(s.base.as_str()),
                    Tlv::enumerated(s.scope as i64),
                    Tlv::enumerated(s.deref),
                    Tlv::int(s.size_limit),
                    Tlv::int(s.time_limit),
                    Tlv::boolean(s.types_only),
                    s.filter.to_tlv(),
                    Tlv::seq(s.attrs.iter().map(|a| Tlv::octets(a.as_str())).collect()),
                ],
            ),
            Op::SearchResultEntry { dn, attrs } => {
                Tlv::cons(APP, 4, vec![Tlv::octets(dn.as_str()), attrs_to_tlv(attrs)])
            }
            Op::SearchResultDone(r) => simple(5, r),
            Op::ModifyRequest(m) => Tlv::cons(
                APP,
                6,
                vec![
                    Tlv::octets(m.dn.as_str()),
                    Tlv::seq(
                        m.changes
                            .iter()
                            .map(|c| {
                                Tlv::seq(vec![Tlv::enumerated(c.op as i64), attr_to_tlv(&c.attr)])
                            })
                            .collect(),
                    ),
                ],
            ),
            Op::ModifyResponse(r) => simple(7, r),
            Op::AddRequest { dn, attrs } => {
                Tlv::cons(APP, 8, vec![Tlv::octets(dn.as_str()), attrs_to_tlv(attrs)])
            }
            Op::AddResponse(r) => simple(9, r),
            Op::DelRequest(dn) => Tlv::prim(APP, 10, dn.as_str()),
            Op::DelResponse(r) => simple(11, r),
            Op::ModifyDnRequest(m) => {
                let mut parts = vec![
                    Tlv::octets(m.dn.as_str()),
                    Tlv::octets(m.new_rdn.as_str()),
                    Tlv::boolean(m.delete_old),
                ];
                if let Some(s) = &m.new_superior {
                    parts.push(Tlv::prim(CTX, 0, s.as_str()));
                }
                Tlv::cons(APP, 12, parts)
            }
            Op::ModifyDnResponse(r) => simple(13, r),
            Op::CompareRequest { dn, attr, value } => Tlv::cons(
                APP,
                14,
                vec![
                    Tlv::octets(dn.as_str()),
                    Tlv::seq(vec![Tlv::octets(attr.as_str()), Tlv::octets(value.clone())]),
                ],
            ),
            Op::CompareResponse(r) => simple(15, r),
            Op::AbandonRequest(id) => Tlv {
                class: APP,
                tag: 16,
                body: Tlv::int(*id).body,
            },
            Op::ExtendedRequest { name, value } => {
                let mut parts = vec![Tlv::prim(CTX, 0, name.as_str())];
                if let Some(v) = value {
                    parts.push(Tlv::prim(CTX, 1, v.clone()));
                }
                Tlv::cons(APP, 23, parts)
            }
            Op::ExtendedResponse {
                result,
                name,
                value,
            } => {
                let mut parts = result_parts(result);
                if let Some(n) = name {
                    parts.push(Tlv::prim(CTX, 10, n.as_str()));
                }
                if let Some(v) = value {
                    parts.push(Tlv::prim(CTX, 11, v.clone()));
                }
                Tlv::cons(APP, 24, parts)
            }
        }
    }

    fn from_tlv(t: &Tlv) -> Result<Op> {
        if t.class != APP {
            bail!("protocolOp must be an application-tagged element");
        }
        Ok(match t.tag {
            0 => {
                let mut c = Cursor::new(t)?;
                let version = c.take()?.int_value()?;
                let name = c.take()?.string()?;
                let auth = c.take()?;
                let auth = match (auth.class, auth.tag) {
                    (CTX, 0) => BindAuth::Simple(auth.bytes()?.to_vec()),
                    (CTX, 3) => {
                        let mut a = Cursor::new(auth)?;
                        let mechanism = a.take()?.string()?;
                        let credentials = a
                            .peek()
                            .map(|t| t.bytes().map(|b| b.to_vec()))
                            .transpose()?;
                        BindAuth::Sasl {
                            mechanism,
                            credentials,
                        }
                    }
                    _ => bail!("unsupported bind authentication choice"),
                };
                Op::BindRequest(BindRequest {
                    version,
                    name,
                    auth,
                })
            }
            1 => {
                let mut c = Cursor::new(t)?;
                let result = read_result(&mut c)?;
                let sasl_creds = c
                    .next_if(CTX, 7)
                    .map(|t| t.bytes().map(|b| b.to_vec()))
                    .transpose()?;
                Op::BindResponse { result, sasl_creds }
            }
            2 => Op::UnbindRequest,
            3 => {
                let mut c = Cursor::new(t)?;
                let base = c.take()?.string()?;
                let scope = match c.take()?.int_value()? {
                    0 => Scope::Base,
                    1 => Scope::One,
                    2 => Scope::Sub,
                    _ => bail!("unknown search scope"),
                };
                let deref = c.take()?.int_value()?;
                let size_limit = c.take()?.int_value()?;
                let time_limit = c.take()?.int_value()?;
                let types_only = c.take()?.bool_value()?;
                let filter = Filter::from_tlv(c.take()?)?;
                let attrs = c
                    .take()?
                    .items()?
                    .iter()
                    .map(|a| a.string())
                    .collect::<Result<_>>()?;
                Op::SearchRequest(SearchRequest {
                    base,
                    scope,
                    deref,
                    size_limit,
                    time_limit,
                    types_only,
                    filter,
                    attrs,
                })
            }
            4 => {
                let mut c = Cursor::new(t)?;
                Op::SearchResultEntry {
                    dn: c.take()?.string()?,
                    attrs: read_attrs(c.take()?)?,
                }
            }
            5 => Op::SearchResultDone(read_result(&mut Cursor::new(t)?)?),
            6 => {
                let mut c = Cursor::new(t)?;
                let dn = c.take()?.string()?;
                let mut changes = Vec::new();
                for ch in c.take()?.items()? {
                    let mut cc = Cursor::new(ch)?;
                    let op = match cc.take()?.int_value()? {
                        0 => ModOp::Add,
                        1 => ModOp::Delete,
                        2 => ModOp::Replace,
                        _ => bail!("unsupported modify operation"),
                    };
                    changes.push(Modification {
                        op,
                        attr: read_attr(cc.take()?)?,
                    });
                }
                Op::ModifyRequest(ModifyRequest { dn, changes })
            }
            7 => Op::ModifyResponse(read_result(&mut Cursor::new(t)?)?),
            8 => {
                let mut c = Cursor::new(t)?;
                Op::AddRequest {
                    dn: c.take()?.string()?,
                    attrs: read_attrs(c.take()?)?,
                }
            }
            9 => Op::AddResponse(read_result(&mut Cursor::new(t)?)?),
            10 => Op::DelRequest(t.string()?),
            11 => Op::DelResponse(read_result(&mut Cursor::new(t)?)?),
            12 => {
                let mut c = Cursor::new(t)?;
                let dn = c.take()?.string()?;
                let new_rdn = c.take()?.string()?;
                let delete_old = c.take()?.bool_value()?;
                let new_superior = c.next_if(CTX, 0).map(|t| t.string()).transpose()?;
                Op::ModifyDnRequest(ModifyDnRequest {
                    dn,
                    new_rdn,
                    delete_old,
                    new_superior,
                })
            }
            13 => Op::ModifyDnResponse(read_result(&mut Cursor::new(t)?)?),
            14 => {
                let mut c = Cursor::new(t)?;
                let dn = c.take()?.string()?;
                let mut ava = Cursor::new(c.take()?)?;
                Op::CompareRequest {
                    dn,
                    attr: ava.take()?.string()?,
                    value: ava.take()?.bytes()?.to_vec(),
                }
            }
            15 => Op::CompareResponse(read_result(&mut Cursor::new(t)?)?),
            16 => Op::AbandonRequest(t.int_value()?),
            23 => {
                let mut c = Cursor::new(t)?;
                let name = c.take()?.string()?;
                let value = c
                    .next_if(CTX, 1)
                    .map(|t| t.bytes().map(|b| b.to_vec()))
                    .transpose()?;
                Op::ExtendedRequest { name, value }
            }
            24 => {
                let mut c = Cursor::new(t)?;
                let result = read_result(&mut c)?;
                let name = c.next_if(CTX, 10).map(|t| t.string()).transpose()?;
                let value = c
                    .next_if(CTX, 11)
                    .map(|t| t.bytes().map(|b| b.to_vec()))
                    .transpose()?;
                Op::ExtendedResponse {
                    result,
                    name,
                    value,
                }
            }
            other => bail!("unsupported protocolOp {other}"),
        })
    }

    /// For a request, the response carrying `result`; `None` for operations
    /// that have no response (and for responses themselves).
    pub fn response(&self, result: LdapResult) -> Option<Op> {
        Some(match self {
            Op::BindRequest(_) => Op::BindResponse {
                result,
                sasl_creds: None,
            },
            Op::SearchRequest(_) => Op::SearchResultDone(result),
            Op::ModifyRequest(_) => Op::ModifyResponse(result),
            Op::AddRequest { .. } => Op::AddResponse(result),
            Op::DelRequest(_) => Op::DelResponse(result),
            Op::ModifyDnRequest(_) => Op::ModifyDnResponse(result),
            Op::CompareRequest { .. } => Op::CompareResponse(result),
            Op::ExtendedRequest { .. } => Op::ExtendedResponse {
                result,
                name: None,
                value: None,
            },
            _ => return None,
        })
    }
}

impl Message {
    pub fn new(id: i64, op: Op) -> Self {
        Message {
            id,
            op,
            controls: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut parts = vec![Tlv::int(self.id), self.op.to_tlv()];
        if !self.controls.is_empty() {
            let controls = self
                .controls
                .iter()
                .map(|c| {
                    let mut p = vec![Tlv::octets(c.oid.as_str())];
                    if c.critical {
                        p.push(Tlv::boolean(true));
                    }
                    if let Some(v) = &c.value {
                        p.push(Tlv::octets(v.clone()));
                    }
                    Tlv::seq(p)
                })
                .collect();
            parts.push(Tlv::cons(CTX, 0, controls));
        }
        Tlv::seq(parts).encode()
    }

    pub fn decode(tlv: &Tlv) -> Result<Message> {
        if !tlv.is(Class::Universal, TAG_SEQ) {
            bail!("LDAPMessage must be a SEQUENCE");
        }
        let mut c = Cursor::new(tlv)?;
        let id = c.take()?.int_value()?;
        if !(0..=i32::MAX as i64).contains(&id) {
            bail!("message ID out of range");
        }
        let op = Op::from_tlv(c.take()?)?;
        let mut controls = Vec::new();
        if let Some(list) = c.next_if(CTX, 0) {
            for ctl in list.items()? {
                let mut cc = Cursor::new(ctl)?;
                let oid = cc.take()?.string()?;
                let critical = match cc.next_if(Class::Universal, crate::ber::TAG_BOOL) {
                    Some(b) => b.bool_value()?,
                    None => false,
                };
                let value = cc
                    .peek()
                    .map(|t| t.bytes().map(|b| b.to_vec()))
                    .transpose()?;
                controls.push(Control {
                    oid,
                    critical,
                    value,
                });
            }
        }
        Ok(Message { id, op, controls })
    }
}

/// Persistent search request control (draft-ietf-ldapext-psearch-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentSearch {
    /// Bitwise OR of add (1), delete (2), modify (4) and modDN (8).
    pub change_types: i64,
    pub changes_only: bool,
    pub return_ecs: bool,
}

impl PersistentSearch {
    pub fn decode(value: &[u8]) -> Result<Self> {
        let (tlv, _) = Tlv::parse(value)?;
        let mut c = Cursor::new(&tlv)?;
        Ok(PersistentSearch {
            change_types: c.take()?.int_value()?,
            changes_only: c.take()?.bool_value()?,
            return_ecs: c.take()?.bool_value()?,
        })
    }

    pub fn to_control(&self, critical: bool) -> Control {
        let value = Tlv::seq(vec![
            Tlv::int(self.change_types),
            Tlv::boolean(self.changes_only),
            Tlv::boolean(self.return_ecs),
        ]);
        Control {
            oid: OID_PERSISTENT_SEARCH.into(),
            critical,
            value: Some(value.encode()),
        }
    }
}

/// Entry change notification response control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryChangeNotification {
    pub change_type: i64,
    pub previous_dn: Option<String>,
    pub change_number: Option<i64>,
}

impl EntryChangeNotification {
    pub fn to_control(&self) -> Control {
        let mut parts = vec![Tlv::enumerated(self.change_type)];
        if let Some(dn) = &self.previous_dn {
            parts.push(Tlv::octets(dn.as_str()));
        }
        if let Some(n) = self.change_number {
            parts.push(Tlv::int(n));
        }
        Control {
            oid: OID_ENTRY_CHANGE_NOTIFICATION.into(),
            critical: false,
            value: Some(Tlv::seq(parts).encode()),
        }
    }

    pub fn decode(value: &[u8]) -> Result<Self> {
        let (tlv, _) = Tlv::parse(value)?;
        let mut c = Cursor::new(&tlv)?;
        let change_type = c.take()?.int_value()?;
        let previous_dn = c
            .next_if(Class::Universal, crate::ber::TAG_OCTETS)
            .map(|t| t.string())
            .transpose()?;
        let change_number = c
            .next_if(Class::Universal, crate::ber::TAG_INT)
            .map(|t| t.int_value())
            .transpose()?;
        Ok(EntryChangeNotification {
            change_type,
            previous_dn,
            change_number,
        })
    }
}

/// Simple paged results control (RFC 2696), used in both directions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagedResults {
    pub size: i64,
    pub cookie: Vec<u8>,
}

impl PagedResults {
    pub fn decode(value: &[u8]) -> Result<Self> {
        let (tlv, _) = Tlv::parse(value)?;
        let mut c = Cursor::new(&tlv)?;
        Ok(PagedResults {
            size: c.take()?.int_value()?,
            cookie: c.take()?.bytes()?.to_vec(),
        })
    }

    pub fn to_control(&self, critical: bool) -> Control {
        let value = Tlv::seq(vec![Tlv::int(self.size), Tlv::octets(self.cookie.clone())]);
        Control {
            oid: OID_PAGED_RESULTS.into(),
            critical,
            value: Some(value.encode()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        let ops = vec![
            Op::BindRequest(BindRequest {
                version: 3,
                name: "cn=a".into(),
                auth: BindAuth::Simple(b"pw".to_vec()),
            }),
            Op::BindRequest(BindRequest {
                version: 3,
                name: String::new(),
                auth: BindAuth::Sasl {
                    mechanism: "EXTERNAL".into(),
                    credentials: None,
                },
            }),
            Op::BindResponse {
                result: LdapResult::new(14, "more"),
                sasl_creds: Some(vec![1, 2, 3]),
            },
            Op::UnbindRequest,
            Op::SearchRequest(SearchRequest {
                base: "dc=x".into(),
                scope: Scope::Sub,
                deref: 0,
                size_limit: 10,
                time_limit: 0,
                types_only: false,
                filter: Filter::parse("(&(a=b)(c=*))").unwrap(),
                attrs: vec!["cn".into(), "+".into()],
            }),
            Op::SearchResultEntry {
                dn: "dc=x".into(),
                attrs: vec![Attribute::new("dc", &["x"])],
            },
            Op::ModifyRequest(ModifyRequest {
                dn: "dc=x".into(),
                changes: vec![Modification {
                    op: ModOp::Replace,
                    attr: Attribute::new("o", &["y"]),
                }],
            }),
            Op::AddRequest {
                dn: "dc=x".into(),
                attrs: vec![Attribute::new("dc", &["x"])],
            },
            Op::DelRequest("dc=x".into()),
            Op::ModifyDnRequest(ModifyDnRequest {
                dn: "cn=a,dc=x".into(),
                new_rdn: "cn=b".into(),
                delete_old: true,
                new_superior: Some("dc=y".into()),
            }),
            Op::CompareRequest {
                dn: "dc=x".into(),
                attr: "dc".into(),
                value: b"x".to_vec(),
            },
            Op::AbandonRequest(300),
            Op::ExtendedRequest {
                name: OID_WHOAMI.into(),
                value: None,
            },
            Op::ExtendedResponse {
                result: LdapResult::success(),
                name: Some("1.2".into()),
                value: Some(vec![9]),
            },
        ];
        for op in ops {
            let msg = Message {
                id: 7,
                op,
                controls: vec![Control {
                    oid: "1.2.3".into(),
                    critical: true,
                    value: Some(vec![0x30, 0]),
                }],
            };
            let (tlv, _) = Tlv::parse(&msg.encode()).unwrap();
            assert_eq!(Message::decode(&tlv).unwrap(), msg);
        }
    }

    /// Byte-exact encodings written out by hand from the ASN.1 in
    /// draft-ietf-ldapext-psearch-03, independent of this crate's encoder.
    #[test]
    fn persistent_search_wire_format() {
        // PersistentSearch ::= SEQUENCE { changeTypes INTEGER, changesOnly BOOLEAN, returnECs BOOLEAN }
        let request = [
            0x30, 0x09, 0x02, 0x01, 0x0f, 0x01, 0x01, 0xff, 0x01, 0x01, 0x00,
        ];
        let ps = PersistentSearch {
            change_types: 15,
            changes_only: true,
            return_ecs: false,
        };
        assert_eq!(PersistentSearch::decode(&request).unwrap(), ps);
        assert_eq!(ps.to_control(true).value.unwrap(), request);
        assert_eq!(ps.to_control(true).oid, "2.16.840.1.113730.3.4.3");

        // EntryChangeNotification ::= SEQUENCE { changeType ENUMERATED,
        //   previousDN LDAPDN OPTIONAL, changeNumber INTEGER OPTIONAL }
        let moddn = [
            0x30, 0x0c, 0x0a, 0x01, 0x08, 0x04, 0x04, b'c', b'n', b'=', b'a', 0x02, 0x01, 0x2a,
        ];
        let ecn = EntryChangeNotification {
            change_type: 8,
            previous_dn: Some("cn=a".into()),
            change_number: Some(42),
        };
        assert_eq!(ecn.to_control().value.unwrap(), moddn);
        assert_eq!(ecn.to_control().oid, "2.16.840.1.113730.3.4.7");
        let add = [0x30, 0x06, 0x0a, 0x01, 0x01, 0x02, 0x01, 0x07];
        let ecn = EntryChangeNotification {
            change_type: 1,
            previous_dn: None,
            change_number: Some(7),
        };
        assert_eq!(ecn.to_control().value.unwrap(), add);
        assert_eq!(EntryChangeNotification::decode(&add).unwrap(), ecn);
    }

    #[test]
    fn controls_round_trip() {
        let ps = PersistentSearch {
            change_types: 15,
            changes_only: true,
            return_ecs: true,
        };
        assert_eq!(
            PersistentSearch::decode(ps.to_control(true).value.as_deref().unwrap()).unwrap(),
            ps
        );
        let ecn = EntryChangeNotification {
            change_type: 8,
            previous_dn: Some("cn=a".into()),
            change_number: Some(42),
        };
        assert_eq!(
            EntryChangeNotification::decode(ecn.to_control().value.as_deref().unwrap()).unwrap(),
            ecn
        );
        let ecn = EntryChangeNotification {
            change_type: 1,
            previous_dn: None,
            change_number: Some(1),
        };
        assert_eq!(
            EntryChangeNotification::decode(ecn.to_control().value.as_deref().unwrap()).unwrap(),
            ecn
        );
    }
}
