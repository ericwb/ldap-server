//! Distinguished names (RFC 4514) and the ordered storage key derived from
//! them.

use crate::error::{LdapError, Res, rc};
use crate::schema;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ava {
    pub attr: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn(pub Vec<Ava>);

/// A DN as a list of RDNs, leaf first (the order it is written in).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dn(pub Vec<Rdn>);

fn bad(msg: &str) -> LdapError {
    LdapError::new(rc::INVALID_DN_SYNTAX, format!("invalid DN: {msg}"))
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

impl Dn {
    pub fn parse(s: &str) -> Res<Dn> {
        let b = s.as_bytes();
        let n = b.len();
        if s.trim().is_empty() {
            return Ok(Dn::default());
        }
        let mut rdns = Vec::new();
        let mut avas = Vec::new();
        let mut i = 0;
        loop {
            while i < n && b[i] == b' ' {
                i += 1;
            }
            let start = i;
            while i < n && b[i] != b'=' {
                i += 1;
            }
            if i >= n {
                return Err(bad("missing '='"));
            }
            let attr = s[start..i].trim();
            if attr.is_empty()
                || !attr
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
            {
                return Err(bad("bad attribute type"));
            }
            i += 1;
            while i < n && b[i] == b' ' {
                i += 1;
            }
            if i < n && b[i] == b'#' {
                return Err(bad("hex-encoded values are not supported"));
            }
            let mut value = Vec::new();
            // Bytes before `keep` came from an escape and are never trimmed.
            let mut keep = 0;
            while i < n {
                match b[i] {
                    b',' | b';' | b'+' => break,
                    b'\\' => {
                        i += 1;
                        if i >= n {
                            return Err(bad("dangling escape"));
                        }
                        if i + 1 < n
                            && let (Some(h), Some(l)) = (hex(b[i]), hex(b[i + 1]))
                        {
                            value.push(h << 4 | l);
                            i += 2;
                        } else {
                            value.push(b[i]);
                            i += 1;
                        }
                        keep = value.len();
                    }
                    c => {
                        value.push(c);
                        i += 1;
                    }
                }
            }
            while value.len() > keep && value.last() == Some(&b' ') {
                value.pop();
            }
            if value.is_empty() {
                return Err(bad("empty attribute value"));
            }
            avas.push(Ava {
                attr: attr.to_owned(),
                value,
            });
            if i >= n {
                rdns.push(Rdn(std::mem::take(&mut avas)));
                break;
            }
            let sep = b[i];
            i += 1;
            if i >= n {
                return Err(bad("trailing separator"));
            }
            if sep != b'+' {
                rdns.push(Rdn(std::mem::take(&mut avas)));
            }
        }
        Ok(Dn(rdns))
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn rdn(&self) -> Option<&Rdn> {
        self.0.first()
    }

    pub fn parent(&self) -> Option<Dn> {
        if self.0.is_empty() {
            None
        } else {
            Some(Dn(self.0[1..].to_vec()))
        }
    }

    pub fn child(&self, rdn: Rdn) -> Dn {
        let mut v = Vec::with_capacity(self.0.len() + 1);
        v.push(rdn);
        v.extend(self.0.iter().cloned());
        Dn(v)
    }

    /// The storage key: normalized RDNs from the root down, each terminated
    /// by a NUL byte. An entry's key is therefore a strict prefix of every
    /// descendant's key, and a subtree is one contiguous key range.
    pub fn key(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for rdn in self.0.iter().rev() {
            out.extend(rdn.key());
            out.push(0);
        }
        out
    }

    /// True if `self` equals `other` or lies beneath it.
    pub fn is_under(&self, other: &Dn) -> bool {
        self.key().starts_with(&other.key())
    }
}

impl Rdn {
    /// Normalized, unambiguous form of this RDN (never contains a NUL byte).
    pub fn key(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = self
            .0
            .iter()
            .map(|ava| {
                let attr = schema::canonical(&ava.attr);
                let norm = schema::normalize(schema::syntax_of(&attr), &ava.value);
                let mut part = attr.into_bytes();
                part.push(b'=');
                for &c in &norm {
                    if matches!(c, 0 | b'+' | b'\\') {
                        part.extend(format!("\\{c:02x}").bytes());
                    } else {
                        part.push(c);
                    }
                }
                part
            })
            .collect();
        parts.sort();
        parts.join(&b'+')
    }
}

/// Number of RDNs in a storage key.
pub fn key_depth(key: &[u8]) -> usize {
    key.iter().filter(|b| **b == 0).count()
}

fn escape_value(value: &[u8], out: &mut String) {
    match std::str::from_utf8(value) {
        Ok(s) => {
            let last = s.chars().count().saturating_sub(1);
            for (i, c) in s.chars().enumerate() {
                match c {
                    '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                        out.push('\\');
                        out.push(c);
                    }
                    '\0' => out.push_str("\\00"),
                    ' ' if i == 0 || i == last => out.push_str("\\ "),
                    '#' if i == 0 => out.push_str("\\#"),
                    _ => out.push(c),
                }
            }
        }
        Err(_) => {
            for &b in value {
                out.push_str(&format!("\\{b:02x}"));
            }
        }
    }
}

impl fmt::Display for Rdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::new();
        for (i, ava) in self.0.iter().enumerate() {
            if i > 0 {
                s.push('+');
            }
            s.push_str(&ava.attr);
            s.push('=');
            escape_value(&ava.value, &mut s);
        }
        f.write_str(&s)
    }
}

impl fmt::Display for Dn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, rdn) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{rdn}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats() {
        let dn = Dn::parse("CN=Smith\\, John + uid=jsmith , OU=People,dc=Example,dc=com").unwrap();
        assert_eq!(dn.0.len(), 4);
        assert_eq!(dn.0[0].0[0].value, b"Smith, John");
        assert_eq!(dn.0[0].0[1].attr, "uid");
        assert_eq!(
            dn.to_string(),
            "CN=Smith\\, John+uid=jsmith,OU=People,dc=Example,dc=com"
        );
        assert!(Dn::parse("").unwrap().is_root());
        assert_eq!(Dn::parse("cn=a\\20").unwrap().0[0].0[0].value, b"a ");
        assert_eq!(
            Dn::parse("cn=caf\\c3\\a9").unwrap().0[0].0[0].value,
            "café".as_bytes()
        );
    }

    #[test]
    fn rejects_malformed() {
        for s in ["cn", "=x", "cn=", "cn=a,", "cn=a\\", "cn=#0401", "c n=a"] {
            assert!(Dn::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn keys_normalize_and_nest() {
        let a = Dn::parse("uid=JSmith+CN=John  Smith,OU=People,DC=example,DC=com").unwrap();
        let b =
            Dn::parse("commonName=john smith+uid=jsmith, ou=people, dc=EXAMPLE, dc=com").unwrap();
        assert_eq!(a.key(), b.key());
        let parent = a.parent().unwrap();
        assert!(a.is_under(&parent));
        assert!(!parent.is_under(&a));
        // A sibling whose name merely extends another's is not beneath it.
        let p1 = Dn::parse("ou=a,dc=x").unwrap();
        let p2 = Dn::parse("ou=ab,dc=x").unwrap();
        assert!(!p2.is_under(&p1));
        assert_eq!(key_depth(&a.key()), 4);
    }
}
