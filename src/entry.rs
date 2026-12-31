//! Directory entries.

use crate::dn::Rdn;
use crate::schema;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    pub name: String,
    pub values: Vec<Vec<u8>>,
}

impl Attribute {
    pub fn new(name: &str, values: &[&str]) -> Self {
        Attribute {
            name: name.to_owned(),
            values: values.iter().map(|v| v.as_bytes().to_vec()).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub dn: String,
    pub attrs: Vec<Attribute>,
}

impl Entry {
    fn index(&self, name: &str) -> Option<usize> {
        let canon = schema::canonical(name);
        self.attrs
            .iter()
            .position(|a| schema::canonical(&a.name) == canon)
    }

    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.index(name).map(|i| &self.attrs[i])
    }

    pub fn values(&self, name: &str) -> &[Vec<u8>] {
        self.get(name).map(|a| a.values.as_slice()).unwrap_or(&[])
    }

    pub fn has_value(&self, name: &str, value: &[u8]) -> bool {
        let syntax = schema::syntax_of(&schema::canonical(name));
        let want = schema::normalize(syntax, value);
        self.values(name)
            .iter()
            .any(|v| schema::normalize(syntax, v) == want)
    }

    /// Adds a value; returns false (and changes nothing) if it is already
    /// present.
    pub fn add_value(&mut self, name: &str, value: Vec<u8>) -> bool {
        if self.has_value(name, &value) {
            return false;
        }
        match self.index(name) {
            Some(i) => self.attrs[i].values.push(value),
            None => self.attrs.push(Attribute {
                name: name.to_owned(),
                values: vec![value],
            }),
        }
        true
    }

    /// Removes the values `matches` selects; returns how many were removed.
    /// An attribute left with no values is dropped.
    pub fn remove_values(&mut self, name: &str, matches: impl Fn(&[u8]) -> bool) -> usize {
        let Some(i) = self.index(name) else { return 0 };
        let before = self.attrs[i].values.len();
        self.attrs[i].values.retain(|v| !matches(v));
        let removed = before - self.attrs[i].values.len();
        if self.attrs[i].values.is_empty() {
            self.attrs.remove(i);
        }
        removed
    }

    pub fn remove_value(&mut self, name: &str, value: &[u8]) -> bool {
        let syntax = schema::syntax_of(&schema::canonical(name));
        let want = schema::normalize(syntax, value);
        self.remove_values(name, |v| schema::normalize(syntax, v) == want) > 0
    }

    pub fn remove_attr(&mut self, name: &str) -> bool {
        match self.index(name) {
            Some(i) => {
                self.attrs.remove(i);
                true
            }
            None => false,
        }
    }

    pub fn set(&mut self, name: &str, values: Vec<Vec<u8>>) {
        self.remove_attr(name);
        if !values.is_empty() {
            self.attrs.push(Attribute {
                name: name.to_owned(),
                values,
            });
        }
    }

    pub fn set_str(&mut self, name: &str, value: &str) {
        self.set(name, vec![value.as_bytes().to_vec()]);
    }

    /// True if every naming value of `rdn` is present in the entry.
    pub fn has_rdn(&self, rdn: &Rdn) -> bool {
        rdn.0
            .iter()
            .all(|ava| self.has_value(&ava.attr, &ava.value))
    }

    /// Updates naming attributes for a rename from `old` to `new`.
    pub fn apply_rename(&mut self, old: &Rdn, new: &Rdn, delete_old: bool) {
        if delete_old {
            for ava in &old.0 {
                let kept = new.0.iter().any(|n| {
                    schema::canonical(&n.attr) == schema::canonical(&ava.attr)
                        && Rdn(vec![n.clone()]).key() == Rdn(vec![ava.clone()]).key()
                });
                if !kept {
                    self.remove_value(&ava.attr, &ava.value);
                }
            }
        }
        for ava in &new.0 {
            self.add_value(&ava.attr, ava.value.clone());
        }
    }
}

/// Formats a time as LDAP GeneralizedTime in UTC (`YYYYMMDDHHMMSSZ`).
pub fn generalized_time(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Days-to-civil conversion (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_time() {
        assert_eq!(generalized_time(UNIX_EPOCH), "19700101000000Z");
        assert_eq!(
            generalized_time(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "20000229000000Z"
        );
        assert_eq!(
            generalized_time(UNIX_EPOCH + Duration::from_secs(1_798_761_599)),
            "20261231235959Z"
        );
    }

    #[test]
    fn values_match_case_insensitively() {
        let mut e = Entry {
            dn: "cn=a".into(),
            attrs: vec![],
        };
        assert!(e.add_value("cn", b"Alice".to_vec()));
        assert!(!e.add_value("commonName", b"alice".to_vec()));
        assert!(e.has_value("CN", b"ALICE"));
        assert!(e.remove_value("cn", b"aLiCe"));
        assert!(e.get("cn").is_none());
    }
}
