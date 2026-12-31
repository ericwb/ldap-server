//! Search filters: wire encoding (RFC 4511), string form (RFC 4515) and
//! evaluation against an entry.

use crate::ber::{Class, Cursor, Tlv};
use crate::entry::Entry;
use crate::schema::{self, Syntax};
use anyhow::{Result, anyhow, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equal(String, Vec<u8>),
    Substrings {
        attr: String,
        initial: Option<Vec<u8>>,
        any: Vec<Vec<u8>>,
        fin: Option<Vec<u8>>,
    },
    GreaterOrEqual(String, Vec<u8>),
    LessOrEqual(String, Vec<u8>),
    Present(String),
    Approx(String, Vec<u8>),
    Extensible {
        rule: Option<String>,
        attr: Option<String>,
        value: Vec<u8>,
        dn_attrs: bool,
    },
}

const C: Class = Class::Context;

impl Filter {
    pub fn from_tlv(t: &Tlv) -> Result<Filter> {
        if t.class != C {
            bail!("bad filter tag");
        }
        let ava = |t: &Tlv| -> Result<(String, Vec<u8>)> {
            let mut c = Cursor::new(t)?;
            Ok((c.take()?.string()?, c.take()?.bytes()?.to_vec()))
        };
        Ok(match t.tag {
            0 => Filter::And(
                t.items()?
                    .iter()
                    .map(Filter::from_tlv)
                    .collect::<Result<_>>()?,
            ),
            1 => Filter::Or(
                t.items()?
                    .iter()
                    .map(Filter::from_tlv)
                    .collect::<Result<_>>()?,
            ),
            2 => {
                let items = t.items()?;
                if items.len() != 1 {
                    bail!("bad not filter");
                }
                Filter::Not(Box::new(Filter::from_tlv(&items[0])?))
            }
            3 => {
                let (a, v) = ava(t)?;
                Filter::Equal(a, v)
            }
            4 => {
                let mut c = Cursor::new(t)?;
                let attr = c.take()?.string()?;
                let (mut initial, mut any, mut fin) = (None, Vec::new(), None);
                for part in c.take()?.items()? {
                    let v = part.bytes()?.to_vec();
                    match part.tag {
                        0 => initial = Some(v),
                        1 => any.push(v),
                        2 => fin = Some(v),
                        _ => bail!("bad substring filter"),
                    }
                }
                Filter::Substrings {
                    attr,
                    initial,
                    any,
                    fin,
                }
            }
            5 => {
                let (a, v) = ava(t)?;
                Filter::GreaterOrEqual(a, v)
            }
            6 => {
                let (a, v) = ava(t)?;
                Filter::LessOrEqual(a, v)
            }
            7 => Filter::Present(t.string()?),
            8 => {
                let (a, v) = ava(t)?;
                Filter::Approx(a, v)
            }
            9 => {
                let (mut rule, mut attr, mut value, mut dn_attrs) = (None, None, None, false);
                for part in t.items()? {
                    match part.tag {
                        1 => rule = Some(part.string()?),
                        2 => attr = Some(part.string()?),
                        3 => value = Some(part.bytes()?.to_vec()),
                        4 => dn_attrs = part.bool_value()?,
                        _ => bail!("bad extensible filter"),
                    }
                }
                Filter::Extensible {
                    rule,
                    attr,
                    value: value.ok_or_else(|| anyhow!("extensible filter without a value"))?,
                    dn_attrs,
                }
            }
            _ => bail!("unknown filter type"),
        })
    }

    pub fn to_tlv(&self) -> Tlv {
        let ava =
            |tag: u32, a: &str, v: &[u8]| Tlv::cons(C, tag, vec![Tlv::octets(a), Tlv::octets(v)]);
        match self {
            Filter::And(fs) => Tlv::cons(C, 0, fs.iter().map(Filter::to_tlv).collect()),
            Filter::Or(fs) => Tlv::cons(C, 1, fs.iter().map(Filter::to_tlv).collect()),
            Filter::Not(f) => Tlv::cons(C, 2, vec![f.to_tlv()]),
            Filter::Equal(a, v) => ava(3, a, v),
            Filter::Substrings {
                attr,
                initial,
                any,
                fin,
            } => {
                let mut parts = Vec::new();
                if let Some(v) = initial {
                    parts.push(Tlv::prim(C, 0, v.clone()));
                }
                parts.extend(any.iter().map(|v| Tlv::prim(C, 1, v.clone())));
                if let Some(v) = fin {
                    parts.push(Tlv::prim(C, 2, v.clone()));
                }
                Tlv::cons(C, 4, vec![Tlv::octets(attr.as_str()), Tlv::seq(parts)])
            }
            Filter::GreaterOrEqual(a, v) => ava(5, a, v),
            Filter::LessOrEqual(a, v) => ava(6, a, v),
            Filter::Present(a) => Tlv::prim(C, 7, a.as_str()),
            Filter::Approx(a, v) => ava(8, a, v),
            Filter::Extensible {
                rule,
                attr,
                value,
                dn_attrs,
            } => {
                let mut parts = Vec::new();
                if let Some(r) = rule {
                    parts.push(Tlv::prim(C, 1, r.as_str()));
                }
                if let Some(a) = attr {
                    parts.push(Tlv::prim(C, 2, a.as_str()));
                }
                parts.push(Tlv::prim(C, 3, value.clone()));
                if *dn_attrs {
                    parts.push(Tlv::prim(C, 4, vec![0xff]));
                }
                Tlv::cons(C, 9, parts)
            }
        }
    }

    /// Evaluates the filter. `None` is the "Undefined" result of RFC 4511,
    /// which a search treats as no match.
    pub fn matches(&self, e: &Entry) -> Option<bool> {
        match self {
            Filter::And(fs) => {
                let mut result = Some(true);
                for f in fs {
                    match f.matches(e) {
                        Some(false) => return Some(false),
                        None => result = None,
                        Some(true) => {}
                    }
                }
                result
            }
            Filter::Or(fs) => {
                let mut result = Some(false);
                for f in fs {
                    match f.matches(e) {
                        Some(true) => return Some(true),
                        None => result = None,
                        Some(false) => {}
                    }
                }
                result
            }
            Filter::Not(f) => f.matches(e).map(|b| !b),
            Filter::Present(a) => Some(e.get(a).is_some()),
            Filter::Equal(a, v) | Filter::Approx(a, v) => Some(e.has_value(a, v)),
            Filter::GreaterOrEqual(a, v) => Some(ordering(e, a, v, |o| o.is_ge())),
            Filter::LessOrEqual(a, v) => Some(ordering(e, a, v, |o| o.is_le())),
            Filter::Substrings {
                attr,
                initial,
                any,
                fin,
            } => {
                let syntax = schema::syntax_of(&schema::canonical(attr));
                let frag = |v: &Vec<u8>| schema::normalize_fragment(syntax, v);
                let initial = initial.as_ref().map(frag);
                let any: Vec<_> = any.iter().map(frag).collect();
                let fin = fin.as_ref().map(frag);
                Some(e.values(attr).iter().any(|v| {
                    substring_match(
                        &schema::normalize_for_substring(syntax, v),
                        &initial,
                        &any,
                        &fin,
                    )
                }))
            }
            Filter::Extensible {
                rule,
                attr,
                value,
                dn_attrs,
            } => match (rule, attr, dn_attrs) {
                (None, Some(a), false) => Some(e.has_value(a, value)),
                _ => None,
            },
        }
    }

    /// Parses the RFC 4515 string form, e.g. `(&(objectClass=person)(uid=a*))`.
    pub fn parse(s: &str) -> Result<Filter> {
        let b = s.trim().as_bytes();
        let (f, used) = parse_filter(b, 0)?;
        if used != b.len() {
            bail!("trailing characters after filter");
        }
        Ok(f)
    }
}

fn ordering(
    e: &Entry,
    attr: &str,
    assertion: &[u8],
    test: impl Fn(std::cmp::Ordering) -> bool,
) -> bool {
    let syntax = schema::syntax_of(&schema::canonical(attr));
    let int = |v: &[u8]| {
        std::str::from_utf8(v)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
    };
    e.values(attr).iter().any(|v| {
        if syntax == Syntax::Integer
            && let (Some(a), Some(b)) = (int(v), int(assertion))
        {
            return test(a.cmp(&b));
        }
        test(schema::normalize(syntax, v).cmp(&schema::normalize(syntax, assertion)))
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn substring_match(
    value: &[u8],
    initial: &Option<Vec<u8>>,
    any: &[Vec<u8>],
    fin: &Option<Vec<u8>>,
) -> bool {
    let mut rest = value;
    if let Some(i) = initial {
        if !rest.starts_with(i) {
            return false;
        }
        rest = &rest[i.len()..];
    }
    for a in any {
        match find(rest, a) {
            Some(pos) => rest = &rest[pos + a.len()..],
            None => return false,
        }
    }
    match fin {
        Some(f) => rest.ends_with(f),
        None => true,
    }
}

fn parse_filter(b: &[u8], mut i: usize) -> Result<(Filter, usize)> {
    if b.get(i) != Some(&b'(') {
        bail!("filter must start with '('");
    }
    i += 1;
    let f = match b.get(i) {
        Some(b'&') | Some(b'|') => {
            let and = b[i] == b'&';
            i += 1;
            let mut subs = Vec::new();
            while b.get(i) == Some(&b'(') {
                let (f, next) = parse_filter(b, i)?;
                subs.push(f);
                i = next;
            }
            if and {
                Filter::And(subs)
            } else {
                Filter::Or(subs)
            }
        }
        Some(b'!') => {
            let (f, next) = parse_filter(b, i + 1)?;
            i = next;
            Filter::Not(Box::new(f))
        }
        _ => {
            let end = b[i..]
                .iter()
                .position(|c| *c == b')')
                .ok_or_else(|| anyhow!("unterminated filter"))?
                + i;
            let item = &b[i..end];
            i = end;
            parse_item(item)?
        }
    };
    if b.get(i) != Some(&b')') {
        bail!("filter is missing ')'");
    }
    Ok((f, i + 1))
}

fn unescape(v: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'\\' {
            let hex = v
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            let byte = hex
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| anyhow!("bad filter escape"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn parse_item(item: &[u8]) -> Result<Filter> {
    let eq = item
        .iter()
        .position(|c| *c == b'=')
        .ok_or_else(|| anyhow!("filter item is missing '='"))?;
    let (mut attr, value) = (&item[..eq], &item[eq + 1..]);
    let op = match attr.last() {
        Some(c @ (b'>' | b'<' | b'~' | b':')) => {
            attr = &attr[..attr.len() - 1];
            *c
        }
        _ => b'=',
    };
    let attr = std::str::from_utf8(attr)?.trim().to_owned();
    if attr.is_empty() {
        bail!("filter item is missing an attribute");
    }
    Ok(match op {
        b'>' => Filter::GreaterOrEqual(attr, unescape(value)?),
        b'<' => Filter::LessOrEqual(attr, unescape(value)?),
        b'~' => Filter::Approx(attr, unescape(value)?),
        b':' => Filter::Extensible {
            rule: None,
            attr: Some(attr),
            value: unescape(value)?,
            dn_attrs: false,
        },
        _ if value == b"*" => Filter::Present(attr),
        _ if value.contains(&b'*') => {
            let parts: Vec<&[u8]> = value.split(|c| *c == b'*').collect();
            let last = parts.len() - 1;
            let (mut initial, mut any, mut fin) = (None, Vec::new(), None);
            for (n, p) in parts.iter().enumerate() {
                if p.is_empty() {
                    continue;
                }
                let v = unescape(p)?;
                match n {
                    0 => initial = Some(v),
                    n if n == last => fin = Some(v),
                    _ => any.push(v),
                }
            }
            Filter::Substrings {
                attr,
                initial,
                any,
                fin,
            }
        }
        _ => Filter::Equal(attr, unescape(value)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::Attribute;

    fn entry() -> Entry {
        Entry {
            dn: "uid=alice,dc=example,dc=com".into(),
            attrs: vec![
                Attribute::new("objectClass", &["top", "inetOrgPerson"]),
                Attribute::new("uid", &["alice"]),
                Attribute::new("cn", &["Alice Anderson"]),
                Attribute::new("uidNumber", &["1000"]),
                Attribute::new("manager", &["UID=Bob, DC=Example, DC=com"]),
            ],
        }
    }

    #[test]
    fn evaluates() {
        let e = entry();
        for (f, want) in [
            ("(objectClass=*)", Some(true)),
            ("(objectclass=INETORGPERSON)", Some(true)),
            ("(&(uid=alice)(cn=alice  anderson))", Some(true)),
            ("(|(uid=bob)(uid=carol))", Some(false)),
            ("(!(uid=bob))", Some(true)),
            ("(cn=al*and*son)", Some(true)),
            ("(cn=*bob*)", Some(false)),
            ("(cn=*SON)", Some(true)),
            ("(uidNumber>=999)", Some(true)),
            ("(uidNumber<=999)", Some(false)),
            ("(uidNumber>=0999)", Some(true)),
            ("(manager=uid=bob,dc=example,dc=com)", Some(true)),
            ("(mail=*)", Some(false)),
            ("(&)", Some(true)),
            ("(|)", Some(false)),
            ("(cn:=alice anderson)", Some(true)),
        ] {
            assert_eq!(Filter::parse(f).unwrap().matches(&e), want, "{f}");
        }
    }

    #[test]
    fn wire_round_trip() {
        for f in [
            "(&(a=b)(|(c>=1)(d<=2)(!(e~=f)))(g=*)(h=i*j*k)(l=*m)(n:=o))",
            "(cn=a\\2ab\\28)",
        ] {
            let parsed = Filter::parse(f).unwrap();
            let (tlv, _) = Tlv::parse(&parsed.to_tlv().encode()).unwrap();
            assert_eq!(Filter::from_tlv(&tlv).unwrap(), parsed, "{f}");
        }
        assert_eq!(
            Filter::parse("(cn=a\\2ab)").unwrap(),
            Filter::Equal("cn".into(), b"a*b".to_vec())
        );
        for bad in ["", "cn=a", "(cn=a", "(cn)", "(=a)", "(cn=a)x", "(cn=\\zz)"] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
    }
}
