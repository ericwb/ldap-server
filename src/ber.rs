//! A small BER codec covering what LDAP uses: definite lengths, low tag
//! numbers, and a tree representation that works for both directions.

use anyhow::{Result, bail};

const MAX_DEPTH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Universal = 0,
    Application = 1,
    Context = 2,
    Private = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Prim(Vec<u8>),
    Cons(Vec<Tlv>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub class: Class,
    pub tag: u32,
    pub body: Body,
}

pub const TAG_BOOL: u32 = 1;
pub const TAG_INT: u32 = 2;
pub const TAG_OCTETS: u32 = 4;
pub const TAG_ENUM: u32 = 10;
pub const TAG_SEQ: u32 = 16;
pub const TAG_SET: u32 = 17;

struct Header {
    class: Class,
    constructed: bool,
    tag: u32,
    header_len: usize,
    content_len: usize,
}

/// Parses a tag-and-length header. `Ok(None)` means more bytes are needed.
fn parse_header(buf: &[u8]) -> Result<Option<Header>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b = buf[0];
    let class = match b >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::Context,
        _ => Class::Private,
    };
    let tag = (b & 0x1f) as u32;
    if tag == 0x1f {
        bail!("high tag numbers are not used by LDAP");
    }
    let l = buf[1];
    let (header_len, content_len) = if l < 0x80 {
        (2, l as usize)
    } else {
        let n = (l & 0x7f) as usize;
        if n == 0 {
            bail!("indefinite lengths are not allowed in LDAP");
        }
        if n > 4 {
            bail!("length too large");
        }
        if buf.len() < 2 + n {
            return Ok(None);
        }
        let mut len = 0usize;
        for &x in &buf[2..2 + n] {
            len = (len << 8) | x as usize;
        }
        (2 + n, len)
    };
    Ok(Some(Header {
        class,
        constructed: b & 0x20 != 0,
        tag,
        header_len,
        content_len,
    }))
}

/// Returns the total length of the first BER element in `buf` once its header
/// is complete, erroring if it would exceed `max` bytes.
pub fn frame_len(buf: &[u8], max: usize) -> Result<Option<usize>> {
    match parse_header(buf)? {
        None => Ok(None),
        Some(h) => {
            let total = h.header_len.saturating_add(h.content_len);
            if total > max {
                bail!("message of {total} bytes exceeds the {max} byte limit");
            }
            Ok(Some(total))
        }
    }
}

impl Tlv {
    /// Parses one element from the start of `buf`, returning it and the
    /// number of bytes consumed.
    pub fn parse(buf: &[u8]) -> Result<(Tlv, usize)> {
        Self::parse_at(buf, 0)
    }

    fn parse_at(buf: &[u8], depth: usize) -> Result<(Tlv, usize)> {
        if depth > MAX_DEPTH {
            bail!("BER nesting too deep");
        }
        let Some(h) = parse_header(buf)? else {
            bail!("truncated BER header")
        };
        let end = h.header_len + h.content_len;
        if buf.len() < end {
            bail!("truncated BER content");
        }
        let content = &buf[h.header_len..end];
        let body = if h.constructed {
            let mut children = Vec::new();
            let mut pos = 0;
            while pos < content.len() {
                let (child, used) = Self::parse_at(&content[pos..], depth + 1)?;
                children.push(child);
                pos += used;
            }
            Body::Cons(children)
        } else {
            Body::Prim(content.to_vec())
        };
        Ok((
            Tlv {
                class: h.class,
                tag: h.tag,
                body,
            },
            end,
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let mut first = ((self.class as u8) << 6) | (self.tag as u8 & 0x1f);
        let content = match &self.body {
            Body::Prim(v) => std::borrow::Cow::Borrowed(v.as_slice()),
            Body::Cons(children) => {
                first |= 0x20;
                let mut v = Vec::new();
                for c in children {
                    c.write(&mut v);
                }
                std::borrow::Cow::Owned(v)
            }
        };
        out.push(first);
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes = (len as u32).to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | (4 - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
        out.extend_from_slice(&content);
    }

    // ---- constructors ----

    pub fn prim(class: Class, tag: u32, v: impl Into<Vec<u8>>) -> Tlv {
        Tlv {
            class,
            tag,
            body: Body::Prim(v.into()),
        }
    }

    pub fn cons(class: Class, tag: u32, children: Vec<Tlv>) -> Tlv {
        Tlv {
            class,
            tag,
            body: Body::Cons(children),
        }
    }

    pub fn seq(children: Vec<Tlv>) -> Tlv {
        Tlv::cons(Class::Universal, TAG_SEQ, children)
    }

    pub fn set(children: Vec<Tlv>) -> Tlv {
        Tlv::cons(Class::Universal, TAG_SET, children)
    }

    pub fn octets(v: impl Into<Vec<u8>>) -> Tlv {
        Tlv::prim(Class::Universal, TAG_OCTETS, v)
    }

    pub fn int(v: i64) -> Tlv {
        Tlv::prim(Class::Universal, TAG_INT, encode_int(v))
    }

    pub fn enumerated(v: i64) -> Tlv {
        Tlv::prim(Class::Universal, TAG_ENUM, encode_int(v))
    }

    pub fn boolean(v: bool) -> Tlv {
        Tlv::prim(Class::Universal, TAG_BOOL, vec![if v { 0xff } else { 0 }])
    }

    // ---- accessors ----

    pub fn is(&self, class: Class, tag: u32) -> bool {
        self.class == class && self.tag == tag
    }

    pub fn bytes(&self) -> Result<&[u8]> {
        match &self.body {
            Body::Prim(v) => Ok(v),
            Body::Cons(_) => bail!("expected a primitive element"),
        }
    }

    pub fn string(&self) -> Result<String> {
        Ok(std::str::from_utf8(self.bytes()?)
            .map_err(|_| anyhow::anyhow!("string is not valid UTF-8"))?
            .to_owned())
    }

    pub fn items(&self) -> Result<&[Tlv]> {
        match &self.body {
            Body::Cons(v) => Ok(v),
            Body::Prim(_) => bail!("expected a constructed element"),
        }
    }

    pub fn int_value(&self) -> Result<i64> {
        let b = self.bytes()?;
        if b.is_empty() || b.len() > 8 {
            bail!("bad integer length");
        }
        let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
        for &x in b {
            v = (v << 8) | x as i64;
        }
        Ok(v)
    }

    pub fn bool_value(&self) -> Result<bool> {
        let b = self.bytes()?;
        if b.len() != 1 {
            bail!("bad boolean length");
        }
        Ok(b[0] != 0)
    }
}

fn encode_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let cur = bytes[start];
        let next_msb = bytes[start + 1] & 0x80;
        if (cur == 0 && next_msb == 0) || (cur == 0xff && next_msb != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

/// Cursor over the children of a constructed element.
pub struct Cursor<'a> {
    items: &'a [Tlv],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(tlv: &'a Tlv) -> Result<Self> {
        Ok(Cursor {
            items: tlv.items()?,
            pos: 0,
        })
    }

    pub fn take(&mut self) -> Result<&'a Tlv> {
        let item = self
            .items
            .get(self.pos)
            .ok_or_else(|| anyhow::anyhow!("missing element"))?;
        self.pos += 1;
        Ok(item)
    }

    pub fn peek(&self) -> Option<&'a Tlv> {
        self.items.get(self.pos)
    }

    /// Consumes the next element only if it carries the given tag.
    pub fn next_if(&mut self, class: Class, tag: u32) -> Option<&'a Tlv> {
        match self.peek() {
            Some(t) if t.is(class, tag) => {
                self.pos += 1;
                Some(t)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip() {
        for v in [
            0,
            1,
            -1,
            127,
            128,
            -128,
            -129,
            255,
            256,
            65535,
            i32::MAX as i64,
            i64::MIN,
            i64::MAX,
        ] {
            let t = Tlv::int(v);
            let (back, _) = Tlv::parse(&t.encode()).unwrap();
            assert_eq!(back.int_value().unwrap(), v, "{v}");
        }
        assert_eq!(Tlv::int(128).encode(), vec![2, 2, 0, 128]);
        assert_eq!(Tlv::int(-128).encode(), vec![2, 1, 0x80]);
    }

    #[test]
    fn long_lengths_and_nesting() {
        let t = Tlv::seq(vec![Tlv::octets(vec![7u8; 300]), Tlv::boolean(true)]);
        let enc = t.encode();
        assert_eq!(frame_len(&enc, 1 << 20).unwrap(), Some(enc.len()));
        assert_eq!(frame_len(&enc[..1], 1 << 20).unwrap(), None);
        assert!(frame_len(&enc, 10).is_err());
        let (back, used) = Tlv::parse(&enc).unwrap();
        assert_eq!(used, enc.len());
        assert_eq!(back, t);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Tlv::parse(&[0x30, 0x80, 0, 0]).is_err());
        assert!(Tlv::parse(&[0x30, 5, 1]).is_err());
        let mut deep = Vec::new();
        for _ in 0..200 {
            deep = Tlv::seq(vec![]).encode().into_iter().chain(deep).collect();
            deep = [
                vec![0x30, 0x82, (deep.len() >> 8) as u8, deep.len() as u8],
                deep,
            ]
            .concat();
        }
        assert!(Tlv::parse(&deep).is_err());
    }
}
