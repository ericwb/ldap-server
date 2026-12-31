//! LDIF content records (RFC 2849): enough to import and print entries.

use crate::entry::{Attribute, Entry};
use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Parses LDIF content records. Change records (`changetype:`) and URL
/// values (`attr:< url`) are rejected.
pub fn parse(text: &str) -> Result<Vec<Entry>> {
    // Unfold continuation lines and drop comments first.
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(cont) = raw.strip_prefix(' ') {
            match lines.last_mut() {
                Some(last) if !last.is_empty() => last.push_str(cont),
                _ => bail!("continuation line with nothing to continue"),
            }
        } else if !raw.starts_with('#') {
            lines.push(raw.to_owned());
        }
    }
    lines.push(String::new());

    let mut entries = Vec::new();
    let mut current: Option<Entry> = None;
    for (n, line) in lines.iter().enumerate() {
        if line.is_empty() {
            entries.extend(current.take());
            continue;
        }
        let (name, value) = split(line).map_err(|e| anyhow!("line {}: {e}", n + 1))?;
        match &mut current {
            None if name.eq_ignore_ascii_case("version") => {}
            None if name.eq_ignore_ascii_case("dn") => {
                let dn = String::from_utf8(value).map_err(|_| anyhow!("DN is not valid UTF-8"))?;
                current = Some(Entry {
                    dn,
                    attrs: Vec::new(),
                });
            }
            None => bail!("record must start with dn: (found {name:?})"),
            Some(_) if name.eq_ignore_ascii_case("changetype") => {
                bail!("LDIF change records are not supported")
            }
            Some(e) => match e
                .attrs
                .iter_mut()
                .find(|a| a.name.eq_ignore_ascii_case(name))
            {
                Some(a) => a.values.push(value),
                None => e.attrs.push(Attribute {
                    name: name.to_owned(),
                    values: vec![value],
                }),
            },
        }
    }
    Ok(entries)
}

fn split(line: &str) -> Result<(&str, Vec<u8>)> {
    let colon = line.find(':').ok_or_else(|| anyhow!("missing ':'"))?;
    let (name, rest) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() {
        bail!("missing attribute name");
    }
    if let Some(b64) = rest.strip_prefix(':') {
        Ok((
            name,
            STANDARD
                .decode(b64.trim())
                .map_err(|e| anyhow!("bad base64: {e}"))?,
        ))
    } else if rest.starts_with('<') {
        bail!("URL values are not supported")
    } else {
        Ok((name, rest.trim_start_matches(' ').as_bytes().to_vec()))
    }
}

fn is_safe(v: &[u8]) -> bool {
    !v.is_empty()
        && !matches!(v[0], b' ' | b':' | b'<')
        && v[v.len() - 1] != b' '
        && v.iter().all(|b| (0x20..0x7f).contains(b))
}

fn push_line(out: &mut String, name: &str, value: &[u8]) {
    if value.is_empty() || is_safe(value) {
        out.push_str(&format!("{name}: {}\n", String::from_utf8_lossy(value)));
    } else {
        out.push_str(&format!("{name}:: {}\n", STANDARD.encode(value)));
    }
}

/// Formats one entry as an LDIF record (lines are not folded).
pub fn format(dn: &str, attrs: &[Attribute]) -> String {
    let mut out = String::new();
    push_line(&mut out, "dn", dn.as_bytes());
    for a in attrs {
        for v in &a.values {
            push_line(&mut out, &a.name, v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_records() {
        let text = "version: 1\n# comment\ndn: dc=example,dc=com\nobjectClass: top\nobjectClass: dcObject\ndc: example\n\n\
                    dn: cn=Long Name,\n dc=example,dc=com\ncn:: TG9uZyBOYW1l\ndescription:\n\n";
        let entries = parse(text).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].values("objectClass").len(), 2);
        assert_eq!(entries[1].dn, "cn=Long Name,dc=example,dc=com");
        assert_eq!(entries[1].values("cn")[0], b"Long Name");
        assert!(parse("cn: x\n").is_err());
        assert!(parse("dn: cn=x\nchangetype: delete\n").is_err());
    }

    #[test]
    fn formats_and_reparses() {
        let attrs = vec![Attribute {
            name: "cn".into(),
            values: vec![b"plain".to_vec(), " lead".into(), vec![0, 1, 2]],
        }];
        let text = format("cn=plain,dc=x", &attrs);
        assert!(text.contains("cn: plain\n") && text.contains("cn:: "));
        assert_eq!(parse(&text).unwrap()[0].attrs, attrs);
    }
}
