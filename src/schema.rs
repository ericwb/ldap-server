//! A deliberately small built-in schema: attribute aliases, the matching
//! behaviour of well-known attributes, and which attributes are operational.
//! Unknown attributes are treated as case-insensitive strings.

use crate::dn::Dn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    CaseIgnore,
    CaseExact,
    Octet,
    Integer,
    Dn,
}

/// Canonical form of an attribute description: lower-cased, options
/// (`;binary`) dropped, long names mapped to their short alias.
pub fn canonical(name: &str) -> String {
    let base = name
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let alias = match base.as_str() {
        "commonname" => "cn",
        "surname" => "sn",
        "localityname" => "l",
        "stateorprovincename" => "st",
        "organizationname" => "o",
        "organizationalunitname" => "ou",
        "countryname" => "c",
        "domaincomponent" => "dc",
        "userid" => "uid",
        "rfc822mailbox" => "mail",
        "streetaddress" => "street",
        _ => return base,
    };
    alias.to_owned()
}

pub fn syntax_of(canonical: &str) -> Syntax {
    match canonical {
        "userpassword" | "usercertificate" | "cacertificate" | "jpegphoto" | "thumbnailphoto"
        | "sshpublickey" | "objectguid" | "objectsid" => Syntax::Octet,
        "uidnumber" | "gidnumber" | "shadowlastchange" | "shadowmin" | "shadowmax"
        | "shadowwarning" | "shadowinactive" | "shadowexpire" => Syntax::Integer,
        "member" | "uniquemember" | "owner" | "manager" | "seealso" | "roleoccupant"
        | "secretary" | "memberof" | "creatorsname" | "modifiersname" | "entrydn" => Syntax::Dn,
        "homedirectory" | "loginshell" | "gecos" | "memberuid" => Syntax::CaseExact,
        _ => Syntax::CaseIgnore,
    }
}

pub fn is_operational(canonical: &str) -> bool {
    matches!(
        canonical,
        "entryuuid"
            | "createtimestamp"
            | "modifytimestamp"
            | "creatorsname"
            | "modifiersname"
            | "entrydn"
            | "hassubordinates"
            | "subschemasubentry"
            | "structuralobjectclass"
    )
}

/// Lower-cases and collapses whitespace, per caseIgnoreMatch.
fn fold(value: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(value).to_lowercase();
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .into_bytes()
}

/// Normalizes a value for equality matching under the given syntax.
pub fn normalize(syntax: Syntax, value: &[u8]) -> Vec<u8> {
    match syntax {
        Syntax::CaseIgnore => fold(value),
        Syntax::CaseExact | Syntax::Octet => value.to_vec(),
        Syntax::Integer => match std::str::from_utf8(value)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
        {
            Some(n) => n.to_string().into_bytes(),
            None => value.to_vec(),
        },
        Syntax::Dn => match std::str::from_utf8(value)
            .ok()
            .and_then(|s| Dn::parse(s).ok())
        {
            Some(dn) => dn.key(),
            None => fold(value),
        },
    }
}

/// Normalizes a substring-assertion fragment (no whitespace trimming, since
/// the fragment's position in the value matters).
pub fn normalize_fragment(syntax: Syntax, value: &[u8]) -> Vec<u8> {
    match syntax {
        Syntax::CaseIgnore | Syntax::Dn => {
            String::from_utf8_lossy(value).to_lowercase().into_bytes()
        }
        _ => value.to_vec(),
    }
}

/// The form of a value that substring fragments are matched against.
pub fn normalize_for_substring(syntax: Syntax, value: &[u8]) -> Vec<u8> {
    match syntax {
        Syntax::Dn => String::from_utf8_lossy(value).to_lowercase().into_bytes(),
        _ => normalize(syntax, value),
    }
}
