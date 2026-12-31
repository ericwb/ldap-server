//! The `X-SSHSIG` SASL mechanism: public-key authentication with SSH keys.
//!
//! There is no standard SASL mechanism for bare public keys, so this one is
//! specific to this server. It reuses the OpenSSH signature format (SSHSIG,
//! as produced by `ssh-keygen -Y sign`), with the public keys held in the
//! user's `sshPublicKey` attribute:
//!
//! 1. Client sends the identity it claims: `dn:<DN>` or `u:<uid>`.
//! 2. Server replies with a 32-byte random nonce.
//! 3. Client signs [`signed_message`] under the namespace [`NAMESPACE`] and
//!    sends the armored signature (which embeds the public key).
//! 4. Server checks the key is listed on the entry and the signature is good.
//!
//! The signed message includes the TLS exporter channel binding (RFC 9266),
//! so a signature captured or relayed through another TLS connection is
//! useless.

use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

pub const MECHANISM: &str = "X-SSHSIG";
pub const NAMESPACE: &str = "ldap-bind";
pub const NONCE_LEN: usize = 32;
/// TLS exporter label and length for the `tls-exporter` channel binding.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";
pub const EXPORTER_LEN: usize = 32;

/// The bytes the client signs. Variable-length fields are length-prefixed so
/// no two (identity, nonce, binding) triples produce the same message.
pub fn signed_message(identity: &str, nonce: &[u8], channel_binding: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(MECHANISM.as_bytes());
    m.push(0);
    for field in [identity.as_bytes(), nonce, channel_binding] {
        m.extend_from_slice(&(field.len() as u32).to_be_bytes());
        m.extend_from_slice(field);
    }
    m
}

/// Client side: signs the challenge, returning the armored signature.
pub fn sign(
    key: &PrivateKey,
    identity: &str,
    nonce: &[u8],
    channel_binding: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let msg = signed_message(identity, nonce, channel_binding);
    let sig = key.sign(NAMESPACE, HashAlg::Sha512, &msg)?;
    Ok(sig.to_pem(LineEnding::LF)?.into_bytes())
}

/// Server side: true if `signature` is a valid signature of the challenge by
/// one of `authorized_keys` (values of `sshPublicKey`, in OpenSSH
/// `authorized_keys` format).
pub fn verify(
    authorized_keys: &[Vec<u8>],
    signature: &[u8],
    identity: &str,
    nonce: &[u8],
    channel_binding: &[u8],
) -> bool {
    let Ok(sig) = SshSig::from_pem(signature) else {
        return false;
    };
    if sig.namespace() != NAMESPACE {
        return false;
    }
    let msg = signed_message(identity, nonce, channel_binding);
    authorized_keys
        .iter()
        .filter_map(|k| std::str::from_utf8(k).ok())
        .filter_map(|k| PublicKey::from_openssh(k.trim()).ok())
        .any(|k| k.key_data() == sig.public_key() && k.verify(NAMESPACE, &msg, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use ssh_key::Algorithm;

    #[test]
    fn sign_and_verify() {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let authorized = vec![key.public_key().to_openssh().unwrap().into_bytes()];
        let nonce = [7u8; NONCE_LEN];
        let cb = [9u8; EXPORTER_LEN];
        let sig = sign(&key, "u:alice", &nonce, &cb).unwrap();

        assert!(verify(&authorized, &sig, "u:alice", &nonce, &cb));
        // Any change to what was signed, or an unlisted key, must fail.
        assert!(!verify(&authorized, &sig, "u:bob", &nonce, &cb));
        assert!(!verify(
            &authorized,
            &sig,
            "u:alice",
            &[8u8; NONCE_LEN],
            &cb
        ));
        assert!(!verify(
            &authorized,
            &sig,
            "u:alice",
            &nonce,
            &[0u8; EXPORTER_LEN]
        ));
        let forged = sign(&other, "u:alice", &nonce, &cb).unwrap();
        assert!(!verify(&authorized, &forged, "u:alice", &nonce, &cb));
        assert!(!verify(&[], &sig, "u:alice", &nonce, &cb));
        assert!(!verify(&authorized, b"garbage", "u:alice", &nonce, &cb));
    }

    #[test]
    fn rejects_other_namespaces() {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let authorized = vec![key.public_key().to_openssh().unwrap().into_bytes()];
        let msg = signed_message("u:alice", &[1; 32], &[2; 32]);
        let sig = key
            .sign("file", HashAlg::Sha512, &msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap();
        assert!(!verify(
            &authorized,
            sig.as_bytes(),
            "u:alice",
            &[1; 32],
            &[2; 32]
        ));
    }
}
