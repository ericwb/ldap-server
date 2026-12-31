# ldap-server

An LDAPv3 directory server in Rust, built around two things most LDAP servers
make hard:

- **Authentication without passwords**: TLS client certificates (issued by a
  CA, or self-signed and enrolled in the directory) and SSH public keys.
- **Change notifications**: persistent search
  ([draft-ietf-ldapext-psearch-03](https://datatracker.ietf.org/doc/html/draft-ietf-ldapext-psearch-03)),
  so clients are told about changes instead of polling.

It is a single binary with an embedded database ([redb](https://www.redb.org));
there is nothing else to install.

> **Status: early.** The protocol core, authentication and notifications work
> and are tested, including against the OpenLDAP command-line tools. There is
> no schema enforcement, no indexing and no replication yet — see
> [Limitations](#limitations) before relying on it.

## Install

**macOS**, with [Homebrew](https://brew.sh):

```sh
brew install ericwb/tap/ldap-server
```

Upgrade later with `brew upgrade ldap-server`. (This also works with Homebrew on Linux.)

**Linux** (or macOS without Homebrew): prebuilt binaries for Linux (x86_64, ARM64) and macOS (Intel, Apple Silicon) are attached to each [release](https://github.com/ericwb/ldap-server/releases):

```sh
tar -xzf ldap-server-*.tar.gz && cp ldap-server-*/ldap-server ~/.local/bin/
```

The macOS binaries aren't notarized. If Gatekeeper blocks one, run `xattr -d com.apple.quarantine ldap-server`.

Or build from source (Rust 1.88 or later, and a C compiler for the TLS library):

```sh
cargo install --path .        # puts ldap-server in ~/.cargo/bin
```

## Quick start

Start from [`ldap-server.example.toml`](ldap-server.example.toml) (it is also in
the release archives), saved as `ldap-server.toml`; set the suffix, TLS files
and admins.

```sh
# Create the suffix entry and cn=admin,<suffix>; the password comes from stdin.
echo 'a-strong-password' | ldap-server init

# Optionally load existing data.
ldap-server import people.ldif

ldap-server serve
```

Every command reads `./ldap-server.toml` unless given `-c <file>`.

Then, with any LDAP client:

```sh
ldapsearch -x -ZZ -H ldap://ldap.example.com \
  -D cn=admin,dc=example,dc=com -W -b dc=example,dc=com '(uid=alice)'
```

## Authentication

| Method | How | Credential lives in |
| --- | --- | --- |
| Password | simple bind | `userPassword` (argon2id) |
| Client certificate | SASL `EXTERNAL` | the certificate itself, or `userCertificate` |
| SSH key | SASL `X-SSHSIG` | `sshPublicKey` |

Password and SSH-key binds are refused on connections without TLS (result 13,
confidentialityRequired) unless `auth.allow_insecure_bind` is set.

### Passwords

Passwords written through LDAP (add, modify, or the Password Modify extended
operation used by `ldappasswd`) are hashed with argon2id and stored as
`{ARGON2}$argon2id$…`, the same form OpenLDAP's argon2 module uses. Values that
already carry `{ARGON2}`, `{SSHA}`, `{SSHA256}` or `{SSHA512}` are stored as
given, so hashes can be imported from another server. Cleartext is never
stored, and hashes are only ever returned to administrators.

### Client certificates (SASL EXTERNAL)

Set `tls.client_auth` and bind with SASL `EXTERNAL` over a connection that
presented a certificate:

- **`ca`** — the certificate must chain to `tls.client_ca`. By default the
  certificate's subject names the entry (`external_identity = "subject-dn"`):
  a certificate for `UID=alice, OU=people, DC=example, DC=com` binds as
  `uid=alice,ou=people,dc=example,dc=com`, provided that entry exists.
  With `external_identity = "certificate"` the subject is ignored and the
  certificate must be stored in an entry's `userCertificate`.
- **`pinned`** — no CA. TLS accepts any certificate (the handshake still
  proves possession of its private key), and the bind succeeds only if that
  exact certificate is stored in exactly one entry's `userCertificate`. Users
  can enroll a self-signed certificate on their own entry, much like adding
  an SSH key. The certificate's validity dates are enforced.

```sh
ldap-server whoami -H ldaps://ldap.example.com --ca ca.pem --cert alice.pem --key alice.key
```

### SSH keys (SASL X-SSHSIG)

There is no standard SASL mechanism for public-key authentication, so this
server defines one, `X-SSHSIG`, on top of the OpenSSH signature format
(the format `ssh-keygen -Y sign` produces):

1. The client sends the identity it claims: `dn:<DN>` or `u:<uid>`.
2. The server replies with a random 32-byte nonce.
3. The client signs, under the SSHSIG namespace `ldap-bind`:

   ```
   "X-SSHSIG" 0x00
   uint32 len, identity
   uint32 len, nonce
   uint32 len, TLS channel binding (RFC 9266 tls-exporter, 32 bytes)
   ```

   and sends the armored signature.
4. The server checks that the signing key is one of the entry's
   `sshPublicKey` values (OpenSSH `authorized_keys` format — the attribute
   used by the openssh-lpk schema) and that the signature verifies.

Because the TLS channel binding is part of what is signed, a signature is only
valid on the TLS connection it was made for; one relayed by a
machine-in-the-middle is rejected. Unknown identities get a challenge like
anyone else and fail at the end with the same error as a bad signature.

Since `X-SSHSIG` is specific to this server, stock clients cannot use it. The
binary includes a small client that can:

```sh
ldap-server whoami -H ldaps://ldap.example.com --ca ca.pem \
  --ssh-identity u:alice --ssh-key ~/.ssh/id_ed25519
ldap-server search -H ldaps://ldap.example.com --ca ca.pem \
  --ssh-identity u:alice --ssh-key ~/.ssh/id_ed25519 -b dc=example,dc=com '(uid=bob)' cn mail
```

Ed25519, ECDSA (P-256, P-384) and RSA keys are supported. The bundled client
reads unencrypted private key files only (no passphrases or ssh-agent yet).

## Persistent search

A search carrying the persistent search control (`2.16.840.1.113730.3.4.3`)
returns its normal results and then stays open — no SearchResultDone is sent —
delivering every later add, delete, modify and rename that matches the base,
scope and filter. It ends when the client abandons it, binds again, or
disconnects.

- `changeTypes` selects which changes to report (add 1, delete 2, modify 4,
  modDN 8, OR-ed together).
- `changesOnly` skips the initial results.
- `returnECs` attaches an entry change notification control
  (`2.16.840.1.113730.3.4.7`) to each change, carrying the change type, the
  previous DN for renames, and a change number that increases with every
  committed change.

```sh
ldap-server search -H ldaps://ldap.example.com --ca ca.pem -D cn=admin,dc=example,dc=com \
  -b ou=people,dc=example,dc=com --persist --changes-only '(objectClass=person)' cn mail
# change: modify (#42)
dn: uid=alice,ou=people,dc=example,dc=com
cn: Alice Anderson
mail: alice@example.com
```

With OpenLDAP 2.5 or later, `ldapsearch -E '!ps=any/1/1'` does the same.

Things to know:

- Deleted entries are reported with the attributes they had just before
  deletion.
- Renaming a subtree reports one modDN change per entry moved.
- An entry renamed *out of* the searched subtree is not reported (its new DN
  is out of scope).
- Changes are filtered through the same access rules as searches.
- If a client reads too slowly and falls more than 1024 changes behind, the
  server ends that search with result 51 (busy) rather than silently dropping
  changes. Search again to resynchronize.
- There is no way to resume from a change number after reconnecting; a
  reconnecting client should run a fresh search.

## Protocol support

Operations: bind (simple, SASL), unbind, search, add, delete, modify,
modify DN (including moving subtrees), compare, abandon.

Extended operations: StartTLS, Who am I? (RFC 4532), Password Modify (RFC 3062).

Controls: persistent search, simple paged results (RFC 2696). Any other
control marked critical is refused with unavailableCriticalExtension.

Search: all scopes, all filter types (extensible match only as plain equality),
attribute selection including `*`, `+` and `1.1`, size and time limits.

Operational attributes: `entryUUID`, `createTimestamp`, `creatorsName`,
`modifyTimestamp`, `modifiersName`, `entryDN`.

TLS: 1.2 and 1.3 via rustls with aws-lc-rs, preferring hybrid post-quantum key
exchange (X25519MLKEM768) when the client offers it.

## Access control

Deliberately simple for now:

- **Administrators** (`access.admins`, plus members of `access.admin_group`)
  can read and write everything.
- **Authenticated users** can read everything except `userPassword`, and can
  modify the attributes in `access.self_write` on their own entry.
- **Anonymous** clients can read the root DSE, and the directory only if
  `access.anonymous_read` is set.

## Limitations

- **No schema.** Object classes and attribute types are not validated, and no
  subschema entry is published. Matching uses a small built-in table
  (`src/schema.rs`); unknown attributes compare as case-insensitive strings.
- **No indexes.** Every search scans its subtree, and `u:<uid>` and
  certificate lookups scan the directory. Fine for thousands of entries, not
  for millions.
- **No replication**, referrals, or aliases.
- **No bind throttling or account lockout.**
- **Coarse access control** (above); no per-subtree or per-attribute rules.
- DNs with hex-encoded (`#…`) values are rejected.
- Persistent search has been tested with the bundled client only, not yet
  against a third-party implementation.

## Development

```sh
cargo test          # unit tests plus end-to-end tests over real TLS connections
cargo clippy --all-targets
scripts/smoke-test.sh target/release/ldap-server
```

The man pages in `man/` are generated from the command-line definition; after
changing options, run `LDAP_SERVER_UPDATE_MAN=1 cargo test man_pages` and
commit the result.

The version in `Cargo.toml` is a placeholder. Releases take their version from
the git tag.

## License

GPL-3.0-only. See [LICENSE](LICENSE).

Layout:

| File | Purpose |
| --- | --- |
| `src/ber.rs`, `src/proto.rs`, `src/filter.rs` | BER codec, LDAP messages and controls, filters |
| `src/dn.rs`, `src/schema.rs`, `src/entry.rs` | DNs, matching rules, entries |
| `src/store.rs` | redb storage and the change feed |
| `src/server.rs` | authentication, access control, write operations |
| `src/conn.rs` | listeners, connection state machine, search and persistent search |
| `src/sshsig.rs`, `src/password.rs`, `src/tls.rs` | the authentication mechanisms |
| `src/client.rs`, `src/main.rs` | bundled client and CLI |
