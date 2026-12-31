//! End-to-end tests: a real server on loopback, driven by the bundled client.

use ldap_server::client::Client;
use ldap_server::config::Config;
use ldap_server::conn;
use ldap_server::entry::Attribute;
use ldap_server::proto::{
    self, EntryChangeNotification, LdapResult, Message, ModOp, Modification, ModifyDnRequest,
    ModifyRequest, Op, PagedResults, PersistentSearch, Scope,
};
use ldap_server::server::Server;
use ldap_server::tls;
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::ClientConfig;
use ssh_key::{Algorithm, PrivateKey};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

const ADMIN: &str = "cn=admin,o=example";
const ADMIN_PW: &str = "admin-secret";
const ALICE: &str = "cn=alice,ou=people,o=example";
const BOB: &str = "cn=bob,ou=people,o=example";

struct Pki {
    ca: Certificate,
    ca_key: KeyPair,
}

struct Fixture {
    dir: TempDir,
    srv: Arc<Server>,
    ldap: String,
    ldaps: String,
    pki: Pki,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, contents).unwrap();
    path
}

/// Writes `<name>.pem` and `<name>.key` for a leaf certificate with the given
/// subject (root-first), signed by the CA or self-signed. Returns its DER.
fn leaf(dir: &Path, name: &str, subject: &[(DnType, &str)], pki: Option<&Pki>) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    for (ty, value) in subject {
        params.distinguished_name.push(ty.clone(), *value);
    }
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = match pki {
        Some(pki) => params.signed_by(&key, &pki.ca, &pki.ca_key).unwrap(),
        None => params.self_signed(&key).unwrap(),
    };
    write(dir, &format!("{name}.pem"), &cert.pem());
    write(dir, &format!("{name}.key"), &key.serialize_pem());
    cert.der().to_vec()
}

fn person(cn: &str) -> Vec<Attribute> {
    vec![
        Attribute::new("objectClass", &["top", "person", "inetOrgPerson"]),
        Attribute::new("cn", &[cn]),
        Attribute::new("sn", &[cn]),
        Attribute::new("uid", &[cn]),
    ]
}

/// Starts a server with `tls_extra` appended to its `[tls]` section and a
/// small directory: the suffix, an admin, ou=people, alice and bob.
async fn start(tls_extra: &str, extra: &str) -> Fixture {
    let dir = TempDir::new().unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Test CA");
    let ca = params.self_signed(&ca_key).unwrap();
    write(dir.path(), "ca.pem", &ca.pem());
    let pki = Pki { ca, ca_key };
    leaf(
        dir.path(),
        "server",
        &[(DnType::CommonName, "localhost")],
        Some(&pki),
    );

    let toml = format!(
        r#"
suffixes = ["o=example"]
data_dir = "data"

[tls]
cert = "server.pem"
key = "server.key"
{tls_extra}

[access]
admins = ["{ADMIN}"]

{extra}
"#
    );
    let cfg_path = write(dir.path(), "ldap-server.toml", &toml);
    let srv = Server::new(Config::load(&cfg_path).unwrap()).unwrap();

    let add = |dn: &str, attrs: Vec<Attribute>| srv.add_entry(dn, attrs, "cn=test").unwrap();
    add(
        "o=example",
        vec![
            Attribute::new("objectClass", &["top", "organization"]),
            Attribute::new("o", &["example"]),
        ],
    );
    add(
        ADMIN,
        vec![
            Attribute::new(
                "objectClass",
                &["top", "organizationalRole", "simpleSecurityObject"],
            ),
            Attribute::new("cn", &["admin"]),
            Attribute::new("userPassword", &[ADMIN_PW]),
        ],
    );
    add(
        "ou=people,o=example",
        vec![
            Attribute::new("objectClass", &["top", "organizationalUnit"]),
            Attribute::new("ou", &["people"]),
        ],
    );
    let mut alice = person("alice");
    alice.push(Attribute::new("userPassword", &["alice-secret"]));
    add(ALICE, alice);
    add(BOB, person("bob"));

    let ldap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ldaps = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ldap_addr, ldaps_addr) = (
        ldap.local_addr().unwrap().to_string(),
        ldaps.local_addr().unwrap().to_string(),
    );
    let task = tokio::spawn(conn::serve(srv.clone(), Some(ldap), Some(ldaps)));
    Fixture {
        dir,
        srv,
        ldap: ldap_addr,
        ldaps: ldaps_addr,
        pki,
        task,
    }
}

impl Fixture {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn tls(&self, identity: Option<&str>) -> Arc<ClientConfig> {
        let files = identity.map(|n| {
            (
                self.path(&format!("{n}.pem")),
                self.path(&format!("{n}.key")),
            )
        });
        tls::client_config(
            &self.path("ca.pem"),
            files.as_ref().map(|(c, k)| (c.as_path(), k.as_path())),
        )
        .unwrap()
    }

    async fn connect(&self, identity: Option<&str>) -> Client {
        Client::connect_tls(&self.ldaps, "localhost", self.tls(identity))
            .await
            .unwrap()
    }

    async fn admin(&self) -> Client {
        let mut c = self.connect(None).await;
        assert_eq!(c.simple_bind(ADMIN, ADMIN_PW).await.unwrap().code, 0);
        c
    }
}

fn replace(dn: &str, attr: &str, values: &[&str]) -> Op {
    Op::ModifyRequest(ModifyRequest {
        dn: dn.into(),
        changes: vec![Modification {
            op: ModOp::Replace,
            attr: Attribute::new(attr, values),
        }],
    })
}

fn values<'a>(attrs: &'a [Attribute], name: &str) -> Vec<&'a [u8]> {
    attrs
        .iter()
        .filter(|a| a.name.eq_ignore_ascii_case(name))
        .flat_map(|a| a.values.iter().map(Vec::as_slice))
        .collect()
}

async fn recv(c: &mut Client) -> Message {
    tokio::time::timeout(Duration::from_secs(5), c.recv())
        .await
        .expect("timed out waiting for a message")
        .unwrap()
}

async fn code(c: &mut Client, op: Op) -> u32 {
    c.op(op).await.unwrap().code
}

#[tokio::test]
async fn password_binds_require_tls_and_correct_credentials() {
    let f = start("", "").await;

    // Passwords are refused in the clear, then accepted after StartTLS.
    let mut plain = Client::connect(&f.ldap).await.unwrap();
    assert_eq!(plain.simple_bind(ADMIN, ADMIN_PW).await.unwrap().code, 13);
    assert_eq!(plain.whoami().await.unwrap(), "");
    plain.start_tls("localhost", f.tls(None)).await.unwrap();
    assert_eq!(plain.simple_bind(ADMIN, ADMIN_PW).await.unwrap().code, 0);
    assert_eq!(plain.whoami().await.unwrap(), format!("dn:{ADMIN}"));

    let mut c = f.connect(None).await;
    assert_eq!(c.simple_bind(ADMIN, "wrong").await.unwrap().code, 49);
    assert_eq!(
        c.simple_bind("cn=nobody,o=example", "x")
            .await
            .unwrap()
            .code,
        49
    );
    // Bob has no password at all; a DN with an empty password is refused.
    assert_eq!(c.simple_bind(BOB, "x").await.unwrap().code, 49);
    assert_eq!(c.simple_bind(ADMIN, "").await.unwrap().code, 53);
    assert_eq!(c.whoami().await.unwrap(), "");
    // A failed bind drops an earlier identity.
    assert_eq!(c.simple_bind(ALICE, "alice-secret").await.unwrap().code, 0);
    assert_eq!(c.simple_bind(ALICE, "wrong").await.unwrap().code, 49);
    assert_eq!(c.whoami().await.unwrap(), "");
}

#[tokio::test]
async fn access_control_and_password_storage() {
    let f = start("", "").await;

    // Anonymous: root DSE only.
    let mut anon = f.connect(None).await;
    let (dse, r) = anon
        .search("", Scope::Base, "(objectClass=*)", &[])
        .await
        .unwrap();
    assert_eq!(r.code, 0);
    assert_eq!(
        values(&dse[0].1, "namingContexts"),
        vec![b"o=example".as_slice()]
    );
    assert!(
        values(&dse[0].1, "supportedControl").contains(&proto::OID_PERSISTENT_SEARCH.as_bytes())
    );
    assert!(values(&dse[0].1, "supportedSASLMechanisms").contains(&b"X-SSHSIG".as_slice()));
    let (_, r) = anon
        .search("o=example", Scope::Sub, "(objectClass=*)", &[])
        .await
        .unwrap();
    assert_eq!(r.code, 50);

    // The admin sees password hashes; they are argon2, never the cleartext.
    let mut admin = f.admin().await;
    let (found, _) = admin
        .search(ALICE, Scope::Base, "(objectClass=*)", &["userPassword"])
        .await
        .unwrap();
    let stored = values(&found[0].1, "userPassword")[0];
    assert!(
        stored.starts_with(b"{ARGON2}$argon2id$"),
        "{}",
        String::from_utf8_lossy(stored)
    );

    // Alice cannot read hashes, nor probe them with a filter.
    let mut alice = f.connect(None).await;
    assert_eq!(
        alice.simple_bind(ALICE, "alice-secret").await.unwrap().code,
        0
    );
    let (found, r) = alice
        .search("o=example", Scope::Sub, "(cn=alice)", &["*", "+"])
        .await
        .unwrap();
    assert_eq!((r.code, found.len()), (0, 1));
    assert!(values(&found[0].1, "userPassword").is_empty());
    assert_eq!(
        values(&found[0].1, "creatorsName"),
        vec![b"cn=test".as_slice()]
    );
    let (found, _) = alice
        .search("o=example", Scope::Sub, "(userPassword=*)", &[])
        .await
        .unwrap();
    assert!(found.is_empty());

    // Alice may change her own password and nothing else.
    assert_eq!(
        code(&mut alice, replace(ALICE, "sn", &["Hacker"])).await,
        50
    );
    assert_eq!(
        code(&mut alice, replace(BOB, "userPassword", &["owned"])).await,
        50
    );
    assert_eq!(code(&mut alice, Op::DelRequest(BOB.into())).await, 50);
    assert_eq!(
        code(
            &mut alice,
            Op::AddRequest {
                dn: "cn=eve,ou=people,o=example".into(),
                attrs: person("eve")
            }
        )
        .await,
        50
    );
    assert_eq!(
        code(&mut alice, replace(ALICE, "userPassword", &["new-secret"])).await,
        0
    );
    let mut again = f.connect(None).await;
    assert_eq!(
        again.simple_bind(ALICE, "alice-secret").await.unwrap().code,
        49
    );
    assert_eq!(
        again.simple_bind(ALICE, "new-secret").await.unwrap().code,
        0
    );
}

#[tokio::test]
async fn directory_operations() {
    let f = start("", "").await;
    let mut c = f.admin().await;
    let carol = "cn=carol,ou=people,o=example";

    assert_eq!(
        code(
            &mut c,
            Op::AddRequest {
                dn: carol.into(),
                attrs: person("carol")
            }
        )
        .await,
        0
    );
    assert_eq!(
        code(
            &mut c,
            Op::AddRequest {
                dn: carol.into(),
                attrs: person("carol")
            }
        )
        .await,
        68
    );
    assert_eq!(
        code(
            &mut c,
            Op::AddRequest {
                dn: "cn=x,ou=nowhere,o=example".into(),
                attrs: person("x")
            }
        )
        .await,
        32
    );
    assert_eq!(
        code(
            &mut c,
            Op::AddRequest {
                dn: "cn=x,ou=people,o=example".into(),
                attrs: person("y")
            }
        )
        .await,
        64
    );
    assert_eq!(
        code(
            &mut c,
            Op::AddRequest {
                dn: "cn=x,o=elsewhere".into(),
                attrs: person("x")
            }
        )
        .await,
        32
    );

    assert_eq!(
        code(&mut c, replace(carol, "mail", &["carol@example.com"])).await,
        0
    );
    assert_eq!(code(&mut c, replace(carol, "cn", &["other"])).await, 67);
    assert_eq!(code(&mut c, replace(carol, "entryUUID", &["x"])).await, 19);
    let cmp = |value: &str| Op::CompareRequest {
        dn: carol.into(),
        attr: "mail".into(),
        value: value.into(),
    };
    assert_eq!(code(&mut c, cmp("CAROL@example.com")).await, 6);
    assert_eq!(code(&mut c, cmp("nope@example.com")).await, 5);

    // Scopes and filters.
    let (found, _) = c
        .search("o=example", Scope::One, "(objectClass=*)", &["1.1"])
        .await
        .unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|(_, attrs)| attrs.is_empty()));
    let (found, _) = c
        .search(
            "o=example",
            Scope::Sub,
            "(&(objectClass=person)(mail=*@EXAMPLE.com))",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        found.iter().map(|(dn, _)| dn.as_str()).collect::<Vec<_>>(),
        vec![carol]
    );
    let (_, r) = c
        .search(
            "ou=missing,ou=people,o=example",
            Scope::Sub,
            "(objectClass=*)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((r.code, r.matched_dn.as_str()), (32, "ou=people,o=example"));

    // Move a subtree: ou=people becomes ou=staff, and its children follow.
    assert_eq!(
        code(&mut c, Op::DelRequest("ou=people,o=example".into())).await,
        66
    );
    let rename = Op::ModifyDnRequest(ModifyDnRequest {
        dn: "ou=people,o=example".into(),
        new_rdn: "ou=staff".into(),
        delete_old: true,
        new_superior: None,
    });
    assert_eq!(code(&mut c, rename).await, 0);
    let (found, r) = c
        .search("ou=staff,o=example", Scope::Sub, "(cn=carol)", &[])
        .await
        .unwrap();
    assert_eq!(
        (r.code, found[0].0.as_str()),
        (0, "cn=carol,ou=staff,o=example")
    );
    let (found, _) = c
        .search(
            "ou=staff,o=example",
            Scope::Base,
            "(objectClass=*)",
            &["ou"],
        )
        .await
        .unwrap();
    assert_eq!(values(&found[0].1, "ou"), vec![b"staff".as_slice()]);
    let (_, r) = c
        .search("ou=people,o=example", Scope::Sub, "(objectClass=*)", &[])
        .await
        .unwrap();
    assert_eq!(r.code, 32);

    assert_eq!(
        code(&mut c, Op::DelRequest("cn=carol,ou=staff,o=example".into())).await,
        0
    );
    assert_eq!(
        code(&mut c, Op::DelRequest("cn=carol,ou=staff,o=example".into())).await,
        32
    );

    // Unknown critical controls are refused; non-critical ones are ignored.
    let search =
        || Client::search_request("o=example", Scope::Base, "(objectClass=*)", &[]).unwrap();
    let control = |critical| proto::Control {
        oid: "1.2.3.4".into(),
        critical,
        value: None,
    };
    c.send(search(), vec![control(true)]).await.unwrap();
    assert!(matches!(
        recv(&mut c).await.op,
        Op::SearchResultDone(LdapResult { code: 12, .. })
    ));
    c.send(search(), vec![control(false)]).await.unwrap();
    assert!(matches!(
        recv(&mut c).await.op,
        Op::SearchResultEntry { .. }
    ));
    assert!(matches!(
        recv(&mut c).await.op,
        Op::SearchResultDone(LdapResult { code: 0, .. })
    ));
}

#[tokio::test]
async fn size_limit_and_paging() {
    let f = start("", "[limits]\nsize_limit = 3").await;
    for i in 0..10 {
        f.srv
            .add_entry(
                &format!("cn=user{i},ou=people,o=example"),
                person(&format!("user{i}")),
                "cn=test",
            )
            .unwrap();
    }
    let mut alice = f.connect(None).await;
    assert_eq!(
        alice.simple_bind(ALICE, "alice-secret").await.unwrap().code,
        0
    );
    let (found, r) = alice
        .search(
            "ou=people,o=example",
            Scope::One,
            "(objectClass=person)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((found.len(), r.code), (3, 4));

    // Paging walks all twelve people, five at a time, for the admin.
    let mut admin = f.admin().await;
    let mut cookie = Vec::new();
    let mut pages = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let req = Client::search_request(
            "ou=people,o=example",
            Scope::One,
            "(objectClass=person)",
            &["cn"],
        )
        .unwrap();
        admin
            .send(
                req,
                vec![
                    PagedResults {
                        size: 5,
                        cookie: cookie.clone(),
                    }
                    .to_control(true),
                ],
            )
            .await
            .unwrap();
        let mut n = 0;
        let done = loop {
            let msg = recv(&mut admin).await;
            match msg.op {
                Op::SearchResultEntry { dn, .. } => {
                    assert!(seen.insert(dn), "entry returned twice");
                    n += 1;
                }
                Op::SearchResultDone(r) => {
                    assert_eq!(r.code, 0);
                    break msg.controls;
                }
                other => panic!("{other:?}"),
            }
        };
        pages.push(n);
        cookie = PagedResults::decode(done[0].value.as_deref().unwrap())
            .unwrap()
            .cookie;
        if cookie.is_empty() {
            break;
        }
    }
    assert_eq!(pages, vec![5, 5, 2]);
    assert_eq!(seen.len(), 12);
}

#[tokio::test]
async fn external_bind_with_ca_issued_certificate() {
    let f = start("client_auth = \"ca\"\nclient_ca = \"ca.pem\"", "").await;
    let subject = |cn| {
        [
            (DnType::OrganizationName, "example"),
            (DnType::OrganizationalUnitName, "people"),
            (DnType::CommonName, cn),
        ]
    };
    leaf(f.dir.path(), "alice", &subject("alice"), Some(&f.pki));
    leaf(f.dir.path(), "mallory", &subject("mallory"), Some(&f.pki));
    leaf(f.dir.path(), "selfsigned", &subject("alice"), None);

    // The certificate subject names alice's entry.
    let mut c = f.connect(Some("alice")).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 0);
    assert_eq!(c.whoami().await.unwrap(), format!("dn:{ALICE}"));

    // Valid certificate, but no such entry.
    let mut c = f.connect(Some("mallory")).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 49);
    assert_eq!(c.whoami().await.unwrap(), "");

    // No certificate at all.
    let mut c = f.connect(None).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 48);

    // A self-signed certificate claiming alice's name fails the handshake.
    let attempt = async {
        let mut c = Client::connect_tls(&f.ldaps, "localhost", f.tls(Some("selfsigned"))).await?;
        c.sasl_external().await
    };
    assert!(attempt.await.is_err());
}

#[tokio::test]
async fn external_bind_with_pinned_certificate() {
    let f = start("client_auth = \"pinned\"", "").await;
    // Self-signed certificates whose subjects mean nothing to the directory.
    let der = leaf(
        f.dir.path(),
        "laptop",
        &[(DnType::CommonName, "alice's laptop")],
        None,
    );
    leaf(
        f.dir.path(),
        "stranger",
        &[(DnType::CommonName, "alice")],
        None,
    );

    let mut c = f.connect(Some("laptop")).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 49);

    // Alice enrolls the certificate on her own entry; now it authenticates.
    let mut alice = f.connect(None).await;
    assert_eq!(
        alice.simple_bind(ALICE, "alice-secret").await.unwrap().code,
        0
    );
    let enroll = Op::ModifyRequest(ModifyRequest {
        dn: ALICE.into(),
        changes: vec![Modification {
            op: ModOp::Add,
            attr: Attribute {
                name: "userCertificate;binary".into(),
                values: vec![der],
            },
        }],
    });
    assert_eq!(code(&mut alice, enroll).await, 0);

    let mut c = f.connect(Some("laptop")).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 0);
    assert_eq!(c.whoami().await.unwrap(), format!("dn:{ALICE}"));

    let mut c = f.connect(Some("stranger")).await;
    assert_eq!(c.sasl_external().await.unwrap().code, 49);
}

#[tokio::test]
async fn ssh_key_bind() {
    let f = start("", "").await;
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let mut admin = f.admin().await;
    let public = key.public_key().to_openssh().unwrap();
    assert_eq!(
        code(&mut admin, replace(ALICE, "sshPublicKey", &[&public])).await,
        0
    );

    let mut c = f.connect(None).await;
    assert_eq!(c.sshsig_bind("u:alice", &key).await.unwrap().code, 0);
    assert_eq!(c.whoami().await.unwrap(), format!("dn:{ALICE}"));
    assert_eq!(
        c.sshsig_bind(&format!("dn:{ALICE}"), &key)
            .await
            .unwrap()
            .code,
        0
    );

    // Wrong key, a user without keys, and an unknown user all fail the same
    // way, after the same challenge.
    for (identity, k) in [("u:alice", &other), ("u:bob", &key), ("u:nobody", &key)] {
        let r = c.sshsig_bind(identity, k).await.unwrap();
        assert_eq!(
            (r.code, r.message.as_str()),
            (49, "invalid credentials"),
            "{identity}"
        );
        assert_eq!(c.whoami().await.unwrap(), "");
    }

    // A signature is bound to the TLS session it was made in. One made over
    // a different session's channel binding (as a relayed one would be) is
    // rejected even though the key, identity and nonce are all right.
    let bind = |creds: Vec<u8>| {
        Op::BindRequest(proto::BindRequest {
            version: 3,
            name: String::new(),
            auth: proto::BindAuth::Sasl {
                mechanism: "X-SSHSIG".into(),
                credentials: Some(creds),
            },
        })
    };
    let mut relay = f.connect(None).await;
    relay.send(bind(b"u:alice".to_vec()), vec![]).await.unwrap();
    let Op::BindResponse { result, sasl_creds } = recv(&mut relay).await.op else {
        panic!()
    };
    assert_eq!(result.code, 14);
    let nonce = sasl_creds.unwrap();
    let signature = ldap_server::sshsig::sign(&key, "u:alice", &nonce, &[0xAA; 32]).unwrap();
    assert_eq!(code(&mut relay, bind(signature)).await, 49);

    // Plain connections are refused before any challenge is issued.
    let mut plain = Client::connect(&f.ldap).await.unwrap();
    assert_eq!(plain.sshsig_bind("u:alice", &key).await.unwrap().code, 13);
}

#[tokio::test]
async fn persistent_search_streams_changes() {
    let f = start("", "").await;
    let mut watcher = f.connect(None).await;
    assert_eq!(
        watcher
            .simple_bind(ALICE, "alice-secret")
            .await
            .unwrap()
            .code,
        0
    );
    let mut admin = f.admin().await;

    let ps = PersistentSearch {
        change_types: 15,
        changes_only: false,
        return_ecs: true,
    };
    let req = Client::search_request(
        "ou=people,o=example",
        Scope::One,
        "(objectClass=person)",
        &["cn", "mail"],
    )
    .unwrap();
    let search_id = watcher.send(req, vec![ps.to_control(true)]).await.unwrap();

    // Initial results (alice and bob), with no change control and no "done".
    for _ in 0..2 {
        let msg = recv(&mut watcher).await;
        assert!(matches!(msg.op, Op::SearchResultEntry { .. }));
        assert!(msg.controls.is_empty());
    }

    async fn next(c: &mut Client) -> (String, Vec<Attribute>, EntryChangeNotification) {
        let msg = recv(c).await;
        let Op::SearchResultEntry { dn, attrs } = msg.op else {
            panic!("{:?}", msg.op)
        };
        let ctl = msg
            .controls
            .iter()
            .find(|c| c.oid == proto::OID_ENTRY_CHANGE_NOTIFICATION)
            .expect("no ECN control");
        (
            dn,
            attrs,
            EntryChangeNotification::decode(ctl.value.as_deref().unwrap()).unwrap(),
        )
    }

    let carol = "cn=carol,ou=people,o=example";
    let mut attrs = person("carol");
    attrs.push(Attribute::new("userPassword", &["carol-secret"]));
    assert_eq!(
        code(
            &mut admin,
            Op::AddRequest {
                dn: carol.into(),
                attrs
            }
        )
        .await,
        0
    );
    let (dn, attrs, ecn) = next(&mut watcher).await;
    assert_eq!(
        (dn.as_str(), ecn.change_type, &ecn.previous_dn),
        (carol, 1, &None)
    );
    assert_eq!(values(&attrs, "cn"), vec![b"carol".as_slice()]);
    let first = ecn.change_number.unwrap();

    // Out of scope (the OU itself) and non-matching changes are not reported.
    assert_eq!(
        code(
            &mut admin,
            replace("ou=people,o=example", "description", &["People"])
        )
        .await,
        0
    );
    assert_eq!(
        code(
            &mut admin,
            replace("o=example", "description", &["Example"])
        )
        .await,
        0
    );

    assert_eq!(
        code(&mut admin, replace(carol, "mail", &["carol@example.com"])).await,
        0
    );
    let (dn, attrs, ecn) = next(&mut watcher).await;
    assert_eq!((dn.as_str(), ecn.change_type), (carol, 4));
    assert_eq!(
        values(&attrs, "mail"),
        vec![b"carol@example.com".as_slice()]
    );
    assert!(ecn.change_number.unwrap() > first);

    let rename = Op::ModifyDnRequest(ModifyDnRequest {
        dn: carol.into(),
        new_rdn: "cn=caroline".into(),
        delete_old: true,
        new_superior: None,
    });
    assert_eq!(code(&mut admin, rename).await, 0);
    let (dn, attrs, ecn) = next(&mut watcher).await;
    assert_eq!(
        (dn.as_str(), ecn.change_type),
        ("cn=caroline,ou=people,o=example", 8)
    );
    assert_eq!(ecn.previous_dn.as_deref(), Some(carol));
    assert_eq!(values(&attrs, "cn"), vec![b"caroline".as_slice()]);

    assert_eq!(
        code(
            &mut admin,
            Op::DelRequest("cn=caroline,ou=people,o=example".into())
        )
        .await,
        0
    );
    let (dn, _, ecn) = next(&mut watcher).await;
    assert_eq!(
        (dn.as_str(), ecn.change_type),
        ("cn=caroline,ou=people,o=example", 2)
    );

    // After an abandon, changes stop flowing and the connection is usable.
    watcher
        .send(Op::AbandonRequest(search_id), vec![])
        .await
        .unwrap();
    assert_eq!(watcher.whoami().await.unwrap(), format!("dn:{ALICE}"));
    assert_eq!(
        code(&mut admin, replace(BOB, "mail", &["bob@example.com"])).await,
        0
    );
    assert_eq!(watcher.whoami().await.unwrap(), format!("dn:{ALICE}"));
}

#[tokio::test]
async fn persistent_search_changes_only_and_type_mask() {
    let f = start("", "").await;
    let mut watcher = f.admin().await;
    let mut admin = f.admin().await;

    // Deletes only, no initial results, no change controls.
    let ps = PersistentSearch {
        change_types: 2,
        changes_only: true,
        return_ecs: false,
    };
    let req = Client::search_request("o=example", Scope::Sub, "(objectClass=*)", &["1.1"]).unwrap();
    watcher.send(req, vec![ps.to_control(true)]).await.unwrap();
    // Make sure the search is registered before changing anything.
    assert_eq!(watcher.whoami().await.unwrap(), format!("dn:{ADMIN}"));

    assert_eq!(
        code(&mut admin, replace(BOB, "mail", &["bob@example.com"])).await,
        0
    );
    assert_eq!(code(&mut admin, Op::DelRequest(BOB.into())).await, 0);
    let msg = recv(&mut watcher).await;
    let Op::SearchResultEntry { dn, attrs } = msg.op else {
        panic!("{:?}", msg.op)
    };
    assert_eq!(dn, BOB);
    assert!(attrs.is_empty() && msg.controls.is_empty());

    // A bind ends the persistent search: later changes are not delivered.
    assert_eq!(watcher.simple_bind(ADMIN, ADMIN_PW).await.unwrap().code, 0);
    assert_eq!(code(&mut admin, Op::DelRequest(ALICE.into())).await, 0);
    assert_eq!(watcher.whoami().await.unwrap(), format!("dn:{ADMIN}"));
}

#[tokio::test]
async fn data_survives_restart() {
    let f = start("", "").await;
    let cfg = f.srv.cfg.clone();
    let mut admin = f.admin().await;
    assert_eq!(
        code(&mut admin, replace(BOB, "mail", &["bob@example.com"])).await,
        0
    );
    drop(admin);

    // Stop the server and wait for it to release the database file.
    let Fixture {
        dir: _dir,
        srv,
        task,
        ..
    } = f;
    task.abort();
    for _ in 0..250 {
        if Arc::strong_count(&srv) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(Arc::strong_count(&srv), 1, "server did not shut down");
    drop(srv);
    let reopened = Server::new(cfg).unwrap();
    let bob = reopened
        .store
        .get(&ldap_server::dn::Dn::parse(BOB).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(bob.values("mail"), [b"bob@example.com".to_vec()]);
}
