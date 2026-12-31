use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use ldap_server::client::Client;
use ldap_server::config::Config;
use ldap_server::dn::Dn;
use ldap_server::entry::Attribute;
use ldap_server::proto::{EntryChangeNotification, Op, PersistentSearch, Scope};
use ldap_server::server::Server;
use ldap_server::{conn, ldif, password, proto, schema, tls};
use std::io::Read;
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        #[arg(short, long, default_value = "ldap-server.toml")]
        config: PathBuf,
        #[arg(long, default_value = "info")]
        log_level: tracing::Level,
    },
    /// Create the suffix entries and an administrator entry in an empty
    /// directory. The admin password is read from stdin.
    Init {
        #[arg(short, long, default_value = "ldap-server.toml")]
        config: PathBuf,
        /// Administrator DN (default: cn=admin,<first suffix>).
        #[arg(long)]
        admin_dn: Option<String>,
    },
    /// Load LDIF entries directly into the database (server stopped).
    Import {
        #[arg(short, long, default_value = "ldap-server.toml")]
        config: PathBuf,
        file: PathBuf,
    },
    /// Hash a password read from stdin, for use as a userPassword value.
    HashPassword,
    /// Show the identity the server sees after binding.
    Whoami {
        #[command(flatten)]
        conn: ConnArgs,
    },
    /// Search, optionally staying connected to stream changes.
    Search {
        #[command(flatten)]
        conn: ConnArgs,
        #[arg(short, long)]
        base: String,
        #[arg(short, long, default_value = "sub", value_parser = ["base", "one", "sub"])]
        scope: String,
        /// Keep the search open and print changes as they happen
        /// (persistent search).
        #[arg(long)]
        persist: bool,
        /// With --persist: skip the initial results, report changes only.
        #[arg(long, requires = "persist")]
        changes_only: bool,
        #[arg(default_value = "(objectClass=*)")]
        filter: String,
        attrs: Vec<String>,
    },
}

#[derive(Args)]
struct ConnArgs {
    /// ldap://host[:port] or ldaps://host[:port]
    #[arg(short = 'H', long)]
    url: String,
    /// Upgrade an ldap:// connection with StartTLS.
    #[arg(long)]
    starttls: bool,
    /// PEM file of CA certificates the server certificate must chain to.
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Simple bind DN (password is read from --password-file or stdin).
    #[arg(short = 'D', long)]
    bind_dn: Option<String>,
    #[arg(long, requires = "bind_dn")]
    password_file: Option<PathBuf>,
    /// TLS client certificate and key (PEM): bind with SASL EXTERNAL.
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    /// Bind with an SSH key (X-SSHSIG) as this identity: u:<uid> or dn:<DN>.
    #[arg(long, requires = "ssh_key")]
    ssh_identity: Option<String>,
    /// Unencrypted OpenSSH private key file for --ssh-identity.
    #[arg(long, requires = "ssh_identity")]
    ssh_key: Option<PathBuf>,
}

fn read_secret(file: Option<&Path>) -> Result<String> {
    let mut s = String::new();
    match file {
        Some(p) => {
            s = std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
        }
        None => {
            std::io::stdin().read_to_string(&mut s)?;
        }
    }
    let s = s.lines().next().unwrap_or("").to_owned();
    if s.is_empty() {
        bail!("empty password");
    }
    Ok(s)
}

async fn connect(args: &ConnArgs) -> Result<Client> {
    let (tls_from_start, rest) = match args.url.split_once("://") {
        Some(("ldap", r)) => (false, r),
        Some(("ldaps", r)) => (true, r),
        _ => bail!("URL must start with ldap:// or ldaps://"),
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().context("bad port")?),
        None => (rest, if tls_from_start { 636 } else { 389 }),
    };
    let addr = format!("{host}:{port}");
    let wants_tls = tls_from_start || args.starttls;
    let tls_cfg = if wants_tls {
        let ca = args
            .ca
            .as_ref()
            .ok_or_else(|| anyhow!("--ca is required for TLS connections"))?;
        Some(tls::client_config(
            ca,
            args.cert.as_deref().zip(args.key.as_deref()),
        )?)
    } else {
        None
    };
    let mut client = match (&tls_cfg, tls_from_start) {
        (Some(cfg), true) => Client::connect_tls(&addr, host, cfg.clone()).await?,
        _ => Client::connect(&addr).await?,
    };
    if let (Some(cfg), false) = (tls_cfg, tls_from_start) {
        client.start_tls(host, cfg).await?;
    }

    let result = if let Some(identity) = &args.ssh_identity {
        let path = args
            .ssh_key
            .as_ref()
            .ok_or_else(|| anyhow!("--ssh-key is required"))?;
        let key = ssh_key::PrivateKey::read_openssh_file(path)
            .with_context(|| format!("reading {}", path.display()))?;
        if key.is_encrypted() {
            bail!(
                "{} is passphrase-protected; encrypted keys are not supported yet",
                path.display()
            );
        }
        Some(client.sshsig_bind(identity, &key).await?)
    } else if args.cert.is_some() {
        Some(client.sasl_external().await?)
    } else if let Some(dn) = &args.bind_dn {
        Some(
            client
                .simple_bind(dn, &read_secret(args.password_file.as_deref())?)
                .await?,
        )
    } else {
        None
    };
    if let Some(r) = result
        && r.code != 0
    {
        bail!("bind failed: result {} {}", r.code, r.message);
    }
    Ok(client)
}

fn init(config: &Path, admin_dn: Option<String>) -> Result<()> {
    let cfg = Config::load(config)?;
    let srv = Server::new(cfg)?;
    let admin = match admin_dn {
        Some(a) => Dn::parse(&a).map_err(|e| anyhow!(e.message))?,
        None => {
            Dn::parse(&format!("cn=admin,{}", srv.suffixes()[0])).map_err(|e| anyhow!(e.message))?
        }
    };
    let admin_rdn = admin.rdn().ok_or_else(|| anyhow!("admin DN is empty"))?.0[0].clone();
    let pw = read_secret(None)?;
    for suffix in srv.suffixes() {
        let ava = &suffix.rdn().ok_or_else(|| anyhow!("empty suffix"))?.0[0];
        let value = String::from_utf8_lossy(&ava.value).into_owned();
        let classes: &[&str] = match schema::canonical(&ava.attr).as_str() {
            "dc" => &["top", "dcObject", "organization"],
            "o" => &["top", "organization"],
            "ou" => &["top", "organizationalUnit"],
            _ => &["top", "extensibleObject"],
        };
        let mut attrs = vec![
            Attribute::new("objectClass", classes),
            Attribute::new(&ava.attr, &[&value]),
        ];
        if classes.contains(&"dcObject") {
            attrs.push(Attribute::new("o", &[&value]));
        }
        srv.add_entry(&suffix.to_string(), attrs, "cn=init")
            .map_err(|e| anyhow!("creating {suffix}: {}", e.message))?;
        println!("created {suffix}");
    }
    let attrs = vec![
        Attribute::new(
            "objectClass",
            &["top", "organizationalRole", "simpleSecurityObject"],
        ),
        Attribute {
            name: admin_rdn.attr.clone(),
            values: vec![admin_rdn.value.clone()],
        },
        Attribute::new("userPassword", &[&pw]),
    ];
    srv.add_entry(&admin.to_string(), attrs, "cn=init")
        .map_err(|e| anyhow!("creating {admin}: {}", e.message))?;
    println!("created {admin}");
    let key = admin.key();
    let listed = srv
        .cfg
        .access
        .admins
        .iter()
        .any(|a| Dn::parse(a).is_ok_and(|d| d.key() == key));
    if !listed {
        println!(
            "note: add \"{admin}\" to access.admins in {} to give it administrator rights",
            config.display()
        );
    }
    Ok(())
}

fn import(config: &Path, file: &Path) -> Result<()> {
    let srv = Server::new(Config::load(config)?)?;
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let mut entries = ldif::parse(&text)?;
    // Parents before children, whatever the order in the file.
    entries.sort_by_key(|e| Dn::parse(&e.dn).map(|d| d.0.len()).unwrap_or(usize::MAX));
    let (mut added, mut failed) = (0, 0);
    for mut e in entries {
        // Server-maintained attributes from another server's export are
        // regenerated rather than imported.
        e.attrs.retain(|a| {
            let c = schema::canonical(&a.name);
            !schema::is_operational(&c) && c != "entrycsn" && c != "contextcsn"
        });
        match srv.add_entry(&e.dn, e.attrs, "cn=import") {
            Ok(()) => added += 1,
            Err(err) => {
                failed += 1;
                eprintln!("{}: {}", e.dn, err.message);
            }
        }
    }
    println!("imported {added} entries, {failed} failed");
    if failed > 0 {
        bail!("some entries were not imported");
    }
    Ok(())
}

async fn serve(config: &Path) -> Result<()> {
    let cfg = Config::load(config)?;
    let srv = Server::new(cfg)?;
    let bind = async |addr: &Option<String>, what: &str| -> Result<Option<TcpListener>> {
        match addr {
            Some(a) => {
                let l = TcpListener::bind(a)
                    .await
                    .with_context(|| format!("binding {what} listener on {a}"))?;
                tracing::info!("listening for {what} on {}", l.local_addr()?);
                Ok(Some(l))
            }
            None => Ok(None),
        }
    };
    let ldap = bind(&srv.cfg.listen.ldap, "ldap").await?;
    let ldaps = bind(&srv.cfg.listen.ldaps, "ldaps").await?;
    tokio::select! {
        r = conn::serve(srv, ldap, ldaps) => r,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down");
            Ok(())
        }
    }
}

async fn search(
    conn: &ConnArgs,
    base: &str,
    scope: &str,
    persist: bool,
    changes_only: bool,
    filter: &str,
    attrs: &[String],
) -> Result<()> {
    let mut client = connect(conn).await?;
    let scope = match scope {
        "base" => Scope::Base,
        "one" => Scope::One,
        _ => Scope::Sub,
    };
    let attrs: Vec<&str> = attrs.iter().map(String::as_str).collect();
    let controls = if persist {
        vec![
            PersistentSearch {
                change_types: 15,
                changes_only,
                return_ecs: true,
            }
            .to_control(true),
        ]
    } else {
        Vec::new()
    };
    client
        .send(
            Client::search_request(base, scope, filter, &attrs)?,
            controls,
        )
        .await?;
    loop {
        let msg = client.recv().await?;
        match msg.op {
            Op::SearchResultEntry { dn, attrs } => {
                let ecn = msg
                    .controls
                    .iter()
                    .find(|c| c.oid == proto::OID_ENTRY_CHANGE_NOTIFICATION);
                if let Some(ecn) =
                    ecn.and_then(|c| EntryChangeNotification::decode(c.value.as_deref()?).ok())
                {
                    let kind = match ecn.change_type {
                        1 => "add",
                        2 => "delete",
                        4 => "modify",
                        8 => "modDN",
                        _ => "unknown",
                    };
                    println!(
                        "# change: {kind}{}",
                        ecn.change_number
                            .map(|n| format!(" (#{n})"))
                            .unwrap_or_default()
                    );
                    if let Some(prev) = ecn.previous_dn {
                        println!("# previous DN: {prev}");
                    }
                }
                println!("{}", ldif::format(&dn, &attrs));
            }
            Op::SearchResultDone(r) if r.code == 0 => return Ok(()),
            Op::SearchResultDone(r) => bail!("search failed: result {} {}", r.code, r.message),
            other => bail!("unexpected response: {other:?}"),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve { config, log_level } => {
            tracing_subscriber::fmt().with_max_level(log_level).init();
            serve(&config).await
        }
        Command::Init { config, admin_dn } => init(&config, admin_dn),
        Command::Import { config, file } => import(&config, &file),
        Command::HashPassword => {
            let hashed = password::hash(read_secret(None)?.as_bytes()).map_err(|e| anyhow!(e))?;
            println!("{}", String::from_utf8_lossy(&hashed));
            Ok(())
        }
        Command::Whoami { conn } => {
            let mut client = connect(&conn).await?;
            let who = client.whoami().await?;
            println!("{}", if who.is_empty() { "anonymous" } else { &who });
            Ok(())
        }
        Command::Search {
            conn,
            base,
            scope,
            persist,
            changes_only,
            filter,
            attrs,
        } => search(&conn, &base, &scope, persist, changes_only, &filter, &attrs).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pages in man/, generated from the CLI definition: one for the
    /// program and one per subcommand. Returns (file name, contents).
    fn man_pages() -> Vec<(String, String)> {
        use clap::CommandFactory;
        use clap_mangen::Man;

        // Leave the version out so version bumps don't require regenerating,
        // and drop `help`, which would point at a page that doesn't exist.
        let mut cmd = Cli::command().version(None).disable_help_subcommand(true);
        cmd.build();
        std::iter::once(&cmd)
            .chain(cmd.get_subcommands())
            .map(|c| {
                let man = Man::new(c.clone());
                let mut buf = Vec::new();
                man.render(&mut buf).unwrap();
                (man.get_filename(), String::from_utf8(buf).unwrap())
            })
            .collect()
    }

    /// Fails if man/ is stale; regenerate with
    /// `LDAP_SERVER_UPDATE_MAN=1 cargo test man_pages` and commit the result.
    #[test]
    fn man_pages_are_up_to_date() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("man");
        let pages = man_pages();
        if std::env::var_os("LDAP_SERVER_UPDATE_MAN").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            for entry in std::fs::read_dir(&dir).unwrap() {
                std::fs::remove_file(entry.unwrap().path()).unwrap();
            }
            for (name, page) in &pages {
                std::fs::write(dir.join(name), page).unwrap();
            }
        }
        let mut committed: Vec<String> = std::fs::read_dir(&dir)
            .map(|d| {
                d.map(|e| e.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        committed.sort();
        let mut expected: Vec<String> = pages.iter().map(|(n, _)| n.clone()).collect();
        expected.sort();
        let hint = "run `LDAP_SERVER_UPDATE_MAN=1 cargo test man_pages` and commit man/";
        assert_eq!(committed, expected, "man/ has the wrong files; {hint}");
        for (name, page) in &pages {
            let on_disk = std::fs::read_to_string(dir.join(name)).unwrap();
            assert!(on_disk == *page, "man/{name} is out of date; {hint}");
        }
    }
}
