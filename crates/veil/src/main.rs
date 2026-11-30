use std::path::PathBuf;
use veil::{admin, client, config, keys, server, BoxError};
use veil_proto::{key_from_hex, to_hex};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}
fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}
/// The first argument after the subcommand words that is not a `--flag` or its value.
fn positional(args: &[String], skip: usize) -> Option<String> {
    let mut i = skip;
    while i < args.len() {
        if args[i].starts_with("--") {
            i += if matches!(args[i].as_str(), "--force") {
                1
            } else {
                2
            };
        } else {
            return Some(args[i].clone());
        }
    }
    None
}

const USAGE: &str = "veil: a VPN that uses whichever transport is fastest or available

Using it (client):
  veil                         interactive client: connect, switch exit (e), system proxy (p)
  veil add <invite>            set up this device from an invite (also pasteable in the UI)
  veil client                  headless client: a local SOCKS5 proxy over the tunnel
  veil sysproxy on|off|status  macOS: switch the system SOCKS proxy, or show it
  veil logs [--all]            show the client's log (errors in full) and where it is

Running a server:
  veil server init --domain vpn.example.com     first-time setup (keys, config, token)
  veil server run                               start it
  veil server invite [--name mac] [--exits a,b] [--hours 24]   make a one-time invite
  veil server clients                           list enrolled devices
  veil server revoke <name-or-key>              remove a device
  veil server check                             test every exit: where does traffic leave from?
  veil server service                           print a systemd unit
  (the server's files live in /etc/veil or ~/.config/veil-server; pick with --config or $VEIL_SERVER_DIR)

Other:
  veil keygen --key-file F     create a key file and print the public key

Docs: docs/guide/quickstart.md";

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("veil: {e}");
        std::process::exit(1);
    }
}

fn server_config_path(args: &[String]) -> PathBuf {
    arg(args, "--config").map_or_else(|| admin::default_dir().join("server.toml"), Into::into)
}

async fn run() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        #[cfg(feature = "tui")]
        None | Some("tui") => veil::tui::run().await?,
        #[cfg(not(feature = "tui"))]
        None => eprintln!("{USAGE}"),
        Some("add") => add(&args)?,
        Some("sysproxy") => {
            // veil sysproxy on|off [host:port]   (macOS) clear it with `off` if veil exited without doing so
            let on = match args.get(1).map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                Some("status") => {
                    match veil::sysproxy::status()? {
                        Some(a) => println!("system SOCKS proxy is on: {a}"),
                        None => println!("system SOCKS proxy is off"),
                    }
                    return Ok(());
                }
                _ => return Err("usage: veil sysproxy on|off|status [127.0.0.1:1080]".into()),
            };
            let addr = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "127.0.0.1:1080".into());
            let (host, port) = addr.rsplit_once(':').ok_or("address must be host:port")?;
            let done = veil::sysproxy::set(on, host, port.parse()?)?;
            println!(
                "system SOCKS proxy {} for: {}",
                if on { "on" } else { "off" },
                done.join(", ")
            );
        }
        Some("keygen") => {
            let kp = keys::load_or_create(
                &arg(&args, "--key-file").unwrap_or_else(|| "veil.key".into()),
            )
            .await?;
            println!("public key: {}", to_hex(&kp.public));
        }
        Some("server") => server_cmd(&args).await?,
        Some("logs") => {
            let path = config::log_path();
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("no log at {} yet ({e})", path.display()))?;
            let lines: Vec<&str> = text.lines().collect();
            let from = if flag(&args, "--all") {
                0
            } else {
                lines.len().saturating_sub(200)
            };
            for l in &lines[from..] {
                println!("{l}");
            }
            eprintln!(
                "\n(log file: {}; older: {}.1)",
                path.display(),
                path.display()
            );
        }
        Some("client") => {
            let path = arg(&args, "--config").map_or_else(config::config_path, Into::into);
            let cfg = config::ClientConfig::load(&path)?.ok_or_else(|| {
                format!(
                    "no config at {}: run `veil add <invite>` first",
                    path.display()
                )
            })?;
            let keypair = keys::load_or_create(&config::key_path().to_string_lossy()).await?;
            eprintln!("client public key: {}", to_hex(&keypair.public));
            let log = client::Log::with_file(true, config::log_path());
            let _handle = client::start(cfg, keypair, log, true).await?;
            tokio::signal::ctrl_c().await?;
        }
        _ => eprintln!("{USAGE}"),
    }
    Ok(())
}

/// `veil add <invite>`: write client.toml from an invite.
fn add(args: &[String]) -> Result<(), BoxError> {
    let text = positional(args, 1)
        .ok_or("usage: veil add <invite>   (the veil1:... text from `veil server invite`)")?;
    let inv = config::Invite::parse(&text)?;
    let path = config::config_path();
    if path.exists() && !flag(args, "--force") {
        return Err(format!(
            "{} already exists; use --force to replace it",
            path.display()
        )
        .into());
    }
    let name = if inv.name.is_empty() {
        inv.url.clone()
    } else {
        inv.name.clone()
    };
    inv.into_config().save(&path)?;
    println!("Added {name}. Run `veil` to connect.");
    Ok(())
}

async fn server_cmd(args: &[String]) -> Result<(), BoxError> {
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    match sub {
        "init" => {
            let domain = arg(args, "--domain").ok_or("usage: veil server init --domain vpn.example.com [--dir DIR] [--listen 127.0.0.1:8080]")?;
            let dir = arg(args, "--dir").map_or_else(admin::default_dir, Into::into);
            let listen = arg(args, "--listen").unwrap_or_else(|| "127.0.0.1:8080".into());
            let out = admin::init(&dir, &domain, &listen, flag(args, "--force")).await?;
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "veil".into());
            println!("Server set up in {}\n", dir.display());
            println!("  public key   {}", out.public_key);
            println!("  public URL   {}", out.public_url);
            println!("  config       {}\n", out.config.display());
            println!("Next:");
            println!(
                "  1. Start it                 {exe} server run --config {}",
                out.config.display()
            );
            println!("     (or as a service:        {exe} server service --config {} | sudo tee /etc/systemd/system/veil-server.service)", out.config.display());
            println!("  2. Make {domain} reach it   Cloudflare Tunnel: public hostname {domain} -> http://{listen}");
            println!("  3. Enrol a device           {exe} server invite --name my-laptop");
            println!(
                "  4. Add exits (web host, home LAN, another VPS) in {}, then test them:",
                out.config.display()
            );
            println!(
                "                              {exe} server check --config {}",
                out.config.display()
            );
        }
        "invite" => {
            let path = server_config_path(args);
            let file = server::ServerFile::load(&path)?;
            let name = arg(args, "--name").unwrap_or_else(|| "device".into());
            let hours: u64 = arg(args, "--hours").map_or(Ok(24), |h| h.parse())?;
            let exits = arg(args, "--exits").map(|e| {
                e.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            });
            let (inv, rec) = admin::make_invite(&file, &name, exits, hours).await?;
            println!(
                "Invite for \"{name}\" (one use, valid {hours} h, until {}):\n",
                admin::date(rec.expires)
            );
            println!("  {}\n", inv.encode());
            println!(
                "On the device, run  veil add '<the line above>'  or paste it into the veil UI."
            );
            match &rec.exits {
                Some(e) => println!("This device may use the exits: {}", e.join(", ")),
                None => println!("This device may use every exit."),
            }
        }
        "clients" => {
            let path = server_config_path(args);
            let file = server::ServerFile::load(&path)?;
            let auth = file.resolve(
                file.authorized_file
                    .as_deref()
                    .ok_or("no authorized_file in server.toml")?,
            );
            let list = admin::list_clients(&auth);
            if list.is_empty() {
                println!("No devices enrolled yet. Make an invite with: veil server invite --name my-laptop");
            }
            for c in list {
                let exits = c
                    .exits
                    .map_or("all exits".into(), |e| format!("exits: {}", e.join(", ")));
                println!(
                    "{}…  {:<12}  {}",
                    c.key.get(..12).unwrap_or(&c.key),
                    exits,
                    c.name
                );
            }
            if let Some(inv) = file.invites_file.as_deref() {
                for r in admin::pending_invites(&file.resolve(inv)) {
                    println!(
                        "(pending invite for {:?}, expires {})",
                        r.name,
                        admin::date(r.expires)
                    );
                }
            }
        }
        "revoke" => {
            let sel = positional(args, 2)
                .ok_or("usage: veil server revoke <device name or key prefix>")?;
            let file = server::ServerFile::load(&server_config_path(args))?;
            let auth = file.resolve(
                file.authorized_file
                    .as_deref()
                    .ok_or("no authorized_file in server.toml")?,
            );
            let removed = admin::revoke(&auth, &sel)?;
            match removed.first() {
                Some(c) => println!("Revoked {} ({}). Its open session is cut within seconds and it cannot reconnect.", &c.key[..12.min(c.key.len())], c.name),
                None => return Err(format!("no enrolled device matches {sel:?} (see `veil server clients`)").into()),
            }
        }
        "check" => {
            let ok = admin::check(&server_config_path(args)).await?;
            if !ok {
                std::process::exit(1);
            }
        }
        "service" => {
            let path = std::fs::canonicalize(server_config_path(args))
                .unwrap_or_else(|_| server_config_path(args));
            let exe = std::env::current_exe()?;
            print!("{}", admin::service_unit(&exe, &path));
        }
        "run" => run_server(args, true).await?,
        _ => run_server(args, false).await?, // `veil server --config F` / flags mode
    }
    Ok(())
}

async fn run_server(args: &[String], explicit: bool) -> Result<(), BoxError> {
    let flags_mode = !explicit && arg(args, "--config").is_none();
    let (cfg, listen) = if flags_mode
        && (arg(args, "--key-file").is_some() || arg(args, "--listen").is_some())
    {
        // Quick mode: one listener, optional upstream SOCKS exit.
        let keypair =
            keys::load_or_create(&arg(args, "--key-file").unwrap_or_else(|| "veil.key".into()))
                .await?;
        let mut cfg = server::Config::new(keypair.clone());
        cfg.token = arg(args, "--token").unwrap_or_default();
        for k in args_all(args, "--authorized") {
            cfg.authorized.insert(key_from_hex(&k)?, None);
        }
        if let Some(f) = arg(args, "--authorized-file") {
            cfg.authorized
                .extend(server::parse_authorized(&std::fs::read_to_string(&f)?)?);
            cfg.authorized_file = Some(f.into());
        }
        cfg.exits = match arg(args, "--upstream-socks") {
            Some(addr) => veil::exit::Exits::only(veil::exit::Exit::socks(addr)),
            None => veil::exit::Exits::build(&Default::default(), None, &keypair)?,
        };
        let listen = vec![server::Listen {
            transport: server::ListenKind::Ws,
            addr: arg(args, "--listen").unwrap_or_else(|| "127.0.0.1:8080".into()),
            cert: None,
            key: None,
        }];
        (cfg, listen)
    } else if !explicit && !flags_mode && arg(args, "--config").is_none() {
        eprintln!("{USAGE}");
        return Ok(());
    } else {
        let path = server_config_path(args);
        if !path.exists() {
            return Err(format!(
                "no server config at {}. Set one up with: veil server init --domain vpn.example.com",
                path.display()
            )
            .into());
        }
        server::ServerFile::load(&path)?.into_config().await?
    };
    let mut listeners = Vec::new();
    for l in &listen {
        let acceptor = match l.transport {
            server::ListenKind::Wss => Some(server::load_tls(l.cert.as_deref(), l.key.as_deref())?),
            _ => None,
        };
        let bound = server::bind(&l.addr)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", l.addr))?;
        eprintln!("listening on {} ({:?})", l.addr, l.transport);
        listeners.push((l.transport, bound, acceptor));
    }
    eprintln!("server public key {}", to_hex(&cfg.keypair.public));
    eprintln!("exits: {}", cfg.exits.names().join(", "));
    eprintln!(
        "{} device(s) enrolled{}",
        cfg.authorized_file
            .as_deref()
            .map_or(cfg.authorized.len(), |p| admin::list_clients(p).len()),
        if cfg.invites_file.is_some() {
            "; invites enabled"
        } else {
            ""
        }
    );
    server::serve_all(listeners, cfg).await?;
    Ok(())
}
