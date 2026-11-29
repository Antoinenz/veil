use veil::{client, config, keys, server, BoxError};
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

const USAGE: &str = "veil: a VPN that uses whichever transport is fastest or available

usage:
  veil [tui]                          interactive client (settings and status)
  veil client [--config F]            headless client: local SOCKS5 proxy over the tunnel
  veil sysproxy on|off [host:port]    macOS: switch the system SOCKS proxy (also `p` in the UI)
  veil server --config server.toml    listeners, exits, enrolled clients (see docs/guide/server.md)
  veil server --key-file F [--listen 127.0.0.1:8080] [--token T]
              [--authorized <client-pubkey-hex>]... [--authorized-file F]
              [--upstream-socks host:port]   quick single-listener mode
  veil keygen --key-file F            create a key file and print the public key

Client config: ~/.config/veil/client.toml (url, server_key, token, listen).";

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let key_file = arg(&args, "--key-file").unwrap_or_else(|| "veil.key".into());
    match args.first().map(String::as_str) {
        #[cfg(feature = "tui")]
        None | Some("tui") => veil::tui::run().await?,
        Some("sysproxy") => {
            // veil sysproxy on|off [host:port]   (macOS) clear it with `off` if veil exited without doing so
            let on = match args.get(1).map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                _ => return Err("usage: veil sysproxy on|off [127.0.0.1:1080]".into()),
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
            let kp = keys::load_or_create(&key_file).await?;
            println!("public key: {}", to_hex(&kp.public));
        }
        Some("server") => {
            let (cfg, listen) = if let Some(path) = arg(&args, "--config") {
                server::ServerFile::parse(&std::fs::read_to_string(&path)?)?
                    .into_config()
                    .await?
            } else {
                // Flags-only mode: one listener, optional upstream SOCKS exit.
                let keypair = keys::load_or_create(&key_file).await?;
                let mut cfg = server::Config::new(keypair);
                cfg.token = arg(&args, "--token").unwrap_or_default();
                for k in args_all(&args, "--authorized") {
                    cfg.authorized.insert(key_from_hex(&k)?, None);
                }
                if let Some(f) = arg(&args, "--authorized-file") {
                    cfg.authorized
                        .extend(server::parse_authorized(&std::fs::read_to_string(&f)?)?);
                    cfg.authorized_file = Some(f.into());
                }
                if let Some(addr) = arg(&args, "--upstream-socks") {
                    cfg.exits = veil::exit::Exits::only(veil::exit::Exit::Socks(addr));
                }
                let listen = vec![server::Listen {
                    transport: server::ListenKind::Ws,
                    addr: arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8080".into()),
                    cert: None,
                    key: None,
                }];
                (cfg, listen)
            };
            let mut listeners = Vec::new();
            for l in &listen {
                eprintln!("listening on {} ({:?})", l.addr, l.transport);
                let acceptor = match l.transport {
                    server::ListenKind::Wss => {
                        Some(server::load_tls(l.cert.as_deref(), l.key.as_deref())?)
                    }
                    _ => None,
                };
                listeners.push((l.transport, server::bind(&l.addr).await?, acceptor));
            }
            eprintln!(
                "veil server public key {}; {} enrolled client(s)",
                to_hex(&cfg.keypair.public),
                cfg.authorized.len()
            );
            server::serve_all(listeners, cfg).await?;
        }
        Some("client") => {
            let path = arg(&args, "--config").map_or_else(config::config_path, Into::into);
            let cfg = config::ClientConfig::load(&path)?
                .ok_or_else(|| format!("no config at {}", path.display()))?;
            let keypair = keys::load_or_create(&config::key_path().to_string_lossy()).await?;
            eprintln!("client public key: {}", to_hex(&keypair.public));
            let log = client::Log::new(true);
            let _handle = client::start(cfg, keypair, log, true).await?;
            tokio::signal::ctrl_c().await?;
        }
        _ => eprintln!("{USAGE}"),
    }
    Ok(())
}
