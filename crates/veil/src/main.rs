use std::collections::HashSet;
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

const USAGE: &str = "veil: a VPN that hides in a WebSocket

usage:
  veil [tui]                          interactive client (settings and status)
  veil client [--config F]            headless client: local SOCKS5 proxy over the tunnel
  veil server --key-file F [--listen 127.0.0.1:8080] [--token T]
              [--authorized <client-pubkey-hex>]... [--authorized-file F]
              [--upstream-socks host:port]
  veil keygen --key-file F            create a key file and print the public key

Client config: ~/.config/veil/client.toml (url, server_key, token, listen).";

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let key_file = arg(&args, "--key-file").unwrap_or_else(|| "veil.key".into());
    match args.first().map(String::as_str) {
        #[cfg(feature = "tui")]
        None | Some("tui") => veil::tui::run().await?,
        Some("keygen") => {
            let kp = keys::load_or_create(&key_file).await?;
            println!("public key: {}", to_hex(&kp.public));
        }
        Some("server") => {
            let keypair = keys::load_or_create(&key_file).await?;
            let mut authorized: HashSet<_> = args_all(&args, "--authorized")
                .iter()
                .map(|s| key_from_hex(s))
                .collect::<Result<_, _>>()?;
            if let Some(f) = arg(&args, "--authorized-file") {
                for line in std::fs::read_to_string(f)?.lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    if !line.is_empty() {
                        authorized.insert(key_from_hex(line)?);
                    }
                }
            }
            let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8080".into());
            let listener = server::bind(&listen).await?;
            eprintln!(
                "veil server on {listen}; public key {}; {} enrolled client(s)",
                to_hex(&keypair.public),
                authorized.len()
            );
            let token = arg(&args, "--token").unwrap_or_default();
            let upstream_socks = arg(&args, "--upstream-socks");
            server::serve(
                listener,
                server::Config {
                    keypair,
                    token,
                    authorized,
                    upstream_socks,
                },
            )
            .await?;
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
