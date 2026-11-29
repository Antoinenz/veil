use std::{collections::HashSet, time::Instant};
use veil::{client, keys, server, BoxError};
use veil_proto::{key_from_hex, to_hex};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == name).map(|w| w[1].clone()).collect()
}

const USAGE: &str = "usage:
  veil keygen   --key-file F
  veil server   --key-file F [--listen 127.0.0.1:8080] [--token T] --authorized <client-pubkey-hex>...
  veil bench    --key-file F --url ws://HOST:PORT/ --server-key <hex> [--token T] [--count N] [--size B]";

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let key_file = arg(&args, "--key-file").unwrap_or_else(|| "veil.key".into());
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let kp = keys::load_or_create(&key_file).await?;
            println!("public key: {}", to_hex(&kp.public));
        }
        Some("server") => {
            let keypair = keys::load_or_create(&key_file).await?;
            let authorized: HashSet<_> = args_all(&args, "--authorized")
                .iter()
                .map(|s| key_from_hex(s))
                .collect::<Result<_, _>>()?;
            let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:8080".into());
            let listener = server::bind(&listen).await?;
            eprintln!("veil server on {listen}; public key {}", to_hex(&keypair.public));
            let token = arg(&args, "--token").unwrap_or_default();
            server::serve(listener, server::Config { keypair, token, authorized }).await?;
        }
        Some("bench") => {
            let me = keys::load_or_create(&key_file).await?;
            let url = arg(&args, "--url").ok_or(USAGE)?;
            let server_key = key_from_hex(&arg(&args, "--server-key").ok_or(USAGE)?)?;
            let token = arg(&args, "--token").unwrap_or_default();
            let count: usize = arg(&args, "--count").map_or(Ok(20000), |s| s.parse())?;
            let size: usize = arg(&args, "--size").map_or(Ok(1400), |s| s.parse())?;
            let mut c = client::connect(&url, &token, &me, &server_key).await?;
            let pkt = vec![0x5au8; size];
            let t = Instant::now();
            for _ in 0..count {
                c.send(&pkt).await?;
                let back = c.recv().await?.ok_or("closed")?;
                assert_eq!(back, pkt);
            }
            let secs = t.elapsed().as_secs_f64();
            let mbps = (count * size * 2 * 8) as f64 / secs / 1e6;
            println!("{count} x {size}B round trips in {secs:.2}s  ({mbps:.0} Mbit/s each way-combined, sequential)");
        }
        _ => eprintln!("{USAGE}"),
    }
    Ok(())
}
