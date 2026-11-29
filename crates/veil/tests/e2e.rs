//! End to end: veil server + client + local SOCKS5 proxy, carrying real TCP.

use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use veil::{
    client::{self, Log, State},
    config::ClientConfig,
    server,
};
use veil_proto::{to_hex, Keypair};

struct Rig {
    ws_url: String,
    server_key: Keypair,
    client_key: Keypair,
}

async fn start_server(token: &str, upstream: Option<String>) -> Rig {
    let server_key = Keypair::generate().unwrap();
    let client_key = Keypair::generate().unwrap();
    let listener = server::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = server::Config {
        keypair: server_key.clone(),
        token: token.into(),
        authorized: HashSet::from([client_key.public]),
        authorized_file: None,
        upstream_socks: upstream,
    };
    tokio::spawn(server::serve(listener, cfg));
    Rig {
        ws_url: format!("ws://{addr}/"),
        server_key,
        client_key,
    }
}

/// A TCP server that echoes everything back.
async fn echo_server() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn start_client(rig: &Rig, token: &str) -> client::Handle {
    let cfg = ClientConfig {
        url: rig.ws_url.clone(),
        server_key: to_hex(&rig.server_key.public),
        token: token.into(),
        listen: "127.0.0.1:0".into(),
    };
    let h = client::start(cfg, rig.client_key.clone(), Log::new(false), true)
        .await
        .unwrap();
    let mut st = h.status.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        st.wait_for(|s| s.state == State::Connected),
    )
    .await
    .expect("client connects")
    .unwrap();
    h
}

/// SOCKS5 CONNECT to an IPv4 address; returns the stream and the reply code.
async fn socks_connect(
    proxy: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    let std::net::IpAddr::V4(ip) = target.ip() else {
        panic!()
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    (s, rep[1])
}

#[tokio::test]
async fn proxies_tcp_through_tunnel() {
    let echo = echo_server().await;
    let rig = start_server("sekret", None).await;
    let h = start_client(&rig, "sekret").await;

    let (mut s, code) = socks_connect(h.socks_addr, echo).await;
    assert_eq!(code, 0);
    s.write_all(b"hello veil").await.unwrap();
    let mut buf = [0u8; 10];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello veil");
}

#[tokio::test]
async fn bulk_transfer_and_concurrent_streams() {
    let echo = echo_server().await;
    let rig = start_server("", None).await;
    let h = Arc::new(start_client(&rig, "").await);

    // 4 streams x 3 MB each, well past the 256 KB window, so flow control is exercised.
    let mut tasks = vec![];
    for n in 0..4u8 {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            let (s, code) = socks_connect(h.socks_addr, echo).await;
            assert_eq!(code, 0);
            let (mut r, mut w) = s.into_split();
            let data: Vec<u8> = (0..3_000_000u32)
                .map(|i| (i as u8).wrapping_add(n))
                .collect();
            let want = data.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&data).await.unwrap();
                w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            writer.await.unwrap();
            assert!(got == want, "stream {n} corrupted");
        }));
    }
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(30), t)
            .await
            .expect("no stall")
            .unwrap();
    }
}

#[tokio::test]
async fn refused_target_reports_error() {
    let rig = start_server("", None).await;
    let h = start_client(&rig, "").await;
    // A port nothing listens on.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let (_, code) = socks_connect(h.socks_addr, dead).await;
    assert_eq!(code, 5, "connection refused");
}

#[tokio::test]
async fn chains_through_upstream_socks() {
    // server -> (upstream veil client's SOCKS) is overkill; use a second veil pair as the upstream proxy.
    let echo = echo_server().await;
    let rig_a = start_server("", None).await;
    let up = start_client(&rig_a, "").await;
    let rig_b = start_server("", Some(up.socks_addr.to_string())).await;
    let h = start_client(&rig_b, "").await;

    let (mut s, code) = socks_connect(h.socks_addr, echo).await;
    assert_eq!(code, 0);
    s.write_all(b"two hops").await.unwrap();
    let mut buf = [0u8; 8];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"two hops");
}

#[tokio::test]
async fn wrong_token_gets_decoy_and_never_connects() {
    let rig = start_server("sekret", None).await;
    let r = veil::client::dial(&rig.ws_url, "nope", &rig.client_key, &rig.server_key.public).await;
    assert!(r.is_err());
    let r = veil::client::dial(&rig.ws_url, "", &rig.client_key, &rig.server_key.public).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn unenrolled_device_is_dropped() {
    let rig = start_server("", None).await;
    let stranger = Keypair::generate().unwrap();
    let r = veil::client::dial(&rig.ws_url, "", &stranger, &rig.server_key.public).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn wrong_pinned_server_key_fails() {
    let rig = start_server("", None).await;
    let other = Keypair::generate().unwrap();
    let r = veil::client::dial(&rig.ws_url, "", &rig.client_key, &other.public).await;
    assert!(r.is_err());
}

#[tokio::test]
async fn disabled_client_closes_connection_and_reconnects() {
    let echo = echo_server().await;
    let rig = start_server("", None).await;
    let h = start_client(&rig, "").await;
    h.set_enabled(false);
    let mut st = h.status.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        st.wait_for(|s| s.state == State::Off),
    )
    .await
    .unwrap()
    .unwrap();
    let (_, code) = socks_connect(h.socks_addr, echo).await;
    assert_ne!(code, 0, "no connection while off");
    h.set_enabled(true);
    tokio::time::timeout(
        Duration::from_secs(5),
        st.wait_for(|s| s.state == State::Connected),
    )
    .await
    .unwrap()
    .unwrap();
    let (_, code) = socks_connect(h.socks_addr, echo).await;
    assert_eq!(code, 0);
}

#[tokio::test]
async fn authorized_file_is_reread_per_connection() {
    let server_key = Keypair::generate().unwrap();
    let late = Keypair::generate().unwrap();
    let path = std::env::temp_dir().join(format!("veil-authz-{}", std::process::id()));
    std::fs::write(&path, "# nobody yet\n").unwrap();
    let listener = server::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let cfg = server::Config {
        keypair: server_key.clone(),
        token: String::new(),
        authorized: HashSet::new(),
        authorized_file: Some(path.clone()),
        upstream_socks: None,
    };
    tokio::spawn(server::serve(listener, cfg));
    assert!(veil::client::dial(&url, "", &late, &server_key.public)
        .await
        .is_err());
    std::fs::write(&path, format!("{} # my mac\n", to_hex(&late.public))).unwrap();
    assert!(veil::client::dial(&url, "", &late, &server_key.public)
        .await
        .is_ok());
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn plain_http_gets_decoy_page() {
    let rig = start_server("sekret", None).await;
    let addr = rig
        .ws_url
        .trim_start_matches("ws://")
        .trim_end_matches('/')
        .to_string();
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(resp.contains("It works."));
}
