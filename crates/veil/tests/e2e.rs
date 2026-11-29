//! End to end: veil server + client + local SOCKS5 proxy, carrying real TCP.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use veil::{
    client::{self, Log, State},
    config::{ClientConfig, Endpoint, Hop},
    exit::{Exit, ExitSpec, Exits},
    mux::Target,
    server,
    transport::{
        select::{connect_hop, Memory},
        Underlay,
    },
};
use veil_proto::{to_hex, Keypair};

struct Rig {
    ws_url: String,
    tcp_addr: String,
    server_key: Keypair,
    client_key: Keypair,
}

impl Rig {
    fn hop(&self, endpoints: Vec<Endpoint>, token: &str) -> Hop {
        Hop {
            key: to_hex(&self.server_key.public),
            token: token.into(),
            endpoint: endpoints,
        }
    }
}

async fn start_server(token: &str, exits: Exits) -> Rig {
    let client_key = Keypair::generate().unwrap();
    let mut cfg = server::Config::new(Keypair::generate().unwrap());
    cfg.token = token.into();
    cfg.authorized.insert(client_key.public, None);
    cfg.exits = exits;
    start_server_with(cfg, client_key).await
}

async fn start_server_with(cfg: server::Config, client_key: Keypair) -> Rig {
    let ws = server::bind("127.0.0.1:0").await.unwrap();
    let tcp = server::bind("127.0.0.1:0").await.unwrap();
    let rig = Rig {
        ws_url: format!("ws://{}/", ws.local_addr().unwrap()),
        tcp_addr: tcp.local_addr().unwrap().to_string(),
        server_key: cfg.keypair.clone(),
        client_key,
    };
    tokio::spawn(server::serve(ws, cfg.clone()));
    tokio::spawn(server::serve_tcp(tcp, cfg));
    rig
}

/// A TCP server that echoes everything back.
async fn echo_server() -> SocketAddr {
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

/// A SOCKS5 proxy that records every target it is asked to reach.
struct SpyProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn spy_proxy() -> SpyProxy {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = l.accept().await.unwrap();
            let seen = s2.clone();
            tokio::spawn(async move {
                let Ok(target) = veil::socks::accept(&mut c).await else {
                    return;
                };
                seen.lock().unwrap().push(target.to_string());
                let Ok(mut up) = (match &target {
                    Target::Ip(ip, p) => TcpStream::connect((*ip, *p)).await,
                    Target::Domain(d, p) => TcpStream::connect((d.as_str(), *p)).await,
                }) else {
                    let _ = veil::socks::reply(&mut c, veil::socks::REP_REFUSED).await;
                    return;
                };
                let _ = veil::socks::reply(&mut c, 0).await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    SpyProxy { addr, seen }
}

async fn start_client_cfg(cfg: ClientConfig, key: &Keypair) -> client::Handle {
    let h = client::start(cfg, key.clone(), Log::new(false), true)
        .await
        .unwrap();
    let mut st = h.status.clone();
    tokio::time::timeout(
        Duration::from_secs(10),
        st.wait_for(|s| s.state == State::Connected),
    )
    .await
    .expect("client connects")
    .unwrap();
    h
}

async fn start_client(rig: &Rig, token: &str) -> client::Handle {
    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        ca_file: None,
        hops: vec![rig.hop(vec![Endpoint::ws(&rig.ws_url)], token)],
    };
    start_client_cfg(cfg, &rig.client_key).await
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

/// Attempt a handshake only (no client engine), returning whether the server let us in.
async fn can_connect(
    rig: &Rig,
    endpoint: Endpoint,
    token: &str,
    me: &Keypair,
    pinned: &Keypair,
) -> bool {
    let hop = Hop {
        key: to_hex(&pinned.public),
        token: token.into(),
        endpoint: vec![endpoint],
    };
    connect_hop(&hop, 0, &Underlay::Direct, me, &Memory::default(), None)
        .await
        .is_ok()
        && !rig.ws_url.is_empty()
}

async fn echo_roundtrip(h: &client::Handle, echo: SocketAddr, msg: &[u8]) {
    let (mut s, code) = socks_connect(h.socks_addr, echo).await;
    assert_eq!(code, 0);
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, msg);
}

#[tokio::test]
async fn proxies_tcp_through_tunnel() {
    let echo = echo_server().await;
    let rig = start_server("sekret", Exits::direct()).await;
    let h = start_client(&rig, "sekret").await;
    echo_roundtrip(&h, echo, b"hello veil").await;
}

#[tokio::test]
async fn raw_tcp_transport_works() {
    let echo = echo_server().await;
    let rig = start_server("", Exits::direct()).await;
    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        ca_file: None,
        hops: vec![rig.hop(vec![Endpoint::tcp(&rig.tcp_addr)], "")],
    };
    let h = start_client_cfg(cfg, &rig.client_key).await;
    echo_roundtrip(&h, echo, b"over raw tcp").await;
}

#[tokio::test]
async fn bulk_transfer_and_concurrent_streams() {
    let echo = echo_server().await;
    let rig = start_server("", Exits::direct()).await;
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
        tokio::time::timeout(Duration::from_secs(60), t)
            .await
            .expect("no stall")
            .unwrap();
    }
}

#[tokio::test]
async fn refused_target_reports_error() {
    let rig = start_server("", Exits::direct()).await;
    let h = start_client(&rig, "").await;
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let (_, code) = socks_connect(h.socks_addr, dead).await;
    assert_eq!(code, 5, "connection refused");
}

#[tokio::test]
async fn falls_back_to_a_working_endpoint() {
    // First endpoint is dead (a closed port); the second works. Whichever
    // wins is remembered and tried first next time.
    let echo = echo_server().await;
    let rig = start_server("", Exits::direct()).await;
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().to_string()
    };
    let hop = rig.hop(vec![Endpoint::tcp(&dead), Endpoint::ws(&rig.ws_url)], "");
    let memory = Memory::default();
    let c = connect_hop(&hop, 0, &Underlay::Direct, &rig.client_key, &memory, None)
        .await
        .unwrap();
    assert_eq!(c.endpoint, 1, "the ws endpoint should win");

    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        ca_file: None,
        hops: vec![hop],
    };
    let h = start_client_cfg(cfg, &rig.client_key).await;
    echo_roundtrip(&h, echo, b"fallback").await;
}

#[tokio::test]
async fn three_hops_each_see_only_the_next() {
    // client -> A -> B -> C(exit) -> echo. A and B exit through spy proxies, so
    // we can see exactly what each was asked to reach.
    let echo = echo_server().await;
    let spy_a = spy_proxy().await;
    let spy_b = spy_proxy().await;
    let me = Keypair::generate().unwrap(); // every server enrols the same client
    let c = start_with_client(&me, Exits::direct()).await;
    let b = start_with_client(&me, Exits::only(Exit::Socks(spy_b.addr.to_string()))).await;
    let a = start_with_client(&me, Exits::only(Exit::Socks(spy_a.addr.to_string()))).await;

    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        ca_file: None,
        hops: vec![
            a.hop(vec![Endpoint::ws(&a.ws_url)], ""),
            b.hop(vec![Endpoint::tcp(&b.tcp_addr)], ""),
            c.hop(vec![Endpoint::ws(&c.ws_url)], ""),
        ],
    };
    let h = start_client_cfg(cfg, &me).await;
    echo_roundtrip(&h, echo, b"three hops").await;

    let seen_a = spy_a.seen.lock().unwrap().clone();
    let seen_b = spy_b.seen.lock().unwrap().clone();
    assert_eq!(seen_a, vec![b.tcp_addr.clone()], "A only ever dials hop B");
    assert_eq!(
        seen_b,
        vec![c
            .ws_url
            .trim_start_matches("ws://")
            .trim_end_matches('/')
            .to_string()],
        "B only dials hop C"
    );
}

async fn start_with_client(me: &Keypair, exits: Exits) -> Rig {
    let mut cfg = server::Config::new(Keypair::generate().unwrap());
    cfg.authorized.insert(me.public, None);
    cfg.exits = exits;
    start_server_with(cfg, me.clone()).await
}

#[tokio::test]
async fn each_client_can_have_its_own_exit() {
    let echo = echo_server().await;
    let spy = spy_proxy().await;
    let mac = Keypair::generate().unwrap();
    let phone = Keypair::generate().unwrap();

    let mut specs = HashMap::new();
    specs.insert(
        "webhost".to_string(),
        ExitSpec::Socks {
            addr: spy.addr.to_string(),
        },
    );
    let mut cfg = server::Config::new(Keypair::generate().unwrap());
    cfg.exits = Exits::build(&specs, None).unwrap();
    cfg.authorized.insert(mac.public, Some("webhost".into()));
    cfg.authorized.insert(phone.public, None); // default: direct
    let rig = start_server_with(cfg, mac.clone()).await;

    let mk = |key: &Keypair| {
        let c = ClientConfig {
            listen: "127.0.0.1:0".into(),
            ca_file: None,
            hops: vec![rig.hop(vec![Endpoint::ws(&rig.ws_url)], "")],
        };
        (c, key.clone())
    };
    let (c1, k1) = mk(&mac);
    let h1 = start_client_cfg(c1, &k1).await;
    echo_roundtrip(&h1, echo, b"mac").await;
    assert_eq!(
        spy.seen.lock().unwrap().len(),
        1,
        "mac leaves through the web host exit"
    );

    let (c2, k2) = mk(&phone);
    let h2 = start_client_cfg(c2, &k2).await;
    echo_roundtrip(&h2, echo, b"phone").await;
    assert_eq!(spy.seen.lock().unwrap().len(), 1, "phone leaves directly");
}

#[tokio::test]
async fn authorized_file_syntax_and_exits() {
    let k1 = Keypair::generate().unwrap();
    let k2 = Keypair::generate().unwrap();
    let text = format!(
        "# header\n{} exit=rossi  # my mac\n\n{}\n",
        to_hex(&k1.public),
        to_hex(&k2.public)
    );
    let m = server::parse_authorized(&text).unwrap();
    assert_eq!(m[&k1.public].as_deref(), Some("rossi"));
    assert_eq!(m[&k2.public], None);
    assert!(server::parse_authorized("nothex").is_err());
    assert!(server::parse_authorized(&format!("{} bogus=1", to_hex(&k1.public))).is_err());
}

#[tokio::test]
async fn wrong_token_gets_decoy_and_never_connects() {
    let rig = start_server("sekret", Exits::direct()).await;
    let ws = Endpoint::ws(&rig.ws_url);
    assert!(!can_connect(&rig, ws.clone(), "nope", &rig.client_key, &rig.server_key).await);
    assert!(!can_connect(&rig, ws.clone(), "", &rig.client_key, &rig.server_key).await);
    assert!(can_connect(&rig, ws, "sekret", &rig.client_key, &rig.server_key).await);
}

#[tokio::test]
async fn unenrolled_device_is_dropped() {
    let rig = start_server("", Exits::direct()).await;
    let stranger = Keypair::generate().unwrap();
    assert!(
        !can_connect(
            &rig,
            Endpoint::ws(&rig.ws_url),
            "",
            &stranger,
            &rig.server_key
        )
        .await
    );
    assert!(
        !can_connect(
            &rig,
            Endpoint::tcp(&rig.tcp_addr),
            "",
            &stranger,
            &rig.server_key
        )
        .await
    );
}

#[tokio::test]
async fn wrong_pinned_server_key_fails() {
    let rig = start_server("", Exits::direct()).await;
    let other = Keypair::generate().unwrap();
    assert!(!can_connect(&rig, Endpoint::ws(&rig.ws_url), "", &rig.client_key, &other).await);
}

#[tokio::test]
async fn disabled_client_closes_connection_and_reconnects() {
    let echo = echo_server().await;
    let rig = start_server("", Exits::direct()).await;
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
    echo_roundtrip(&h, echo, b"back").await;
}

#[tokio::test]
async fn authorized_file_is_reread_per_connection() {
    let server_key = Keypair::generate().unwrap();
    let late = Keypair::generate().unwrap();
    let path = std::env::temp_dir().join(format!("veil-authz-{}", std::process::id()));
    std::fs::write(&path, "# nobody yet\n").unwrap();
    let mut cfg = server::Config::new(server_key.clone());
    cfg.authorized_file = Some(path.clone());
    let rig = start_server_with(cfg, late.clone()).await;
    let ws = Endpoint::ws(&rig.ws_url);
    assert!(!can_connect(&rig, ws.clone(), "", &late, &server_key).await);
    std::fs::write(&path, format!("{} # my mac\n", to_hex(&late.public))).unwrap();
    assert!(can_connect(&rig, ws, "", &late, &server_key).await);
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn plain_http_gets_decoy_page() {
    let rig = start_server("sekret", Exits::direct()).await;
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

#[cfg(feature = "tls")]
#[tokio::test]
async fn wss_with_a_private_ca() {
    use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};
    let dir = std::env::temp_dir().join(format!("veil-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().unwrap()),
        SanType::IpAddress("127.0.0.1".parse().unwrap()),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + Duration::from_secs(now - 86_400);
    params.not_after = epoch + Duration::from_secs(now + 30 * 86_400);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();

    let echo = echo_server().await;
    let client_key = Keypair::generate().unwrap();
    let mut cfg = server::Config::new(Keypair::generate().unwrap());
    cfg.authorized.insert(client_key.public, None);
    let server_pub = to_hex(&cfg.keypair.public);
    let acceptor = server::load_tls(cert_path.to_str(), key_path.to_str()).unwrap();
    let listener = server::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(server::serve_wss(listener, cfg, acceptor));

    let cfg = ClientConfig {
        listen: "127.0.0.1:0".into(),
        ca_file: cert_path.to_str().map(String::from),
        hops: vec![Hop {
            key: server_pub,
            token: String::new(),
            endpoint: vec![Endpoint::ws(&format!("wss://localhost:{port}/"))],
        }],
    };
    let h = start_client_cfg(cfg, &client_key).await;
    echo_roundtrip(&h, echo, b"over wss").await;

    // The same port answers an ordinary HTTPS request with the decoy page.
    let mut raw = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    raw.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap(); // not even TLS
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), raw.read_to_end(&mut sink)).await;
    assert!(!String::from_utf8_lossy(&sink).contains("veil"));
    let _ = std::fs::remove_dir_all(dir);
}
