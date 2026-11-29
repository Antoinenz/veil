use std::collections::HashSet;
use veil::{client, server};
use veil_proto::Keypair;

async fn start(token: &str, authorized: HashSet<[u8; 32]>) -> (String, Keypair) {
    let keypair = Keypair::generate().unwrap();
    let listener = server::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let cfg = server::Config { keypair: keypair.clone(), token: token.into(), authorized };
    tokio::spawn(server::serve(listener, cfg));
    (url, keypair)
}

#[tokio::test]
async fn echo_roundtrip() {
    let me = Keypair::generate().unwrap();
    let (url, srv) = start("s3cret", HashSet::from([me.public])).await;
    let mut c = client::connect(&url, "s3cret", &me, &srv.public).await.unwrap();
    for i in 0..100u8 {
        let pkt = vec![i; 1 + i as usize * 13];
        c.send(&pkt).await.unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap(), pkt);
    }
}

#[tokio::test]
async fn wrong_token_gets_decoy_not_tunnel() {
    let me = Keypair::generate().unwrap();
    let (url, srv) = start("s3cret", HashSet::from([me.public])).await;
    assert!(client::connect(&url, "wrong", &me, &srv.public).await.is_err());
    assert!(client::connect(&url, "", &me, &srv.public).await.is_err());
}

#[tokio::test]
async fn unenrolled_device_is_dropped() {
    let me = Keypair::generate().unwrap();
    let (url, srv) = start("", HashSet::new()).await;
    assert!(client::connect(&url, "", &me, &srv.public).await.is_err());
}

#[tokio::test]
async fn wrong_pinned_key_fails() {
    let me = Keypair::generate().unwrap();
    let (url, _srv) = start("", HashSet::from([me.public])).await;
    let other = Keypair::generate().unwrap();
    assert!(client::connect(&url, "", &me, &other.public).await.is_err());
}
