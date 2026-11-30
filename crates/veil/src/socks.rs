//! Minimal SOCKS5 (RFC 1928): CONNECT, no authentication. Used by the client's
//! local listener and by the server to chain to an upstream proxy.

use crate::mux::Target;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub const REP_OK: u8 = 0;
pub const REP_GENERAL: u8 = 1;
pub const REP_NET_UNREACHABLE: u8 = 3;
pub const REP_HOST_UNREACHABLE: u8 = 4;
pub const REP_NOT_ALLOWED: u8 = 2;
pub const REP_REFUSED: u8 = 5;
pub const REP_TTL_EXPIRED: u8 = 6;
pub const REP_CMD_UNSUPPORTED: u8 = 7;

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_owned())
}

async fn read_addr(s: &mut TcpStream, atyp: u8) -> std::io::Result<Target> {
    Ok(match atyp {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            Target::Ip(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let ip: [u8; 16] = b[..16].try_into().unwrap();
            Target::Ip(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes([b[16], b[17]]),
            )
        }
        3 => {
            let len = s.read_u8().await? as usize;
            let mut b = vec![0u8; len + 2];
            s.read_exact(&mut b).await?;
            let name = String::from_utf8(b[..len].to_vec()).map_err(|_| bad("bad hostname"))?;
            Target::Domain(name, u16::from_be_bytes([b[len], b[len + 1]]))
        }
        _ => return Err(bad("unsupported address type")),
    })
}

/// Server side of the SOCKS5 greeting + request. Returns the requested target and,
/// if the client authenticated with a username, that username (veil uses it to name
/// the exit: `socks5://rossi@127.0.0.1:1080`). The password is ignored. The caller
/// must then call [`reply`].
pub async fn accept(s: &mut TcpStream) -> std::io::Result<(Target, Option<String>)> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(bad("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    let mut user = None;
    if methods.contains(&2) {
        // Username/password (RFC 1929): the username picks the exit.
        s.write_all(&[5, 2]).await?;
        let ver = s.read_u8().await?;
        if ver != 1 {
            return Err(bad("bad auth version"));
        }
        let ulen = s.read_u8().await? as usize;
        let mut u = vec![0u8; ulen];
        s.read_exact(&mut u).await?;
        let plen = s.read_u8().await? as usize;
        let mut p = vec![0u8; plen];
        s.read_exact(&mut p).await?;
        s.write_all(&[1, 0]).await?;
        if !u.is_empty() {
            user = Some(String::from_utf8_lossy(&u).into_owned());
        }
    } else if methods.contains(&0) {
        s.write_all(&[5, 0]).await?;
    } else {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad("no acceptable auth method"));
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(bad("bad request"));
    }
    if req[1] != 1 {
        reply(s, REP_CMD_UNSUPPORTED).await?;
        return Err(bad("only CONNECT is supported"));
    }
    Ok((read_addr(s, req[3]).await?, user))
}

pub async fn reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Connect to `target` through an upstream SOCKS5 proxy.
pub async fn connect_via(proxy: &str, target: &Target) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("cannot reach the exit's SOCKS proxy {proxy}: {e}"),
        )
    })?;
    s.set_nodelay(true)?;
    s.write_all(&[5, 1, 0]).await?;
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await?;
    if sel != [5, 0] {
        return Err(bad("upstream proxy refused no-auth"));
    }
    let mut req = vec![5, 1, 0];
    match target {
        Target::Ip(IpAddr::V4(a), p) => {
            req.push(1);
            req.extend_from_slice(&a.octets());
            req.extend_from_slice(&p.to_be_bytes());
        }
        Target::Ip(IpAddr::V6(a), p) => {
            req.push(4);
            req.extend_from_slice(&a.octets());
            req.extend_from_slice(&p.to_be_bytes());
        }
        Target::Domain(d, p) => {
            req.push(3);
            req.push(d.len().min(255) as u8);
            req.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            req.extend_from_slice(&p.to_be_bytes());
        }
    }
    s.write_all(&req).await?;
    let mut rep = [0u8; 4];
    if let Err(e) = s.read_exact(&mut rep).await {
        // Some proxies (ssh -D among them) just hang up when they cannot connect.
        return Err(std::io::Error::new(
            e.kind(),
            format!(
                "the exit's SOCKS proxy hung up instead of connecting to {target} (usually: the name does not resolve from there, or the site refused)"
            ),
        ));
    }
    if rep[0] != 5 {
        return Err(bad("bad upstream reply"));
    }
    let skip = match rep[3] {
        1 => 6,
        4 => 18,
        3 => s.read_u8().await? as usize + 2,
        _ => return Err(bad("bad upstream address type")),
    };
    let mut sink = vec![0u8; skip];
    s.read_exact(&mut sink).await?;
    use std::io::{Error, ErrorKind};
    let err = |kind: ErrorKind, what: &str| {
        Err(Error::new(
            kind,
            format!("the exit's SOCKS proxy could not connect to {target}: {what}"),
        ))
    };
    match rep[1] {
        REP_OK => Ok(s),
        REP_REFUSED => err(ErrorKind::ConnectionRefused, "connection refused"),
        REP_NET_UNREACHABLE => err(ErrorKind::NetworkUnreachable, "network unreachable"),
        REP_HOST_UNREACHABLE => err(
            ErrorKind::HostUnreachable,
            "host unreachable (the name may not exist there)",
        ),
        REP_TTL_EXPIRED => err(ErrorKind::TimedOut, "timed out"),
        REP_NOT_ALLOWED => err(ErrorKind::PermissionDenied, "not allowed by the proxy"),
        // OpenSSH's -D answers 1 for every failure, name lookups included.
        REP_GENERAL => err(
            ErrorKind::Other,
            "it failed (the name may not resolve from there, or the site is down)",
        ),
        c => err(ErrorKind::Other, &format!("error code {c}")),
    }
}
