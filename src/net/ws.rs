//! WebSocket transport to the relay. Cloudflare tunnels and corporate proxies that only pass HTTPS carry
//! WebSockets but not raw TCP, so a relay behind them is reached at a ws:// or wss:// URL. The WebSocket only
//! carries bytes: the Noise sessions run inside it unchanged, so a tunnel or proxy sees only ciphertext.
use anyhow::{Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

/// Cloudflare closes a WebSocket after 100 s without data, so every link pings well before that.
const PING: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });
const WRITE: Duration = Duration::from_secs(30);
/// One wire frame with its length prefix: the largest message either side sends.
const MESSAGE_MAX: usize = 2 + 65535;
/// The longest HTTP request head the relay reads before it upgrades.
const HEAD_MAX: usize = 8 * 1024;
/// The URL paths the relay takes WebSockets on; an operator can put either in the URL members use.
pub const PATHS: [&str; 2] = ["/", "/relay"];

fn config() -> WebSocketConfig {
    WebSocketConfig::default().max_message_size(Some(MESSAGE_MAX)).max_frame_size(Some(MESSAGE_MAX))
}

/// True for ws://host[:port][/path] and wss://host[:port][/path].
pub fn is_url(addr: &str) -> bool {
    let Some(rest) = addr.strip_prefix("ws://").or_else(|| addr.strip_prefix("wss://")) else { return false };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    !host.is_empty()
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p > 0))
        && path.chars().all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c))
}

/// Opens a WebSocket to a ws:// or wss:// URL and returns it as a byte stream.
pub async fn connect(url: &str) -> Result<DuplexStream> {
    if url.starts_with("wss://") {
        // ring is marked deprecated for lacking post-quantum key exchange. TLS here only carries the link through
        // a tunnel or proxy; the Noise sessions inside protect the content, so ring is enough and builds everywhere.
        // install_default fails only when a provider is already installed, which is just as good.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(url, Some(config()), true, None).await.map_err(|e| anyhow!("relay {url}: {e}"))?;
    Ok(bytes(ws))
}

/// Answers one connection to the relay's WebSocket port: upgrades a WebSocket request on one of PATHS,
/// answers a plain GET there with 200 for health checks and refuses anything else. None when not upgraded.
/// With the stream comes the source the request names (the last X-Forwarded-For entry, else CF-Connecting-IP),
/// which only a local reverse proxy can be trusted to set.
pub async fn accept(mut s: TcpStream) -> Result<Option<(DuplexStream, Option<IpAddr>)>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    let end = loop {
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > HEAD_MAX {
            bail!("request head too long");
        }
        let n = s.read(&mut buf).await?;
        if n == 0 {
            bail!("closed before the request ended");
        }
        head.extend_from_slice(&buf[..n]);
    };
    let rest = head.split_off(end);
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");
    let headers: HashMap<String, &str> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim())).collect();
    let has = |k: &str, v: &str| headers.get(k).is_some_and(|h| h.split(',').any(|t| t.trim().eq_ignore_ascii_case(v)));
    if method != "GET" || !PATHS.contains(&path) {
        return answer(s, "404 Not Found", "not found\n").await;
    }
    if !headers.contains_key("upgrade") {
        return answer(s, "200 OK", "agentcourier relay\n").await;
    }
    let key = headers.get("sec-websocket-key").filter(|_| has("upgrade", "websocket") && has("connection", "upgrade") && has("sec-websocket-version", "13"));
    let Some(key) = key else { return answer(s, "400 Bad Request", "bad websocket request\n").await };
    let ok = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", derive_accept_key(key.as_bytes()));
    let from = headers.get("x-forwarded-for").and_then(|v| v.rsplit(',').next()).or(headers.get("cf-connecting-ip").copied()).and_then(|v| v.trim().parse().ok());
    s.write_all(ok.as_bytes()).await?;
    Ok(Some((bytes(WebSocketStream::from_partially_read(s, rest, Role::Server, Some(config())).await), from)))
}

async fn answer<T>(mut s: TcpStream, status: &str, body: &str) -> Result<Option<T>> {
    let r = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    s.write_all(r.as_bytes()).await?;
    let _ = s.shutdown().await;
    Ok(None)
}

/// Turns a WebSocket into a plain byte stream: binary messages carry the bytes, a ping goes out every PING,
/// and a text message, a close or a protocol error ends the stream.
pub fn bytes<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(ws: WebSocketStream<S>) -> DuplexStream {
    let (local, remote) = tokio::io::duplex(1 << 18);
    let (mut rr, mut rw) = tokio::io::split(remote);
    let (mut tx, mut rx) = ws.split();
    // Pings that come in are answered by the WebSocket itself on its next read or write.
    let down = tokio::spawn(async move {
        while let Some(Ok(m)) = rx.next().await {
            match m {
                Message::Binary(b) => {
                    if rw.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
        let _ = rw.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; MESSAGE_MAX];
        let mut ping = tokio::time::interval_at(Instant::now() + PING, PING);
        loop {
            let m = tokio::select! {
                n = rr.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => Message::binary(buf[..n].to_vec()),
                },
                _ = ping.tick() => Message::Ping(Default::default()),
            };
            if !matches!(timeout(WRITE, tx.send(m)).await, Ok(Ok(()))) {
                break;
            }
        }
        let _ = timeout(Duration::from_secs(1), tx.close()).await;
        down.abort();
    });
    local
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two ends of one WebSocket over an in-memory pipe, each as a byte stream.
    async fn pair() -> (DuplexStream, DuplexStream) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (a, b) = tokio::join!(WebSocketStream::from_raw_socket(a, Role::Client, Some(config())), WebSocketStream::from_raw_socket(b, Role::Server, Some(config())));
        (bytes(a), bytes(b))
    }

    #[tokio::test]
    async fn bytes_arrive_whole_in_both_directions() {
        let (a, b) = pair().await;
        let (mut ar, mut aw) = tokio::io::split(a);
        let (mut br, mut bw) = tokio::io::split(b);
        for size in [1, 2, 100, 4096, MESSAGE_MAX - 1, MESSAGE_MAX, MESSAGE_MAX + 1, 300_000, 1 << 20] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
            let mut got = vec![0u8; size];
            // Writes run beside the reads: a large write does not fit in the pipes until the other end reads.
            let d = data.clone();
            let w = tokio::spawn(async move { aw.write_all(&d).await.map(|_| aw) });
            br.read_exact(&mut got).await.unwrap();
            assert!(got == data, "size {size}");
            aw = w.await.unwrap().unwrap();
            let d = data.clone();
            let w = tokio::spawn(async move { bw.write_all(&d).await.map(|_| bw) });
            ar.read_exact(&mut got).await.unwrap();
            assert!(got == data, "size {size} back");
            bw = w.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn pings_keep_an_idle_link_and_closing_one_end_ends_the_other() {
        let (a, mut b) = pair().await;
        // Several ping rounds pass while neither side sends data.
        tokio::time::sleep(PING * 3).await;
        let (mut ar, mut aw) = tokio::io::split(a);
        aw.write_all(b"still here").await.unwrap();
        let mut got = [0u8; 10];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"still here");
        drop(b);
        let mut rest = vec![];
        assert_eq!(timeout(Duration::from_secs(5), ar.read_to_end(&mut rest)).await.unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_text_message_ends_the_stream() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (mut raw, b) = tokio::join!(WebSocketStream::from_raw_socket(a, Role::Client, None), WebSocketStream::from_raw_socket(b, Role::Server, Some(config())));
        let mut b = bytes(b);
        raw.send(Message::binary(b"ok".to_vec())).await.unwrap();
        raw.send(Message::text("not bytes")).await.unwrap();
        let mut got = vec![];
        timeout(Duration::from_secs(5), b.read_to_end(&mut got)).await.unwrap().unwrap();
        assert_eq!(got, b"ok");
    }

    #[tokio::test]
    async fn wss_to_a_plain_port_is_a_clear_error() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("wss://127.0.0.1:{}", l.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let err = timeout(Duration::from_secs(10), connect(&url)).await.unwrap().unwrap_err().to_string();
        assert!(err.contains(&url), "{err}");
    }

    #[test]
    fn urls() {
        for ok in ["ws://127.0.0.1:7401", "wss://relay.example.org", "wss://relay.example.org/relay", "ws://localhost:80/", "wss://a-b.c:443/x/y_z"] {
            assert!(is_url(ok), "{ok}");
        }
        for bad in ["127.0.0.1:7400", "http://x", "ws://", "ws://:80", "ws://h:0", "ws://h:99999", "ws://u@h", "ws://h/a b", "ws://h/?q", "wss://h:x"] {
            assert!(!is_url(bad), "{bad}");
        }
    }
}
