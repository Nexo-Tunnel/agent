use std::sync::Arc;
use std::time::Duration;

use futures::future::poll_fn;
use nexo_proto::{
    AGENT_ALPN, AuthFrame, AuthStatus, STREAM_OK, StreamKind, StreamOpen, decode_token,
};
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;
use yamux::{Connection, Mode};

use crate::pinned::PinnedCertVerifier;
use crate::targets::AllowedTargets;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TARGET_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const SESSION_HEALTHY_AFTER: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_STREAMS: usize = 256;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid token: {0}")]
    Token(#[from] nexo_proto::TokenError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] nexo_proto::ProtocolError),
    #[error("authentication rejected by edge")]
    AuthFailed,
    #[error("rate limited by edge")]
    RateLimited,
    #[error("session closed by edge")]
    Closed,
    #[error("operation timed out")]
    Timeout,
}

pub async fn run(
    token: &str,
    allowed: AllowedTargets,
    cancel: CancellationToken,
) -> Result<(), AgentError> {
    let decoded = decode_token(token)?;
    let allowed = Arc::new(allowed);
    let mut backoff = Duration::from_secs(1);
    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let started = tokio::time::Instant::now();
        match connect_once(&decoded, &allowed, cancel.clone()).await {
            Ok(()) => tracing::info!("edge closed the session"),
            Err(e) => tracing::warn!(error = %e, "connection failed"),
        }
        if cancel.is_cancelled() {
            return Ok(());
        }
        if started.elapsed() >= SESSION_HEALTHY_AFTER {
            backoff = Duration::from_secs(1);
        }
        let jitter = jitter_millis();
        tracing::info!(secs = backoff.as_secs(), "reconnecting");
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep(backoff + jitter) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

fn jitter_millis() -> Duration {
    let mut buf = [0u8; 2];
    let _ = getrandom::fill(&mut buf);
    Duration::from_millis(u64::from(u16::from_le_bytes(buf)) % 750)
}

async fn connect_once(
    decoded: &nexo_proto::DecodedToken,
    allowed: &Arc<AllowedTargets>,
    cancel: CancellationToken,
) -> Result<(), AgentError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(decoded.cert_pin)))
        .with_no_client_auth();
    config.alpn_protocols = vec![AGENT_ALPN.to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from("nexo-edge")
        .expect("static server name is valid")
        .to_owned();

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&decoded.edge_addr))
        .await
        .map_err(|_| AgentError::Timeout)??;
    tcp.set_nodelay(true)?;
    detect_dead_peer(&tcp)?;

    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| AgentError::Timeout)??;

    let frame = AuthFrame {
        tunnel_id: decoded.tunnel_id,
        secret: decoded.secret,
    };
    let status_byte = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        tls.write_all(&frame.encode()).await?;
        tls.flush().await?;
        let mut status = [0u8; 1];
        tls.read_exact(&mut status).await?;
        Ok::<u8, std::io::Error>(status[0])
    })
    .await
    .map_err(|_| AgentError::Timeout)??;

    match AuthStatus::from_u8(status_byte) {
        Some(AuthStatus::Ok) => {}
        Some(AuthStatus::AuthFailed) => return Err(AgentError::AuthFailed),
        Some(AuthStatus::RateLimited) => return Err(AgentError::RateLimited),
        None => return Err(AgentError::Closed),
    }

    let mut conn = Connection::new(tls.compat(), yamux::Config::default(), Mode::Server);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_STREAMS));
    loop {
        let event = tokio::select! {
            _ = cancel.cancelled() => SessionEvent::Cancel,
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => SessionEvent::Inbound(inbound),
        };
        match event {
            SessionEvent::Cancel => {
                let _ =
                    tokio::time::timeout(Duration::from_secs(1), poll_fn(|cx| conn.poll_close(cx)))
                        .await;
                return Ok(());
            }
            SessionEvent::Inbound(Some(Ok(stream))) => {
                match Arc::clone(&slots).try_acquire_owned() {
                    Ok(permit) => {
                        let allowed = allowed.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = serve_stream(stream, &allowed).await {
                                tracing::debug!(error = %e, "stream failed");
                            }
                        });
                    }
                    Err(_) => { /* stream dropped: closes it */ }
                }
            }
            SessionEvent::Inbound(Some(Err(e))) => {
                return Err(AgentError::Io(std::io::Error::other(e.to_string())));
            }
            SessionEvent::Inbound(None) => return Err(AgentError::Closed),
        }
    }
}

enum SessionEvent {
    Cancel,
    Inbound(Option<Result<yamux::Stream, yamux::ConnectionError>>),
}

/// Without keepalive a link that silently dies (new address, lost route) is
/// never noticed by the side that is only waiting to read.
fn detect_dead_peer(tcp: &TcpStream) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(tcp);
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10))
            .with_retries(3),
    )?;
    #[cfg(target_os = "linux")]
    socket.set_tcp_user_timeout(Some(Duration::from_secs(60)))?;
    Ok(())
}

async fn serve_stream(stream: yamux::Stream, allowed: &AllowedTargets) -> Result<(), AgentError> {
    let mut stream = stream.compat();
    let mut len_buf = [0u8; 1];
    tokio::time::timeout(DIAL_TARGET_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| AgentError::Timeout)??;
    let len = len_buf[0] as usize;
    let mut rest = vec![0u8; len + 3];
    tokio::time::timeout(DIAL_TARGET_TIMEOUT, stream.read_exact(&mut rest))
        .await
        .map_err(|_| AgentError::Timeout)??;
    let mut raw = Vec::with_capacity(1 + rest.len());
    raw.push(len_buf[0]);
    raw.extend_from_slice(&rest);
    let open = StreamOpen::decode(&raw)?;
    if !allowed.allows(&open.host, open.port) {
        // Dropping the stream closes it: the edge sees the refusal.
        tracing::warn!(host = %open.host, port = open.port, "target not allowed");
        return Ok(());
    }
    match open.kind {
        StreamKind::Tcp => serve_tcp(stream, open).await,
        StreamKind::Udp => serve_udp(stream, open).await,
    }
}

async fn serve_tcp(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    open: StreamOpen,
) -> Result<(), AgentError> {
    let mut tcp = tokio::time::timeout(
        DIAL_TARGET_TIMEOUT,
        TcpStream::connect((open.host.as_str(), open.port)),
    )
    .await
    .map_err(|_| AgentError::Timeout)??;
    tcp.set_nodelay(true)?;

    tokio::time::timeout(DIAL_TARGET_TIMEOUT, async {
        stream.write_all(&[STREAM_OK]).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| AgentError::Timeout)??;

    tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
    Ok(())
}

async fn serve_udp(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    open: StreamOpen,
) -> Result<(), AgentError> {
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    tokio::time::timeout(
        DIAL_TARGET_TIMEOUT,
        udp.connect((open.host.as_str(), open.port)),
    )
    .await
    .map_err(|_| AgentError::Timeout)??;

    tokio::time::timeout(DIAL_TARGET_TIMEOUT, async {
        stream.write_all(&[STREAM_OK]).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| AgentError::Timeout)??;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let udp = Arc::new(udp);
    let udp_send = udp.clone();
    let udp_recv = udp;

    // Edge -> agent datagrams: u16 length + payload.
    let to_target = async {
        loop {
            let mut len_buf = [0u8; 2];
            if reader.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 65507 {
                break;
            }
            let mut payload = vec![0u8; len];
            if reader.read_exact(&mut payload).await.is_err() {
                break;
            }
            if udp_send.send(&payload).await.is_err() {
                break;
            }
        }
    };

    // Agent -> edge datagrams: u16 length + payload.
    let from_target = async {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(n) = udp_recv.recv(&mut buf).await else {
                break;
            };
            if n == 0 || n > 65507 {
                continue;
            }
            let len = (n as u16).to_be_bytes();
            if writer.write_all(&len).await.is_err() {
                break;
            }
            if writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = to_target => {}
        _ = from_target => {}
    }
    Ok(())
}
