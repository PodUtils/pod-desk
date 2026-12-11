//! The gateway against a stand-in RDP server on the loopback: an X.224
//! confirm, then a TLS server with a self-signed RSA certificate (as
//! Windows' TermService has).

use std::sync::Arc;
use std::time::Duration;

use desk_rdcleanpath::codec::RDCleanPathPdu;
use desk_rdcleanpath::proxy::{ProxyError, Upstream, open};
use desk_rdcleanpath::x224::{PROTOCOL_HYBRID, PROTOCOL_RDP};
use desk_rdcleanpath::{Limits, Pin};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const CERT: &[u8] = include_bytes!("data/server.der");
const KEY: &[u8] = include_bytes!("data/server.key.der");
const OTHER_KEY: &[u8] = include_bytes!("data/other.key.der");

/// The X.224 request of IronRDP's web client (HYBRID_EX | HYBRID | SSL).
const X224_REQUEST: [u8; 19] = [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0x0B, 0, 0, 0];

fn provider() -> Arc<CryptoProvider> {
    // ring has no post-quantum group; TermService has none either.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn confirm(kind: u8, value: u32) -> Vec<u8> {
    let mut v = vec![3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0];
    v.extend_from_slice(&value.to_le_bytes());
    v
}

/// What the stand-in server does after the X.224 request.
#[derive(Clone, Copy)]
enum Stand {
    /// Confirm HYBRID, then TLS with the certificate and its key.
    Good { tls12_only: bool },
    /// Confirm HYBRID, then TLS with the certificate and another key.
    WrongKey,
    /// Answer with this confirm and stop.
    Confirm(u8, u32),
    /// Answer nothing.
    Silent,
    /// Answer a TPKT longer than the bound.
    Huge,
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn server_config(key: &[u8], tls12_only: bool) -> rustls::ServerConfig {
    let p = provider();
    let signing = p
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())))
        .expect("key");
    // No check of the key against the certificate: the wrong-key case needs it.
    let ck = Arc::new(CertifiedKey::new(vec![CertificateDer::from(CERT.to_vec())], signing));
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::ALL_VERSIONS
    };
    rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(ck)))
}

async fn stand_in(stand: Stand) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 19];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(req, X224_REQUEST);
        let (key, tls12_only) = match stand {
            Stand::Good { tls12_only } => (KEY, tls12_only),
            Stand::WrongKey => (OTHER_KEY, false),
            Stand::Confirm(kind, value) => {
                s.write_all(&confirm(kind, value)).await.unwrap();
                return;
            }
            Stand::Silent => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                return;
            }
            Stand::Huge => {
                s.write_all(&[3, 0, 0x40, 0]).await.unwrap();
                return;
            }
        };
        s.write_all(&confirm(2, PROTOCOL_HYBRID)).await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(key, tls12_only)));
        let Ok(mut tls) = acceptor.accept(s).await else { return };
        let mut ping = [0u8; 4];
        if tls.read_exact(&mut ping).await.is_ok() {
            assert_eq!(&ping, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.flush().await.unwrap();
        }
    });
    (addr, task)
}

fn upstream(pin: Pin, addr: std::net::SocketAddr) -> Upstream {
    Upstream {
        pin,
        provider: provider(),
        limits: Limits {
            deadline: Duration::from_millis(500),
            ..Limits::default()
        },
        server_addr: addr,
    }
}

async fn run(stand: Stand, pin: Pin) -> Result<desk_rdcleanpath::proxy::Opened<TcpStream>, ProxyError> {
    let (addr, _task) = stand_in(stand).await;
    let s = TcpStream::connect(addr).await.expect("connect");
    s.set_nodelay(true).unwrap();
    open(s, &X224_REQUEST, &upstream(pin, addr)).await
}

async fn the_pinned_server_opens_and_carries_bytes(tls12_only: bool) {
    let mut o = run(Stand::Good { tls12_only }, Pin::of_certificate(CERT))
        .await
        .expect("open");
    assert_eq!(o.protocol, PROTOCOL_HYBRID);
    assert_eq!(o.chain, vec![CERT.to_vec()]);
    let r = RDCleanPathPdu::from_der(&o.reply().unwrap()).unwrap();
    assert_eq!(
        r.x224_connection_pdu.unwrap().as_bytes(),
        &confirm(2, PROTOCOL_HYBRID)[..]
    );
    assert_eq!(r.server_cert_chain.unwrap()[0].as_bytes(), CERT);
    o.tls.write_all(b"ping").await.unwrap();
    o.tls.flush().await.unwrap();
    let mut pong = [0u8; 4];
    o.tls.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
}

#[tokio::test]
async fn the_pinned_server_opens_with_tls13() {
    the_pinned_server_opens_and_carries_bytes(false).await;
}

#[tokio::test]
async fn the_pinned_server_opens_with_tls12() {
    the_pinned_server_opens_and_carries_bytes(true).await;
}

#[tokio::test]
async fn another_certificate_is_refused_and_named() {
    let e = run(Stand::Good { tls12_only: false }, Pin::of_certificate(b"another"))
        .await
        .unwrap_err();
    match &e {
        ProxyError::PinMismatch { seen } => assert_eq!(*seen, Pin::of_certificate(CERT)),
        other => panic!("{other:?}"),
    }
    let r = RDCleanPathPdu::from_der(&e.reply().unwrap()).unwrap();
    assert_eq!(r.error.unwrap().tls_alert_code, Some(42));
}

#[tokio::test]
async fn the_pinned_certificate_without_its_key_is_refused() {
    let e = run(Stand::WrongKey, Pin::of_certificate(CERT)).await.unwrap_err();
    assert!(matches!(e, ProxyError::Tls(_)), "{e:?}");
}

#[tokio::test]
async fn a_negotiation_failure_goes_back_to_the_client() {
    let e = run(Stand::Confirm(3, 5), Pin::of_certificate(CERT)).await.unwrap_err();
    assert!(matches!(e, ProxyError::Refused { code: 5, .. }), "{e:?}");
    let r = RDCleanPathPdu::from_der(&e.reply().unwrap()).unwrap();
    assert_eq!(
        r.error.unwrap().error_code,
        desk_rdcleanpath::codec::NEGOTIATION_ERROR_CODE
    );
    assert_eq!(r.x224_connection_pdu.unwrap().as_bytes(), &confirm(3, 5)[..]);
}

#[tokio::test]
async fn standard_rdp_security_is_refused() {
    let e = run(Stand::Confirm(2, PROTOCOL_RDP), Pin::of_certificate(CERT))
        .await
        .unwrap_err();
    assert!(matches!(e, ProxyError::NoTls(_)), "{e:?}");
}

#[tokio::test]
async fn a_silent_server_is_cut_at_the_deadline() {
    let e = run(Stand::Silent, Pin::of_certificate(CERT)).await.unwrap_err();
    assert!(
        matches!(e, ProxyError::Confirm(desk_rdcleanpath::io::ConfirmError::TimedOut)),
        "{e:?}"
    );
    let r = RDCleanPathPdu::from_der(&e.reply().unwrap()).unwrap();
    assert_eq!(r.error.unwrap().http_status_code, Some(504));
}

#[tokio::test]
async fn a_tpkt_over_the_bound_is_refused() {
    let e = run(Stand::Huge, Pin::of_certificate(CERT)).await.unwrap_err();
    assert!(
        matches!(e, ProxyError::Confirm(desk_rdcleanpath::io::ConfirmError::X224(_))),
        "{e:?}"
    );
}

mod flow {
    use super::*;
    use desk_rdcleanpath::Policy;
    use desk_rdcleanpath::flow::{FlowError, serve_gateway};
    use desk_rdcleanpath::io::{Counters, Ended};
    use tokio::sync::mpsc;

    type Ws = (
        mpsc::UnboundedSender<std::io::Result<Vec<u8>>>,
        mpsc::UnboundedReceiver<Vec<u8>>,
    );

    /// Runs `serve_gateway` against a stand-in, with a WebSocket made of two
    /// channels.
    async fn gateway(
        stand: Stand,
        destination: &str,
        token_ok: bool,
    ) -> (Ws, tokio::task::JoinHandle<Result<Ended, FlowError>>) {
        let (addr, _task) = stand_in(stand).await;
        let (client_tx, client_rx) = mpsc::unbounded_channel::<std::io::Result<Vec<u8>>>();
        let (to_client, from_gateway) = mpsc::unbounded_channel::<Vec<u8>>();
        let rx = futures_util::stream::unfold(client_rx, |mut r| async move { r.recv().await.map(|m| (m, r)) });
        let tx = Box::pin(futures_util::sink::unfold(to_client, |t, m: Vec<u8>| async move {
            t.send(m).map_err(std::io::Error::other)?;
            std::io::Result::Ok(t)
        }));
        let request = RDCleanPathPdu::new_request(X224_REQUEST.to_vec(), destination.into(), "ticket".into(), None)
            .unwrap()
            .to_der()
            .unwrap();
        client_tx.send(Ok(request)).unwrap();
        let task = tokio::spawn(async move {
            let policy = Policy::local_only(addr);
            let up = upstream(Pin::of_certificate(CERT), addr);
            let check = |r: &desk_rdcleanpath::Request| {
                if token_ok && r.token == "ticket" {
                    Ok(())
                } else {
                    Err(403)
                }
            };
            let dial = |a| async move {
                let s = TcpStream::connect(a).await?;
                s.set_nodelay(true)?;
                Ok(s)
            };
            serve_gateway(Box::pin(rx), tx, &policy, &up, check, dial, &Counters::default())
                .await
                .map(|(_, e)| e)
        });
        ((client_tx, from_gateway), task)
    }

    #[tokio::test]
    async fn a_whole_connection_runs_through_the_gateway() {
        let ((client_tx, mut from_gateway), task) = gateway(Stand::Good { tls12_only: false }, "127.0.0.1", true).await;
        let resp = RDCleanPathPdu::from_der(&from_gateway.recv().await.unwrap()).unwrap();
        assert!(resp.error.is_none());
        assert_eq!(resp.server_cert_chain.unwrap()[0].as_bytes(), CERT);
        client_tx.send(Ok(b"ping".to_vec())).unwrap();
        let mut got = Vec::new();
        while got.len() < 4 {
            got.extend(from_gateway.recv().await.unwrap());
        }
        assert_eq!(&got, b"pong");
        drop(client_tx);
        let ended = task.await.unwrap();
        assert!(matches!(ended, Ok(Ended::Client) | Ok(Ended::Server)), "{ended:?}");
    }

    #[tokio::test]
    async fn a_refused_token_gets_403_and_no_dial() {
        let ((_c, mut from_gateway), task) = gateway(Stand::Silent, "127.0.0.1", false).await;
        let e = RDCleanPathPdu::from_der(&from_gateway.recv().await.unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(e.http_status_code, Some(403));
        assert!(matches!(task.await.unwrap(), Err(FlowError::Token(403))));
    }

    #[tokio::test]
    async fn another_destination_gets_403() {
        let ((_c, mut from_gateway), task) = gateway(Stand::Silent, "10.1.2.3:3389", true).await;
        let e = RDCleanPathPdu::from_der(&from_gateway.recv().await.unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(e.http_status_code, Some(403));
        assert!(matches!(task.await.unwrap(), Err(FlowError::Destination(_))));
    }

    #[tokio::test]
    async fn the_flow_answers_with_the_pin_error() {
        let ((_c, mut from_gateway), task) = gateway(Stand::WrongKey, "localhost", true).await;
        let e = RDCleanPathPdu::from_der(&from_gateway.recv().await.unwrap())
            .unwrap()
            .error
            .unwrap();
        assert_eq!(e.tls_alert_code, Some(40));
        assert!(matches!(task.await.unwrap(), Err(FlowError::Proxy(ProxyError::Tls(_)))));
    }
}
