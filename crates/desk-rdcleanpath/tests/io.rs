//! The tokio helpers with in-memory streams: no socket.

use std::io;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use desk_rdcleanpath::codec::RDCleanPathPdu;
use desk_rdcleanpath::io::{ConfirmError, Counters, Ended, exchange_x224, read_request, splice};
use desk_rdcleanpath::{AcceptError, Limits};
use futures_util::StreamExt as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

const X224_REQUEST: [u8; 19] = [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];

fn request() -> Vec<u8> {
    RDCleanPathPdu::new_request(X224_REQUEST.to_vec(), "localhost:3389".into(), "ticket".into(), None)
        .unwrap()
        .to_der()
        .unwrap()
}

#[tokio::test]
async fn a_request_in_three_messages_is_read() {
    let bytes = request();
    let (a, b) = bytes.split_at(10);
    let (b, c) = b.split_at(5);
    let mut rx = futures_util::stream::iter(vec![Ok(a.to_vec()), Ok(b.to_vec()), Ok([c, b"RDP"].concat())]);
    let r = read_request(&mut rx, Limits::default()).await.unwrap();
    assert_eq!(r.token, "ticket");
    assert_eq!(r.leftover, b"RDP");
}

#[tokio::test]
async fn a_client_that_closes_early_is_closed() {
    let mut rx = futures_util::stream::iter(vec![Ok(request()[..10].to_vec())]);
    assert_eq!(
        read_request(&mut rx, Limits::default()).await.unwrap_err(),
        AcceptError::Closed
    );
}

#[tokio::test(start_paused = true)]
async fn a_slow_client_is_cut_at_the_deadline() {
    let mut rx = futures_util::stream::pending::<io::Result<Vec<u8>>>();
    let limits = Limits {
        deadline: Duration::from_secs(3),
        ..Limits::default()
    };
    assert_eq!(read_request(&mut rx, limits).await.unwrap_err(), AcceptError::TimedOut);
}

#[tokio::test]
async fn the_confirm_of_a_local_server_is_read_whole() {
    let (mut ours, mut server) = duplex(4096);
    let srv = tokio::spawn(async move {
        let mut req = [0u8; 19];
        server.read_exact(&mut req).await.unwrap();
        let mut c = vec![3, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0];
        c.extend_from_slice(b"after");
        // Two writes: the reader must join them.
        server.write_all(&c[..7]).await.unwrap();
        server.write_all(&c[7..]).await.unwrap();
        server
    });
    let c = exchange_x224(&mut ours, &X224_REQUEST, Limits::default())
        .await
        .unwrap();
    assert_eq!(c.len(), 19);
    let mut after = [0u8; 5];
    ours.read_exact(&mut after).await.unwrap();
    assert_eq!(&after, b"after");
    drop(srv.await);
}

#[tokio::test(start_paused = true)]
async fn a_server_with_no_confirm_is_cut_at_the_deadline() {
    let (mut ours, _server) = duplex(4096);
    let e = exchange_x224(&mut ours, &X224_REQUEST, Limits::default())
        .await
        .unwrap_err();
    assert!(matches!(e, ConfirmError::TimedOut), "{e:?}");
}

#[tokio::test]
async fn the_splice_carries_both_ways_and_counts() {
    let (ours, mut server) = duplex(1 << 20);
    let got = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sink_got = Arc::clone(&got);
    let tx = Box::pin(futures_util::sink::unfold((), move |(), m: Vec<u8>| {
        let got = Arc::clone(&sink_got);
        async move {
            got.lock().unwrap().push(m);
            io::Result::Ok(())
        }
    }));
    // The client sends one message and stays open.
    let rx = futures_util::stream::iter(vec![Ok(b"hello".to_vec())]).chain(futures_util::stream::pending());
    let counters = Counters::default();

    let srv = tokio::spawn(async move {
        let mut got = vec![0u8; 3 + 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"RDPhello");
        server.write_all(&vec![7u8; 100_000]).await.unwrap();
        server.shutdown().await.unwrap();
    });
    let ended = splice(rx, tx, ours, b"RDP", &counters).await.unwrap();
    assert_eq!(ended, Ended::Server);
    srv.await.unwrap();
    let got = got.lock().unwrap();
    assert!(got.iter().all(|m| m.len() <= 64 * 1024));
    assert_eq!(got.iter().map(Vec::len).sum::<usize>(), 100_000);
    assert_eq!(counters.up.load(Relaxed), 8);
    assert_eq!(counters.down.load(Relaxed), 100_000);
}

#[tokio::test]
async fn serve_own_runs_a_whole_connection_into_a_local_server() {
    use desk_rdcleanpath::flow::serve_own;
    let (ours, mut server) = duplex(1 << 16);
    let srv = tokio::spawn(async move {
        let mut req = [0u8; 19];
        server.read_exact(&mut req).await.unwrap();
        assert_eq!(req, X224_REQUEST);
        server
            .write_all(&[3, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0])
            .await
            .unwrap();
        let mut rdp = [0u8; 3];
        server.read_exact(&mut rdp).await.unwrap();
        assert_eq!(&rdp, b"RDP");
    });
    let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sink_sent = Arc::clone(&sent);
    let tx = Box::pin(futures_util::sink::unfold((), move |(), m: Vec<u8>| {
        let sent = Arc::clone(&sink_sent);
        async move {
            sent.lock().unwrap().push(m);
            io::Result::Ok(())
        }
    }));
    let rx = futures_util::stream::iter(vec![Ok([request(), b"RDP".to_vec()].concat())]);
    let mut pipe = Some(ours);
    let (req, ended) = serve_own(
        rx,
        tx,
        Limits::default(),
        |r| if r.token == "ticket" { Ok(()) } else { Err(403) },
        || async move { Ok(pipe.take().unwrap()) },
        vec![b"own certificate".to_vec()],
        "127.0.0.1:3389",
        &Counters::default(),
    )
    .await
    .unwrap();
    srv.await.unwrap();
    assert_eq!(req.destination, "localhost:3389");
    assert!(matches!(ended, Ended::Client | Ended::Server));
    let sent = sent.lock().unwrap();
    let resp = RDCleanPathPdu::from_der(&sent[0]).unwrap();
    assert_eq!(resp.server_cert_chain.unwrap()[0].as_bytes(), b"own certificate");
}

#[tokio::test]
async fn serve_own_refuses_a_bad_token_before_the_pipe_opens() {
    use desk_rdcleanpath::flow::{FlowError, serve_own};
    let sent = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let sink_sent = Arc::clone(&sent);
    let tx = Box::pin(futures_util::sink::unfold((), move |(), m: Vec<u8>| {
        let sent = Arc::clone(&sink_sent);
        async move {
            sent.lock().unwrap().push(m);
            io::Result::Ok(())
        }
    }));
    let rx = futures_util::stream::iter(vec![Ok(request())]);
    let e = serve_own(
        rx,
        tx,
        Limits::default(),
        |_| Err(401),
        || async { Err::<tokio::io::DuplexStream, _>(io::Error::other("the pipe must not open")) },
        vec![],
        "127.0.0.1:3389",
        &Counters::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, FlowError::Token(401)), "{e:?}");
    let err = RDCleanPathPdu::from_der(&sent.lock().unwrap()[0])
        .unwrap()
        .error
        .unwrap();
    assert_eq!(err.http_status_code, Some(401));
}
