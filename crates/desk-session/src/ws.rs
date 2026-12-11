//! The server side of a WebSocket whose HTTP upgrade the front already answered (session socket API v1:
//! the session owns the framing after the 101). RFC 6455 without extensions: masked client frames in,
//! unmasked server frames out; ping is answered with pong, close with close; fragments are joined.
//! The RDCleanPath/RDP layer sees a stream of binary messages and a sink of binary messages.

use std::io;

use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

/// The largest message accepted from the client (RDP's own PDUs are far smaller).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("websocket: {msg}"))
}

/// Parses one client frame at the start of `buf`: `Ok(None)` when more bytes are needed, else the frame
/// and the bytes it used. Client frames must be masked (RFC 6455 §5.1).
pub fn parse_frame(buf: &[u8], max: usize) -> io::Result<Option<(Frame, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (b0, b1) = (buf[0], buf[1]);
    if b0 & 0x70 != 0 {
        return Err(bad("reserved bits set (no extension was negotiated)"));
    }
    if b1 & 0x80 == 0 {
        return Err(bad("unmasked client frame"));
    }
    let (len, mut at) = match b1 & 0x7f {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            (u64::from_be_bytes(buf[2..10].try_into().unwrap()), 10)
        }
        n => (u64::from(n), 2),
    };
    if len > max as u64 {
        return Err(bad("frame too large"));
    }
    let len = len as usize;
    if buf.len() < at + 4 + len {
        return Ok(None);
    }
    let key = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
    at += 4;
    let payload: Vec<u8> = buf[at..at + len]
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % 4])
        .collect();
    let frame = Frame {
        fin: b0 & 0x80 != 0,
        opcode: b0 & 0x0f,
        payload,
    };
    Ok(Some((frame, at + len)))
}

/// One unmasked server frame with FIN set.
pub fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x80 | opcode);
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= 0xffff => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

enum Out {
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close(u16),
}

/// Splits `stream` (the upgraded connection; `leftover` = bytes the front read past the upgrade) into a
/// stream of the client's binary messages and a sink of the server's. A writer task owns the write half;
/// dropping the sink sends a normal close.
pub fn split<S>(
    stream: S,
    leftover: Vec<u8>,
) -> (
    impl Stream<Item = io::Result<Vec<u8>>> + Unpin,
    impl Sink<Vec<u8>, Error = io::Error> + Unpin,
)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (rd, mut wr) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(64);
    tokio::spawn(async move {
        let mut code = 1000u16;
        while let Some(o) = out_rx.recv().await {
            let frame = match o {
                Out::Binary(b) => encode_frame(OP_BINARY, &b),
                Out::Pong(p) => encode_frame(OP_PONG, &p),
                Out::Close(c) => {
                    code = c;
                    break;
                }
            };
            if wr.write_all(&frame).await.is_err() {
                return;
            }
        }
        let _ = wr.write_all(&encode_frame(OP_CLOSE, &code.to_be_bytes())).await;
        let _ = wr.shutdown().await;
    });

    let ctl = out_tx.clone();
    let reader = futures_util::stream::unfold(Some((rd, leftover, Vec::<u8>::new(), ctl)), |state| async move {
        let (mut rd, mut buf, mut partial, ctl) = state?;
        loop {
            match parse_frame(&buf, MAX_MESSAGE) {
                Err(e) => return Some((Err(e), None)),
                Ok(Some((f, used))) => {
                    buf.drain(..used);
                    match f.opcode {
                        OP_BINARY | OP_TEXT | OP_CONT => {
                            if partial.len() + f.payload.len() > MAX_MESSAGE {
                                return Some((Err(bad("message too large")), None));
                            }
                            partial.extend_from_slice(&f.payload);
                            if f.fin {
                                let msg = std::mem::take(&mut partial);
                                return Some((Ok(msg), Some((rd, buf, partial, ctl))));
                            }
                        }
                        OP_PING => {
                            let _ = ctl.send(Out::Pong(f.payload)).await;
                        }
                        OP_PONG => {}
                        OP_CLOSE => {
                            let _ = ctl.send(Out::Close(1000)).await;
                            return None;
                        }
                        _ => return Some((Err(bad("unknown opcode")), None)),
                    }
                }
                Ok(None) => {
                    let mut tmp = [0u8; 16 * 1024];
                    match rd.read(&mut tmp).await {
                        Ok(0) | Err(_) => return None,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
            }
        }
    });
    let sink = futures_util::sink::unfold(out_tx, |tx, msg: Vec<u8>| async move {
        tx.send(Out::Binary(msg))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "websocket writer gone"))?;
        Ok::<_, io::Error>(tx)
    });
    (Box::pin(reader), Box::pin(sink))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use futures_util::{SinkExt as _, StreamExt as _};

    /// A masked client frame, as a browser sends it.
    pub(crate) fn client_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let key = [0x37, 0xfa, 0x21, 0x3d];
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            n if n < 126 => out.push(0x80 | n as u8),
            n if n <= 0xffff => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&key);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        out
    }

    #[test]
    fn parses_masked_frames_of_each_length_class() {
        for len in [0usize, 5, 125, 126, 300, 70_000] {
            let p: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let f = client_frame(true, OP_BINARY, &p);
            assert_eq!(parse_frame(&f[..f.len() - 1], MAX_MESSAGE).unwrap(), None);
            let (fr, used) = parse_frame(&f, MAX_MESSAGE).unwrap().unwrap();
            assert_eq!((fr.fin, fr.opcode, fr.payload, used), (true, OP_BINARY, p, f.len()));
        }
    }

    #[test]
    fn refuses_unmasked_and_oversized() {
        assert!(parse_frame(&encode_frame(OP_BINARY, b"x"), MAX_MESSAGE).is_err());
        let f = client_frame(true, OP_BINARY, &[0u8; 200]);
        assert!(parse_frame(&f, 100).is_err());
    }

    #[test]
    fn encodes_lengths() {
        assert_eq!(encode_frame(OP_BINARY, b"ab"), vec![0x82, 2, b'a', b'b']);
        assert_eq!(&encode_frame(OP_BINARY, &[0; 200])[..4], &[0x82, 126, 0, 200]);
        assert_eq!(&encode_frame(OP_BINARY, &[0; 70_000])[..2], &[0x82, 127]);
    }

    #[tokio::test]
    async fn messages_ping_fragments_and_close() {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        // The first frame arrives as leftover (read by the front past the upgrade).
        let (mut rx, mut tx) = split(ours, client_frame(true, OP_BINARY, b"hello"));
        let (mut crd, mut cwr) = tokio::io::split(theirs);
        assert_eq!(rx.next().await.unwrap().unwrap(), b"hello");
        cwr.write_all(&client_frame(true, OP_PING, b"p")).await.unwrap();
        cwr.write_all(&client_frame(false, OP_BINARY, b"ab")).await.unwrap();
        cwr.write_all(&client_frame(true, OP_CONT, b"cd")).await.unwrap();
        assert_eq!(rx.next().await.unwrap().unwrap(), b"abcd");
        tx.send(b"srv".to_vec()).await.unwrap();
        let mut got = vec![0u8; 3 + 5];
        crd.read_exact(&mut got).await.unwrap();
        assert_eq!(
            got,
            [&encode_frame(OP_PONG, b"p")[..], &encode_frame(OP_BINARY, b"srv")[..]].concat()
        );
        cwr.write_all(&client_frame(true, OP_CLOSE, &1000u16.to_be_bytes()))
            .await
            .unwrap();
        assert!(rx.next().await.is_none());
        let mut close = vec![0u8; 4];
        crd.read_exact(&mut close).await.unwrap();
        assert_eq!(close, encode_frame(OP_CLOSE, &1000u16.to_be_bytes()));
    }
}
