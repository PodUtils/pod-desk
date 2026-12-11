//! Opens this machine's TermService the way the Windows front does, with
//! no login: read the pin locally, dial 127.0.0.1:3389, the X.224
//! exchange, TLS with the pin. Prints the selected protocol and the pin.
//! Run as an administrator: `probe_termservice [--pin sha256/HEX]`
//! (`--pin` gives a wrong pin on purpose, to see the refusal).

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    use desk_rdcleanpath::proxy::{Upstream, open};
    use desk_rdcleanpath::{Limits, Pin, rdp_cert_windows};

    // The X.224 request of IronRDP's web client (HYBRID_EX | HYBRID | SSL).
    const X224: [u8; 19] = [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0x0B, 0, 0, 0];

    let args: Vec<String> = std::env::args().collect();
    let (local, _) = tokio::task::spawn_blocking(rdp_cert_windows::read_rdp_pin).await??;
    let pin = match args.iter().position(|a| a == "--pin") {
        Some(i) => Pin::parse(args.get(i + 1).ok_or("--pin needs a value")?)?,
        None => local,
    };
    println!("pin from Win32_TSGeneralSetting: {local}");
    let addr = "127.0.0.1:3389".parse()?;
    let stream = tokio::net::TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let up = Upstream {
        pin,
        provider,
        limits: Limits::default(),
        server_addr: addr,
    };
    let t = std::time::Instant::now();
    match open(stream, &X224, &up).await {
        Ok(o) => {
            println!(
                "opened: protocol {} chain {} leaf {} in {} ms",
                o.protocol,
                o.chain.len(),
                Pin::of_certificate(&o.chain[0]),
                t.elapsed().as_millis()
            );
            Ok(())
        }
        Err(e) => {
            println!("refused: {e}");
            std::process::exit(2);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("probe_termservice runs on Windows only");
}
