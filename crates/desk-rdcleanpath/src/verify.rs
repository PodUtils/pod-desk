//! The verifier of the gateway: it takes only the pinned leaf certificate,
//! and it checks the handshake signature with that certificate's key, so a
//! server that shows the certificate without its key fails. No CA, no name
//! and no date are read: the pin comes from the RDP server's own
//! configuration, and Windows' self-signed certificate has no CA.

use std::sync::{Arc, Mutex};

use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

use crate::pin::Pin;

/// The pin of the certificate that a server showed, once it showed one.
pub(crate) type Seen = Arc<Mutex<Option<Pin>>>;

#[derive(Debug)]
struct PinVerifier {
    pin: Pin,
    /// The pin of the certificate that the server showed, for the error.
    seen: Seen,
    algs: WebPkiSupportedAlgorithms,
}

/// The client configuration of one connection: TLS 1.2 and 1.3 (Windows
/// Server 2016 and older have no TLS 1.3), the pinned verifier, no client
/// certificate. The slot gives the pin of the certificate that the server
/// showed.
pub(crate) fn pinned_config(pin: Pin, provider: &Arc<CryptoProvider>) -> Result<(ClientConfig, Seen), Error> {
    let seen = Arc::new(Mutex::new(None));
    let verifier = Arc::new(PinVerifier {
        pin,
        seen: Arc::clone(&seen),
        algs: provider.signature_verification_algorithms,
    });
    let config = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((config, seen))
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let seen = Pin::of_certificate(end_entity.as_ref());
        if let Ok(mut slot) = self.seen.lock() {
            *slot = Some(seen);
        }
        if seen != self.pin {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
