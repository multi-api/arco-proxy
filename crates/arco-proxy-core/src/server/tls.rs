use std::sync::{Arc, OnceLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    crypto::{verify_tls12_signature, verify_tls13_signature},
};

use super::{ServerError, TlsStream};
use crate::config::UpstreamTls;

/// Amazon RDS / Aurora CA bundle. It and the optional extra CA are the only trusted roots; no public roots are
/// loaded. See `NOTICE` for its source.
static RDS_CA_BUNDLE: &[u8] = include_bytes!("../../certs/rds-global-bundle.pem");

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F];

// ---- TLS ----

pub(crate) async fn negotiate_tls(
    mut tcp: TcpStream,
    host: &str,
    tls: &UpstreamTls,
) -> Result<TlsStream, ServerError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = match tls {
        UpstreamTls::VerifyFull { extra_ca_pem } => {
            let roots = build_roots(extra_ca_pem.as_deref())?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ServerError::Tls(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        UpstreamTls::Require => ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification(provider)))
            .with_no_client_auth(),
        UpstreamTls::Disable => return Err(ServerError::Tls("TLS is disabled".into())),
    };
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| ServerError::Tls("upstream host is not a valid TLS server name".into()))?;

    tcp.write_all(&SSL_REQUEST)
        .await
        .map_err(ServerError::Connect)?;
    // Exactly one byte is read from the unbuffered socket, so nothing the server sent in clear can leak into the
    // TLS session or the protocol stream.
    let mut answer = [0u8; 1];
    tcp.read_exact(&mut answer)
        .await
        .map_err(ServerError::Connect)?;
    match answer[0] {
        b'S' => {}
        b'N' => return Err(ServerError::Tls("server does not support TLS".into())),
        _ => return Err(ServerError::Tls("unexpected answer to SSLRequest".into())),
    }
    TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| ServerError::Tls(e.to_string()))
}

/// The embedded Amazon RDS bundle, parsed once. Loading is all or nothing: a certificate that does not parse is an
/// error, never silently dropped.
fn rds_roots() -> Result<&'static RootCertStore, ServerError> {
    static ROOTS: OnceLock<Result<RootCertStore, String>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(RDS_CA_BUNDLE) {
                let cert =
                    cert.map_err(|_| "embedded RDS CA bundle is not valid PEM".to_string())?;
                roots.add(cert).map_err(|_| {
                    "embedded RDS CA bundle has an unusable certificate".to_string()
                })?;
            }
            Ok(roots)
        })
        .as_ref()
        .map_err(|m| ServerError::Tls(m.clone()))
}

fn build_roots(extra: Option<&[u8]>) -> Result<RootCertStore, ServerError> {
    let mut roots = rds_roots()?.clone();
    if let Some(pem) = extra {
        add_extra_roots(&mut roots, pem)
            .map_err(|problem| ServerError::Tls(format!("extra CA {problem}")))?;
    }
    Ok(roots)
}

/// Whether `pem` can be used as `ca_file`; if not, what is wrong with it.
pub(crate) fn check_extra_ca(pem: &[u8]) -> Result<(), &'static str> {
    add_extra_roots(&mut RootCertStore::empty(), pem)
}

fn add_extra_roots(roots: &mut RootCertStore, pem: &[u8]) -> Result<(), &'static str> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "is not valid PEM")?;
    if certs.is_empty() {
        return Err("contains no certificate");
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| "contains an unusable certificate")?;
    }
    Ok(())
}

/// `UpstreamTls::Require`: encrypt, but accept any certificate. Handshake signatures are still checked.
#[derive(Debug)]
struct NoVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_len() -> usize {
        std::str::from_utf8(RDS_CA_BUNDLE)
            .unwrap()
            .matches("-----BEGIN CERTIFICATE-----")
            .count()
    }

    #[test]
    fn embedded_bundle_yields_every_certificate() {
        assert!(bundle_len() >= 114);
        let roots = build_roots(None).unwrap();
        assert_eq!(roots.len(), bundle_len());
    }

    #[test]
    fn roots_are_the_rds_bundle_plus_the_extra_ca_only() {
        // Two certificates of the bundle stand in for an extra CA of two certificates.
        let pem = std::str::from_utf8(RDS_CA_BUNDLE).unwrap();
        let end = "-----END CERTIFICATE-----";
        let first_two: String = pem
            .split_inclusive(end)
            .take(2)
            .collect::<String>()
            .trim()
            .to_string();
        let roots = build_roots(Some(first_two.as_bytes())).unwrap();
        assert_eq!(roots.len(), bundle_len() + 2);
        assert!(build_roots(Some(b"not pem")).is_err());
    }
}
