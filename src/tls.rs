//! Shared TLS client configurations with post-quantum hybrid key exchange (`X25519MLKEM768`).
use rustls::{
    ClientConfig, Error,
    crypto::{CryptoProvider, aws_lc_rs},
};
use rustls_platform_verifier::BuilderVerifierExt;
use std::sync::Arc;

const STRICT_TLS13_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
    aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Strict post-quantum TLS 1.3 client configuration for Cloudflare-backed endpoints.
/// Permits only `X25519MLKEM768` key exchange and 256-bit AEAD cipher suites.
pub(crate) fn strict_client_config() -> Result<ClientConfig, Error> {
    ClientConfig::builder_with_provider(Arc::new(strict_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_platform_verifier()
        .map(|builder| builder.with_no_client_auth())
}

/// `aws-lc-rs` provider restricted to `X25519MLKEM768` and 256-bit TLS 1.3 cipher suites.
pub(crate) fn strict_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = STRICT_TLS13_CIPHER_SUITES.to_vec();
    provider
}

#[allow(clippy::too_many_lines)]
#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
        SupportedProtocolVersion,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    struct CertPair {
        roots: RootCertStore,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    }

    fn test_cert() -> CertPair {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        CertPair {
            roots,
            chain: vec![der],
            key,
        }
    }

    fn server_config(
        cert: &CertPair,
        provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(cert.chain.clone(), cert.key.clone_key())
                .unwrap(),
        )
    }

    fn client_config(
        cert: &CertPair,
        provider: CryptoProvider,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Arc<ClientConfig> {
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(cert.roots.clone())
                .with_no_client_auth(),
        )
    }

    fn transfer_client_to_server(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), Error> {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets()?;
        }
        Ok(())
    }

    fn transfer_server_to_client(
        server: &mut ServerConnection,
        client: &mut ClientConnection,
    ) -> Result<(), Error> {
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(())
    }

    fn handshake(
        client_config: Arc<ClientConfig>,
        server_config: Arc<ServerConfig>,
    ) -> Result<NamedGroup, Error> {
        let mut client = ClientConnection::new(client_config, "localhost".try_into().unwrap())?;
        let mut server = ServerConnection::new(server_config)?;
        while client.is_handshaking() || server.is_handshaking() {
            transfer_client_to_server(&mut client, &mut server)?;
            transfer_server_to_client(&mut server, &mut client)?;
        }
        Ok(client.negotiated_key_exchange_group().unwrap().name())
    }

    #[test]
    fn strict_client_requires_pq_tls13_and_256bit_aead() {
        let cert = test_cert();
        let strict = client_config(&cert, strict_provider(), &[&rustls::version::TLS13]);

        // Succeeds against a TLS 1.3 X25519MLKEM768 server.
        let pq_server = server_config(
            &cert,
            aws_lc_rs::default_provider(),
            &[&rustls::version::TLS13],
        );
        let group = handshake(strict.clone(), pq_server).unwrap();
        assert_eq!(group, NamedGroup::X25519MLKEM768);

        // Rejects a classical-only TLS 1.3 server.
        let mut classical_provider = aws_lc_rs::default_provider();
        classical_provider.kx_groups =
            vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
        let classical_server = server_config(&cert, classical_provider, &[&rustls::version::TLS13]);
        assert!(handshake(strict.clone(), classical_server).is_err());

        // Rejects a TLS 1.2 server.
        let tls12_server = server_config(
            &cert,
            aws_lc_rs::default_provider(),
            &[&rustls::version::TLS12],
        );
        assert!(handshake(strict.clone(), tls12_server).is_err());

        // Rejects a TLS 1.3 server offering only AES-128-GCM.
        let mut aes128_provider = aws_lc_rs::default_provider();
        aes128_provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let aes128_server = server_config(&cert, aes128_provider, &[&rustls::version::TLS13]);
        assert!(handshake(strict, aes128_server).is_err());
    }
}
