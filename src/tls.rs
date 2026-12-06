//! Shared TLS client configurations with post-quantum hybrid key exchange (`X25519MLKEM768`).
use rustls::{
    ClientConfig, Error, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
        aws_lc_rs,
    },
    ffdhe_groups::FfdheGroup,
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

/// Post-quantum-preferred TLS client configuration for external servers (such as OAuth metadata).
/// Allows fallback to classical key exchange or TLS 1.2 and logs a warning when fallback occurs.
pub(crate) fn prefer_pq_client_config() -> Result<ClientConfig, Error> {
    ClientConfig::builder_with_provider(Arc::new(prefer_pq_provider()))
        .with_safe_default_protocol_versions()?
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

/// `aws-lc-rs` provider that prefers `X25519MLKEM768`, permits classical fallback, and warns
/// whenever a handshake completes with a classical key exchange group.
pub(crate) fn prefer_pq_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        &PQ_X25519MLKEM768,
        &CLASSICAL_X25519,
        &CLASSICAL_SECP256R1,
        &CLASSICAL_SECP384R1,
    ];
    provider
}

static PQ_X25519MLKEM768: FallbackWarningKxGroup = FallbackWarningKxGroup {
    inner: aws_lc_rs::kx_group::X25519MLKEM768,
    post_quantum: true,
};
static CLASSICAL_X25519: FallbackWarningKxGroup = FallbackWarningKxGroup {
    inner: aws_lc_rs::kx_group::X25519,
    post_quantum: false,
};
static CLASSICAL_SECP256R1: FallbackWarningKxGroup = FallbackWarningKxGroup {
    inner: aws_lc_rs::kx_group::SECP256R1,
    post_quantum: false,
};
static CLASSICAL_SECP384R1: FallbackWarningKxGroup = FallbackWarningKxGroup {
    inner: aws_lc_rs::kx_group::SECP384R1,
    post_quantum: false,
};

#[derive(Debug)]
struct FallbackWarningKxGroup {
    inner: &'static dyn SupportedKxGroup,
    post_quantum: bool,
}

impl SupportedKxGroup for FallbackWarningKxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ActiveFallbackWarningKx {
            inner: self.inner.start()?,
            post_quantum: self.post_quantum,
        }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let completed = self.inner.start_and_complete(peer_pub_key)?;
        if !self.post_quantum {
            warn_classical_fallback(completed.group, None);
        }
        Ok(completed)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

struct ActiveFallbackWarningKx {
    inner: Box<dyn ActiveKeyExchange>,
    post_quantum: bool,
}

impl ActiveKeyExchange for ActiveFallbackWarningKx {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self.inner.complete(peer_pub_key)?;
        if !self.post_quantum {
            warn_classical_fallback(group, Some(ProtocolVersion::TLSv1_3));
        }
        Ok(secret)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self
            .inner
            .complete_for_tls_version(peer_pub_key, tls_version)?;
        if !self.post_quantum {
            warn_classical_fallback(group, Some(tls_version.version));
        }
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let group = self
            .inner
            .hybrid_component()
            .map_or_else(|| self.inner.group(), |(group, _)| group);
        let secret = self.inner.complete_hybrid_component(peer_pub_key)?;
        warn_classical_fallback(group, Some(ProtocolVersion::TLSv1_3));
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

fn warn_classical_fallback(group: NamedGroup, version: Option<ProtocolVersion>) {
    match version {
        Some(version) => tracing::warn!(
            ?version,
            ?group,
            "TLS handshake fell back to classical key exchange"
        ),
        None => tracing::warn!(?group, "TLS handshake fell back to classical key exchange"),
    }
}

#[allow(clippy::too_many_lines)]
#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    struct WarningCounter(Arc<AtomicUsize>);

    impl tracing::Subscriber for WarningCounter {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn count_warnings<T>(work: impl FnOnce() -> T) -> (T, usize) {
        let count = Arc::new(AtomicUsize::new(0));
        let result = tracing::subscriber::with_default(WarningCounter(count.clone()), work);
        (result, count.load(Ordering::Relaxed))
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

    #[test]
    fn prefer_pq_client_warns_only_on_classical_fallback() {
        let cert = test_cert();
        let client = client_config(&cert, prefer_pq_provider(), rustls::ALL_VERSIONS);

        // PQ server: negotiates X25519MLKEM768 with no warning.
        let pq_server = server_config(
            &cert,
            aws_lc_rs::default_provider(),
            &[&rustls::version::TLS13],
        );
        let (group, warnings) = count_warnings(|| handshake(client.clone(), pq_server).unwrap());
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(warnings, 0);

        // Classical X25519 TLS 1.3 server (hybrid component fallback): succeeds and warns once.
        let mut x25519_provider = aws_lc_rs::default_provider();
        x25519_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let x25519_server = server_config(&cert, x25519_provider, &[&rustls::version::TLS13]);
        let (group, warnings) =
            count_warnings(|| handshake(client.clone(), x25519_server).unwrap());
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(warnings, 1);

        // Classical SECP256R1 TLS 1.3 server (HelloRetryRequest fallback): succeeds and warns once.
        let mut p256_provider = aws_lc_rs::default_provider();
        p256_provider.kx_groups = vec![aws_lc_rs::kx_group::SECP256R1];
        let p256_server = server_config(&cert, p256_provider, &[&rustls::version::TLS13]);
        let (group, warnings) = count_warnings(|| handshake(client.clone(), p256_server).unwrap());
        assert_eq!(group, NamedGroup::secp256r1);
        assert_eq!(warnings, 1);

        // TLS 1.2 server: succeeds and warns once.
        let tls12_server = server_config(
            &cert,
            aws_lc_rs::default_provider(),
            &[&rustls::version::TLS12],
        );
        let (group, warnings) = count_warnings(|| handshake(client, tls12_server).unwrap());
        assert_ne!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(warnings, 1);
    }
}
