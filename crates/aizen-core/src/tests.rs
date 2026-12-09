use std::sync::Arc;

use rustls::{NamedGroup, RootCertStore};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::crypto::{
    client_config, handshake_evidence, key_exchange_groups, server_config, HybridClient,
    HybridServer,
};
use crate::error::ProbeError;
use crate::policy::{NegotiationPolicy::*, RiskAssessment, RiskPolicy};

fn identity() -> (
    Vec<rustls_pki_types::CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap().der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    (
        vec![cert],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        roots,
    )
}

#[test]
fn candidate_group_order() {
    use NamedGroup::*;
    assert_eq!(
        key_exchange_groups(HybridPreferred),
        &[X25519MLKEM768, X25519, secp256r1, secp384r1]
    );
    assert_eq!(key_exchange_groups(HybridRequired), &[X25519MLKEM768]);
    assert_eq!(
        key_exchange_groups(ClassicOnly),
        &[X25519, secp256r1, secp384r1]
    );
}

async fn exchange(
    client: crate::policy::NegotiationPolicy,
    server: crate::policy::NegotiationPolicy,
    trust: bool,
) -> Result<crate::crypto::HandshakeEvidence, ProbeError> {
    let (chain, key, roots) = identity();
    let roots = if trust { roots } else { RootCertStore::empty() };
    let connector = TlsConnector::from(client_config(client, roots).unwrap());
    let acceptor = TlsAcceptor::from(server_config(server, chain, key, None).unwrap());
    let (left, right) = duplex(65536);
    let (client, server) = tokio::join!(
        connector.connect("localhost".try_into().unwrap(), left),
        acceptor.accept(right)
    );
    let client = client.map_err(ProbeError::from_tls_io)?;
    server.unwrap();
    handshake_evidence(client.get_ref().1)
}

#[tokio::test]
async fn hybrid_and_certificate_evidence() {
    let evidence = exchange(HybridPreferred, HybridPreferred, true)
        .await
        .unwrap();
    assert_eq!(evidence.named_group(), Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        evidence.protocol_version(),
        rustls::ProtocolVersion::TLSv1_3
    );
    let cert = &evidence.peer_certificates()[0];
    assert_eq!(cert.public_key_algorithm_oid, "1.2.840.10045.2.1");
    assert_eq!(cert.public_key_bits, Some(256));
    assert_eq!(cert.curve_oid.as_deref(), Some("1.2.840.10045.3.1.7"));
    assert!(cert.not_before_unix < cert.not_after_unix);
    assert_eq!(RiskPolicy.assess(&evidence), RiskAssessment::Hybrid);
}

#[tokio::test]
async fn classic_fallback_and_control() {
    for (client, server) in [
        (HybridPreferred, ClassicOnly),
        (ClassicOnly, HybridPreferred),
    ] {
        let evidence = exchange(client, server, true).await.unwrap();
        assert_eq!(evidence.named_group(), Some(NamedGroup::X25519));
        assert_eq!(RiskPolicy.assess(&evidence), RiskAssessment::Classical);
    }
}

#[tokio::test]
async fn required_rejects_classic_and_untrusted_certificate() {
    assert!(matches!(
        exchange(HybridRequired, ClassicOnly, true).await,
        Err(ProbeError::TlsHandshake(_))
    ));
    assert!(matches!(
        exchange(HybridRequired, HybridRequired, false).await,
        Err(ProbeError::CertificateVerification(_))
    ));
}

#[tokio::test]
async fn token_owns_the_mutually_authenticated_connection() {
    let (server_chain, server_key, server_roots) = identity();
    let (client_chain, client_key, client_roots) = identity();
    let client = HybridClient::new(server_roots, client_chain, client_key).unwrap();
    let server = HybridServer::new(client_roots, server_chain, server_key).unwrap();
    let (left, right) = duplex(65536);
    let (client, server) = tokio::join!(
        client.connect("localhost".try_into().unwrap(), left),
        server.accept(right)
    );
    let mut client = client.unwrap().into_stream();
    let mut server = server.unwrap().into_stream();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(b"a").await.unwrap();
    let mut received = [0];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(received, *b"a");
}

#[test]
fn configs_can_be_shared() {
    let (_, _, roots) = identity();
    let config = client_config(HybridPreferred, roots).unwrap();
    assert!(Arc::ptr_eq(&config, &Arc::clone(&config)));
    for policy in [HybridPreferred, HybridRequired, ClassicOnly] {
        let (chain, key, roots) = identity();
        let client = client_config(policy, roots).unwrap();
        let server = server_config(policy, chain, key, None).unwrap();
        for provider in [client.crypto_provider(), server.crypto_provider()] {
            let groups: Vec<_> = provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect();
            assert_eq!(groups, key_exchange_groups(policy));
        }
    }
}

#[tokio::test]
async fn authorization_rejects_a_client_without_an_identity() {
    let (chain, key, roots) = identity();
    let (_, _, client_roots) = identity();
    let acceptor = HybridServer::new(client_roots, chain, key).unwrap();
    let connector = TlsConnector::from(client_config(HybridRequired, roots).unwrap());
    let (left, right) = duplex(65536);
    let (_, server) = tokio::join!(
        connector.connect("localhost".try_into().unwrap(), left),
        acceptor.accept(right)
    );
    assert!(matches!(
        server,
        Err(ProbeError::CertificateVerification(_))
    ));
}

#[test]
fn unfinished_connection_produces_no_evidence() {
    let (_, _, roots) = identity();
    let config = client_config(HybridPreferred, roots).unwrap();
    let connection =
        rustls::ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
    assert!(matches!(
        handshake_evidence(&connection),
        Err(ProbeError::IncompleteHandshake)
    ));
}
