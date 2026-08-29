use std::{fs, net::SocketAddr, path::Path, sync::Arc, time::Duration};

use async_trait::async_trait;
use nearo_core::{NetworkContext, RouteCandidate};
use nearo_protocol::TransferRoute;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use sha2::{Digest, Sha256};

use crate::{ConnectedPeer, ConnectionMetadata, PeerTarget, TransportAdapter, TransportError};

const SERVER_NAME: &str = "nearo.local";
const ALPN: &[u8] = b"nearo/1";
/// Long enough for a person to read an incoming offer and decide.
const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Shared transport tuning.
///
/// Quinn's 30-second default idle timeout closes the connection while the
/// sender is still waiting for the receiver to accept the offer.
fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    config.max_idle_timeout(Some(
        MAX_IDLE_TIMEOUT
            .try_into()
            .expect("idle timeout fits in a QUIC varint"),
    ));
    Arc::new(config)
}

#[derive(Clone)]
pub struct QuicIdentity {
    certificate_der: Vec<u8>,
    private_key_der: Vec<u8>,
    fingerprint: String,
}

impl QuicIdentity {
    pub fn generate() -> Result<Self, TransportError> {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .map_err(|error| TransportError::Other(error.to_string()))?;
        let certificate_der = certified.cert.der().to_vec();
        let private_key_der = certified.signing_key.serialize_der();
        let fingerprint = certificate_fingerprint(&certificate_der);
        Ok(Self {
            certificate_der,
            private_key_der,
            fingerprint,
        })
    }

    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Loads the persisted QUIC identity, generating and storing one when absent.
    ///
    /// The certificate fingerprint is pinned by every peer that pairs with this
    /// device, so it must survive a restart or all existing pairings break.
    pub fn load_or_create(
        certificate_path: &Path,
        private_key_path: &Path,
    ) -> Result<Self, TransportError> {
        match (fs::read(certificate_path), fs::read(private_key_path)) {
            (Ok(certificate_der), Ok(private_key_der))
                if !certificate_der.is_empty() && !private_key_der.is_empty() =>
            {
                let fingerprint = certificate_fingerprint(&certificate_der);
                Ok(Self {
                    certificate_der,
                    private_key_der,
                    fingerprint,
                })
            }
            _ => {
                let identity = Self::generate()?;
                if let Some(parent) = certificate_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(certificate_path, &identity.certificate_der)?;
                nearo_protocol::store_secret_file(private_key_path, &identity.private_key_der)?;
                Ok(identity)
            }
        }
    }
}

pub struct QuicListener {
    endpoint: quinn::Endpoint,
    certificate_der: Vec<u8>,
    fingerprint: String,
}

impl QuicListener {
    pub fn bind(bind_address: SocketAddr, identity: &QuicIdentity) -> Result<Self, TransportError> {
        let certificate = CertificateDer::from(identity.certificate_der.clone());
        let private_key = PrivatePkcs8KeyDer::from(identity.private_key_der.clone());
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key.into())
            .map_err(|error| TransportError::Other(error.to_string()))?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let quic_tls = QuicServerConfig::try_from(tls)
            .map_err(|error| TransportError::Other(error.to_string()))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        server_config.transport_config(transport_config());
        let endpoint =
            quinn::Endpoint::server(server_config, bind_address).map_err(TransportError::Io)?;
        Ok(Self {
            endpoint,
            certificate_der: identity.certificate_der.clone(),
            fingerprint: identity.fingerprint.clone(),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint.local_addr().map_err(TransportError::Io)
    }

    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub async fn accept(&self) -> Result<ConnectedPeer, TransportError> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| TransportError::Unavailable("QUIC listener closed".to_owned()))?;
        let connection = incoming
            .await
            .map_err(|error| TransportError::Other(error.to_string()))?;
        let remote_address = connection.remote_address();
        let (writer, reader) = connection
            .accept_bi()
            .await
            .map_err(|error| TransportError::Other(error.to_string()))?;
        Ok(ConnectedPeer::new(
            Box::pin(reader),
            Box::pin(writer),
            ConnectionMetadata {
                route: TransferRoute::LanQuic,
                remote_address: Some(remote_address),
                direct: true,
                encrypted: true,
            },
            Box::new((connection, self.endpoint.clone())),
        ))
    }
}

pub struct QuicDirectAdapter {
    endpoint: quinn::Endpoint,
    route: TransferRoute,
    server_name: String,
    trusted_fingerprint: String,
}

impl QuicDirectAdapter {
    pub fn new(
        bind_address: SocketAddr,
        trusted_certificate_der: &[u8],
        route: TransferRoute,
    ) -> Result<Self, TransportError> {
        if !matches!(
            route,
            TransferRoute::LanQuic
                | TransferRoute::DirectIpv6Quic
                | TransferRoute::InternetQuic
                | TransferRoute::RelayQuic
        ) {
            return Err(TransportError::Unavailable(
                "QUIC adapter cannot serve the selected route".to_owned(),
            ));
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(trusted_certificate_der.to_vec()))
            .map_err(|error| TransportError::Other(error.to_string()))?;
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let quic_tls = QuicClientConfig::try_from(tls)
            .map_err(|error| TransportError::Other(error.to_string()))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        client_config.transport_config(transport_config());
        let mut endpoint = quinn::Endpoint::client(bind_address).map_err(TransportError::Io)?;
        endpoint.set_default_client_config(client_config);

        Ok(Self {
            endpoint,
            route,
            server_name: SERVER_NAME.to_owned(),
            trusted_fingerprint: certificate_fingerprint(trusted_certificate_der),
        })
    }
}

#[async_trait]
impl TransportAdapter for QuicDirectAdapter {
    fn route(&self) -> TransferRoute {
        self.route
    }

    async fn probe(
        &self,
        peer: &PeerTarget,
        _context: NetworkContext,
    ) -> Result<RouteCandidate, TransportError> {
        if peer.identity_fingerprint != self.trusted_fingerprint {
            return Err(TransportError::IdentityMismatch);
        }
        let reachable = !peer.addresses.is_empty();
        Ok(RouteCandidate {
            route: self.route,
            reachable,
            direct: self.route != TransferRoute::RelayQuic,
            encrypted: true,
            estimated_rtt_ms: None,
            estimated_mbps: None,
            metered: matches!(
                self.route,
                TransferRoute::InternetQuic | TransferRoute::RelayQuic
            ),
            requires_user_action: false,
        })
    }

    async fn connect(&self, peer: &PeerTarget) -> Result<ConnectedPeer, TransportError> {
        if peer.identity_fingerprint != self.trusted_fingerprint {
            return Err(TransportError::IdentityMismatch);
        }

        let mut last_error = None;
        for address in &peer.addresses {
            let connecting = self
                .endpoint
                .connect(*address, &self.server_name)
                .map_err(|error| TransportError::Other(error.to_string()))?;
            match connecting.await {
                Ok(connection) => {
                    let remote_address = connection.remote_address();
                    let (writer, reader) = connection
                        .open_bi()
                        .await
                        .map_err(|error| TransportError::Other(error.to_string()))?;
                    return Ok(ConnectedPeer::new(
                        Box::pin(reader),
                        Box::pin(writer),
                        ConnectionMetadata {
                            route: self.route,
                            remote_address: Some(remote_address),
                            direct: self.route != TransferRoute::RelayQuic,
                            encrypted: true,
                        },
                        Box::new((connection, self.endpoint.clone())),
                    ));
                }
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        Err(TransportError::Other(last_error.unwrap_or_else(|| {
            "peer did not advertise a QUIC address".to_owned()
        })))
    }
}

fn certificate_fingerprint(certificate_der: &[u8]) -> String {
    hex::encode(Sha256::digest(certificate_der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nearo_protocol::{CancelReason, ControlMessage, decode_control, encode_control};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    #[tokio::test]
    async fn pinned_quic_control_channel_round_trips() {
        let identity = QuicIdentity::generate().expect("identity");
        let listener = QuicListener::bind("127.0.0.1:0".parse().expect("address"), &identity)
            .expect("listener");
        let address = listener.local_addr().expect("listener address");
        let fingerprint = listener.fingerprint().to_owned();
        let certificate = listener.certificate_der().to_vec();

        let server = tokio::spawn(async move {
            let mut peer = listener.accept().await.expect("accepted connection");
            let frame = read_frame(&mut peer.reader).await.expect("read request");
            let message = decode_control(&frame).expect("decode request");
            let ControlMessage::Cancel { session_id, .. } = message else {
                panic!("unexpected control message")
            };
            let response =
                encode_control(&ControlMessage::Complete { session_id }).expect("encode response");
            peer.writer
                .write_all(&response)
                .await
                .expect("write response");
            peer.writer.shutdown().await.expect("finish response");
            // Keep the endpoint alive long enough for QUIC to deliver and acknowledge FIN.
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        });

        let adapter = QuicDirectAdapter::new(
            "127.0.0.1:0".parse().expect("address"),
            &certificate,
            TransferRoute::LanQuic,
        )
        .expect("client adapter");
        let target = PeerTarget {
            device_id: Uuid::now_v7(),
            addresses: vec![address],
            identity_fingerprint: fingerprint,
        };
        let mut peer = adapter.connect(&target).await.expect("connect");
        let session_id = Uuid::now_v7();
        let request = encode_control(&ControlMessage::Cancel {
            session_id,
            reason: CancelReason::UserCancelled,
        })
        .expect("encode request");
        peer.writer
            .write_all(&request)
            .await
            .expect("write request");
        peer.writer.flush().await.expect("flush request");

        let response = read_frame(&mut peer.reader).await.expect("read response");
        assert_eq!(
            decode_control(&response).expect("decode response"),
            ControlMessage::Complete { session_id }
        );
        server.await.expect("server task");
    }

    async fn read_frame(
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> Result<Vec<u8>, std::io::Error> {
        let mut length_bytes = [0_u8; 4];
        reader.read_exact(&mut length_bytes).await?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        let mut frame = Vec::with_capacity(length + 4);
        frame.extend_from_slice(&length_bytes);
        frame.resize(length + 4, 0);
        reader.read_exact(&mut frame[4..]).await?;
        Ok(frame)
    }
}
