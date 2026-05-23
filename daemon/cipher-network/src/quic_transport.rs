use std::{net::SocketAddr, sync::Arc};
use anyhow::{anyhow, Result};
use quinn::{Connection, Endpoint, ServerConfig, ClientConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json;
use tokio::sync::mpsc;
use tracing::{info, warn, error};

use crate::protocols::{ClientMessage, ServerMessage};
use cipher_crypto::{Ticket, MerkleTree};

/// Custom certificate verifier that trusts self-signed certificates
#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// Generates a temporary self-signed certificate for QUIC encryption
fn generate_self_signed_cert() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let subject_alt_names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let cert = rcgen::generate_simple_self_signed(subject_alt_names)?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    
    Ok((
        vec![CertificateDer::from(cert_der)],
        PrivateKeyDer::Pkcs8(key_der.into()),
    ))
}

/// Configures QUIC Server
pub fn make_server_config() -> Result<ServerConfig> {
    let (certs, key) = generate_self_signed_cert()?;
    let server_config = ServerConfig::with_single_cert(certs, key)?;
    Ok(server_config)
}

/// Configures QUIC Client to skip server cert verification
pub fn make_client_config() -> Result<ClientConfig> {
    let crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    Ok(ClientConfig::new(Arc::new(quic_crypto)))
}

pub struct QuicServer {
    addr: SocketAddr,
    endpoint: Endpoint,
}

impl QuicServer {
    pub fn new(addr: SocketAddr) -> Result<Self> {
        let server_config = make_server_config()?;
        let endpoint = Endpoint::server(server_config, addr)?;
        Ok(Self { addr: endpoint.local_addr().unwrap_or(addr), endpoint })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Runs the server listener. Invokes the handler function for each incoming chunk request.
    /// `handler` should: (chunk_root, opt_challenge) -> Result<Response>
    /// If `opt_challenge` is `Some((block_idx, salt))`, it should return `Commitment { block_data, proof }`.
    /// If `opt_challenge` is `None` (representing Step 4), it should return `Chunk { data }`.
    pub async fn run<F, Fut>(&self, handler: F) -> Result<()>
    where
        F: Fn(String, Option<(u64, [u8; 32])>, Option<(Ticket, Vec<u8>)>) -> Fut + Clone + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<ServerMessage>> + Send + 'static,
    {
        info!("QUIC Server listening on {}", self.addr);
        while let Some(conn) = self.endpoint.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(conn, handler).await {
                    warn!("Connection ended with error: {:?}", e);
                }
            });
        }
        Ok(())
    }
}

async fn handle_connection<F, Fut>(conn: quinn::Incoming, handler: F) -> Result<()>
where
    F: Fn(String, Option<(u64, [u8; 32])>, Option<(Ticket, Vec<u8>)>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<ServerMessage>> + Send + 'static,
{
    let connection = conn.await?;
    info!("Accepted QUIC connection from {}", connection.remote_address());

    loop {
        // Accept incoming bidirectional streams
        let (mut send_stream, mut recv_stream) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(_) => break, // Connection closed
        };

        let handler = handler.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(&mut send_stream, &mut recv_stream, handler).await {
                warn!("Stream error: {:?}", e);
            }
        });
    }

    Ok(())
}

async fn handle_stream<F, Fut>(
    send_stream: &mut quinn::SendStream,
    recv_stream: &mut quinn::RecvStream,
    handler: F,
) -> Result<()>
where
    F: Fn(String, Option<(u64, [u8; 32])>, Option<(Ticket, Vec<u8>)>) -> Fut,
    Fut: std::future::Future<Output = Result<ServerMessage>>,
{
    // Read ClientMessage from stream (prefixed with 4-byte length)
    let mut len_buf = [0u8; 4];
    recv_stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    let mut buf = vec![0u8; len];
    recv_stream.read_exact(&mut buf).await?;

    let client_msg: ClientMessage = serde_json::from_slice(&buf)?;
    
    // Process request via handler
    let response = match client_msg {
        ClientMessage::Challenge { chunk_root, block_index, salt } => {
            let mut salt_bytes = [0u8; 32];
            hex::decode_to_slice(&salt.replace("0x", ""), &mut salt_bytes)?;
            
            match handler(chunk_root, Some((block_index, salt_bytes)), None).await {
                Ok(resp) => resp,
                Err(e) => ServerMessage::Error { reason: e.to_string() },
            }
        }
        ClientMessage::GetChunk { chunk_root, ticket, signature } => {
            let sig_bytes = hex::decode(signature.replace("0x", ""))?;
            
            match handler(chunk_root, None, Some((ticket, sig_bytes))).await {
                Ok(resp) => resp,
                Err(e) => ServerMessage::Error { reason: e.to_string() },
            }
        }
    };

    // Send response back
    let resp_bytes = serde_json::to_vec(&response)?;
    let resp_len = (resp_bytes.len() as u32).to_be_bytes();
    
    send_stream.write_all(&resp_len).await?;
    send_stream.write_all(&resp_bytes).await?;
    send_stream.finish()?;

    Ok(())
}

pub struct QuicClient {
    pub endpoint: Endpoint,
}

impl QuicClient {
    pub fn new() -> Result<Self> {
        let mut endpoint = Endpoint::client(SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0))?;
        endpoint.set_default_client_config(make_client_config()?);
        Ok(Self { endpoint })
    }

    /// Connects to a provider and downloads a chunk using the 2-step block-challenge handshake
    pub async fn download_chunk<S>(
        &self,
        provider_addr: SocketAddr,
        chunk_root: [u8; 32],
        sign_ticket_callback: S,
    ) -> Result<Vec<u8>>
    where
        S: Fn([u8; 32], u64, [u8; 32], [u8; 32]) -> Result<(Ticket, Vec<u8>)>,
    {
        let connection = self.endpoint.connect(provider_addr, "localhost")?.await?;
        
        // ----------------------------------------------------
        // STEP 1 & 2: Challenge block index and verify proof
        // ----------------------------------------------------
        
        // Generate random block index and salt
        let block_index = rand::random::<u64>() % 4096; // Assume 256KB chunk / 64B block = 4096 blocks
        let salt = rand::random::<[u8; 32]>();

        let client_challenge = ClientMessage::Challenge {
            chunk_root: hex::encode(chunk_root),
            block_index,
            salt: hex::encode(salt),
        };

        // Open first stream
        let (mut send_stream, mut recv_stream) = connection.open_bi().await?;
        
        // Send challenge
        let req_bytes = serde_json::to_vec(&client_challenge)?;
        send_stream.write_all(&(req_bytes.len() as u32).to_be_bytes()).await?;
        send_stream.write_all(&req_bytes).await?;
        send_stream.finish()?;

        // Read commitment response
        let mut len_buf = [0u8; 4];
        recv_stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut resp_buf = vec![0u8; len];
        recv_stream.read_exact(&mut resp_buf).await?;

        let response: ServerMessage = serde_json::from_slice(&resp_buf)?;
        
        let (block_data, merkle_proof) = match response {
            ServerMessage::Commitment { block_data, merkle_proof } => {
                let bd = hex::decode(block_data.replace("0x", ""))?;
                let mut mp = Vec::new();
                for hash_hex in merkle_proof {
                    let mut hash = [0u8; 32];
                    hex::decode_to_slice(hash_hex.replace("0x", ""), &mut hash)?;
                    mp.push(hash);
                }
                (bd, mp)
            }
            ServerMessage::Error { reason } => {
                return Err(anyhow!("Provider returned error in Step 2: {}", reason));
            }
            _ => return Err(anyhow!("Unexpected response in Step 2")),
        };

        // Cryptographically verify Merkle proof against known chunk_root
        let block_hash = cipher_crypto::keccak256(&block_data);
        if !MerkleTree::verify_proof(&merkle_proof, &chunk_root, &block_hash, block_index as usize) {
            return Err(anyhow!("CRITICAL: Provider failed Merkle challenge-response proof!"));
        }

        info!("Verified provider block proof successfully! Proceeding to payment...");

        // ----------------------------------------------------
        // STEP 3 & 4: Sign Lottery Ticket and Retrieve Chunk
        // ----------------------------------------------------
        
        // Compute responseHash: Keccak256(block_data, salt)
        let mut concat = Vec::with_capacity(block_data.len() + 32);
        concat.extend_from_slice(&block_data);
        concat.extend_from_slice(&salt);
        let response_hash = cipher_crypto::keccak256(&concat);

        // Sign the ticket using the callback (incorporates client key)
        let (ticket, signature) = sign_ticket_callback(chunk_root, block_index, salt, response_hash)?;

        let client_get = ClientMessage::GetChunk {
            chunk_root: hex::encode(chunk_root),
            ticket,
            signature: hex::encode(signature),
        };

        // Open second stream
        let (mut send_stream, mut recv_stream) = connection.open_bi().await?;

        // Send payment and get chunk request
        let req_bytes = serde_json::to_vec(&client_get)?;
        send_stream.write_all(&(req_bytes.len() as u32).to_be_bytes()).await?;
        send_stream.write_all(&req_bytes).await?;
        send_stream.finish()?;

        // Read chunk delivery
        let mut len_buf = [0u8; 4];
        recv_stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut resp_buf = vec![0u8; len];
        recv_stream.read_exact(&mut resp_buf).await?;

        let response: ServerMessage = serde_json::from_slice(&resp_buf)?;
        
        let chunk_data = match response {
            ServerMessage::Chunk { data } => hex::decode(data.replace("0x", ""))?,
            ServerMessage::Error { reason } => {
                return Err(anyhow!("Provider returned error in Step 4: {}", reason));
            }
            _ => return Err(anyhow!("Unexpected response in Step 4")),
        };

        // Verify the entire chunk hashes to our expected chunk_root
        let full_chunk_root = MerkleTree::new(&chunk_data, 64).root();
        if full_chunk_root != chunk_root {
            return Err(anyhow!("CRITICAL: Delivered chunk data does not hash to expected Chunk Root!"));
        }

        info!("Successfully downloaded and verified entire chunk!");
        
        // Clean close connection
        connection.close(0u32.into(), b"Done");

        Ok(chunk_data)
    }
}
