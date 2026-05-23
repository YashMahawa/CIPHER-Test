pub mod protocols;
pub mod quic_transport;
pub mod p2p_discovery;

// Re-export key structs and enums
pub use protocols::{ClientMessage, ServerMessage};
pub use quic_transport::{QuicServer, QuicClient, make_server_config, make_client_config};
pub use p2p_discovery::{DiscoveryNode, CipherBehaviour, BehaviourEvent, DiscoveryCommand};
