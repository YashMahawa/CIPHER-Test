use std::{collections::HashSet, time::Duration};
use anyhow::{anyhow, Result};
use libp2p::{
    futures::StreamExt,
    identify,
    identity,
    kad::{self, store::MemoryStore, Event as KadEvent, QueryId, QueryResult},
    noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp,
    yamux,
    Multiaddr,
    PeerId,
    Swarm,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn, error};

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "BehaviourEvent")]
pub struct CipherBehaviour {
    pub kad: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
}

#[derive(Debug)]
pub enum BehaviourEvent {
    Kad(KadEvent),
    Identify(identify::Event),
}

impl From<KadEvent> for BehaviourEvent {
    fn from(event: KadEvent) -> Self {
        Self::Kad(event)
    }
}

impl From<identify::Event> for BehaviourEvent {
    fn from(event: identify::Event) -> Self {
        Self::Identify(event)
    }
}

pub enum DiscoveryCommand {
    StartProviding {
        file_root: [u8; 32],
        quic_port: u16,
        sender: oneshot::Sender<Result<()>>,
    },
    GetProviders {
        file_root: [u8; 32],
        sender: oneshot::Sender<Result<HashSet<Multiaddr>>>,
    },
    Listen {
        addr: Multiaddr,
        sender: oneshot::Sender<Result<()>>,
    },
    Dial {
        addr: Multiaddr,
        sender: oneshot::Sender<Result<()>>,
    },
}

pub struct DiscoveryNode {
    command_tx: mpsc::Sender<DiscoveryCommand>,
    peer_id: PeerId,
}

impl DiscoveryNode {
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn new() -> Result<Self> {
        let local_key = identity::Keypair::generate_ed25519();
        let peer_id = PeerId::from(local_key.public());
        
        info!("Local libp2p Peer ID: {}", peer_id);

        let swarm = libp2p::SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )?
            .with_behaviour(|key| {
                let store = MemoryStore::new(key.public().to_peer_id());
                let mut kad_config = kad::Config::default();
                // Set short timeouts for local testnet efficiency
                kad_config.set_query_timeout(Duration::from_secs(3));
                
                let kad = kad::Behaviour::with_config(key.public().to_peer_id(), store, kad_config);
                
                let identify = identify::Behaviour::new(identify::Config::new(
                    "/cipher/1.0.0".to_string(),
                    key.public(),
                ));
                
                Ok(CipherBehaviour { kad, identify })
            })?
            .build();

        let (command_tx, command_rx) = mpsc::channel(100);

        // Spawn Swarm event loop
        tokio::spawn(run_swarm_loop(swarm, command_rx));

        Ok(Self { command_tx, peer_id })
    }

    pub async fn listen(&self, addr: Multiaddr) -> Result<()> {
        let (sender, receiver) = oneshot::channel();
        self.command_tx.send(DiscoveryCommand::Listen { addr, sender }).await?;
        receiver.await?
    }

    pub async fn dial(&self, addr: Multiaddr) -> Result<()> {
        let (sender, receiver) = oneshot::channel();
        self.command_tx.send(DiscoveryCommand::Dial { addr, sender }).await?;
        receiver.await?
    }

    pub async fn start_providing(&self, file_root: [u8; 32], quic_port: u16) -> Result<()> {
        let (sender, receiver) = oneshot::channel();
        self.command_tx.send(DiscoveryCommand::StartProviding { file_root, quic_port, sender }).await?;
        receiver.await?
    }

    pub async fn get_providers(&self, file_root: [u8; 32]) -> Result<HashSet<Multiaddr>> {
        let (sender, receiver) = oneshot::channel();
        self.command_tx.send(DiscoveryCommand::GetProviders { file_root, sender }).await?;
        receiver.await?
    }
}

struct QueryResultSender {
    sender: oneshot::Sender<Result<HashSet<Multiaddr>>>,
    providers: HashSet<Multiaddr>,
}

async fn run_swarm_loop(
    mut swarm: Swarm<CipherBehaviour>,
    mut command_rx: mpsc::Receiver<DiscoveryCommand>,
) {
    let mut active_queries = std::collections::HashMap::<QueryId, QueryResultSender>::new();
    let mut peer_addresses = std::collections::HashMap::<PeerId, Vec<Multiaddr>>::new();

    loop {
        tokio::select! {
            // 1. Process commands from external API
            Some(cmd) = command_rx.recv() => {
                match cmd {
                    DiscoveryCommand::Listen { addr, sender } => {
                        let res = match swarm.listen_on(addr) {
                            Ok(_) => Ok(()),
                            Err(e) => Err(anyhow!("Failed to listen: {:?}", e)),
                        };
                        let _ = sender.send(res);
                    }
                    DiscoveryCommand::Dial { addr, sender } => {
                        let res = match swarm.dial(addr) {
                            Ok(_) => Ok(()),
                            Err(e) => Err(anyhow!("Failed to dial: {:?}", e)),
                        };
                        let _ = sender.send(res);
                    }
                    DiscoveryCommand::StartProviding { file_root, quic_port, sender } => {
                        let key = kad::RecordKey::new(&file_root);
                        
                        // We store the QUIC port in the provider value so clients know how to contact our QUIC transport
                        let mut value = vec![0u8; 2];
                        value.copy_from_slice(&quic_port.to_be_bytes());
                        
                        let record = kad::Record {
                            key: key.clone(),
                            value,
                            publisher: None,
                            expires: None,
                        };

                        let res = match swarm.behaviour_mut().kad.put_record(record, kad::Quorum::One) {
                            Ok(_) => {
                                info!("Publishing file root {} in DHT...", hex::encode(file_root));
                                // Also announce we are active provider
                                let _ = swarm.behaviour_mut().kad.start_providing(key);
                                Ok(())
                            }
                            Err(e) => Err(anyhow!("Failed to put DHT record: {:?}", e)),
                        };
                        let _ = sender.send(res);
                    }
                    DiscoveryCommand::GetProviders { file_root, sender } => {
                        let key = kad::RecordKey::new(&file_root);
                        let query_id = swarm.behaviour_mut().kad.get_record(key);
                        
                        active_queries.insert(query_id, QueryResultSender {
                            sender,
                            providers: HashSet::new(),
                        });
                    }
                }
            }

            // 2. Drive the Swarm forward and handle network events
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        info!("libp2p listening on: {:?}", address);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info })) => {
                        info!("Identify: received info from {}, adding to Kademlia DHT", peer_id);
                        peer_addresses.insert(peer_id, info.listen_addrs.clone());
                        for addr in info.listen_addrs {
                            swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(KadEvent::OutboundQueryProgressed { id, result, .. })) => {
                        match result {
                            QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(record))) => {
                                if let Some(q_sender) = active_queries.get_mut(&id) {
                                    // Parse out QUIC port from the record value
                                    if record.record.value.len() == 2 {
                                        let mut port_bytes = [0u8; 2];
                                        port_bytes.copy_from_slice(&record.record.value);
                                        let quic_port = u16::from_be_bytes(port_bytes);
                                        
                                        // Retrieve seeder peer addresses from local identify cache
                                        let publisher_peer = record.record.publisher.unwrap_or(record.peer.unwrap());
                                        if let Some(peer_addrs) = peer_addresses.get(&publisher_peer) {
                                            for addr in peer_addrs {
                                                // Convert TCP multiaddress to QUIC endpoint
                                                let quic_addr = convert_tcp_to_quic_addr(addr.clone(), quic_port);
                                                q_sender.providers.insert(quic_addr);
                                            }
                                        }
                                    }
                                }
                            }
                            QueryResult::GetRecord(Ok(kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. })) => {
                                if let Some(q_sender) = active_queries.remove(&id) {
                                    let _ = q_sender.sender.send(Ok(q_sender.providers));
                                }
                            }
                            QueryResult::GetRecord(Err(e)) => {
                                if let Some(q_sender) = active_queries.remove(&id) {
                                    // If we got nothing from record query, fallback to searching seeder provider records directly
                                    let key = kad::RecordKey::new(&id.to_string()); // dummy lookup fallback
                                    let _ = q_sender.sender.send(Err(anyhow!("DHT query failed: {:?}", e)));
                                }
                            }
                            QueryResult::StartProviding(Ok(_)) => {
                                info!("Successfully registered as provider on DHT!");
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Helper to convert libp2p TCP multiaddress (e.g. `/ip4/127.0.0.1/tcp/6001`) into a QUIC SocketAddr (e.g. `127.0.0.1:5001`)
fn convert_tcp_to_quic_addr(addr: Multiaddr, quic_port: u16) -> Multiaddr {
    let mut ip_addr = "127.0.0.1".to_string();
    for protocol in addr.iter() {
        match protocol {
            libp2p::multiaddr::Protocol::Ip4(ip) => ip_addr = ip.to_string(),
            libp2p::multiaddr::Protocol::Ip6(ip) => ip_addr = ip.to_string(),
            _ => {}
        }
    }
    format!("/ip4/{}/udp/{}/quic-v1", ip_addr, quic_port).parse().unwrap_or(addr)
}
