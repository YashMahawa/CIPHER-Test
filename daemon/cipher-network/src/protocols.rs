use serde::{Deserialize, Serialize};
use cipher_crypto::Ticket;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientMessage {
    /// Step 1: Challenge
    /// Client requests a block proof from a specific chunk
    Challenge {
        chunk_root: String, // Hex encoded
        block_index: u64,
        salt: String,       // Hex encoded
    },
    /// Step 3: Payment & Request Delivery
    /// Client submits the EIP-712 signed lottery ticket and requests the full chunk
    GetChunk {
        chunk_root: String, // Hex encoded
        ticket: Ticket,
        signature: String,  // Hex encoded 65-byte signature
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMessage {
    /// Step 2: Commitment
    /// Provider returns the requested block data and Merkle path proof
    Commitment {
        block_data: String,       // Hex encoded
        merkle_proof: Vec<String>, // List of hex-encoded 32-byte hashes
    },
    /// Step 4: Delivery
    /// Provider delivers the full chunk data
    Chunk {
        data: String, // Hex encoded chunk ciphertext/data
    },
    /// Error message in case something goes wrong
    Error {
        reason: String,
    },
}
