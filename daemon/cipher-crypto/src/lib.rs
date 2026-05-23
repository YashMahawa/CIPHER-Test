pub mod merkle;
pub mod erasure;
pub mod ticket;

// Re-export key structs and functions for convenience
pub use merkle::{MerkleTree, keccak256, hash_pair};
pub use erasure::{ErasureCoder, ErasureError};
pub use ticket::{Ticket, pubkey_to_address, DOMAIN_TYPEHASH, TICKET_TYPEHASH};
