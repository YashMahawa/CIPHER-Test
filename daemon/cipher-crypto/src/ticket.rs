use secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey};
use crate::merkle::keccak256;

// TYPEHASHES matching our Solidity contract exactly
pub const DOMAIN_TYPEHASH: [u8; 32] = [
    // keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    0x8b, 0x73, 0xc3, 0xc6, 0x9b, 0xa8, 0xbb, 0x05, 0x54, 0xba, 0x3d, 0x7d, 0xbf, 0x1f, 0xda, 0xcb,
    0xf8, 0x38, 0x0a, 0xc1, 0x2b, 0x2f, 0xb8, 0x82, 0x90, 0x93, 0x05, 0xee, 0xb7, 0x37, 0x9a, 0x01
];

pub const TICKET_TYPEHASH: [u8; 32] = [
    // keccak256("Ticket(address client,address provider,bytes32 chunkRoot,uint256 blockIndex,bytes32 salt,bytes32 responseHash,uint256 nonce,uint256 faceValue,uint256 winThreshold,uint256 expiry)")
    0xe0, 0x5e, 0x7f, 0x19, 0xb6, 0x3f, 0xe4, 0x9c, 0xf6, 0x6e, 0x85, 0xe9, 0xba, 0xc7, 0x70, 0x31,
    0x48, 0xf2, 0xf4, 0xc7, 0x8c, 0xe3, 0x22, 0x77, 0x96, 0x82, 0x29, 0x5c, 0x1c, 0xe6, 0xc4, 0xf9
];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Ticket {
    pub client: [u8; 20],
    pub provider: [u8; 20],
    pub chunk_root: [u8; 32],
    pub block_index: u64,
    pub salt: [u8; 32],
    pub response_hash: [u8; 32],
    pub nonce: u64,
    pub face_value: u64,        // 64-bit covers practical escrow balances (up to 18.4 ETH in Wei)
    pub win_threshold: [u8; 32], // 256-bit threshold for lottery win check
    pub expiry: u64,
}

/// Helper to pad a 20-byte address to 32 bytes (leading zeroes)
fn pad_address(address: &[u8; 20]) -> [u8; 32] {
    let mut padded = [0u8; 32];
    padded[12..].copy_from_slice(address);
    padded
}

/// Helper to encode u64 to 32-byte big-endian
fn encode_u64(val: u64) -> [u8; 32] {
    let mut padded = [0u8; 32];
    padded[24..].copy_from_slice(&val.to_be_bytes());
    padded
}

impl Ticket {
    /// Computes the EIP-712 domain separator for the CIPHER protocol
    pub fn domain_separator(chain_id: u64, verifying_contract: [u8; 20]) -> [u8; 32] {
        let name_hash = keccak256(b"CIPHER Delivery Settlement");
        let version_hash = keccak256(b"1");
        
        let mut data = Vec::with_capacity(32 * 5);
        data.extend_from_slice(&DOMAIN_TYPEHASH);
        data.extend_from_slice(&name_hash);
        data.extend_from_slice(&version_hash);
        data.extend_from_slice(&encode_u64(chain_id));
        data.extend_from_slice(&pad_address(&verifying_contract));
        
        keccak256(&data)
    }

    /// Computes the struct hash of the ticket
    pub fn struct_hash(&self) -> [u8; 32] {
        let mut data = Vec::with_capacity(32 * 11);
        data.extend_from_slice(&TICKET_TYPEHASH);
        data.extend_from_slice(&pad_address(&self.client));
        data.extend_from_slice(&pad_address(&self.provider));
        data.extend_from_slice(&self.chunk_root);
        data.extend_from_slice(&encode_u64(self.block_index));
        data.extend_from_slice(&self.salt);
        data.extend_from_slice(&self.response_hash);
        data.extend_from_slice(&encode_u64(self.nonce));
        data.extend_from_slice(&encode_u64(self.face_value));
        data.extend_from_slice(&self.win_threshold);
        data.extend_from_slice(&encode_u64(self.expiry));
        
        keccak256(&data)
    }

    /// Computes the final EIP-712 message hash
    pub fn hash(&self, chain_id: u64, verifying_contract: [u8; 20]) -> [u8; 32] {
        let ds = Self::domain_separator(chain_id, verifying_contract);
        let sh = self.struct_hash();
        
        let mut concat = Vec::with_capacity(2 + 32 * 2);
        concat.extend_from_slice(b"\x19\x01");
        concat.extend_from_slice(&ds);
        concat.extend_from_slice(&sh);
        
        keccak256(&concat)
    }

    /// Signs the EIP-712 ticket using the client's private key.
    /// Returns the signature in 65-byte RSV format.
    pub fn sign(
        &self,
        secret_key: &SecretKey,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Vec<u8> {
        let hash = self.hash(chain_id, verifying_contract);
        let secp = Secp256k1::new();
        let message = Message::from_digest(hash);
        
        // Generate signature with recovery ID
        let sig = secp.sign_ecdsa_recoverable(&message, secret_key);
        let (rec_id, bytes) = sig.serialize_compact();
        
        let mut full_sig = vec![0u8; 65];
        full_sig[..64].copy_from_slice(&bytes);
        // EIP-155: v = recovery_id + 27
        full_sig[64] = rec_id.to_i32() as u8 + 27;
        
        full_sig
    }

    /// Recovers the client's public address from the 65-byte RSV signature
    pub fn recover_client(
        &self,
        signature: &[u8],
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Result<[u8; 20], secp256k1::Error> {
        if signature.len() != 65 {
            return Err(secp256k1::Error::InvalidSignature);
        }

        let hash = self.hash(chain_id, verifying_contract);
        let secp = Secp256k1::new();
        let message = Message::from_digest(hash);

        // Extract compact signature and recovery id
        let compact_sig = secp256k1::ecdsa::RecoverableSignature::from_compact(
            &signature[..64],
            secp256k1::ecdsa::RecoveryId::from_i32((signature[64] - 27) as i32)?,
        )?;

        let public_key = secp.recover_ecdsa(&message, &compact_sig)?;
        Ok(pubkey_to_address(&public_key))
    }

    /// Checks whether the ticket is a lottery winner
    pub fn is_winner(&self, signature: &[u8]) -> bool {
        let sig_hash = keccak256(signature);
        // Compare Keccak256(sig) < win_threshold (represented as big-endian)
        sig_hash < self.win_threshold
    }
}

/// Helper to convert secp256k1 public key to 20-byte Ethereum address
pub fn pubkey_to_address(pubkey: &PublicKey) -> [u8; 20] {
    // Ethereum uses the keccak256 of the uncompressed public key (excluding the 0x04 prefix byte)
    let serialized = pubkey.serialize_uncompressed();
    let hash = keccak256(&serialized[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::rand::rngs::OsRng;

    #[test]
    fn test_ticket_signing_and_recovery() {
        let secp = Secp256k1::new();
        let (sk, pk) = secp.generate_keypair(&mut OsRng);
        let client_addr = pubkey_to_address(&pk);
        
        let provider_addr = [0xbb; 20];
        let contract_addr = [0xcc; 20];
        let chain_id = 31337; // Standard Anvil chain ID
        
        let ticket = Ticket {
            client: client_addr,
            provider: provider_addr,
            chunk_root: [1u8; 32],
            block_index: 0,
            salt: [2u8; 32],
            response_hash: [3u8; 32],
            nonce: 101,
            face_value: 100000000000000000, // 0.1 ETH
            win_threshold: [0xff; 32], // Always win
            expiry: 9999999999,
        };

        let sig = ticket.sign(&sk, chain_id, contract_addr);
        assert_eq!(sig.len(), 65);

        let recovered = ticket.recover_client(&sig, chain_id, contract_addr).unwrap();
        assert_eq!(recovered, client_addr);
        
        assert!(ticket.is_winner(&sig));
    }
}
