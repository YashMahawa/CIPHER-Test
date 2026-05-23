use tiny_keccak::{Hasher, Keccak};

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

pub fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut concat = [0u8; 64];
    concat[..32].copy_from_slice(left);
    concat[32..].copy_from_slice(right);
    keccak256(&concat)
}

#[derive(Debug, Clone)]
pub struct MerkleTree {
    pub leaves: Vec<[u8; 32]>,
    pub layers: Vec<Vec<[u8; 32]>>,
    pub padded_len: usize,
}

impl MerkleTree {
    pub fn new(data: &[u8], block_size: usize) -> Self {
        // 1. Split data into blocks of `block_size`
        let mut blocks = Vec::new();
        let mut chunks = data.chunks_exact(block_size);
        for chunk in &mut chunks {
            blocks.push(chunk.to_vec());
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            let mut last_block = remainder.to_vec();
            // Pad the last block with zeroes to block_size
            last_block.resize(block_size, 0);
            blocks.push(last_block);
        }

        // Handle empty data case
        if blocks.is_empty() {
            blocks.push(vec![0u8; block_size]);
        }

        // 2. Hash each block to get leaves
        let leaves: Vec<[u8; 32]> = blocks.iter().map(|b| keccak256(b)).collect();

        // 3. Pad leaves to the next power of 2
        let n = leaves.len();
        let padded_len = if n <= 1 {
            1
        } else {
            n.next_power_of_two()
        };

        let mut padded_leaves = leaves.clone();
        padded_leaves.resize(padded_len, [0u8; 32]);

        // 4. Build layers bottom-up
        let mut layers = Vec::new();
        layers.push(padded_leaves.clone());

        let mut current_layer = padded_leaves;
        while current_layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(current_layer.len() / 2);
            for i in (0..current_layer.len()).step_by(2) {
                let parent = hash_pair(&current_layer[i], &current_layer[i + 1]);
                next_layer.push(parent);
            }
            layers.push(next_layer.clone());
            current_layer = next_layer;
        }

        Self {
            leaves,
            layers,
            padded_len,
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.layers.last().map(|l| l[0]).unwrap_or([0u8; 32])
    }

    pub fn get_proof(&self, mut index: usize) -> Option<Vec<[u8; 32]>> {
        if index >= self.leaves.len() {
            return None;
        }

        let mut proof = Vec::new();
        // Traverse layers except the last one (which is the root)
        for i in 0..(self.layers.len() - 1) {
            let layer = &self.layers[i];
            let sibling_index = index ^ 1;
            proof.push(layer[sibling_index]);
            index /= 2;
        }

        Some(proof)
    }

    pub fn verify_proof(
        proof: &[[u8; 32]],
        root: &[u8; 32],
        leaf: &[u8; 32],
        mut index: usize,
    ) -> bool {
        let mut computed = *leaf;
        for sibling in proof {
            if index % 2 == 0 {
                computed = hash_pair(&computed, sibling);
            } else {
                computed = hash_pair(sibling, &computed);
            }
            index /= 2;
        }
        computed == *root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_basic() {
        let data = b"Hello world! This is a test for Merkle tree splitting.";
        let tree = MerkleTree::new(data, 8); // 8-byte blocks
        
        let root = tree.root();
        
        // Test verify all leaves
        for (i, leaf) in tree.leaves.iter().enumerate() {
            let proof = tree.get_proof(i).unwrap();
            assert!(MerkleTree::verify_proof(&proof, &root, leaf, i));
        }

        // Test verify invalid proof
        let mut bad_proof = tree.get_proof(0).unwrap();
        if !bad_proof.is_empty() {
            bad_proof[0][0] ^= 1; // Corrupt first byte of sibling
            assert!(!MerkleTree::verify_proof(&bad_proof, &root, &tree.leaves[0], 0));
        }
    }
}
