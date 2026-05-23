use std::fmt;
use std::error::Error;
use reed_solomon_erasure::galois_8::ReedSolomon;

#[derive(Debug)]
pub enum ErasureError {
    InitFailed(reed_solomon_erasure::Error),
    InsufficientShards { got: usize, need: usize },
    InvalidIndex(usize),
}

impl fmt::Display for ErasureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InitFailed(e) => write!(f, "Reed-Solomon initialization failed: {}", e),
            Self::InsufficientShards { got, need } => write!(f, "Insufficient shards for reconstruction: got {}, need {}", got, need),
            Self::InvalidIndex(idx) => write!(f, "Invalid shard index: {}", idx),
        }
    }
}

impl Error for ErasureError {}

impl From<reed_solomon_erasure::Error> for ErasureError {
    fn from(err: reed_solomon_erasure::Error) -> Self {
        Self::InitFailed(err)
    }
}

pub struct ErasureCoder {
    k: usize,
    n: usize,
    rs: ReedSolomon,
}

impl ErasureCoder {
    pub fn new(k: usize, n: usize) -> Result<Self, ErasureError> {
        let rs = ReedSolomon::new(k, n - k)?;
        Ok(Self { k, n, rs })
    }

    /// Encodes raw data bytes into N shards (K data + (N-K) parity).
    /// Returns a vector of N shards, each of the same size.
    pub fn encode(&self, data: &[u8]) -> Result<Vec<Vec<u8>>, ErasureError> {
        let original_len = data.len();
        
        // Calculate shard size: pad data so it splits evenly into K shards.
        // Also prefix with the original length (8 bytes) to enable perfect reconstruction.
        let mut padded_data = Vec::with_capacity(original_len + 8);
        padded_data.extend_from_slice(&(original_len as u64).to_be_bytes());
        padded_data.extend_from_slice(data);

        let total_padded_len = padded_data.len();
        let mut shard_size = total_padded_len / self.k;
        if total_padded_len % self.k != 0 {
            shard_size += 1;
        }

        // Resize padded data to be exactly K * shard_size
        padded_data.resize(self.k * shard_size, 0);

        // Split into K shards
        let mut shards = Vec::with_capacity(self.n);
        for chunk in padded_data.chunks_exact(shard_size) {
            shards.push(chunk.to_vec());
        }

        // Add (N-K) empty parity shards
        for _ in 0..(self.n - self.k) {
            shards.push(vec![0u8; shard_size]);
        }

        // Compute parity
        self.rs.encode(&mut shards)?;

        Ok(shards)
    }

    /// Reconstructs the original data from a subset of shards.
    /// `received_shards` is a list of tuples containing (shard_index, shard_data).
    pub fn decode(&self, received_shards: &[(usize, Vec<u8>)]) -> Result<Vec<u8>, ErasureError> {
        if received_shards.len() < self.k {
            return Err(ErasureError::InsufficientShards {
                got: received_shards.len(),
                need: self.k,
            });
        }

        // Detect shard size from first received shard
        let _shard_size = received_shards[0].1.len();

        // Create the shards list for reconstruction (present/missing)
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; self.n];
        for (idx, data) in received_shards {
            if *idx >= self.n {
                return Err(ErasureError::InvalidIndex(*idx));
            }
            shards[*idx] = Some(data.clone());
        }

        // Reconstruct the missing shards
        self.rs.reconstruct(&mut shards)?;

        // Collect all K data shards
        let mut full_padded = Vec::new();
        for i in 0..self.k {
            if let Some(ref shard) = shards[i] {
                full_padded.extend_from_slice(shard);
            } else {
                return Err(ErasureError::InsufficientShards { got: 0, need: self.k });
            }
        }

        if full_padded.len() < 8 {
            return Err(ErasureError::InsufficientShards { got: 0, need: self.k });
        }

        // Read original length prefix
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&full_padded[..8]);
        let original_len = u64::from_be_bytes(len_bytes) as usize;

        if original_len + 8 > full_padded.len() {
            return Err(ErasureError::InsufficientShards { got: 0, need: self.k });
        }

        Ok(full_padded[8..8 + original_len].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_erasure_coding_roundtrip() {
        let coder = ErasureCoder::new(4, 6).unwrap(); // 4 data shards, 2 parity
        let original_data = b"This is a long piece of secret data that we will split using Reed-Solomon coding!";
        
        let shards = coder.encode(original_data).unwrap();
        assert_eq!(shards.len(), 6);

        // Simulate receiving only shards 0, 2, 3, 5 (4 shards, exactly K)
        let received = vec![
            (0, shards[0].clone()),
            (2, shards[2].clone()),
            (3, shards[3].clone()),
            (5, shards[5].clone()),
        ];

        let decoded = coder.decode(&received).unwrap();
        assert_eq!(decoded, original_data);
    }
}
