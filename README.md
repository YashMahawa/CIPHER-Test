# CIPHER: Cryptographic Incentive Protocol for Honest Edge Routing
### A Decentralized Content Delivery Network (dCDN) for Trustless Environments

**CIPHER** is a peer-to-peer decentralized Content Delivery Network (dCDN) and the cryptographic protocol underpinning it. It enables anonymous clients to securely trade digital payments for data chunks from anonymous providers, completely resolving the **Fair Exchange Dilemma** without relying on a trusted middleman or expensive zero-knowledge proofs.

---

## 🚀 The Fair Exchange Dilemma & How CIPHER Solves It

In a decentralized trustless CDN, we have two anonymous parties: a **Client** (wants data, has money) and a **Provider** (has data, wants money). Without a central authority, two adversarial outcomes are possible:
1. **The Griefing Problem**: The Provider sends the data first; the Client downloads it and disconnects without paying.
2. **The Fraud Problem**: The Client pays first; the Provider takes the money and sends corrupted data or disconnects.

### The CIPHER Three-Layer Solution

```
+-----------------------------------------------------------------------+
|                            CIPHER LAYERS                              |
+-----------------------------------------------------------------------+
|  1. DELIVERY PROOF LAYER (Challenge-Response Receipt)                 |
|     - Verifies correct data belongs to the provider before payment.   |
+-----------------------------------------------------------------------+
|  2. CHANNEL LAYER (Probabilistic Micropayment Channels)               |
|     - Low-overhead payments via signed off-chain EIP-712 lottery      |
|       tickets, redeemed on-chain on DeliverySettlement.sol            |
+-----------------------------------------------------------------------+
|  3. TRANSPORT LAYER (QUIC & Reed-Solomon Erasure Coding)             |
|     - Multiplexed streams via Quinn (QUIC), provider racing, and      |
|       resiliency to churn/disconnections.                            |
+-----------------------------------------------------------------------+
```

1. **Delivery Proof Layer**: A 2-step block-challenge handshake per chunk. Before any data is transferred, the client generates a random block index and salt. The provider returns the block data and a Merkle proof. The client verifies the proof against a pre-authenticated root. This guarantees the provider has the correct chunk.
2. **Channel Layer**: Scalable payments via signed **EIP-712 Lottery Tickets** (Probabilistic Micropayments). Instead of an on-chain transaction per chunk, clients send signed tickets. A ticket has a microscopic expected value but a large `faceValue` (e.g. 0.05 ETH). Winning tickets ($\text{Keccak256}(\text{Sig}) < \text{Threshold}$) are redeemed on-chain on our `DeliverySettlement.sol` contract using the block receipt as cryptographic proof of correct delivery.
3. **Transport Layer**: Secure, low-latency, multiplexed connections using **QUIC (`quinn`)** and **libp2p Kademlia DHT** for decentralized peer discovery, combined with **Reed-Solomon erasure coding** to race downloads across multiple providers simultaneously.

---

## 🛠️ Tech Stack & Workspace Structure

- **Smart Contracts**: Solidity, Foundry (Forge unit and fuzzed testing, Cast RPC tool).
- **Daemon**: Rust multi-crate workspace:
  - `cipher-crypto`: Hashing, EIP-712 ticket signing, Merkle trees, and Reed-Solomon coding.
  - `cipher-network`: Async `quinn` QUIC streams, libp2p DHT swarm, and handshakes.
  - `cipher-node`: Node CLI orchestrator carrying both Seeder (Provider) and Downloader (Client) loops.

---

## 💻 Quickstart: Running the End-to-End Demo

CIPHER comes with a fully automated end-to-end integration and demonstration script. It compiles the Solidity contracts, boots a local EVM node (Anvil), deploys the settlement contract, deposits client escrow funds, splits and codes a 1.2 MB file, seeds it on a Provider node via the Kademlia DHT, downloads it on a Client node via parallel QUIC streams, validates file integrity with zero-byte data loss, and simulates ticket payouts.

### Prerequisites

Make sure you have [Rust](https://www.rust-lang.org/) and [Foundry](https://book.getfoundry.sh/getting-started/installation) installed.

### Run the Demo

Simply execute the automated test runner in the root directory:

```bash
chmod +x run_demo.sh
./run_demo.sh
```

---

## 🎭 The Chocolate Brownie Point Meme

```
+-------------------------------------------------------------------+
|                        THE DCDN EXPERIENCE                        |
+-------------------------------------------------------------------+
|                                                                   |
|   [ ME ]: Can we stream this video?                               |
|   [ CLOUDFLARE ]: Yes, that will be $0.12/GB, plus DNS fees,      |
|                   enterprise tiers, and your first-born child.     |
|                                                                   |
|   [ ME ]: How about we do it decentralised?                       |
|   [ CIPHER ]: *Sends EIP-712 lottery tickets via QUIC streams     |
|                wrapped in Reed-Solomon codes over Kademlia DHT*   |
|                                                                   |
|   [ CLOUDFLARE ]: Wait, that's illegal! How do you pay seeders?    |
|   [ ME ]: We don't. We send them signed lottery tickets.          |
|                                                                   |
|   [ SEEDER ]: *Wins 0.1 ETH from a 1/1000 ticket*                 |
|   [ SEEDER ]: "IT'S HONEST WORK!"                                 |
|                                                                   |
+-------------------------------------------------------------------+
|               [ Etherscan: 1 TRANSACTION CONFIRMED ]              |
+-------------------------------------------------------------------+
```

---

## ⚖️ License

CIPHER is released under the MIT License.
