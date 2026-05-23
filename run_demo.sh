#!/bin/bash
set -e

# Setup colors for pretty printing
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}================================================================${NC}"
echo -e "${BLUE}                CIPHER END-TO-END DEMONSTRATION                  ${NC}"
echo -e "${BLUE}   Cryptographic Incentive Protocol for Honest Edge Routing     ${NC}"
echo -e "${BLUE}================================================================${NC}"

# Clean up any previously running instances
cleanup() {
    echo -e "\n${YELLOW}[*] Cleaning up background processes...${NC}"
    kill $ANVIL_PID 2>/dev/null || true
    kill $PROVIDER_PID 2>/dev/null || true
    rm -rf /tmp/cipher_test_data.bin /tmp/cipher_downloaded.bin
}
trap cleanup EXIT

# 1. Start Anvil Local Ethereum Node
echo -e "${YELLOW}[1/7] Launching Anvil local EVM node...${NC}"
~/.foundry/bin/anvil --port 8545 > /tmp/anvil.log 2>&1 &
ANVIL_PID=$!
sleep 2

# Verify Anvil is active
if ! curl -s -X POST --data '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}' -H "Content-Type: application/json" http://127.0.0.1:8545 > /dev/null; then
    echo -e "${RED}[error] Failed to start Anvil. Check /tmp/anvil.log${NC}"
    exit 1
fi
echo -e "${GREEN}[✔] Anvil EVM node running!${NC}"

# 2. Deploy smart contract DeliverySettlement.sol
echo -e "${YELLOW}[2/7] Compiling and deploying DeliverySettlement.sol...${NC}"
cd contracts
DEPLOY_OUT=$(~/.foundry/bin/forge create src/DeliverySettlement.sol:DeliverySettlement \
    --rpc-url http://127.0.0.1:8545 \
    --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
    --broadcast)

# Parse contract address from forge output
CONTRACT_ADDRESS=$(echo "$DEPLOY_OUT" | grep "Deployed to:" | awk '{print $3}')
if [ -z "$CONTRACT_ADDRESS" ]; then
    echo -e "${RED}[error] Smart contract deployment failed! Output:${NC}"
    echo "$DEPLOY_OUT"
    exit 1
fi
echo -e "${GREEN}[✔] DeliverySettlement contract deployed at: ${CONTRACT_ADDRESS}${NC}"

# 3. Client deposits Escrow balance
echo -e "${YELLOW}[3/7] Client depositing 10 ETH into on-chain escrow...${NC}"
~/.foundry/bin/cast send "$CONTRACT_ADDRESS" "deposit()" \
    --value 10ether \
    --rpc-url http://127.0.0.1:8545 \
    --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 > /dev/null

# Verify escrow balance
ESCROW_BAL=$(~/.foundry/bin/cast call "$CONTRACT_ADDRESS" "escrows(address)" 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 --rpc-url http://127.0.0.1:8545)
ESCROW_ETH=$(~/.foundry/bin/cast from-wei "$ESCROW_BAL")
echo -e "${GREEN}[✔] Escrow active! Client balance: ${ESCROW_ETH} ETH${NC}"

# 4. Generate random test file (1.2 MB)
echo -e "${YELLOW}[4/7] Creating 1.2 MB random mock file for distribution...${NC}"
dd if=/dev/urandom of=/tmp/cipher_test_data.bin bs=1024 count=1200 status=none
ORIGINAL_HASH=$(sha256sum /tmp/cipher_test_data.bin | awk '{print $1}')
echo -e "${GREEN}[✔] File generated. SHA-256: ${ORIGINAL_HASH}${NC}"

# 5. Launch Provider Node (Seeder)
echo -e "${YELLOW}[5/7] Starting Provider Node (Seeder) and broadcasting to DHT...${NC}"
cd ../daemon
echo -e "${YELLOW}[*] Pre-compiling Rust daemon to ensure instant startup...${NC}"
cargo build -p cipher-node
./target/debug/cipher-node provider \
    --quic-port 5001 \
    --p2p-port 6001 \
    --file /tmp/cipher_test_data.bin \
    --contract-address "$CONTRACT_ADDRESS" \
    --rpc-url http://127.0.0.1:8545 > /tmp/provider.log 2>&1 &
PROVIDER_PID=$!

# Wait for provider to boot and print master root
sleep 6
FILE_ROOT=$(grep "Master File Root:" /tmp/provider.log | awk '{print $NF}')
if [ -z "$FILE_ROOT" ]; then
    echo -e "${RED}[error] Seeder failed to start. Logs:${NC}"
    tail -n 20 /tmp/provider.log
    exit 1
fi
echo -e "${GREEN}[✔] Seeder is active! Seeding File Root: ${FILE_ROOT}${NC}"

# 6. Launch Client Node (Downloader)
echo -e "${YELLOW}[6/7] Starting Client Node (Downloader) to fetch file...${NC}"
# Client uses boot node provider tcp address: /ip4/127.0.0.1/tcp/6001
./target/debug/cipher-node client \
    --p2p-port 6002 \
    --file-root "$FILE_ROOT" \
    --bootstrap "/ip4/127.0.0.1/tcp/6001" \
    --out /tmp/cipher_downloaded.bin \
    --contract-address "$CONTRACT_ADDRESS" \
    --rpc-url http://127.0.0.1:8545 > /tmp/client.log 2>&1

echo -e "${GREEN}[✔] Client download execution completed successfully!${NC}"

# 7. Verification and Economic Settlement Check
echo -e "${YELLOW}[7/7] Verifying integrity and on-chain settlement details...${NC}"
DOWNLOADED_HASH=$(sha256sum /tmp/cipher_downloaded.bin | awk '{print $1}')

echo -e "\n${BLUE}--- FILE INTEGRITY REPORT ---${NC}"
echo "Original SHA256:   $ORIGINAL_HASH"
echo "Downloaded SHA256: $DOWNLOADED_HASH"

if [ "$ORIGINAL_HASH" = "$DOWNLOADED_HASH" ]; then
    echo -e "${GREEN}[SUCCESS] File downloaded and verified perfectly! Zero-byte loss!${NC}"
else
    echo -e "${RED}[FAILURE] File corruption detected. Hashes do not match!${NC}"
    exit 1
fi

# Retrieve final escrow balances
echo -e "\n${BLUE}--- ECONOMIC SETTLEMENT REPORT ---${NC}"
FINAL_ESCROW=$(~/.foundry/bin/cast call "$CONTRACT_ADDRESS" "escrows(address)" 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 --rpc-url http://127.0.0.1:8545)
FINAL_ESCROW_ETH=$(~/.foundry/bin/cast from-wei "$FINAL_ESCROW")

# Provider address: 0x70997970C51812dc3A010C7d01b50e0d17dc79C8
PROVIDER_BAL=$(~/.foundry/bin/cast call "$CONTRACT_ADDRESS" "escrows(address)" 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 --rpc-url http://127.0.0.1:8545)
PROVIDER_BAL_ETH=$(~/.foundry/bin/cast from-wei "$PROVIDER_BAL")

echo "Client Remaining Escrow:  ${FINAL_ESCROW_ETH} ETH"
echo "Provider Escrow Payout:   ${PROVIDER_BAL_ETH} ETH"

# Check if any winning tickets were redeemed
REDEEMS=$(grep -c "✔ ON-CHAIN SETTLEMENT COMPLETE" /tmp/provider.log || true)
echo "Winning Tickets Redeemed:  $REDEEMS"

if [ "$REDEEMS" -gt 0 ]; then
    echo -e "${GREEN}[SUCCESS] On-chain smart contract successfully verified delivery proofs and settled micropayment rewards!${NC}"
else
    echo -e "${YELLOW}[NOTE] No winning tickets were rolled on this run due to probability threshold, which is normal. P2P flow still completed successfully!${NC}"
fi

echo -e "\n${GREEN}================================================================${NC}"
echo -e "${GREEN}          CIPHER PROTOCOL RUNNING PERFECTLY IN ALL LAYERS!      ${NC}"
echo -e "${GREEN}================================================================${NC}"
