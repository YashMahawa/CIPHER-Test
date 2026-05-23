// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/DeliverySettlement.sol";

contract DeliverySettlementTest is Test {
    DeliverySettlement public settlement;

    uint256 public clientPrivateKey = 0xA11CE;
    uint256 public providerPrivateKey = 0xB0B;
    address public client;
    address public provider;

    bytes32 public constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant TICKET_TYPEHASH = keccak256(
        "Ticket(address client,address provider,bytes32 chunkRoot,uint256 blockIndex,bytes32 salt,bytes32 responseHash,uint256 nonce,uint256 faceValue,uint256 winThreshold,uint256 expiry)"
    );

    // Dynamic Merkle Tree data helper for 4 leaves
    bytes[4] private testBlocks;
    bytes32[4] public leafHashes;
    bytes32 public chunkRoot;

    function setUp() public {
        settlement = new DeliverySettlement();
        client = vm.addr(clientPrivateKey);
        provider = vm.addr(providerPrivateKey);

        // Fund client and provider
        vm.deal(client, 100 ether);
        vm.deal(provider, 100 ether);

        // Set up test Merkle tree blocks (each block is 64 bytes)
        testBlocks[0] = abi.encodePacked("BLOCK 1 padding to 64 bytes......................................");
        testBlocks[1] = abi.encodePacked("BLOCK 2 padding to 64 bytes......................................");
        testBlocks[2] = abi.encodePacked("BLOCK 3 padding to 64 bytes......................................");
        testBlocks[3] = abi.encodePacked("BLOCK 4 padding to 64 bytes......................................");

        // Hash blocks
        leafHashes[0] = keccak256(testBlocks[0]);
        leafHashes[1] = keccak256(testBlocks[1]);
        leafHashes[2] = keccak256(testBlocks[2]);
        leafHashes[3] = keccak256(testBlocks[3]);

        // Build 2-level Merkle root
        bytes32 h01 = keccak256(abi.encodePacked(leafHashes[0], leafHashes[1]));
        bytes32 h23 = keccak256(abi.encodePacked(leafHashes[2], leafHashes[3]));
        chunkRoot = keccak256(abi.encodePacked(h01, h23));
    }

    // Helper to get Merkle proof for a 4-leaf tree
    function getMerkleProof(uint256 index) public view returns (bytes32[] memory) {
        bytes32[] memory proof = new bytes32[](2);
        if (index == 0) {
            proof[0] = leafHashes[1];
            proof[1] = keccak256(abi.encodePacked(leafHashes[2], leafHashes[3]));
        } else if (index == 1) {
            proof[0] = leafHashes[0];
            proof[1] = keccak256(abi.encodePacked(leafHashes[2], leafHashes[3]));
        } else if (index == 2) {
            proof[0] = leafHashes[3];
            proof[1] = keccak256(abi.encodePacked(leafHashes[0], leafHashes[1]));
        } else if (index == 3) {
            proof[0] = leafHashes[2];
            proof[1] = keccak256(abi.encodePacked(leafHashes[0], leafHashes[1]));
        }
        return proof;
    }

    function testDeposit() public {
        vm.prank(client);
        settlement.deposit{value: 10 ether}();
        assertEq(settlement.escrows(client), 10 ether);
    }

    function testRequestWithdrawalAndLock() public {
        vm.startPrank(client);
        settlement.deposit{value: 10 ether}();
        
        settlement.requestWithdrawal(4 ether);
        assertEq(settlement.escrows(client), 6 ether);
        assertEq(settlement.pendingWithdrawalAmounts(client), 4 ether);
        assertEq(settlement.withdrawalUnlocks(client), block.timestamp + 1 days);

        // Attempting to withdraw immediately should fail
        vm.expectRevert("Withdrawal locked");
        settlement.executeWithdrawal();

        // Warp time by 1 day
        vm.warp(block.timestamp + 1 days);
        settlement.executeWithdrawal();
        
        assertEq(settlement.pendingWithdrawalAmounts(client), 0);
        vm.stopPrank();
    }

    function testEIP712Hashing() public view {
        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 0,
            salt: bytes32(uint256(12345)),
            responseHash: keccak256(abi.encodePacked(testBlocks[0], bytes32(uint256(12345)))),
            nonce: 1,
            faceValue: 1 ether,
            winThreshold: type(uint256).max, // Guaranteed win
            expiry: block.timestamp + 1 hours
        });

        bytes32 localHash = keccak256(
            abi.encodePacked(
                "\x19\x01",
                settlement.DOMAIN_SEPARATOR(),
                keccak256(
                    abi.encode(
                        TICKET_TYPEHASH,
                        ticket.client,
                        ticket.provider,
                        ticket.chunkRoot,
                        ticket.blockIndex,
                        ticket.salt,
                        ticket.responseHash,
                        ticket.nonce,
                        ticket.faceValue,
                        ticket.winThreshold,
                        ticket.expiry
                    )
                )
            )
        );

        assertEq(settlement.hashTicket(ticket), localHash);
    }

    function testSuccessfulRedeem() public {
        // 1. Client deposits escrow
        vm.prank(client);
        settlement.deposit{value: 5 ether}();

        // 2. Set up a winning ticket (winThreshold is max to guarantee a win)
        bytes32 salt = bytes32(uint256(54321));
        bytes memory blockData = testBlocks[1];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 1,
            salt: salt,
            responseHash: responseHash,
            nonce: 42,
            faceValue: 0.5 ether,
            winThreshold: type(uint256).max, // Guaranteed win
            expiry: block.timestamp + 1 hours
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);

        // 3. Client signs the ticket hash
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(clientPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);

        // 4. Get Merkle proof for blockIndex = 1
        bytes32[] memory proof = getMerkleProof(1);

        // 5. Provider redeems ticket on-chain
        uint256 providerBalanceBefore = provider.balance;
        
        vm.prank(provider);
        settlement.redeem(ticket, sig, proof, blockData);

        assertEq(settlement.escrows(client), 4.5 ether);
        assertEq(provider.balance, providerBalanceBefore + 0.5 ether);
        assertTrue(settlement.redeemedTickets(ticketHash));
    }

    function test_RevertExpiredTicket() public {
        vm.prank(client);
        settlement.deposit{value: 5 ether}();

        bytes32 salt = bytes32(uint256(54321));
        bytes memory blockData = testBlocks[1];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 1,
            salt: salt,
            responseHash: responseHash,
            nonce: 42,
            faceValue: 0.5 ether,
            winThreshold: type(uint256).max,
            expiry: block.timestamp - 1 // Expired
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(clientPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);
        bytes32[] memory proof = getMerkleProof(1);

        vm.expectRevert("Ticket expired");
        settlement.redeem(ticket, sig, proof, blockData);
    }

    function test_RevertTicketNotWinning() public {
        vm.prank(client);
        settlement.deposit{value: 5 ether}();

        bytes32 salt = bytes32(uint256(54321));
        bytes memory blockData = testBlocks[1];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 1,
            salt: salt,
            responseHash: responseHash,
            nonce: 42,
            faceValue: 0.5 ether,
            winThreshold: 1, // Probability extremely close to 0, signature will not hash below this
            expiry: block.timestamp + 1 hours
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(clientPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);
        bytes32[] memory proof = getMerkleProof(1);

        vm.expectRevert("Ticket did not win");
        settlement.redeem(ticket, sig, proof, blockData);
    }

    function test_RevertInvalidSignature() public {
        vm.prank(client);
        settlement.deposit{value: 5 ether}();

        bytes32 salt = bytes32(uint256(54321));
        bytes memory blockData = testBlocks[1];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 1,
            salt: salt,
            responseHash: responseHash,
            nonce: 42,
            faceValue: 0.5 ether,
            winThreshold: type(uint256).max,
            expiry: block.timestamp + 1 hours
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);
        // Signed by provider instead of client!
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(providerPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);
        bytes32[] memory proof = getMerkleProof(1);

        vm.expectRevert("Invalid ticket signature");
        settlement.redeem(ticket, sig, proof, blockData);
    }

    function test_RevertIncorrectBlockOrProof() public {
        vm.prank(client);
        settlement.deposit{value: 5 ether}();

        bytes32 salt = bytes32(uint256(54321));
        bytes memory blockData = testBlocks[1];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 1,
            salt: salt,
            responseHash: responseHash,
            nonce: 42,
            faceValue: 0.5 ether,
            winThreshold: type(uint256).max,
            expiry: block.timestamp + 1 hours
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(clientPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);

        // Case A: Correct proof, but incorrect block data submitted on-chain
        bytes32[] memory proof = getMerkleProof(1);
        bytes memory badBlockData = testBlocks[0]; // blockIndex 0 instead of 1

        vm.expectRevert("Block hash mismatch");
        settlement.redeem(ticket, sig, proof, badBlockData);

        // Case B: Correct block data, but incorrect Merkle proof submitted
        bytes32[] memory badProof = getMerkleProof(0); // proof for index 0 instead of 1
        
        vm.expectRevert("Invalid Merkle proof");
        settlement.redeem(ticket, sig, badProof, blockData);
    }

    // Fuzz test for ticket hash validation & escrow transfers
    function testFuzzEscrowDeductions(uint256 depositAmt, uint256 faceValueAmt) public {
        // Bound inputs to reasonable ranges to avoid overflows or trivial out-of-funds cases
        depositAmt = bound(depositAmt, 1, 100 ether);
        faceValueAmt = bound(faceValueAmt, 1, depositAmt);

        vm.prank(client);
        settlement.deposit{value: depositAmt}();

        bytes32 salt = bytes32(uint256(99999));
        bytes memory blockData = testBlocks[2];
        bytes32 responseHash = keccak256(abi.encodePacked(blockData, salt));

        DeliverySettlement.Ticket memory ticket = DeliverySettlement.Ticket({
            client: client,
            provider: provider,
            chunkRoot: chunkRoot,
            blockIndex: 2,
            salt: salt,
            responseHash: responseHash,
            nonce: 99,
            faceValue: faceValueAmt,
            winThreshold: type(uint256).max,
            expiry: block.timestamp + 1 hours
        });

        bytes32 ticketHash = settlement.hashTicket(ticket);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(clientPrivateKey, ticketHash);
        bytes memory sig = abi.encodePacked(r, s, v);
        bytes32[] memory proof = getMerkleProof(2);

        settlement.redeem(ticket, sig, proof, blockData);

        assertEq(settlement.escrows(client), depositAmt - faceValueAmt);
    }
}
