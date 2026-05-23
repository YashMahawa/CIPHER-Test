// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DeliverySettlement {
    struct Ticket {
        address client;
        address provider;
        bytes32 chunkRoot;
        uint256 blockIndex;
        bytes32 salt;
        bytes32 responseHash;
        uint256 nonce;
        uint256 faceValue;
        uint256 winThreshold;
        uint256 expiry;
    }

    // Client Escrow: client address => balance
    mapping(address => uint256) public escrows;
    // Lock periods for safe withdrawals: client address => unlock timestamp
    mapping(address => uint256) public withdrawalUnlocks;
    mapping(address => uint256) public pendingWithdrawalAmounts;
    
    // Replay protection: ticketHash => redeemed
    mapping(bytes32 => bool) public redeemedTickets;

    uint256 public constant WITHDRAW_LOCK_DURATION = 1 days;

    event Deposit(address indexed client, uint256 amount);
    event WithdrawalRequested(address indexed client, uint256 amount, uint256 unlockTime);
    event WithdrawalExecuted(address indexed client, uint256 amount);
    event TicketRedeemed(bytes32 indexed ticketHash, address indexed client, address indexed provider, uint256 amount);

    // EIP-712 Domain Separator
    bytes32 public constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant TICKET_TYPEHASH = keccak256(
        "Ticket(address client,address provider,bytes32 chunkRoot,uint256 blockIndex,bytes32 salt,bytes32 responseHash,uint256 nonce,uint256 faceValue,uint256 winThreshold,uint256 expiry)"
    );
    
    bytes32 public immutable DOMAIN_SEPARATOR;

    // Custom ReentrancyGuard
    uint8 private _unlocked = 1;
    modifier nonReentrant() {
        require(_unlocked == 1, "REENTRANCY_GUARD_TRIGGERED");
        _unlocked = 0;
        _;
        _unlocked = 1;
    }

    constructor() {
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256("CIPHER Delivery Settlement"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
    }

    function deposit() external payable {
        escrows[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function requestWithdrawal(uint256 amount) external {
        require(escrows[msg.sender] >= amount, "Insufficient escrow");
        escrows[msg.sender] -= amount;
        pendingWithdrawalAmounts[msg.sender] += amount;
        withdrawalUnlocks[msg.sender] = block.timestamp + WITHDRAW_LOCK_DURATION;
        emit WithdrawalRequested(msg.sender, amount, withdrawalUnlocks[msg.sender]);
    }

    function executeWithdrawal() external nonReentrant {
        require(block.timestamp >= withdrawalUnlocks[msg.sender], "Withdrawal locked");
        uint256 amount = pendingWithdrawalAmounts[msg.sender];
        require(amount > 0, "No pending withdrawal");
        
        pendingWithdrawalAmounts[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
        emit WithdrawalExecuted(msg.sender, amount);
    }

    function hashTicket(Ticket calldata ticket) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "\x19\x01",
                DOMAIN_SEPARATOR,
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
    }

    function redeem(
        Ticket calldata ticket,
        bytes calldata signature,
        bytes32[] calldata merkleProof,
        bytes calldata blockData
    ) external nonReentrant {
        require(block.timestamp <= ticket.expiry, "Ticket expired");
        bytes32 ticketHash = hashTicket(ticket);
        require(!redeemedTickets[ticketHash], "Already redeemed");
        
        // Verify Client Escrow
        require(escrows[ticket.client] >= ticket.faceValue, "Insufficient client escrow");

        // Verify Ticket Signature
        address recovered = recoverSigner(ticketHash, signature);
        require(recovered == ticket.client, "Invalid ticket signature");

        // Verify Lottery Win
        bytes32 sigHash = keccak256(signature);
        require(uint256(sigHash) < ticket.winThreshold, "Ticket did not win");

        // Verify Delivery Proof
        require(keccak256(abi.encodePacked(blockData, ticket.salt)) == ticket.responseHash, "Block hash mismatch");
        require(verifyMerkleProof(merkleProof, ticket.chunkRoot, keccak256(blockData), ticket.blockIndex), "Invalid Merkle proof");

        // Settle Payment
        redeemedTickets[ticketHash] = true;
        escrows[ticket.client] -= ticket.faceValue;
        payable(ticket.provider).transfer(ticket.faceValue);

        emit TicketRedeemed(ticketHash, ticket.client, ticket.provider, ticket.faceValue);
    }

    function verifyMerkleProof(
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf,
        uint256 index
    ) public pure returns (bool) {
        bytes32 computedHash = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 proofElement = proof[i];
            if (index % 2 == 0) {
                computedHash = keccak256(abi.encodePacked(computedHash, proofElement));
            } else {
                computedHash = keccak256(abi.encodePacked(proofElement, computedHash));
            }
            index = index / 2;
        }
        return computedHash == root;
    }

    function recoverSigner(bytes32 hash, bytes memory sig) public pure returns (address) {
        if (sig.length != 65) {
            return address(0);
        }
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        // Version of signature should be 27 or 28
        if (v < 27) {
            v += 27;
        }
        if (v != 27 && v != 28) {
            return address(0);
        }
        return ecrecover(hash, v, r, s);
    }
}
