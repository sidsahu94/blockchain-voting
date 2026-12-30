
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract StateAnchor {

    address public immutable admin;

    mapping(uint256 => string) public stateRoots;

    event RootAnchored(
        uint256 indexed blockIndex,
        string stateRoot,
        uint256 timestamp
    );

    modifier onlyAdmin() {
        require(msg.sender == admin, "Unauthorized");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    function publishStateRoot(
        uint256 _blockIndex,
        string calldata _stateRoot
    ) external onlyAdmin {

        require(
            bytes(stateRoots[_blockIndex]).length == 0,
            "Root already exists"
        );

        stateRoots[_blockIndex] = _stateRoot;

        emit RootAnchored(
            _blockIndex,
            _stateRoot,
            block.timestamp
        );
    }

    /// @notice Returns the anchored state root for a given PBFT block index
    function getStateRoot(uint256 _blockIndex) external view returns (string memory) {
        return stateRoots[_blockIndex];
    }

    /// @notice Cryptographically verifies whether a given candidate state root matches the anchored root
    function verifyStateRoot(uint256 _blockIndex, string calldata _stateRoot) external view returns (bool) {
        bytes memory stored = bytes(stateRoots[_blockIndex]);
        if (stored.length == 0) return false;
        return keccak256(stored) == keccak256(bytes(_stateRoot));
    }
}