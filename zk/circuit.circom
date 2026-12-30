
pragma circom 2.0.0;

include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/switcher.circom";

template MerkleTreeChecker(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component switchers[levels];
    component hashers[levels];

    signal levelHashes[levels + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        switchers[i] = Switcher();
        switchers[i].L <== levelHashes[i];
        switchers[i].R <== pathElements[i];
        switchers[i].sel <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== switchers[i].outL;
        hashers[i].inputs[1] <== switchers[i].outR;

        levelHashes[i + 1] <== hashers[i].out;
    }

    root === levelHashes[levels];
}

template VoteProof(levels) {
    signal input identitySecret;
    signal input merkleRoot;
    signal input pathElements[levels];
    signal input pathIndices[levels];
    signal input vote; // 0 or 1
    signal input electionId;

    signal output nullifierHash;

    // 1. Verify Identity Leaf matches Secret
    component leafHasher = Poseidon(1);
    leafHasher.inputs[0] <== identitySecret;
    
    // 2. Verify Leaf is in the Merkle Tree
    component treeChecker = MerkleTreeChecker(levels);
    treeChecker.leaf <== leafHasher.out;
    treeChecker.root <== merkleRoot;
    for (var i = 0; i < levels; i++) {
        treeChecker.pathElements[i] <== pathElements[i];
        treeChecker.pathIndices[i] <== pathIndices[i];
    }

    // 3. Generate Public Nullifier (Prevents Double Voting)
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== identitySecret;
    nullifierHasher.inputs[1] <== electionId;
    
    nullifierHash <== nullifierHasher.out;

    // Constrain vote to binary representation (0 = NOTA, 1 = YES)
    vote * (1 - vote) === 0;
}

component main {public [merkleRoot, electionId]} = VoteProof(20);