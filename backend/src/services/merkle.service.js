// backend/src/services/merkle.service.js
import { buildPoseidon } from 'circomlibjs';
import { pool } from '../config/database.js';
import crypto from 'crypto';

let poseidon;

export class MerkleService {
  static async init() {
    if (!poseidon) {
      poseidon = await buildPoseidon();
    }
  }

  // Deterministically map a Base64 string to a BN128-safe BigInt
  static stringToField(str) {
    const hex = crypto.createHash('sha256').update(String(str)).digest('hex');
    // Take the first 30 bytes (60 hex chars) to ensure it stays within the ~254-bit BN128 prime field
    return BigInt("0x" + hex.substring(0, 60)).toString();
  }

  static hash(left, right) {
    if (!poseidon) throw new Error("Poseidon not initialized");
    const hashBuffer = poseidon([left, right]);
    return poseidon.F.toString(hashBuffer); 
  }

  static hashSingle(data) {
    if (!poseidon) throw new Error("Poseidon not initialized");
    const fieldElement = this.stringToField(data);
    const hashBuffer = poseidon([fieldElement]);
    return poseidon.F.toString(hashBuffer);
  }

  static async buildTree() {
    await this.init();
    const { rows } = await pool.query('SELECT public_key FROM users ORDER BY created_at ASC');
    
    if (rows.length === 0) {
      return { root: this.hashSingle("0"), tree: [], leaves: [] };
    }

    const leaves = rows.map(r => this.hashSingle(r.public_key));
    return this.generateTree(leaves);
  }

  static generateTree(leaves) {
    let level = leaves;
    const tree = [level];

    while (level.length > 1) {
      if (level.length % 2 !== 0) {
        level.push(level[level.length - 1]); 
      }
      
      const nextLevel = [];
      for (let i = 0; i < level.length; i += 2) {
        nextLevel.push(this.hash(level[i], level[i + 1]));
      }
      
      level = nextLevel;
      tree.push(level);
    }

    return { root: tree[tree.length - 1][0], tree, leaves };
  }

  static async getMerkleProof(publicKey) {
    await this.init();
    const { tree, leaves } = await this.buildTree();
    const targetHash = this.hashSingle(publicKey);
    let index = leaves.indexOf(targetHash);

    if (index === -1) {
      throw new Error('Identity public key is not registered in the Merkle eligibility tree.');
    }

    const proof = [];
    const indices = [];

    let currentHash = targetHash;

    if (tree.length > 1) {
      let currentIndex = index;
      for (let i = 0; i < tree.length - 1; i++) {
        const level = tree[i];
        const isRightNode = currentIndex % 2 !== 0;
        const siblingIndex = isRightNode ? currentIndex - 1 : currentIndex + 1;
        
        const siblingHash = level[siblingIndex] || level[currentIndex] || this.hashSingle(`pad_${i}`);
        
        proof.push(siblingHash);
        indices.push(isRightNode ? 1 : 0);

        if (isRightNode) {
          currentHash = this.hash(siblingHash, currentHash);
        } else {
          currentHash = this.hash(currentHash, siblingHash);
        }
        
        currentIndex = Math.floor(currentIndex / 2);
      }
    }

    // Circuit VoteProof(20) strictly requires exactly 20 levels
    for (let i = proof.length; i < 20; i++) {
      const padSibling = this.hashSingle(`zk_circuit_pad_level_${i}`);
      proof.push(padSibling);
      indices.push(0); // Left node
      currentHash = this.hash(currentHash, padSibling);
    }

    return {
      root: currentHash,
      pathElements: proof.slice(0, 20),
      pathIndices: indices.slice(0, 20)
    };
  }
}