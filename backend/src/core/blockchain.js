// backend/src/core/blockchain.js
import crypto from 'crypto';

export class Cryptography {
  static hash(data) {
    return crypto.createHash('sha256').update(data).digest('hex');
  }

  static verifySignature(publicKeyPem, data, signatureHex) {
    try {
      const verify = crypto.createVerify('SHA256');
      verify.update(data);
      verify.end();
      return verify.verify(publicKeyPem, signatureHex, 'hex');
    } catch (err) {
      return false;
    }
  }

  static generateMerkleRoot(transactions) {
    // 🛠️ FIX: Safely handle undefined/empty arrays to prevent miner crashes
    if (!transactions || !Array.isArray(transactions) || transactions.length === 0) {
      return this.hash('EMPTY_BLOCK_MERKLE_ROOT');
    }

    let hashes = transactions.map(tx =>
      this.hash(typeof tx === 'string' ? tx : JSON.stringify(tx))
    );

    while (hashes.length > 1) {
      if (hashes.length % 2 !== 0) {
        hashes.push(hashes[hashes.length - 1]);
      }

      const newHashes = [];
      for (let i = 0; i < hashes.length; i += 2) {
        newHashes.push(this.hash(hashes[i] + hashes[i + 1]));
      }
      hashes = newHashes;
    }

    return hashes[0];
  }
}

export class Block {
  constructor(index, previousHash, transactions = []) {
    this.index = index;
    this.timestamp = Date.now();
    this.transactions = transactions;
    this.previousHash = previousHash;
    this.merkleRoot = Cryptography.generateMerkleRoot(transactions);
    this.nonce = 0; 
    
    this.hash = Cryptography.hash(
      `${this.index}${this.timestamp}${this.merkleRoot}${this.previousHash}${this.nonce}`
    );
  }
}