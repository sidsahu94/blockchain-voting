// backend/src/services/zkp.service.js
import * as snarkjs from "snarkjs";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let cachedVerificationKey = null;

export class ZKPService {
  static findVerificationKeyPath() {
    const possiblePaths = [
      path.resolve(process.cwd(), './zk/verification_key.json'),
      path.resolve(process.cwd(), '../zk/verification_key.json'),
      path.resolve(__dirname, '../../../zk/verification_key.json'),
      path.resolve(__dirname, '../../zk/verification_key.json')
    ];
    return possiblePaths.find((p) => fs.existsSync(p)) || null;
  }

  static async verify(proof, publicSignals) {
    try {
      if (!cachedVerificationKey) {
        const vKeyPath = this.findVerificationKeyPath();
        if (!vKeyPath) {
          if (process.env.ALLOW_INSECURE_ZKP_BYPASS === 'true' && process.env.NODE_ENV !== 'production') {
            console.warn('ZKP Verification Key missing; ALLOW_INSECURE_ZKP_BYPASS enabled in non-production.');
            return true;
          }
          console.error('ZKP Verification Key missing; failing closed.');
          return false;
        }
        cachedVerificationKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));
      }

      return await snarkjs.groth16.verify(cachedVerificationKey, publicSignals, proof);
    } catch (error) {
      console.error('ZKP Verification Error:', error.message);
      return false;
    }
  }
}