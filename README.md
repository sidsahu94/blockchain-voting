# SecureChain: Zero-Knowledge & PBFT Blockchain Voting System

SecureChain is a full-stack verifiable voting platform combining client-side Zero-Knowledge Proofs (Circom 2.0 / Groth16), Paillier threshold homomorphic vote aggregation (3-of-5 Shamir Secret Sharing), Practical Byzantine Fault Tolerance (PBFT) block finality, and optional Ethereum L1 state root anchoring.

## Architecture

- **Frontend (`frontend/`)**: React 18, Vite 5, Tailwind CSS, Web Crypto AES-256-GCM local key vault, WebAuthn device challenges, SnarkJS Web Worker proof generation (`zkp.worker.js`), and Tesseract.js local OCR for candidate flyers and household KYC verification.
- **Backend (`backend/`)**: Node.js (ESM), Express, PostgreSQL (`pg`), Redis (`ioredis` with in-memory fallback), RabbitMQ (`amqplib` with direct verification fallback), Socket.IO telemetry, Paillier encryption (`HomomorphicEngine`), Shamir Secret Sharing (`secrets.js-grempe`), and Prometheus metrics (`/api/metrics`).
- **Zero-Knowledge Circuit (`zk/`)**: 20-level Poseidon Merkle inclusion + nullifier circuit (`VoteProof(20)`) compiled to `/frontend/public/zk/circuit.wasm` and `circuit_final.zkey`.
- **Smart Contract (`blockchain/`)**: Solidity `StateAnchor.sol` (`publishStateRoot`, `getStateRoot`, `verifyStateRoot`) and Python deployment script (`deploy.py`).

## Prerequisites

- Node.js 20+
- PostgreSQL 15+ (optional Redis & RabbitMQ for distributed cluster mode; single-node dev falls back cleanly in-process)

## Local Setup

1. Copy environment templates and configure secrets (never commit `.env`):
   ```bash
   cp .env.example .env
   cp backend/.env.example backend/.env
   ```
   Set a strong `JWT_SECRET` (32+ characters) and optional `ADMIN_SECRET_CODE` in `backend/.env`.

2. Install dependencies:
   ```bash
   cd backend && npm install
   cd ../frontend && npm install
   ```

3. Build the frontend (served directly by Express in standalone mode, or run `npm run dev` on port 3000):
   ```bash
   cd frontend && npm run build
   ```

4. Start the backend API & PBFT node on port `4000`:
   ```bash
   cd backend && npm start
   ```

## Infrastructure (Docker Compose)

Start PostgreSQL, Redis, and RabbitMQ locally:
```bash
docker compose up -d
```

For production microservices (`docker-compose.prod.yml`), provide `DB_PASSWORD`, `RABBITMQ_USER`, `RABBITMQ_PASS`, `JWT_SECRET`, and `ADMIN_SECRET_CODE` via environment variables.

## Testing & Verification

- **Backend unit tests & PBFT Byzantine simulation**:
  ```bash
  cd backend && npm test
  ```
- **Backend lint**:
  ```bash
  cd backend && npm run lint
  ```
- **Frontend lint & production build**:
  ```bash
  cd frontend && npm run lint && npm run build
  ```
- **Secret scanning**:
  ```bash
  gitleaks detect --source .
  ```
