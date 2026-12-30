# SecureChain Ledger — Design & Visual Standards

1. Follow `DESIGN.md` v3.0.0 — **Warm Civic Paper (light mode)** is the default theme (`Source Serif 4` + `Public Sans` + `Fira Code`). Dark mode remains optional via `data-theme="dark"`.
2. Keep cryptographic telemetry (`Merkle root`, `ZK Proof`, `PBFT quorum`) in `tabular-nums` monospace.
3. Preserve all ZKP (`zkpClient.js`), Paillier homomorphic aggregation, vault decryption, and auth flows without weakening ballot secrecy.
4. Verify rendered screenshots across desktop and mobile via `.agents/workflows/visual-qa.md`.
