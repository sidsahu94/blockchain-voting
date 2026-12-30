---
version: "3.0.0"
name: "SecureChain Ledger — Verifiable Digital Governance Infrastructure"
---

# DESIGN.md — SecureChain Ledger

## 1. Visual Identity & Art Direction (Light Civic Authority Default)

SecureChain is **trusted public digital governance and verifiable voting infrastructure** — NOT another dark crypto/admin template.

- **Default Theme — Warm Civic Paper (Light Mode)**:
  - Canvas: `#F5F3EE` (archival warm off-white)
  - Elevated Paper: `#FFFFFF` / `#FBFAF7`
  - Structural Tint: `#EAE6DD`
  - Primary Ink: `#162436` (deep civic navy-ink)
  - Secondary Ink: `#425163`
  - Verified Emerald: `#0F766E` (cryptographic validity, quorum finality)
  - Civic Slate/Gold Accent: `#8B6B2E` (seals & audit milestones, restrained)
  - Alert Crimson: `#B91C1C` (NOTA, rejection, invalid proof)
- **Optional Dark Mode**: Existing Charcoal Ledger remains available as an explicit user accessibility toggle (`data-theme="dark"`), never forced as the default landing impression.
- **Typography**:
  - Civic Headings: `'Source Serif 4'` (institutional authority & clarity)
  - Interface & Ballot Flow: `'Public Sans'` (government-grade readability & WCAG contrast)
  - Hashes / Merkle Roots / Proofs: `'Fira Code'` (`tabular-nums`)
- **Geometry & Depth**: Accessible soft elevation, clear ballot selection states, calm generous spacing, and crisp visual step timelines for cryptographic proof explanations. Zero distracting particles or blinking orbs during voting.

## 2. Core Governance Experiences

- **Landing & Identity Access**: Calm civic overview with clear election lifecycle steps and accessible voter/auditor sign-in.
- **Ballot Flow**: Unambiguous step-by-step ballot selection, explicit confirmation, client-side ZK proof progress, and verifiable receipt download.
- **Chain & Audit Explorer**: Interactive PBFT block linkage, Merkle root verification, and zero-knowledge nullifier lookup backed by real PostgreSQL data.

## 3. Security & Verification

- Never compromise ballot secrecy, ZKP (`zkpClient.js`), Paillier homomorphic tallying, vault decryption, or auth safeguards.
- Maintain WCAG AA/AAA contrast and verify via `.agents/workflows/visual-qa.md`.
