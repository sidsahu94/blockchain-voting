# SECURECHAIN LEDGER — DESIGN SYSTEM & EXPERIENCE SPECIFICATION
**Version:** 1.0 · **Product:** SecureChain Ledger  
**Design category:** Civic technology / verifiable governance · **Primary experience:** Public trust and auditability

> This specification is unique to SecureChain. Trust, comprehension and verifiability outrank visual spectacle.

## 1. Product design thesis

SecureChain communicates that consequential civic actions are understandable, traceable and protected. The interface is calm, precise, transparent and accessible. It must not look like a crypto trading terminal or a generic admin dashboard.

**Emotional targets:** confidence, clarity, fairness, accountability and calm.

## 2. Art direction: Civic Ledger / Deep Teal

| Token | Value | Use |
|---|---:|---|
| `chalk-50` | `#F7F6F1` | Primary canvas |
| `paper-100` | `#ECEAE2` | Secondary canvas |
| `navy-950` | `#142638` | Primary text / strong surfaces |
| `navy-800` | `#243E54` | Navigation and emphasis |
| `slate-600` | `#526574` | Secondary text |
| `teal-700` | `#176B63` | Brand / verified |
| `teal-100` | `#DCECE7` | Verification surface |
| `copper-500` | `#B86B45` | Caution / secondary emphasis |
| `ochre-400` | `#D8B65C` | Important milestone, sparingly |
| `green-700` | `#28734D` | Success |
| `red-700` | `#A33D3D` | Error / critical |
| `white` | `#FFFFFF` | Document surfaces |

Primary mode is warm civic paper (`#F7F6F1`). Optional dark mode (`data-theme="dark"`) uses calibrated navy and charcoal with preserved contrast.

### Typography
- Editorial / long-form: **Source Serif 4** (`font-serif`) for election titles, explanatory headings and formal documents.
- Interface: **Public Sans** (`font-sans`) for controls, navigation, forms and tables.
- Technical: **Fira Code** (`font-mono`) for hashes, transaction IDs, block references and cryptographic details.
- Tabular numerals (`tabular-nums`) for timestamps, balances and counts.

## 3. Shape language, motion & guardrails

- Fine `1px` rules to structure dense records; document-like surfaces (`#FFFFFF` in light mode) for ballots and receipts.
- Motion: `180-260ms` step transitions, `300-450ms` receipt settle, zero confetti, zero bouncing seals, zero motion implying finality before server confirmation.
- Preserve existing authentication, election lifecycle, ballot handling, ZKP/Paillier/Shamir verification, database schema, APIs and deployment behavior.
