# verioffer — Secure Recruitment Offer Verification & Trust Ecosystem

verioffer is a full-stack platform for candidates, HR professionals, companies, and Trust & Safety moderators to issue, upload, verify, and share recruitment offer information securely.

## Core Capabilities

1. **Cryptographic Offer Issuance & Verification**
   - Verified companies hold **Ed25519** asymmetric keypairs registered on the platform.
   - Official offers can be issued directly with downloadable **PDF certificates** (`pdfkit`) embedding an Ed25519 signature and unique `VO-YYYY-XXXX-XXXXXX` verification code.
   - Sensitive compensation figures are encrypted at rest with **AES-256-GCM**.

2. **Multi-Layer Fake & Duplicate Offer Letter Detection (`server/detectionEngine.js` & `server/pdfForensics.js`)**
   - **Exact Binary Deduplication**: `SHA-256` file fingerprint checks across candidates and offers.
   - **Canonical Content & Fuzzy Near-Duplicate Detection**: Normalized text hash + 64-bit **SimHash** + 3-word shingle **Jaccard similarity** catches cloned or selectively altered offer letters (e.g., edited salary or candidate name).
   - **Cryptographic Signature & Tamper Detection**: Detects forged or unknown verification codes and content mismatches against official Ed25519-signed offers.
   - **PDF Structural Forensics**: Extracts compressed `FlateDecode` streams and inspects `/Producer`, `/Creator`, `CreationDate` vs. `ModDate`, incremental `%%EOF` updates, and embedded `/JavaScript`.
   - **Domain & Blacklist Cross-Checking**: Detects free webmail domains, lookalike/typosquatted corporate domains via homoglyph-normalized Levenshtein distance, and active blacklist matches.

3. **Consent-Based Verified Compensation Sharing (`POST /api/consents`, `POST /api/consents/redeem`)**
   - Candidates maintain sovereignty over raw compensation details.
   - Supports **Exact Field-Scoped** sharing or **Privacy Range-Proof** threshold attestations (`>= $X`), recipient email/company locks, expiration, view-count limits, instant revocation, and immutable access logs.

4. **Accountable Fraud Reporting & Evidence-Backed Blacklist**
   - Fraud reports require a **cryptographic evidence attachment** (file or raw transcript hashed via SHA-256).
   - Trust & Safety moderators verify evidence before promoting entities to the **Verified Blacklist Registry**, with formal **Dispute** and **Appeal** workflows.
   - All critical events append to a **SHA-256 hash-chained Audit Ledger** (`verifyAuditLedgerIntegrity`).

## Running Locally

```bash
cd verioffer
npm install
npm run build
npm test
npm start
```

Open `http://localhost:4000` (or run `npm run dev:server` + `npm run dev:client` for Vite HMR at `http://localhost:5173`).

### Demo Personas (Password: `VeriOffer#2026` or One-Click Switcher)
- **Candidate**: `maya.lin@candidate.dev` / `arjun.mehta@candidate.dev`
- **HR Professional**: `elena.rostova@novatech.io` (NovaTech Systems)
- **Company Admin**: `marcus.vance@finledger.com` (FinLedger Global)
- **Trust & Safety Moderator**: `trust.ops@verioffer.org`

