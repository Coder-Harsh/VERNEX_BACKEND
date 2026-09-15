# SIH Secure Document Screening Backend

A FastAPI backend for passport/visa/identity-document screening with OCR, MRZ/QR checks, PostgreSQL verification, cybersecurity controls, and an optional Hyperledger Fabric ledger.

## Security architecture

```text
Client
  |
  | HTTPS + JWT
  v
FastAPI
  |
  +-- Rate limiting
  +-- Upload validation
  +-- SHA-256 document fingerprint
  +-- OCR / MRZ / QR / tamper checks
  +-- PostgreSQL verification
  |       \-- sensitive data protected with AES-256-GCM where encryption is required
  |
  +-- Encrypted hash-linked audit log
  |
  +-- Fabric Gateway (optional)
          |
          v
      Hyperledger Fabric
          |
          v
      TypeScript chaincode
```

## Cybersecurity components

| Component | File | Purpose |
|---|---|---|
| SHA-256 | `security.py` | Document integrity fingerprint |
| AES-256-GCM | `security.py` | Authenticated encryption for recoverable sensitive data |
| Argon2 | `security.py` | Password hashing |
| JWT | `security.py`, `main.py` | API authentication |
| Rate limiting | `main.py` | Basic abuse/request control |
| Upload validation | `security.py`, `main.py` | Type + size checks before OCR |
| Audit chain | `audit_log.py` | Encrypted, hash-linked audit trail |
| CORS | `main.py` | Explicit allowed origins instead of wildcard |

## Blockchain components

- `fabric-chaincode/src/verification-contract.ts` — TypeScript Fabric smart contract.
- `fabric-gateway/src/server.ts` — Node/TypeScript Fabric Gateway bridge.
- `main.py` — calls the gateway when `FABRIC_GATEWAY_URL` is configured.

### On-chain record

```json
{
  "verificationId": "VER-20260914120000-A1B2C3D4",
  "documentHash": "64-character SHA-256 hex digest",
  "status": "VERIFIED",
  "issuer": "VerifierMSP",
  "timestamp": "2026-09-14T12:00:00.000Z"
}
```

### Do NOT store on Fabric

Passport/visa images, raw OCR text, DOB, address, biometric images, passwords, AES keys, private keys, or other unnecessary personal information.

## Setup

### 1. Python environment

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
```

Tesseract OCR must also be installed on Windows and available in PATH. Docker installs Tesseract automatically.

### 2. Environment variables

Copy `.env.example` to `.env` and set the PostgreSQL values plus security secrets.

Generate secure values:

```bash
python scripts/generate_security_secrets.py
```

Put the generated `DOCUMENT_ENCRYPTION_KEY`, `JWT_SECRET`, and `ADMIN_PASSWORD_HASH` into `.env`.

### 3. Start PostgreSQL

```bash
docker compose up -d postgres
```

Or use your existing PostgreSQL installation.

### 4. Start the API

```bash
uvicorn main:app --reload
```

API docs: `/docs`

Health check: `/api/health`

## Authentication

With `SECURITY_ENFORCEMENT=true`, `/api/*` endpoints require a bearer token except `/api/auth/login` and `/api/health`.

Login:

```http
POST /api/auth/login
Content-Type: application/json

{"username":"admin","password":"YOUR_PASSWORD"}
```

Then send:

```http
Authorization: Bearer YOUR_TOKEN
```

### Frontend migration

Your existing frontend must add the bearer token to calls to `/api/upload` and the protected database/analytics endpoints. For a temporary local integration test only, set `SECURITY_ENFORCEMENT=false`; turn it back on for the hackathon deployment.

## Fabric setup

The Python backend does not pretend to be a Fabric network. A real Fabric deployment must provide organizations/MSPs, peers, TLS certificates, client X.509 identity, private key, channel, ordering service and deployed chaincode.

Configure the TypeScript gateway with:

```text
FABRIC_PEER_ENDPOINT
FABRIC_TLS_CERT_PATH
FABRIC_CLIENT_CERT_PATH
FABRIC_PRIVATE_KEY_PATH
FABRIC_MSP_ID
FABRIC_CHANNEL
FABRIC_CHAINCODE
PORT=8090
```

Then set in the Python API:

```text
FABRIC_GATEWAY_URL=http://localhost:8090
```

The gateway accepts only small verification metadata and submits `createVerification` to the Fabric chaincode.

## Important accuracy note

OCR/computer vision cannot by itself prove an identity document is genuine. The backend combines multiple signals and returns risk levels. A `VERIFIED` result means the configured checks passed; it is not a universal cryptographic guarantee of authenticity.

## Git security

Never commit:

- `.env`
- JWT secrets
- AES encryption keys
- Fabric private keys
- Fabric certificates containing sensitive material
- database passwords
- `data/audit.log`

The release package includes `.env.example`, not the original `.env`.
