# SIH Secure Backend — Cybersecurity + Hyperledger Fabric

## What was added

### Cybersecurity
- SHA-256 fingerprint for every uploaded document.
- AES-256-GCM encryption for sensitive structured data.
- Argon2 password hashing.
- JWT authentication with expiry and issuer validation.
- API rate limiting.
- Upload type and size validation.
- Restricted CORS instead of `*`.
- Hash-linked encrypted audit log.
- Secrets kept in environment variables.

### Blockchain
- TypeScript Hyperledger Fabric chaincode in `fabric-chaincode/`.
- MSP-based authorization in chaincode.
- SHA-256 validation in chaincode.
- Allowed verification states: `VERIFIED`, `SUSPICIOUS`, `UNVERIFIABLE`, `REJECTED`, `REVIEW`.
- Optional TypeScript Fabric Gateway service in `fabric-gateway/`.
- Python backend publishes only minimal metadata: verification ID, document hash and status.

## What must NOT go on Fabric

Do not put passport/visa images, raw OCR text, DOB, address, biometric images, encryption keys, private keys or passwords on the ledger.

## Setup

1. Create a Python virtual environment.
2. Install `requirements.txt`.
3. Copy `.env.example` to `.env`.
4. Generate security values:

```bash
python scripts/generate_security_secrets.py
```

5. Put the generated encryption key and JWT secret into `.env`.
6. Generate an Argon2 hash for the real admin password and put it in `ADMIN_PASSWORD_HASH`.
7. Keep `.env` out of Git.
8. Start the API:

```bash
uvicorn main:app --reload
```

## Authentication

Login:

`POST /api/auth/login`

JSON body:

```json
{"username":"admin","password":"your-real-password"}
```

Use the returned bearer token for `/api/upload` and other `/api/*` endpoints.

## Fabric

The Python API can call the optional TypeScript gateway when `FABRIC_GATEWAY_URL` is configured. The gateway itself needs a real Fabric network, peer TLS certificate, client X.509 certificate, private key, channel and deployed chaincode.

This ZIP does not contain fake certificates or private keys.

## Important limitation

This is a document screening/risk system, not a cryptographic proof that an identity document is genuine. OCR and computer vision can produce false positives/negatives. Use `VERIFIED`, `SUSPICIOUS`, `REVIEW`, etc. rather than claiming absolute authenticity.
