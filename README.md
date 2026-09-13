# SIH Secure Document Screening Backend

This version keeps your existing OCR/MRZ/database verification logic and adds a security + blockchain-ready layer.

## What was added

### 1. Document integrity
- SHA-256 hash is calculated for every uploaded primary document.
- The hash is returned as `document_hash`.
- The hash is the only document fingerprint sent to Hyperledger Fabric.

### 2. Authenticated encryption
- AES-256-GCM is used for encrypted audit-event payloads.
- The encryption key is supplied through `DOCUMENT_ENCRYPTION_KEY`.
- No encryption key is generated silently at runtime in production.

> Encryption is not "uncrackable"; security comes from strong cryptography, key protection, TLS, authentication and access control.

### 3. Authentication
- JWT bearer tokens protect `/api/*` endpoints.
- Login endpoint: `POST /api/auth/login`
- Passwords are verified with Argon2id.
- `ADMIN_PASSWORD_HASH` is stored instead of a plaintext admin password.

### 4. API/file security
- 10 MB default image limit.
- JPG/JPEG/PNG/WEBP only.
- Extension and MIME type must agree.
- Rate limiting.
- Security response headers.
- Restrictive CORS configuration.
- No server-side filename/path writes from uploads.

### 5. Tamper-evident audit trail
`logs/audit.jsonl` contains:
- verification ID
- SHA-256 document hash
- risk result
- timestamp
- encrypted event payload
- previous hash
- current hash

The chain can be checked at:

`GET /api/security/audit-status`

### 6. Hyperledger Fabric integration
The backend optionally sends only:
- verification ID
- SHA-256 document hash
- status
- risk score

It does **not** send:
- document images
- OCR text
- Aadhaar/passport/visa numbers
- date of birth
- address
- selfie/biometric image

The included `fabric-chaincode/` contains the TypeScript smart contract.

The included `fabric-gateway/` is a small Node/TypeScript REST bridge using the official Fabric Gateway client. It requires a real Fabric network and mounted X.509 credentials.

## Project structure

```text
SIH_BACKEND-main/
├── main.py
├── database.py
├── gptdb.py
├── requirements.txt
├── Dockerfile
├── .env.example
├── .gitignore
├── app/
│   ├── security.py
│   ├── audit.py
│   └── blockchain/
│       └── fabric_gateway.py
├── scripts/
│   ├── generate_encryption_key.py
│   └── generate_password_hash.py
├── fabric-chaincode/
│   ├── src/
│   │   ├── index.ts
│   │   └── verification-contract.ts
│   ├── package.json
│   └── tsconfig.json
└── fabric-gateway/
    ├── server.ts
    ├── package.json
    ├── tsconfig.json
    └── .env.example
```

## Local setup

### 1. Create a virtual environment

Windows:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

Also install the Tesseract OCR executable. On Windows, install Tesseract separately and ensure it is in PATH.

### 3. Create environment configuration

Copy `.env.example` to `.env`.

Generate the AES key:

```bash
python scripts/generate_encryption_key.py
```

Generate the Argon2 password hash:

```bash
python scripts/generate_password_hash.py
```

Put the outputs into `.env`.

Generate a strong JWT secret, for example with Python:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Never commit `.env`.

### 4. Start PostgreSQL

Create:

```text
sih_document_screening
```

Set the DB values in `.env`.

The application will create its tables on startup if the database is reachable.

### 5. Start the backend

```bash
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Health:

```text
GET /health
```

API documentation:

```text
/docs
```

### 6. Authenticate

Request:

```http
POST /api/auth/login
Content-Type: application/json

{
  "username": "admin",
  "password": "YOUR_PASSWORD"
}
```

Then send:

```http
Authorization: Bearer YOUR_ACCESS_TOKEN
```

with protected API requests.

## Frontend change

Your existing frontend must now authenticate before calling `/api/upload`.

Example:

```javascript
const login = await fetch("http://localhost:8000/api/auth/login", {
  method: "POST",
  headers: {"Content-Type": "application/json"},
  body: JSON.stringify({
    username: "admin",
    password: password
  })
});

const { access_token } = await login.json();

const response = await fetch("http://localhost:8000/api/upload", {
  method: "POST",
  headers: {
    "Authorization": `Bearer ${access_token}`
  },
  body: formData
});
```

## Hyperledger Fabric

The Python backend is intentionally separated from the Fabric client. This keeps the OCR application Python-based while using the official Node Fabric Gateway client in a small bridge service.

Current Fabric Gateway documentation describes Node applications connecting with `connect()`, an X.509 identity, a signing implementation and a gRPC connection. The included bridge follows that model.

### Chaincode

Build:

```bash
cd fabric-chaincode
npm install
npm run build
```

Package/deploy it using the Fabric network tooling appropriate for your Fabric 2.5+ network.

### Gateway bridge

```bash
cd fabric-gateway
npm install
npm run build
```

Set its environment variables from `.env.example`.

You must mount the Fabric organization's:
- signing certificate
- private key
- TLS CA certificate

Then start:

```bash
npm start
```

Set in the Python backend:

```text
FABRIC_GATEWAY_URL=http://localhost:8081
FABRIC_GATEWAY_SHARED_SECRET=the-same-secret-used-by-the-bridge
```

If Fabric is unavailable, the OCR/database verification result still returns; the response marks the blockchain status as `UNAVAILABLE` rather than incorrectly changing the document verdict.

## Important security architecture

```text
                HTTPS
Frontend ──────────────────────► FastAPI
                                  │
                     ┌────────────┴────────────┐
                     │                         │
                 OCR/MRZ                  Security Layer
                     │              JWT + Argon2 + rate limit
                     │              file validation + SHA-256
                     │                         │
                     ▼                         ▼
                Verification              Encrypted audit
                     │                         │
                     ▼                         ▼
                PostgreSQL             audit.jsonl hash chain
                     │
                     ▼
              Fabric Gateway
                     │
                     ▼
            Hyperledger Fabric
```

Only integrity metadata goes to Fabric.

## Production recommendations

- Put FastAPI behind HTTPS/TLS.
- Use a reverse proxy/API gateway.
- Use Redis for distributed rate limiting if multiple backend instances run.
- Use a real secret manager/KMS for encryption keys and JWT secrets.
- Enable PostgreSQL TLS and database encryption at rest.
- Use separate Fabric organizations and endorsement policies.
- Do not expose Fabric peer/orderer ports publicly.
- Do not store uploaded ID images permanently unless there is a documented legal/security requirement.
- Do not treat OCR or an ML score alone as proof that an identity document is genuine.
- Keep human/authority review for high-risk or uncertain results.

## Fabric record example

```json
{
  "verificationId": "VER-ABC123",
  "documentHash": "64-character SHA-256 digest",
  "status": "VERIFIED",
  "riskScore": 8,
  "issuerMspId": "Org1MSP",
  "timestamp": "2026-09-13T12:00:00.000Z"
}
```
