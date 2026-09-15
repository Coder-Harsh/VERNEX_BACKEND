import express from "express";
import * as grpc from "@grpc/grpc-js";
import { connect, hash, signers, Contract, Identity } from "@hyperledger/fabric-gateway";
import fs from "fs";

const app = express();
app.use(express.json({ limit: "64kb" }));

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}

function getContract(): { contract: Contract; client: grpc.Client } {
  const tlsCert = fs.readFileSync(env("FABRIC_TLS_CERT_PATH"));
  const clientCert = fs.readFileSync(env("FABRIC_CLIENT_CERT_PATH"));
  const privateKey = fs.readFileSync(env("FABRIC_PRIVATE_KEY_PATH"));
  const credentials = grpc.credentials.createSsl(tlsCert);
  const client = new grpc.Client(env("FABRIC_PEER_ENDPOINT"), credentials);
  const identity: Identity = { mspId: env("FABRIC_MSP_ID"), credentials: clientCert };
  const signer = signers.newPrivateKeySigner(privateKey);
  const gateway = connect({ client, identity, signer, hash: hash.sha256 });
  const network = gateway.getNetwork(env("FABRIC_CHANNEL"));
  const contract = network.getContract(env("FABRIC_CHAINCODE"));
  return { contract, client };
}

app.get("/health", (_req, res) => res.json({ ok: true, service: "fabric-gateway" }));

app.post("/verification", async (req, res) => {
  try {
    const { verificationId, documentHash, status } = req.body || {};
    if (typeof verificationId !== "string" || typeof documentHash !== "string" || typeof status !== "string") {
      return res.status(400).json({ error: "verificationId, documentHash and status are required" });
    }
    const { contract, client } = getContract();
    try {
      const result = await contract.submitTransaction("createVerification", verificationId, documentHash, status);
      return res.json(JSON.parse(Buffer.from(result).toString("utf8")));
    } finally { client.close(); }
  } catch (_error) {
    return res.status(502).json({ error: "Fabric transaction failed" });
  }
});

app.get("/verification/:id", async (req, res) => {
  try {
    const { contract, client } = getContract();
    try {
      const result = await contract.evaluateTransaction("getVerification", req.params.id);
      return res.json(JSON.parse(Buffer.from(result).toString("utf8")));
    } finally { client.close(); }
  } catch (_error) { return res.status(404).json({ error: "Verification not found" }); }
});

app.listen(Number(process.env.PORT || 8090), "0.0.0.0", () => console.log("Fabric gateway service started"));
