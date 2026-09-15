import { Context, Contract, Info, Returns, Transaction } from "fabric-contract-api";

interface VerificationRecord {
  verificationId: string;
  documentHash: string;
  status: string;
  issuer: string;
  timestamp: string;
}

@Info({
  title: "SIH Document Verification Contract",
  description: "Stores minimal tamper-evident document verification metadata. No document images or raw PII are stored on-chain."
})
export class VerificationContract extends Contract {
  private assertValidHash(documentHash: string): void {
    if (!/^[a-f0-9]{64}$/i.test(documentHash)) throw new Error("documentHash must be a SHA-256 hex digest");
  }

  private assertAuthorized(ctx: Context): void {
    const allowed = (process.env.AUTHORIZED_MSP_IDS || "AuthorityMSP,VerifierMSP").split(",").map(x => x.trim());
    const msp = ctx.clientIdentity.getMSPID();
    if (!allowed.includes(msp)) throw new Error(`MSP ${msp} is not authorized`);
  }

  @Transaction()
  @Returns("string")
  public async createVerification(ctx: Context, verificationId: string, documentHash: string, status: string): Promise<string> {
    this.assertAuthorized(ctx);
    this.assertValidHash(documentHash);
    if (!/^[A-Za-z0-9._-]{1,100}$/.test(verificationId)) throw new Error("Invalid verificationId");
    if (!/^(VERIFIED|SUSPICIOUS|UNVERIFIABLE|REJECTED|REVIEW)$/.test(status)) throw new Error("Invalid verification status");
    if (await this.verificationExists(ctx, verificationId)) throw new Error("Verification already exists");

    const record: VerificationRecord = {
      verificationId,
      documentHash: documentHash.toLowerCase(),
      status,
      issuer: ctx.clientIdentity.getMSPID(),
      timestamp: new Date().toISOString()
    };
    await ctx.stub.putState(verificationId, Buffer.from(JSON.stringify(record)));
    return JSON.stringify(record);
  }

  @Transaction(false)
  @Returns("boolean")
  public async verificationExists(ctx: Context, verificationId: string): Promise<boolean> {
    const data = await ctx.stub.getState(verificationId);
    return data.length > 0;
  }

  @Transaction(false)
  @Returns("string")
  public async getVerification(ctx: Context, verificationId: string): Promise<string> {
    const data = await ctx.stub.getState(verificationId);
    if (!data.length) throw new Error("Verification not found");
    return Buffer.from(data).toString("utf8");
  }

  @Transaction()
  @Returns("string")
  public async updateStatus(ctx: Context, verificationId: string, newStatus: string): Promise<string> {
    this.assertAuthorized(ctx);
    if (!/^(VERIFIED|SUSPICIOUS|UNVERIFIABLE|REJECTED|REVIEW)$/.test(newStatus)) throw new Error("Invalid verification status");
    const data = await ctx.stub.getState(verificationId);
    if (!data.length) throw new Error("Verification not found");
    const record = JSON.parse(Buffer.from(data).toString("utf8")) as VerificationRecord;
    record.status = newStatus;
    await ctx.stub.putState(verificationId, Buffer.from(JSON.stringify(record)));
    return JSON.stringify(record);
  }
}
