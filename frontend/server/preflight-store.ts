import crypto from "node:crypto";

import type {
  assembleSignedTxFromWitnessSet,
  TxInspection,
} from "ai-financial-firewall-off-chain";

type ServerBuiltTx = Parameters<typeof assembleSignedTxFromWitnessSet>[0]["built"];

export type PreflightSessionRecord = {
  preflightId: string;
  createdAtMs: number;
  expiresAtMs: number;
  consumed: boolean;
  operation: string;
  network: "preprod" | "devnet";
  vaultAddress: string | null;
  vaultPolicyId?: string | null;
  vaultUtxoRef: string | null;
  authorizationEpoch?: string | null;
  amountLovelace?: string | null;
  recipientAddress?: string | null;
  payerAddress: string;
  built: ServerBuiltTx;
  inspection: TxInspection;
  pendingVaultManifest?: Record<string, unknown>;
  pendingSettingsManifest?: Record<string, unknown>;
  riskAssessmentId?: string | null;
  riskInputFingerprint?: string | null;
};

export const DEFAULT_PREFLIGHT_TTL_MS = 5 * 60 * 1000;

/**
 * Short-lived, single-use server-side Preflight Session Store (QA007-02).
 * Cryptographically binds reviewed & evaluated BuiltTx objects to `/api/tx/submit`
 * so tampered or unreviewed transactions are rejected BEFORE reaching the provider.
 */
export class PreflightSessionStore {
  private readonly records = new Map<string, PreflightSessionRecord>();
  private readonly ttlMs: number;

  constructor(ttlMs = DEFAULT_PREFLIGHT_TTL_MS) {
    this.ttlMs = ttlMs;
  }

  create(input: Omit<PreflightSessionRecord, "preflightId" | "createdAtMs" | "expiresAtMs" | "consumed">): PreflightSessionRecord {
    this.prune();
    const now = Date.now();
    const preflightId = `pf_${crypto.randomBytes(16).toString("hex")}`;
    const rec: PreflightSessionRecord = {
      ...input,
      preflightId,
      createdAtMs: now,
      expiresAtMs: now + this.ttlMs,
      consumed: false,
    };
    this.records.set(preflightId, rec);
    return rec;
  }

  getValid(preflightId: string): { ok: true; record: PreflightSessionRecord } | { ok: false; code: string; reason: string } {
    this.prune();
    const rec = this.records.get(preflightId);
    if (!rec) {
      return {
        ok: false,
        code: "PREFLIGHT_NOT_FOUND",
        reason: "Submission rejected: missing, unknown, or expired preflightId. Run preflight review first.",
      };
    }
    if (rec.consumed) {
      return {
        ok: false,
        code: "PREFLIGHT_ALREADY_CONSUMED",
        reason: "Submission rejected: preflightId was already consumed (replay/double-submit blocked).",
      };
    }
    if (Date.now() > rec.expiresAtMs) {
      this.records.delete(preflightId);
      return {
        ok: false,
        code: "PREFLIGHT_EXPIRED",
        reason: "Submission rejected: preflight session expired. Re-run preflight review on fresh chain state.",
      };
    }
    return { ok: true, record: rec };
  }

  markConsumed(preflightId: string): void {
    const rec = this.records.get(preflightId);
    if (rec) rec.consumed = true;
  }

  private prune(): void {
    const now = Date.now();
    for (const [id, rec] of this.records.entries()) {
      if (now > rec.expiresAtMs + 60_000) {
        this.records.delete(id);
      }
    }
  }
}
