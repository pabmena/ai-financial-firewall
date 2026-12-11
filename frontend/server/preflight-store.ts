import crypto from "node:crypto";

import type {
  assembleSignedTxFromWitnessSet,
  TxInspection,
} from "ai-financial-firewall-off-chain";

type ServerBuiltTx = Parameters<typeof assembleSignedTxFromWitnessSet>[0]["built"];

export type PreflightSessionStatus =
  | "READY"
  | "IN_FLIGHT"
  | "SUBMITTED"
  | "UNKNOWN"
  | "REJECTED"
  | "EXPIRED";

export type PreflightSessionRecord = {
  preflightId: string;
  createdAtMs: number;
  expiresAtMs: number;
  status: PreflightSessionStatus;
  /** Backwards-compatible flag: true once acquired/in-flight/submitted/unknown */
  consumed: boolean;
  statusReason?: string | null;
  submittedTxHash?: string | null;
  operation: string;
  network: "preprod" | "devnet";
  vaultAddress: string | null;
  vaultPolicyId?: string | null;
  vaultUtxoRef: string | null;
  authorizationEpoch?: string | null;
  amountLovelace?: string | null;
  remainingMaobLovelace?: string | null;
  initialMaobLovelace?: string | null;
  vaultCapitalLovelace?: string | null;
  recipientAddress?: string | null;
  payerAddress: string;
  payerAddresses?: string[];
  walletAccountKeyHash?: string | null;
  collateralRef?: string | null;
  settingsAddress?: string | null;
  settingsPolicyId?: string | null;
  settingsTokenNameHex?: string | null;
  settingsUtxoRef?: string | null;
  settingsPausedAtReview?: boolean | null;
  built: ServerBuiltTx;
  inspection: TxInspection;
  pendingVaultManifest?: Record<string, unknown>;
  pendingSettingsManifest?: Record<string, unknown>;
  riskAssessmentId?: string | null;
  riskInputFingerprint?: string | null;
};

export const DEFAULT_PREFLIGHT_TTL_MS = 5 * 60 * 1000;
export const MAX_PREFLIGHT_RECORDS = 500;

/**
 * Short-lived, single-use, atomically-locked server-side Preflight Session Store
 * (QA007-02 / QA007.01-02 / SEC070).
 *
 * Scope disclosure: protects a single local BFF Node.js process in memory via
 * synchronous check-and-lock semantics (zero `await` between validation and lock
 * acquisition). Multi-instance distributed deployments would require an external
 * transactional store (e.g., PostgreSQL/Redis with CAS locks).
 */
export class PreflightSessionStore {
  private readonly records = new Map<string, PreflightSessionRecord>();
  private readonly lockedTxHashes = new Map<string, string>();
  private readonly lockedInputRefs = new Map<string, string>();
  private readonly ttlMs: number;
  private readonly maxRecords: number;

  constructor(ttlMs = DEFAULT_PREFLIGHT_TTL_MS, maxRecords = MAX_PREFLIGHT_RECORDS) {
    this.ttlMs = ttlMs;
    this.maxRecords = maxRecords;
  }

  create(
    input: Omit<
      PreflightSessionRecord,
      "preflightId" | "createdAtMs" | "expiresAtMs" | "consumed" | "status"
    >,
  ): PreflightSessionRecord {
    this.prune();
    // Bounded memory protection (QA008-05 / SEC070)
    while (this.records.size >= this.maxRecords) {
      const oldestKey = this.records.keys().next().value;
      if (!oldestKey) break;
      this.evictRecord(oldestKey);
    }

    const now = Date.now();
    const preflightId = `pf_${crypto.randomBytes(16).toString("hex")}`;
    const rec: PreflightSessionRecord = {
      ...input,
      preflightId,
      createdAtMs: now,
      expiresAtMs: now + this.ttlMs,
      status: "READY",
      consumed: false,
      statusReason: null,
      submittedTxHash: null,
    };
    this.records.set(preflightId, rec);
    return rec;
  }

  /**
   * Read-only lookup (does not acquire lock). Used by `/api/sentinel/assess`
   * to verify whether a client-referenced `preflightId` corresponds to a real
   * server-side session (QA008-01).
   */
  getRecord(preflightId: string): PreflightSessionRecord | null {
    this.prune();
    const rec = this.records.get(preflightId);
    if (!rec) return null;
    if (rec.status === "READY" && Date.now() > rec.expiresAtMs) {
      rec.status = "EXPIRED";
      rec.statusReason = "Preflight session TTL expired.";
    }
    return rec;
  }

  /**
   * Backwards-compatible validity check (non-locking).
   */
  getValid(
    preflightId: string,
  ): { ok: true; record: PreflightSessionRecord } | { ok: false; code: string; reason: string } {
    this.prune();
    const rec = this.records.get(preflightId);
    if (!rec) {
      return {
        ok: false,
        code: "PREFLIGHT_NOT_FOUND",
        reason: "Submission rejected: missing, unknown, or expired preflightId. Run preflight review first.",
      };
    }
    if (rec.status === "READY" && Date.now() > rec.expiresAtMs) {
      rec.status = "EXPIRED";
      rec.statusReason = "Preflight session TTL expired.";
    }
    if (rec.status === "EXPIRED") {
      return {
        ok: false,
        code: "PREFLIGHT_EXPIRED",
        reason: "Submission rejected: preflight session expired. Re-run preflight review on fresh chain state.",
      };
    }
    if (rec.status === "IN_FLIGHT") {
      return {
        ok: false,
        code: "PREFLIGHT_IN_FLIGHT",
        reason: "Submission rejected: another request is already submitting this preflightId.",
      };
    }
    if (rec.status === "UNKNOWN") {
      return {
        ok: false,
        code: "PREFLIGHT_SUBMISSION_UNKNOWN",
        reason:
          "Submission rejected: prior submission attempt had an ambiguous network outcome (UNKNOWN). Reconcile TXID on-chain before creating a new preflight.",
      };
    }
    if (rec.status === "REJECTED") {
      return {
        ok: false,
        code: "PREFLIGHT_REJECTED",
        reason: `Submission rejected: preflight session was terminated (${rec.statusReason ?? "rejected"}).`,
      };
    }
    if (rec.status === "SUBMITTED" || rec.consumed) {
      return {
        ok: false,
        code: "PREFLIGHT_ALREADY_CONSUMED",
        reason: "Submission rejected: preflightId was already consumed (replay/double-submit blocked).",
      };
    }
    return { ok: true, record: rec };
  }

  /**
   * Synchronous atomic acquisition for `/api/tx/submit` (QA007.01-02).
   * Atomically transitions READY -> IN_FLIGHT and acquires locks on:
   *   1. `preflightId`
   *   2. `txHash` (TXID replay / cross-preflight duplicate)
   *   3. Every spent input UTxO ref (vault + operational inputs)
   *
   * Zero `await` occurs between check and lock acquisition, guaranteeing at most
   * ONE concurrent request in this process can reach `provider.submitTx()`.
   */
  acquireForSubmission(
    preflightId: string,
  ):
    | { ok: true; record: PreflightSessionRecord; lockedInputs: string[] }
    | { ok: false; code: string; reason: string } {
    const check = this.getValid(preflightId);
    if (!check.ok) return check;
    const rec = check.record;

    const txHash = rec.inspection.txHash.toLowerCase();
    const existingTxHolder = this.lockedTxHashes.get(txHash);
    if (existingTxHolder && existingTxHolder !== preflightId) {
      return {
        ok: false,
        code: "TXID_ALREADY_LOCKED",
        reason: `Submission rejected: transaction ${txHash} is already in-flight or submitted under session ${existingTxHolder}.`,
      };
    }

    const inputRefs = this.collectLockedInputs(rec);
    for (const ref of inputRefs) {
      const holder = this.lockedInputRefs.get(ref);
      if (holder && holder !== preflightId) {
        return {
          ok: false,
          code: "UTXO_INPUT_CONTENTION",
          reason: `Submission rejected: input UTxO ${ref} is already locked by concurrent or submitted session ${holder}.`,
        };
      }
    }

    // Atomic state transition + lock registration (no awaits)
    rec.status = "IN_FLIGHT";
    rec.consumed = true;
    this.lockedTxHashes.set(txHash, preflightId);
    for (const ref of inputRefs) {
      this.lockedInputRefs.set(ref, preflightId);
    }

    return { ok: true, record: rec, lockedInputs: inputRefs };
  }

  markSubmitted(preflightId: string, txHash: string): void {
    const rec = this.records.get(preflightId);
    if (!rec) return;
    rec.status = "SUBMITTED";
    rec.consumed = true;
    rec.submittedTxHash = txHash.toLowerCase();
    rec.statusReason = null;
    this.lockedTxHashes.set(txHash.toLowerCase(), preflightId);
  }

  markUnknown(preflightId: string, reason: string): void {
    const rec = this.records.get(preflightId);
    if (!rec) return;
    rec.status = "UNKNOWN";
    rec.consumed = true;
    rec.statusReason = reason;
    // Intentionally KEEP TXID & input locks to prevent blind resubmit on ambiguous timeout
  }

  /**
   * Transition IN_FLIGHT -> REJECTED.
   * When rejected strictly BEFORE invoking `provider.submitTx()`, `releaseLocks`
   * frees the input UTxO & TXID locks so a new preflight can safely retry, while
   * keeping this specific `preflightId` permanently REJECTED.
   */
  markRejected(preflightId: string, reason: string, releaseLocks = true): void {
    const rec = this.records.get(preflightId);
    if (!rec) return;
    rec.status = "REJECTED";
    rec.consumed = true;
    rec.statusReason = reason;
    if (releaseLocks) {
      this.releaseLocksFor(rec);
    }
  }

  /** Backwards-compatible alias */
  markConsumed(preflightId: string): void {
    const rec = this.records.get(preflightId);
    if (!rec) return;
    rec.consumed = true;
    if (rec.status === "READY" || rec.status === "IN_FLIGHT") {
      rec.status = "SUBMITTED";
    }
  }

  size(): number {
    return this.records.size;
  }

  private collectLockedInputs(rec: PreflightSessionRecord): string[] {
    const set = new Set<string>();
    for (const inp of rec.inspection.inputs) {
      set.add(inp.toLowerCase());
    }
    if (rec.vaultUtxoRef) {
      set.add(rec.vaultUtxoRef.toLowerCase());
    }
    return Array.from(set);
  }

  private releaseLocksFor(rec: PreflightSessionRecord): void {
    const txHash = rec.inspection.txHash.toLowerCase();
    if (this.lockedTxHashes.get(txHash) === rec.preflightId) {
      this.lockedTxHashes.delete(txHash);
    }
    for (const ref of this.collectLockedInputs(rec)) {
      if (this.lockedInputRefs.get(ref) === rec.preflightId) {
        this.lockedInputRefs.delete(ref);
      }
    }
  }

  private evictRecord(id: string): void {
    const rec = this.records.get(id);
    if (rec) {
      this.releaseLocksFor(rec);
      this.records.delete(id);
    }
  }

  private prune(): void {
    const now = Date.now();
    for (const [id, rec] of this.records.entries()) {
      if (rec.status === "READY" && now > rec.expiresAtMs) {
        rec.status = "EXPIRED";
        rec.statusReason = "Preflight session TTL expired.";
      }
      // Keep SUBMITTED/UNKNOWN records slightly longer for replay protection; prune stale ones after TTL + 60s
      if (now > rec.expiresAtMs + 60_000) {
        this.evictRecord(id);
      }
    }
  }
}
