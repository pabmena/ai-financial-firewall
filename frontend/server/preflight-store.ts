import crypto from "node:crypto";

import type {
  assembleSignedTxFromWitnessSet,
  FirewallProvider,
  TxInspection,
} from "ai-financial-firewall-off-chain";

import type { AuthorityRole, VaultRolesPublic } from "../src/domain/types.js";

type ServerBuiltTx = Parameters<typeof assembleSignedTxFromWitnessSet>[0]["built"];

export type PreflightSessionStatus =
  | "READY"
  | "IN_FLIGHT"
  | "SUBMITTED"
  | "CONFIRMED"
  | "UNKNOWN"
  | "REJECTED"
  | "EXPIRED";

export type ReconciliationOutcome =
  | "CONFIRMED"
  | "DEFINITIVELY_REJECTED_INPUT_SPENT"
  | "EXPIRED_UNCONFIRMED_RELEASED"
  | "STILL_PENDING_LOCK_RETAINED"
  | "IN_FLIGHT_SUBMISSION_ACTIVE_LOCK_RETAINED"
  | "PROVIDER_AMBIGUOUS_LOCK_RETAINED"
  | "CONCURRENT_RECONCILIATION_IN_PROGRESS"
  | "ALREADY_TERMINAL"
  | "NOT_FOUND";

type TxLookupClassification =
  | { kind: "FOUND"; info: { hash: string; block?: string | null; slot?: number | string | null } }
  | { kind: "NOT_FOUND" }
  | { kind: "AMBIGUOUS_ERROR"; errorCode: string; detail: string };

function classifyTxLookupError(err: unknown): TxLookupClassification {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  const status =
    typeof err === "object" && err !== null
      ? Number(
          (err as { status?: unknown; statusCode?: unknown; response?: { status?: unknown } })
            .status ??
            (err as { statusCode?: unknown }).statusCode ??
            (err as { response?: { status?: unknown } }).response?.status ??
            NaN,
        )
      : NaN;

  // Transient / rate-limit / server / timeout errors MUST NEVER be treated as "TXID absent" (QA010-02)
  if (
    status === 429 ||
    /\b429\b|too\s+many\s+requests|rate\s*limit/i.test(msg)
  ) {
    return {
      kind: "AMBIGUOUS_ERROR",
      errorCode: "HTTP_429_RATE_LIMITED",
      detail: "Provider returned HTTP 429 (rate limited) during TXID verification.",
    };
  }
  if (
    status === 503 ||
    status === 502 ||
    status === 504 ||
    status === 500 ||
    /\b50[0234]\b|service\s+unavailable|bad\s+gateway|gateway\s+timeout|internal\s+server\s+error/i.test(
      msg,
    )
  ) {
    return {
      kind: "AMBIGUOUS_ERROR",
      errorCode: status === 503 || /\b503\b/.test(msg) ? "HTTP_503_UNAVAILABLE" : "HTTP_5XX_PROVIDER_ERROR",
      detail: `Provider returned transient server error (${Number.isFinite(status) ? `HTTP ${status}` : msg.slice(0, 80)}).`,
    };
  }
  if (
    (err instanceof DOMException && err.name === "AbortError") ||
    /timeout|timed\s*out|ETIMEDOUT|ECONNRESET|ECONNREFUSED|ENOTFOUND|fetch\s+failed|network\s+error|socket\s+hang\s+up|aborted/i.test(
      msg,
    )
  ) {
    return {
      kind: "AMBIGUOUS_ERROR",
      errorCode: "NETWORK_TIMEOUT_OR_UNREACHABLE",
      detail: `Provider lookup timed out or failed transiently (${msg.slice(0, 80) || "network error"}).`,
    };
  }

  // Only explicit 404 / not-found responses mean "not currently indexed" (still NOT definitive rejection alone!)
  if (
    status === 404 ||
    /\b404\b|not\s*found|tx\s+(?:not\s+found|does\s+not\s+exist)|requested\s+component\s+has\s+not\s+been\s+found/i.test(
      msg,
    )
  ) {
    return { kind: "NOT_FOUND" };
  }

  // Conservative default: any unknown exception is AMBIGUOUS_ERROR -> NEVER release locks!
  return {
    kind: "AMBIGUOUS_ERROR",
    errorCode: "UNKNOWN_PROVIDER_EXCEPTION",
    detail: `Unclassified provider exception during TXID lookup (${msg.slice(0, 80) || "unknown error"}).`,
  };
}

export interface SessionReconciliationResult {
  preflightId: string | null;
  txHash: string | null;
  previousStatus: PreflightSessionStatus | null;
  newStatus: PreflightSessionStatus | null;
  outcome: ReconciliationOutcome;
  locksReleased: boolean;
  reason: string;
  reconciledAtUtc: string;
  scopeDisclosure: string;
}

export class PreflightStoreSaturatedError extends Error {
  readonly code = "PREFLIGHT_STORE_SATURATED";
  constructor(message: string) {
    super(message);
    this.name = "PreflightStoreSaturatedError";
  }
}

export type PreflightSessionRecord = {
  preflightId: string;
  createdAtMs: number;
  /** Applies ONLY to unused READY preflights; NEVER expires IN_FLIGHT/SUBMITTED/UNKNOWN locks (QA009-01). */
  expiresAtMs: number;
  acquiredAtMs?: number | null;
  submittedAtMs?: number | null;
  confirmedAtMs?: number | null;
  reconciledAtMs?: number | null;
  terminalAtMs?: number | null;
  status: PreflightSessionStatus;
  /** Backwards-compatible flag: true once acquired/in-flight/submitted/confirmed/unknown/rejected */
  consumed: boolean;
  statusReason?: string | null;
  submittedTxHash?: string | null;
  confirmedBlockHash?: string | null;
  confirmedSlot?: number | null;
  operation: string;
  network: "preprod" | "devnet";
  vaultAddress: string | null;
  vaultPolicyId?: string | null;
  vaultUtxoRef: string | null;
  vaultRoles?: VaultRolesPublic | null;
  requiredAuthority?: AuthorityRole | null;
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
export const DEFAULT_TERMINAL_RETENTION_MS = 60_000;
export const MAX_CONFIRMED_TX_HISTORY = 2_000;

export const SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE =
  "Single-instance local Node.js BFF in-memory lock store (zero awaits between validation and lock acquisition). Active IN_FLIGHT/SUBMITTED/UNKNOWN locks are immune to TTL/FIFO eviction until verifiable ledger reconciliation. Multi-instance deployments require an external transactional lock store; final ledger linearity is enforced by Cardano eUTxO.";

/**
 * Short-lived, single-use, atomically-locked server-side Preflight Session Store
 * (QA007-02 / QA007.01-02 / QA009-01 / SEC070).
 */
export class PreflightSessionStore {
  private readonly records = new Map<string, PreflightSessionRecord>();
  private readonly lockedTxHashes = new Map<string, string>();
  private readonly lockedInputRefs = new Map<string, string>();
  private readonly lockedCollateralRefs = new Map<string, string>();
  private readonly confirmedTxHashes = new Set<string>();
  private readonly reconcilingIds = new Set<string>();
  private readonly ttlMs: number;
  private readonly maxRecords: number;
  private readonly terminalRetentionMs: number;

  constructor(
    ttlMs = DEFAULT_PREFLIGHT_TTL_MS,
    maxRecords = MAX_PREFLIGHT_RECORDS,
    terminalRetentionMs = DEFAULT_TERMINAL_RETENTION_MS,
  ) {
    this.ttlMs = ttlMs;
    this.maxRecords = maxRecords;
    this.terminalRetentionMs = terminalRetentionMs;
  }

  /**
   * Returns true if the session holds active locks that MUST NOT be released
   * by FIFO capacity eviction or preflight TTL expiration (QA009-01).
   */
  private isActiveProtected(rec: PreflightSessionRecord): boolean {
    return rec.status === "IN_FLIGHT" || rec.status === "UNKNOWN" || rec.status === "SUBMITTED";
  }

  /**
   * Finds the safest record eligible for eviction when capacity is reached:
   * Priority: EXPIRED -> REJECTED -> CONFIRMED -> oldest unused READY (no locks).
   * NEVER selects IN_FLIGHT, UNKNOWN, or SUBMITTED records (QA009-01).
   */
  private findSafeEvictionCandidate(): string | null {
    const priorityOrder: PreflightSessionStatus[] = ["EXPIRED", "REJECTED", "CONFIRMED", "READY"];
    for (const targetStatus of priorityOrder) {
      for (const [id, rec] of this.records.entries()) {
        if (rec.status === targetStatus && !this.isActiveProtected(rec)) {
          return id;
        }
      }
    }
    return null;
  }

  create(
    input: Omit<
      PreflightSessionRecord,
      "preflightId" | "createdAtMs" | "expiresAtMs" | "consumed" | "status"
    >,
  ): PreflightSessionRecord {
    this.prune();

    // Bounded memory protection with active-lock preservation & backpressure (QA009-01)
    while (this.records.size >= this.maxRecords) {
      const candidateId = this.findSafeEvictionCandidate();
      if (!candidateId) {
        const metrics = this.getLockMetrics();
        throw new PreflightStoreSaturatedError(
          `Preflight session store saturated (${metrics.totalRecords}/${this.maxRecords} active protected locks: IN_FLIGHT=${metrics.inFlightCount}, SUBMITTED=${metrics.submittedCount}, UNKNOWN=${metrics.unknownCount}). Reconcile pending transactions before creating new preflights.`,
        );
      }
      this.evictRecordSafe(candidateId);
    }

    const now = Date.now();
    const preflightId = `pf_${crypto.randomBytes(16).toString("hex")}`;
    const rec: PreflightSessionRecord = {
      ...input,
      preflightId,
      createdAtMs: now,
      expiresAtMs: now + this.ttlMs,
      acquiredAtMs: null,
      submittedAtMs: null,
      confirmedAtMs: null,
      reconciledAtMs: null,
      terminalAtMs: null,
      status: "READY",
      consumed: false,
      statusReason: null,
      submittedTxHash: null,
      confirmedBlockHash: null,
      confirmedSlot: null,
    };
    this.records.set(preflightId, rec);
    return rec;
  }

  /**
   * Read-only lookup (does not acquire lock). Used by `/api/sentinel/assess`
   * and reconciliation endpoints.
   */
  getRecord(preflightId: string): PreflightSessionRecord | null {
    this.prune();
    const rec = this.records.get(preflightId);
    if (!rec) return null;
    if (rec.status === "READY" && Date.now() > rec.expiresAtMs) {
      rec.status = "EXPIRED";
      rec.terminalAtMs = rec.expiresAtMs;
      rec.statusReason = "Preflight session TTL expired (unused READY session).";
    }
    return rec;
  }

  findRecordByTxHash(txHash: string): PreflightSessionRecord | null {
    const norm = txHash.trim().toLowerCase();
    for (const rec of this.records.values()) {
      if (
        rec.inspection.txHash.toLowerCase() === norm ||
        rec.submittedTxHash?.toLowerCase() === norm
      ) {
        return rec;
      }
    }
    return null;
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
        reason:
          "Submission rejected: missing, unknown, or expired preflightId. Run preflight review first.",
      };
    }
    if (rec.status === "READY" && Date.now() > rec.expiresAtMs) {
      rec.status = "EXPIRED";
      rec.terminalAtMs = rec.expiresAtMs;
      rec.statusReason = "Preflight session TTL expired (unused READY session).";
    }
    if (rec.status === "EXPIRED") {
      return {
        ok: false,
        code: "PREFLIGHT_EXPIRED",
        reason:
          "Submission rejected: preflight session expired before signing/submission. Re-run preflight review on fresh chain state.",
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
          "Submission rejected: prior submission attempt had an ambiguous network outcome (UNKNOWN). Reconcile TXID on-chain via /api/tx/reconcile before creating a new preflight.",
      };
    }
    if (rec.status === "REJECTED") {
      return {
        ok: false,
        code: "PREFLIGHT_REJECTED",
        reason: `Submission rejected: preflight session was terminated (${rec.statusReason ?? "rejected"}).`,
      };
    }
    if (rec.status === "SUBMITTED" || rec.status === "CONFIRMED" || rec.consumed) {
      return {
        ok: false,
        code: "PREFLIGHT_ALREADY_CONSUMED",
        reason:
          "Submission rejected: preflightId was already consumed (replay/double-submit blocked).",
      };
    }
    return { ok: true, record: rec };
  }

  /**
   * Synchronous atomic acquisition for `/api/tx/submit` (QA007.01-02 / QA009-01).
   * Atomically transitions READY -> IN_FLIGHT and acquires locks on:
   *   1. `preflightId`
   *   2. `txHash` (TXID replay / cross-preflight duplicate, including confirmed TXIDs)
   *   3. Every spent input UTxO ref (vault + operational inputs)
   *   4. Every collateral UTxO ref (shared collateral contention & collateral-as-input collision)
   *
   * Zero `await` occurs between check and lock acquisition.
   */
  acquireForSubmission(
    preflightId: string,
  ):
    | { ok: true; record: PreflightSessionRecord; lockedInputs: string[]; lockedCollateral: string[] }
    | { ok: false; code: string; reason: string } {
    const check = this.getValid(preflightId);
    if (!check.ok) return check;
    const rec = check.record;

    const txHash = rec.inspection.txHash.toLowerCase();
    if (this.confirmedTxHashes.has(txHash)) {
      return {
        ok: false,
        code: "TXID_ALREADY_CONFIRMED",
        reason: `Submission rejected: transaction ${txHash} was already confirmed on-chain (replay blocked).`,
      };
    }
    const existingTxHolder = this.lockedTxHashes.get(txHash);
    if (existingTxHolder && existingTxHolder !== preflightId) {
      return {
        ok: false,
        code: "TXID_ALREADY_LOCKED",
        reason: `Submission rejected: transaction ${txHash} is already in-flight, submitted, or awaiting reconciliation under session ${existingTxHolder}.`,
      };
    }

    const inputRefs = this.collectLockedInputs(rec);
    const collateralRefs = this.collectLockedCollateral(rec);

    for (const ref of inputRefs) {
      const inputHolder = this.lockedInputRefs.get(ref);
      if (inputHolder && inputHolder !== preflightId) {
        return {
          ok: false,
          code: "UTXO_INPUT_CONTENTION",
          reason: `Submission rejected: input UTxO ${ref} is already locked by active session ${inputHolder}.`,
        };
      }
      const colHolder = this.lockedCollateralRefs.get(ref);
      if (colHolder && colHolder !== preflightId) {
        return {
          ok: false,
          code: "COLLATERAL_CONTENTION",
          reason: `Submission rejected: operational input UTxO ${ref} is currently locked as collateral by active session ${colHolder}.`,
        };
      }
    }

    for (const colRef of collateralRefs) {
      const inputHolder = this.lockedInputRefs.get(colRef);
      if (inputHolder && inputHolder !== preflightId) {
        return {
          ok: false,
          code: "COLLATERAL_CONTENTION",
          reason: `Submission rejected: collateral UTxO ${colRef} is being spent by active session ${inputHolder}.`,
        };
      }
      const colHolder = this.lockedCollateralRefs.get(colRef);
      if (colHolder && colHolder !== preflightId) {
        return {
          ok: false,
          code: "COLLATERAL_CONTENTION",
          reason: `Submission rejected: shared collateral UTxO ${colRef} is already locked by active session ${colHolder}. Reconcile the prior transaction before reusing collateral.`,
        };
      }
    }

    // Atomic state transition + lock registration (zero awaits)
    rec.status = "IN_FLIGHT";
    rec.consumed = true;
    rec.acquiredAtMs = Date.now();
    this.lockedTxHashes.set(txHash, preflightId);
    for (const ref of inputRefs) {
      this.lockedInputRefs.set(ref, preflightId);
    }
    for (const colRef of collateralRefs) {
      this.lockedCollateralRefs.set(colRef, preflightId);
    }

    return { ok: true, record: rec, lockedInputs: inputRefs, lockedCollateral: collateralRefs };
  }

  markSubmitted(preflightId: string, txHash: string): void {
    const rec = this.records.get(preflightId);
    if (!rec || rec.status === "CONFIRMED") return;
    const norm = txHash.trim().toLowerCase();
    rec.status = "SUBMITTED";
    rec.consumed = true;
    rec.submittedAtMs = Date.now();
    rec.submittedTxHash = norm;
    rec.statusReason = null;
    this.lockedTxHashes.set(norm, preflightId);
    this.lockedTxHashes.set(rec.inspection.txHash.toLowerCase(), preflightId);
  }

  markUnknown(preflightId: string, reason: string): void {
    const rec = this.records.get(preflightId);
    if (!rec || rec.status === "CONFIRMED") return;
    rec.status = "UNKNOWN";
    rec.consumed = true;
    rec.submittedAtMs = rec.submittedAtMs ?? Date.now();
    rec.statusReason = reason;
    // Intentionally KEEP TXID, input & collateral locks until verifiable reconciliation (QA009-01)
  }

  /**
   * Transition SUBMITTED/UNKNOWN/IN_FLIGHT -> CONFIRMED after verifiable on-chain lookup.
   * Safely releases input/collateral locks while retaining TXID replay protection.
   */
  markConfirmed(
    preflightId: string,
    meta?: { blockHash?: string | null; slot?: number | null; confirmedAtMs?: number },
  ): boolean {
    const rec = this.records.get(preflightId);
    if (!rec) return false;
    const now = meta?.confirmedAtMs ?? Date.now();
    rec.status = "CONFIRMED";
    rec.consumed = true;
    rec.confirmedAtMs = now;
    rec.reconciledAtMs = now;
    rec.terminalAtMs = now;
    rec.confirmedBlockHash = meta?.blockHash ?? rec.confirmedBlockHash ?? null;
    rec.confirmedSlot = meta?.slot ?? rec.confirmedSlot ?? null;
    rec.statusReason = "Confirmed on-chain via authoritative ledger lookup.";

    this.rememberConfirmedTxHash(rec.inspection.txHash);
    if (rec.submittedTxHash) this.rememberConfirmedTxHash(rec.submittedTxHash);
    this.releaseLocksFor(rec);
    return true;
  }

  markConfirmedByTxHash(
    txHash: string,
    meta?: { blockHash?: string | null; slot?: number | null; confirmedAtMs?: number },
  ): boolean {
    this.rememberConfirmedTxHash(txHash);
    const rec = this.findRecordByTxHash(txHash);
    if (!rec) return false;
    if (rec.status === "CONFIRMED") return true;
    return this.markConfirmed(rec.preflightId, meta);
  }

  /**
   * Transition to REJECTED.
   * When rejected strictly BEFORE invoking `provider.submitTx()`, or after verifiable
   * reconciliation proves the tx can never confirm, `releaseLocks=true` safely frees
   * input/collateral/TXID locks while keeping this `preflightId` permanently REJECTED.
   */
  markRejected(preflightId: string, reason: string, releaseLocks = true): void {
    const rec = this.records.get(preflightId);
    if (!rec || rec.status === "CONFIRMED") return;
    const now = Date.now();
    rec.status = "REJECTED";
    rec.consumed = true;
    rec.terminalAtMs = now;
    rec.reconciledAtMs = now;
    rec.statusReason = reason;
    if (releaseLocks) {
      this.releaseLocksFor(rec);
    }
  }

  /**
   * Verifiable reconciliation of a SUBMITTED or UNKNOWN session against ledger state (QA009-01 / QA010-02).
   * Hard invariants:
   *   - NEVER releases locks or mutates an active `IN_FLIGHT` session whose `/api/tx/submit` may still complete.
   *   - Serializes concurrent reconciliation calls per session (`reconcilingIds`).
   *   - Strictly distinguishes TXID `FOUND`, explicit `NOT_FOUND` (404 / null), and `AMBIGUOUS_ERROR`
   *     (timeout / HTTP 429 / HTTP 503 / 5xx / network / unclassified exception).
   *   - NEVER declares `REJECTED` unless TXID is cleanly `NOT_FOUND` AND either (a) a spent input is
   *     verifiably absent on a clean UTxO query followed by a clean `NOT_FOUND` TXID re-check, or
   *     (b) chain tip slot > `ttlSlot` followed by a clean `NOT_FOUND` TXID re-check.
   *   - Re-checks `rec.status` after every `await` to prevent concurrent state corruption.
   */
  async reconcileSession(
    preflightIdOrTxHash: string,
    provider: FirewallProvider,
  ): Promise<SessionReconciliationResult> {
    const nowUtc = new Date().toISOString();
    const key = preflightIdOrTxHash.trim();
    const rec = this.records.get(key) ?? this.findRecordByTxHash(key);
    if (!rec) {
      return {
        preflightId: null,
        txHash: /^[0-9a-f]{64}$/i.test(key) ? key.toLowerCase() : null,
        previousStatus: null,
        newStatus: null,
        outcome: "NOT_FOUND",
        locksReleased: false,
        reason: "No session found in local single-instance preflight store for the provided identifier.",
        reconciledAtUtc: nowUtc,
        scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
      };
    }

    const prevStatus = rec.status;
    const txHash = (rec.submittedTxHash ?? rec.inspection.txHash).toLowerCase();

    if (prevStatus === "CONFIRMED" || prevStatus === "REJECTED" || prevStatus === "EXPIRED") {
      return {
        preflightId: rec.preflightId,
        txHash,
        previousStatus: prevStatus,
        newStatus: prevStatus,
        outcome: "ALREADY_TERMINAL",
        locksReleased: false,
        reason: `Session is already in terminal state ${prevStatus}.`,
        reconciledAtUtc: nowUtc,
        scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
      };
    }

    // QA010-02: NEVER allow parallel reconciliation to release locks while an active IN_FLIGHT submission can still complete
    if (prevStatus === "IN_FLIGHT") {
      return {
        preflightId: rec.preflightId,
        txHash,
        previousStatus: prevStatus,
        newStatus: "IN_FLIGHT",
        outcome: "IN_FLIGHT_SUBMISSION_ACTIVE_LOCK_RETAINED",
        locksReleased: false,
        reason: `Session ${rec.preflightId} is currently IN_FLIGHT (active submission executing). Locks retained strictly until submit finishes and transitions to SUBMITTED, UNKNOWN, or REJECTED.`,
        reconciledAtUtc: nowUtc,
        scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
      };
    }

    if (this.reconcilingIds.has(rec.preflightId)) {
      return {
        preflightId: rec.preflightId,
        txHash,
        previousStatus: prevStatus,
        newStatus: rec.status,
        outcome: "CONCURRENT_RECONCILIATION_IN_PROGRESS",
        locksReleased: false,
        reason: `Reconciliation is already in progress for session ${rec.preflightId}; locks retained conservatively.`,
        reconciledAtUtc: nowUtc,
        scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
      };
    }

    this.reconcilingIds.add(rec.preflightId);
    try {
      const checkTxStatus = async (): Promise<TxLookupClassification> => {
        try {
          const info = await provider.fetchTxInfo(txHash);
          if (info && typeof info === "object" && typeof info.hash === "string" && info.hash.length > 0) {
            if (info.hash.toLowerCase() !== txHash) {
              return {
                kind: "AMBIGUOUS_ERROR",
                errorCode: "PROVIDER_TXHASH_MISMATCH",
                detail: `Provider returned mismatched tx hash ${info.hash} while querying ${txHash}.`,
              };
            }
            return { kind: "FOUND", info };
          }
          if (info === null || info === undefined) {
            return { kind: "NOT_FOUND" };
          }
          return {
            kind: "AMBIGUOUS_ERROR",
            errorCode: "MALFORMED_PROVIDER_TX_RESPONSE",
            detail: "Provider returned non-null object without a valid transaction hash.",
          };
        } catch (err) {
          return classifyTxLookupError(err);
        }
      };

      const guardPostAwaitState = (): SessionReconciliationResult | null => {
        if (rec.status === "CONFIRMED" || rec.status === "REJECTED" || rec.status === "EXPIRED") {
          return {
            preflightId: rec.preflightId,
            txHash,
            previousStatus: prevStatus,
            newStatus: rec.status,
            outcome: "ALREADY_TERMINAL",
            locksReleased: false,
            reason: `Session transitioned concurrently to terminal state ${rec.status} during reconciliation.`,
            reconciledAtUtc: nowUtc,
            scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
          };
        }
        if (rec.status === "IN_FLIGHT") {
          return {
            preflightId: rec.preflightId,
            txHash,
            previousStatus: prevStatus,
            newStatus: "IN_FLIGHT",
            outcome: "IN_FLIGHT_SUBMISSION_ACTIVE_LOCK_RETAINED",
            locksReleased: false,
            reason: "Session is IN_FLIGHT; locks retained conservatively.",
            reconciledAtUtc: nowUtc,
            scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
          };
        }
        return null;
      };

      // 1. Check authoritative TXID confirmation with strict error classification (QA010-02)
      const firstTx = await checkTxStatus();
      const postFirstGuard = guardPostAwaitState();
      if (postFirstGuard) return postFirstGuard;

      if (firstTx.kind === "FOUND") {
        this.markConfirmed(rec.preflightId, {
          blockHash: firstTx.info.block ?? null,
          slot:
            typeof firstTx.info.slot === "number"
              ? firstTx.info.slot
              : Number(firstTx.info.slot ?? 0) || null,
        });
        return {
          preflightId: rec.preflightId,
          txHash,
          previousStatus: prevStatus,
          newStatus: "CONFIRMED",
          outcome: "CONFIRMED",
          locksReleased: true,
          reason: `Transaction ${txHash} confirmed on-chain; input and collateral locks released while TXID replay protection remains active.`,
          reconciledAtUtc: nowUtc,
          scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
        };
      }

      if (firstTx.kind === "AMBIGUOUS_ERROR") {
        rec.reconciledAtMs = Date.now();
        return {
          preflightId: rec.preflightId,
          txHash,
          previousStatus: prevStatus,
          newStatus: rec.status,
          outcome: "PROVIDER_AMBIGUOUS_LOCK_RETAINED",
          locksReleased: false,
          reason: `Cannot verify TXID ${txHash} due to provider error [${firstTx.errorCode}]: ${firstTx.detail} Locks retained conservatively (never marked REJECTED on lookup failure).`,
          reconciledAtUtc: nowUtc,
          scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
        };
      }

      // 2. firstTx.kind === "NOT_FOUND" -> check ledger UTxO state for vault & operational inputs
      const addressesToQuery = new Set<string>();
      if (rec.vaultAddress) addressesToQuery.add(rec.vaultAddress);
      if (rec.settingsAddress) addressesToQuery.add(rec.settingsAddress);
      const payerAddrs =
        rec.payerAddresses && rec.payerAddresses.length > 0 ? rec.payerAddresses : [rec.payerAddress];
      for (const a of payerAddrs) addressesToQuery.add(a);

      const liveRefs = new Set<string>();
      let utxoQuerySucceeded = false;
      let utxoErrorDetail: string | null = null;
      try {
        for (const addr of addressesToQuery) {
          const utxos = await provider.fetchAddressUTxOs(addr);
          if (!Array.isArray(utxos)) {
            throw new Error("Provider returned non-array UTxO payload.");
          }
          for (const u of utxos) {
            if (!u?.input?.txHash || typeof u.input.outputIndex !== "number") {
              throw new Error("Provider returned malformed UTxO entry.");
            }
            liveRefs.add(`${u.input.txHash.toLowerCase()}#${u.input.outputIndex}`);
          }
        }
        utxoQuerySucceeded = true;
      } catch (err) {
        utxoQuerySucceeded = false;
        utxoErrorDetail = err instanceof Error ? err.message : "UTxO lookup failed";
      }

      const postUtxoGuard = guardPostAwaitState();
      if (postUtxoGuard) return postUtxoGuard;

      if (utxoQuerySucceeded) {
        const spentRefs = this.collectLockedInputs(rec);
        const missingInput = spentRefs.find((r) => !liveRefs.has(r));
        if (missingInput) {
          // Re-check TXID cleanly before declaring input spent by another tx (handles confirmation race + provider inconsistency)
          const raceCheck = await checkTxStatus();
          const postRaceGuard = guardPostAwaitState();
          if (postRaceGuard) return postRaceGuard;

          if (raceCheck.kind === "FOUND") {
            this.markConfirmed(rec.preflightId, {
              blockHash: raceCheck.info.block ?? null,
              slot:
                typeof raceCheck.info.slot === "number"
                  ? raceCheck.info.slot
                  : Number(raceCheck.info.slot ?? 0) || null,
            });
            return {
              preflightId: rec.preflightId,
              txHash,
              previousStatus: prevStatus,
              newStatus: "CONFIRMED",
              outcome: "CONFIRMED",
              locksReleased: true,
              reason: `Transaction ${txHash} confirmed on-chain during UTxO reconciliation; locks released.`,
              reconciledAtUtc: nowUtc,
              scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
            };
          }

          if (raceCheck.kind === "AMBIGUOUS_ERROR") {
            rec.reconciledAtMs = Date.now();
            return {
              preflightId: rec.preflightId,
              txHash,
              previousStatus: prevStatus,
              newStatus: rec.status,
              outcome: "PROVIDER_AMBIGUOUS_LOCK_RETAINED",
              locksReleased: false,
              reason: `Provider inconsistency: input ${missingInput} appeared absent from UTxO set, but TXID re-check failed [${raceCheck.errorCode}]: ${raceCheck.detail} Locks retained conservatively.`,
              reconciledAtUtc: nowUtc,
              scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
            };
          }

          // Input is cleanly absent AND both TXID checks returned clean NOT_FOUND -> consumed by another confirmed tx
          this.markRejected(
            rec.preflightId,
            `RECONCILED_INPUT_SPENT_BY_OTHER_TX: input ${missingInput} is spent while ${txHash} is cleanly absent from ledger.`,
            true,
          );
          return {
            preflightId: rec.preflightId,
            txHash,
            previousStatus: prevStatus,
            newStatus: "REJECTED",
            outcome: "DEFINITIVELY_REJECTED_INPUT_SPENT",
            locksReleased: true,
            reason: `Input UTxO ${missingInput} is already spent on-chain while ${txHash} was cleanly absent from ledger; original transaction can no longer confirm and locks were safely released.`,
            reconciledAtUtc: nowUtc,
            scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
          };
        }
      }

      // 3. Check validity interval (TTL slot) expiry against live chain tip
      let slotQueryErrorDetail: string | null = null;
      if (rec.inspection.ttlSlot !== null && typeof provider.get === "function") {
        try {
          const latestBlock = (await provider.get("blocks/latest")) as { slot?: number | string };
          const currentSlot = Number(latestBlock?.slot ?? NaN);
          const ttlSlot = Number(rec.inspection.ttlSlot);
          if (!Number.isFinite(currentSlot) || currentSlot <= 0) {
            slotQueryErrorDetail = "Provider returned invalid or non-positive latest block slot.";
          } else if (Number.isFinite(ttlSlot) && currentSlot > ttlSlot) {
            // Final TXID check after observing chain slot > ttlSlot
            const lateCheck = await checkTxStatus();
            const postLateGuard = guardPostAwaitState();
            if (postLateGuard) return postLateGuard;

            if (lateCheck.kind === "FOUND") {
              this.markConfirmed(rec.preflightId, {
                blockHash: lateCheck.info.block ?? null,
                slot:
                  typeof lateCheck.info.slot === "number"
                    ? lateCheck.info.slot
                    : Number(lateCheck.info.slot ?? 0) || null,
              });
              return {
                preflightId: rec.preflightId,
                txHash,
                previousStatus: prevStatus,
                newStatus: "CONFIRMED",
                outcome: "CONFIRMED",
                locksReleased: true,
                reason: `Transaction ${txHash} confirmed before validity deadline; locks released.`,
                reconciledAtUtc: nowUtc,
                scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
              };
            }

            if (lateCheck.kind === "AMBIGUOUS_ERROR") {
              rec.reconciledAtMs = Date.now();
              return {
                preflightId: rec.preflightId,
                txHash,
                previousStatus: prevStatus,
                newStatus: rec.status,
                outcome: "PROVIDER_AMBIGUOUS_LOCK_RETAINED",
                locksReleased: false,
                reason: `Chain tip slot (${currentSlot}) passed TTL (${ttlSlot}), but final TXID verification failed [${lateCheck.errorCode}]: ${lateCheck.detail} Locks retained conservatively.`,
                reconciledAtUtc: nowUtc,
                scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
              };
            }

            this.markRejected(
              rec.preflightId,
              `RECONCILED_TTL_EXPIRED_UNCONFIRMED: chain slot ${currentSlot} passed validity TTL slot ${ttlSlot} with clean TXID NOT_FOUND.`,
              true,
            );
            return {
              preflightId: rec.preflightId,
              txHash,
              previousStatus: prevStatus,
              newStatus: "REJECTED",
              outcome: "EXPIRED_UNCONFIRMED_RELEASED",
              locksReleased: true,
              reason: `Transaction validity interval expired (current slot ${currentSlot} > TTL ${ttlSlot}) with clean TXID absence; transaction can never be accepted by ledger and locks were safely released.`,
              reconciledAtUtc: nowUtc,
              scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
            };
          }
        } catch (err) {
          slotQueryErrorDetail = err instanceof Error ? err.message : "Latest block lookup failed";
        }
      }

      // 4. If secondary provider queries failed -> explicitly report PROVIDER_AMBIGUOUS_LOCK_RETAINED
      if (!utxoQuerySucceeded || slotQueryErrorDetail) {
        rec.reconciledAtMs = Date.now();
        return {
          preflightId: rec.preflightId,
          txHash,
          previousStatus: prevStatus,
          newStatus: rec.status,
          outcome: "PROVIDER_AMBIGUOUS_LOCK_RETAINED",
          locksReleased: false,
          reason: `Transaction ${txHash} not yet indexed and secondary verification was inconclusive (${[utxoErrorDetail, slotQueryErrorDetail].filter(Boolean).join("; ")}). Locks retained conservatively.`,
          reconciledAtUtc: nowUtc,
          scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
        };
      }

      // 5. Cleanly not yet indexed, inputs still unspent, validity window open -> retain locks!
      rec.reconciledAtMs = Date.now();
      return {
        preflightId: rec.preflightId,
        txHash,
        previousStatus: prevStatus,
        newStatus: rec.status,
        outcome: "STILL_PENDING_LOCK_RETAINED",
        locksReleased: false,
        reason: `Transaction ${txHash} is not yet indexed on-chain, its inputs remain unspent, and its validity window has not elapsed. Locks retained conservatively to prevent double-submit.`,
        reconciledAtUtc: nowUtc,
        scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
      };
    } finally {
      this.reconcilingIds.delete(rec.preflightId);
    }
  }

  /** Backwards-compatible alias */
  markConsumed(preflightId: string): void {
    const rec = this.records.get(preflightId);
    if (!rec) return;
    rec.consumed = true;
    if (rec.status === "READY" || rec.status === "IN_FLIGHT") {
      rec.status = "SUBMITTED";
      rec.submittedAtMs = Date.now();
    }
  }

  size(): number {
    return this.records.size;
  }

  getLockMetrics(): {
    totalRecords: number;
    maxRecords: number;
    readyCount: number;
    inFlightCount: number;
    submittedCount: number;
    unknownCount: number;
    confirmedCount: number;
    rejectedCount: number;
    expiredCount: number;
    lockedTxHashCount: number;
    lockedInputCount: number;
    lockedCollateralCount: number;
    scopeDisclosure: string;
  } {
    let readyCount = 0;
    let inFlightCount = 0;
    let submittedCount = 0;
    let unknownCount = 0;
    let confirmedCount = 0;
    let rejectedCount = 0;
    let expiredCount = 0;
    for (const rec of this.records.values()) {
      switch (rec.status) {
        case "READY":
          readyCount += 1;
          break;
        case "IN_FLIGHT":
          inFlightCount += 1;
          break;
        case "SUBMITTED":
          submittedCount += 1;
          break;
        case "UNKNOWN":
          unknownCount += 1;
          break;
        case "CONFIRMED":
          confirmedCount += 1;
          break;
        case "REJECTED":
          rejectedCount += 1;
          break;
        case "EXPIRED":
          expiredCount += 1;
          break;
      }
    }
    return {
      totalRecords: this.records.size,
      maxRecords: this.maxRecords,
      readyCount,
      inFlightCount,
      submittedCount,
      unknownCount,
      confirmedCount,
      rejectedCount,
      expiredCount,
      lockedTxHashCount: this.lockedTxHashes.size,
      lockedInputCount: this.lockedInputRefs.size,
      lockedCollateralCount: this.lockedCollateralRefs.size,
      scopeDisclosure: SINGLE_INSTANCE_LOCK_SCOPE_DISCLOSURE,
    };
  }

  private rememberConfirmedTxHash(txHash: string): void {
    const norm = txHash.trim().toLowerCase();
    this.confirmedTxHashes.add(norm);
    while (this.confirmedTxHashes.size > MAX_CONFIRMED_TX_HISTORY) {
      const oldest = this.confirmedTxHashes.values().next().value;
      if (!oldest) break;
      this.confirmedTxHashes.delete(oldest);
    }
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

  private collectLockedCollateral(rec: PreflightSessionRecord): string[] {
    const set = new Set<string>();
    for (const col of rec.inspection.collateralInputs) {
      set.add(col.toLowerCase());
    }
    if (rec.collateralRef) {
      set.add(rec.collateralRef.toLowerCase());
    }
    return Array.from(set);
  }

  private releaseLocksFor(rec: PreflightSessionRecord): void {
    const txHash = rec.inspection.txHash.toLowerCase();
    if (this.lockedTxHashes.get(txHash) === rec.preflightId) {
      this.lockedTxHashes.delete(txHash);
    }
    if (rec.submittedTxHash) {
      const subHash = rec.submittedTxHash.toLowerCase();
      if (this.lockedTxHashes.get(subHash) === rec.preflightId) {
        this.lockedTxHashes.delete(subHash);
      }
    }
    for (const ref of this.collectLockedInputs(rec)) {
      if (this.lockedInputRefs.get(ref) === rec.preflightId) {
        this.lockedInputRefs.delete(ref);
      }
    }
    for (const colRef of this.collectLockedCollateral(rec)) {
      if (this.lockedCollateralRefs.get(colRef) === rec.preflightId) {
        this.lockedCollateralRefs.delete(colRef);
      }
    }
  }

  private evictRecordSafe(id: string): void {
    const rec = this.records.get(id);
    if (!rec) return;
    // Hard invariant (QA009-01): NEVER evict or release locks of active sessions
    if (this.isActiveProtected(rec)) {
      return;
    }
    this.releaseLocksFor(rec);
    this.records.delete(id);
  }

  private prune(): void {
    const now = Date.now();
    for (const [id, rec] of this.records.entries()) {
      // Only unused READY preflights expire on TTL (QA009-01)
      if (rec.status === "READY" && now > rec.expiresAtMs) {
        rec.status = "EXPIRED";
        rec.terminalAtMs = rec.expiresAtMs;
        rec.statusReason = "Preflight session TTL expired (unused READY session).";
      }

      // Hard invariant: NEVER prune IN_FLIGHT, UNKNOWN, or SUBMITTED sessions by TTL!
      if (this.isActiveProtected(rec)) {
        continue;
      }

      // Only prune terminal records (EXPIRED / REJECTED / CONFIRMED) after retention window
      if (
        (rec.status === "EXPIRED" || rec.status === "REJECTED" || rec.status === "CONFIRMED") &&
        rec.terminalAtMs !== null &&
        rec.terminalAtMs !== undefined &&
        now > rec.terminalAtMs + this.terminalRetentionMs
      ) {
        this.evictRecordSafe(id);
      }
    }
  }
}
