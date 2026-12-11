import crypto from "node:crypto";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { describe, expect, it } from "vitest";
import {
  cardanoCst as cst,
  classifyError,
  encodeUtxoToCip30Cbor,
  inspectTransactionCbor,
  verifySignedTxBeforeSubmission,
  type FirewallProvider,
} from "ai-financial-firewall-off-chain";

import { CERT_MANIFEST, createApp, DEMO_MANIFEST } from "../server/index.js";
import {
  PreflightSessionStore,
  PreflightStoreSaturatedError,
} from "../server/preflight-store.js";
import { resolveAiProviderConfig, type FetchLike } from "../server/risk/ai-provider.js";
import { AiRiskSentinelService } from "../server/risk/sentinel-service.js";
import type { DeterministicRiskInput } from "../server/risk/types.js";

type ServerBuiltTx = Parameters<
  typeof import("ai-financial-firewall-off-chain").assembleSignedTxFromWitnessSet
>[0]["built"];

const ADDR_A =
  "addr_test1qq6779ey54gke5s0k9rjdpe64kwquvqkqa3snmu7ryed24j7qknavkgqr2al3fetjev883yrrljmpa4k9ukftfquq33q5u9vcp";
const ADDR_B =
  "addr_test1qrzh8e928hvyycm7j5tm838dmrpsd88q2u9nf8066uqpdvdaman5hm9q95wrpg49dpkkpkl2rd5dwjlxq0v5wjkslpwslze9ux";

function makeEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const vkeyHex = rawPub.toString("hex");
  const keyHashHex = String(cst.blake2b.hash(rawPub, 28)).toLowerCase();
  const signHash = (txHashHex: string) =>
    crypto.sign(null, Buffer.from(txHashHex, "hex"), privateKey).toString("hex");
  return { vkeyHex, keyHashHex, signHash };
}

function makeTxBundle(params: {
  kp: ReturnType<typeof makeEd25519Keypair>;
  inputHash: string;
  inputIndex?: number;
  collateralHash?: string;
  collateralIndex?: number;
  ttl?: number;
  fee?: bigint;
}) {
  const tx = cst.Transaction.fromCore({
    id: "0".repeat(64) as never,
    body: {
      inputs: [{ txId: params.inputHash as never, index: params.inputIndex ?? 0 }],
      outputs: [{ address: ADDR_A as never, value: { coins: 10_000_000n } }],
      fee: params.fee ?? 200_000n,
      requiredExtraSignatures: [params.kp.keyHashHex as never],
      ...(params.collateralHash
        ? {
            collaterals: [
              { txId: params.collateralHash as never, index: params.collateralIndex ?? 1 },
            ],
          }
        : {}),
      ...(params.ttl !== undefined
        ? { validityInterval: { invalidHereafter: params.ttl as never } }
        : {}),
    },
    witness: { signatures: new Map() },
  });
  const unsignedCbor = String(tx.toCbor());
  const inspection = inspectTransactionCbor(unsignedCbor);
  const sigHex = params.kp.signHash(inspection.txHash);
  const slimWs = cst.TransactionWitnessSet.fromCore({
    signatures: new Map([[params.kp.vkeyHex as never, sigHex as never]]),
  });
  const witnessSetCbor = String(slimWs.toCbor());

  const builtObj = {
    tx: unsignedCbor,
    txHash: inspection.txHash,
    signedTx: undefined as string | undefined,
    missing: [{ keyHash: params.kp.keyHashHex }],
    addWitnesses: async (wCbor: string) => {
      const ws = cst.TransactionWitnessSet.fromCbor(wCbor as never);
      const deser = cst.deserializeTx(unsignedCbor);
      const targetWs = deser.witnessSet();
      const vkeys = ws.vkeys();
      if (vkeys) targetWs.setVkeys(vkeys);
      deser.setWitnessSet(targetWs);
      const candidate = String(deser.toCbor());
      const verified = verifySignedTxBeforeSubmission({
        expected: inspection,
        signedTxCbor: candidate,
        authorizedNetwork: "devnet",
      });
      if (verified.verifiedVkeySignerHashes.includes(params.kp.keyHashHex)) {
        builtObj.missing = [];
        builtObj.signedTx = candidate;
      }
    },
  };

  return {
    unsignedCbor,
    witnessSetCbor,
    inspection,
    txHash: inspection.txHash,
    built: builtObj as unknown as ServerBuiltTx,
  };
}

async function withServer(
  opts: Parameters<typeof createApp>[0],
  fn: (baseUrl: string, ctx: ReturnType<typeof createApp>) => Promise<void>,
) {
  const ctx = createApp(opts);
  const server: Server = await new Promise((resolve) => {
    const s = ctx.app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = (server.address() as AddressInfo).port;
  try {
    await fn(`http://127.0.0.1:${port}`, ctx);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

function makeSampleRiskInput(overrides: Partial<DeterministicRiskInput> = {}): DeterministicRiskInput {
  const now = Date.now();
  return {
    requestId: `req_${crypto.randomBytes(6).toString("hex")}`,
    vaultPolicyId: DEMO_MANIFEST.policyId,
    authorizationEpoch: "1",
    operation: "spend",
    requestedAmountLovelace: 15_000_000n,
    remainingMaobLovelace: 100_000_000n,
    initialMaobLovelace: 100_000_000n,
    vaultCapitalLovelace: 1_000_000_000n,
    recipientAddress: ADDR_A,
    initiatorKeyHash: DEMO_MANIFEST.roles.operatorKeyHash,
    connectedAuthority: "OPERATOR",
    requiredAuthority: "OPERATOR",
    settingsPaused: false,
    vaultUtxoRef: `${"a".repeat(64)}#0`,
    txBodyHash: "b".repeat(64),
    preflightId: "pf_async_test",
    reviewState: "READY_FOR_SIGNATURE",
    evaluationKind: "PLUTUS_V3_REAL",
    evaluationPassed: true,
    evaluationMessage: "Plutus V3 evaluated.",
    requestedAtMs: now,
    dataFetchedAtMs: now,
    network: "devnet",
    primarySource: "DEVNET_CONFIRMED",
    staleUtxoDetected: false,
    networkMismatchDetected: false,
    providerInconsistent: false,
    history: [],
    rejectedAttempts: [],
    verifiedServerSide: true,
    ...overrides,
  };
}

describe("RUN009.01 QA009-01 — Session Lock Lifecycle, Capacity Protection, Backpressure & Reconciliation (SC001–SC009)", () => {
  it("SC001 & SC002: capacity pressure NEVER evicts IN_FLIGHT or UNKNOWN sessions nor releases their locks", () => {
    const kp = makeEd25519Keypair();
    const store = new PreflightSessionStore(60_000, 4, 10_000);

    const bInFlight = makeTxBundle({ kp, inputHash: "1".repeat(64), collateralHash: "a".repeat(64) });
    const bUnknown = makeTxBundle({ kp, inputHash: "2".repeat(64), collateralHash: "b".repeat(64) });

    const sInFlight = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: DEMO_MANIFEST.vaultAddress,
      vaultPolicyId: DEMO_MANIFEST.policyId,
      vaultUtxoRef: `${"1".repeat(64)}#0`,
      payerAddress: ADDR_A,
      collateralRef: `${"a".repeat(64)}#1`,
      built: bInFlight.built,
      inspection: bInFlight.inspection,
    });
    const acq1 = store.acquireForSubmission(sInFlight.preflightId);
    expect(acq1.ok).toBe(true);

    const sUnknown = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: DEMO_MANIFEST.vaultAddress,
      vaultPolicyId: DEMO_MANIFEST.policyId,
      vaultUtxoRef: `${"2".repeat(64)}#0`,
      payerAddress: ADDR_A,
      collateralRef: `${"b".repeat(64)}#1`,
      built: bUnknown.built,
      inspection: bUnknown.inspection,
    });
    expect(store.acquireForSubmission(sUnknown.preflightId).ok).toBe(true);
    store.markUnknown(sUnknown.preflightId, "Controlled ETIMEDOUT");

    // Flood 15 READY records exceeding maxRecords=4
    for (let i = 0; i < 15; i++) {
      const b = makeTxBundle({ kp, inputHash: i.toString(16).padStart(64, "3") });
      store.create({
        operation: "deposit",
        network: "devnet",
        vaultAddress: null,
        vaultUtxoRef: null,
        payerAddress: ADDR_A,
        built: b.built,
        inspection: b.inspection,
      });
    }

    expect(store.size()).toBe(4);
    expect(store.getRecord(sInFlight.preflightId)?.status).toBe("IN_FLIGHT");
    expect(store.getRecord(sUnknown.preflightId)?.status).toBe("UNKNOWN");

    // Attempting to acquire a new preflight over the IN_FLIGHT or UNKNOWN input MUST still be blocked!
    const sDupInFlight = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: DEMO_MANIFEST.vaultAddress,
      vaultUtxoRef: `${"1".repeat(64)}#0`,
      payerAddress: ADDR_A,
      built: makeTxBundle({ kp, inputHash: "1".repeat(64), fee: 200_001n }).built,
      inspection: makeTxBundle({ kp, inputHash: "1".repeat(64), fee: 200_001n }).inspection,
    });
    const dupCheck1 = store.acquireForSubmission(sDupInFlight.preflightId);
    expect(dupCheck1.ok).toBe(false);
    if (!dupCheck1.ok) expect(dupCheck1.code).toBe("UTXO_INPUT_CONTENTION");

    const sDupUnknown = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: DEMO_MANIFEST.vaultAddress,
      vaultUtxoRef: `${"2".repeat(64)}#0`,
      payerAddress: ADDR_A,
      built: makeTxBundle({ kp, inputHash: "2".repeat(64), fee: 200_002n }).built,
      inspection: makeTxBundle({ kp, inputHash: "2".repeat(64), fee: 200_002n }).inspection,
    });
    const dupCheck2 = store.acquireForSubmission(sDupUnknown.preflightId);
    expect(dupCheck2.ok).toBe(false);
    if (!dupCheck2.ok) expect(dupCheck2.code).toBe("UTXO_INPUT_CONTENTION");
  });

  it("SC003: separates unused READY preflight TTL from active IN_FLIGHT/SUBMITTED/UNKNOWN sessions", async () => {
    const kp = makeEd25519Keypair();
    const store = new PreflightSessionStore(60, 10, 50);

    const bReady = makeTxBundle({ kp, inputHash: "1".repeat(64) });
    const bInFlight = makeTxBundle({ kp, inputHash: "2".repeat(64) });
    const bSubmitted = makeTxBundle({ kp, inputHash: "3".repeat(64) });
    const bUnknown = makeTxBundle({ kp, inputHash: "4".repeat(64) });

    const sReady = store.create({
      operation: "deposit",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: bReady.built,
      inspection: bReady.inspection,
    });
    const sInFlight = store.create({
      operation: "deposit",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: bInFlight.built,
      inspection: bInFlight.inspection,
    });
    const sSubmitted = store.create({
      operation: "deposit",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: bSubmitted.built,
      inspection: bSubmitted.inspection,
    });
    const sUnknown = store.create({
      operation: "deposit",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: bUnknown.built,
      inspection: bUnknown.inspection,
    });

    expect(store.acquireForSubmission(sInFlight.preflightId).ok).toBe(true);
    expect(store.acquireForSubmission(sSubmitted.preflightId).ok).toBe(true);
    store.markSubmitted(sSubmitted.preflightId, bSubmitted.txHash);
    expect(store.acquireForSubmission(sUnknown.preflightId).ok).toBe(true);
    store.markUnknown(sUnknown.preflightId, "timeout");

    // Wait well past TTL (60ms) + retention (50ms)
    await new Promise((r) => setTimeout(r, 160));

    // Unused READY expired; active IN_FLIGHT, SUBMITTED, UNKNOWN remain intact with locks!
    expect(store.getRecord(sReady.preflightId)).toBeNull(); // pruned after EXPIRED + retention
    expect(store.getRecord(sInFlight.preflightId)?.status).toBe("IN_FLIGHT");
    expect(store.getRecord(sSubmitted.preflightId)?.status).toBe("SUBMITTED");
    expect(store.getRecord(sUnknown.preflightId)?.status).toBe("UNKNOWN");
    expect(store.getLockMetrics().lockedInputCount).toBe(3);
  });

  it("SC004: blocks multiple preflights over same inputs AND shared collateral contention", () => {
    const kp = makeEd25519Keypair();
    const store = new PreflightSessionStore(60_000, 10);
    const sharedCollateral = "c".repeat(64);

    const b1 = makeTxBundle({ kp, inputHash: "1".repeat(64), collateralHash: sharedCollateral, collateralIndex: 1 });
    const b2 = makeTxBundle({ kp, inputHash: "2".repeat(64), collateralHash: sharedCollateral, collateralIndex: 1 });
    const b3 = makeTxBundle({ kp, inputHash: sharedCollateral, inputIndex: 1 }); // spends active collateral as input!

    const s1 = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      collateralRef: `${sharedCollateral}#1`,
      built: b1.built,
      inspection: b1.inspection,
    });
    const s2 = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      collateralRef: `${sharedCollateral}#1`,
      built: b2.built,
      inspection: b2.inspection,
    });
    const s3 = store.create({
      operation: "deposit",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: b3.built,
      inspection: b3.inspection,
    });

    expect(store.acquireForSubmission(s1.preflightId).ok).toBe(true);
    const resSharedCol = store.acquireForSubmission(s2.preflightId);
    expect(resSharedCol.ok).toBe(false);
    if (!resSharedCol.ok) expect(resSharedCol.code).toBe("COLLATERAL_CONTENTION");

    const resColAsInput = store.acquireForSubmission(s3.preflightId);
    expect(resColAsInput.ok).toBe(false);
    if (!resColAsInput.ok) expect(resColAsInput.code).toBe("COLLATERAL_CONTENTION");
  });

  it("SC005, SC006 & SC008: verifiable reconciliation handles confirmation, spent-by-other-tx rejection, expired-TTL release, and conservative lock retention", async () => {
    const kp = makeEd25519Keypair();
    const inputConfirm = "1".repeat(64);
    const inputOtherSpent = "2".repeat(64);
    const inputExpiredTtl = "3".repeat(64);

    const bConfirm = makeTxBundle({ kp, inputHash: inputConfirm, collateralHash: "a".repeat(64), ttl: 5000 });
    const bOther = makeTxBundle({ kp, inputHash: inputOtherSpent, ttl: 5000 });
    const bExp = makeTxBundle({ kp, inputHash: inputExpiredTtl, ttl: 1000 });

    let confirmedSet = new Set<string>();
    let liveRefs = new Set<string>([`${inputConfirm}#0`, `${"a".repeat(64)}#1`, `${inputOtherSpent}#0`, `${inputExpiredTtl}#0`]);
    let currentSlot = 500;

    const mockProvider = {
      fetchTxInfo: async (h: string) =>
        confirmedSet.has(h.toLowerCase()) ? { hash: h, block: "f".repeat(64), slot: currentSlot } : null,
      fetchAddressUTxOs: async () =>
        Array.from(liveRefs).map((ref) => {
          const [txHash, idx] = ref.split("#");
          return {
            input: { txHash, outputIndex: Number(idx) },
            output: { address: ADDR_A, amount: [{ unit: "lovelace", quantity: "25000000" }] },
          };
        }),
      get: async () => ({ slot: currentSlot }),
      submitTx: async () => {
        throw new Error("ETIMEDOUT simulated ambiguous submit gateway");
      },
    } as unknown as FirewallProvider;

    await withServer(
      { providerOverride: mockProvider, networkOverride: "devnet", providerKindOverride: "yaci" },
      async (baseUrl, { preflightStore }) => {
        // 1. SC008: Timeout -> UNKNOWN -> blind retry blocked -> reconcile while still pending retains lock!
        const sConf = preflightStore.create({
          operation: "deposit",
          network: "devnet",
          vaultAddress: null,
          vaultPolicyId: DEMO_MANIFEST.policyId,
          amountLovelace: "5000000",
          vaultUtxoRef: null,
          payerAddress: ADDR_A,
          payerAddresses: [ADDR_A],
          collateralRef: `${"a".repeat(64)}#1`,
          built: bConfirm.built,
          inspection: bConfirm.inspection,
        });
        const rSub = await fetch(`${baseUrl}/api/tx/submit`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ preflightId: sConf.preflightId, witnessSetCbor: bConfirm.witnessSetCbor }),
        });
        expect(rSub.status).toBe(504);
        expect(preflightStore.getRecord(sConf.preflightId)?.status).toBe("UNKNOWN");

        const rRecPending = await (
          await fetch(`${baseUrl}/api/tx/reconcile`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ preflightId: sConf.preflightId }),
          })
        ).json() as { reconciliation: { outcome: string; locksReleased: boolean } };
        expect(rRecPending.reconciliation.outcome).toBe("STILL_PENDING_LOCK_RETAINED");
        expect(rRecPending.reconciliation.locksReleased).toBe(false);

        // 2. SC005: Once confirmed on-chain -> reconcile transitions UNKNOWN -> CONFIRMED and releases input/collateral locks
        confirmedSet.add(bConfirm.txHash.toLowerCase());
        const rRecConf = await (
          await fetch(`${baseUrl}/api/tx/reconcile`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ txHash: bConfirm.txHash }),
          })
        ).json() as { reconciliation: { outcome: string; newStatus: string; locksReleased: boolean } };
        expect(rRecConf.reconciliation.outcome).toBe("CONFIRMED");
        expect(rRecConf.reconciliation.newStatus).toBe("CONFIRMED");
        expect(rRecConf.reconciliation.locksReleased).toBe(true);
        // Same TXID replay still blocked after confirmation!
        const sReplay = preflightStore.create({
          operation: "deposit",
          network: "devnet",
          vaultAddress: null,
          vaultUtxoRef: null,
          payerAddress: ADDR_A,
          built: bConfirm.built,
          inspection: bConfirm.inspection,
        });
        const replayAcq = preflightStore.acquireForSubmission(sReplay.preflightId);
        expect(replayAcq.ok).toBe(false);
        if (!replayAcq.ok) expect(replayAcq.code).toBe("TXID_ALREADY_CONFIRMED");

        // 3. SC006a: Input spent by another tx while txHash absent -> DEFINITIVELY_REJECTED_INPUT_SPENT + locks released
        const sOther = preflightStore.create({
          operation: "deposit",
          network: "devnet",
          vaultAddress: null,
          vaultUtxoRef: null,
          payerAddress: ADDR_A,
          payerAddresses: [ADDR_A],
          built: bOther.built,
          inspection: bOther.inspection,
        });
        expect(preflightStore.acquireForSubmission(sOther.preflightId).ok).toBe(true);
        preflightStore.markUnknown(sOther.preflightId, "timeout");
        liveRefs.delete(`${inputOtherSpent}#0`);
        const rOther = await (
          await fetch(`${baseUrl}/api/tx/reconcile`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ preflightId: sOther.preflightId }),
          })
        ).json() as { reconciliation: { outcome: string; newStatus: string; locksReleased: boolean } };
        expect(rOther.reconciliation.outcome).toBe("DEFINITIVELY_REJECTED_INPUT_SPENT");
        expect(rOther.reconciliation.newStatus).toBe("REJECTED");
        expect(rOther.reconciliation.locksReleased).toBe(true);

        // 4. SC006b: Validity interval expired (currentSlot > ttlSlot) with no confirmation -> EXPIRED_UNCONFIRMED_RELEASED
        const sExp = preflightStore.create({
          operation: "deposit",
          network: "devnet",
          vaultAddress: null,
          vaultUtxoRef: null,
          payerAddress: ADDR_A,
          payerAddresses: [ADDR_A],
          built: bExp.built,
          inspection: bExp.inspection,
        });
        expect(preflightStore.acquireForSubmission(sExp.preflightId).ok).toBe(true);
        preflightStore.markUnknown(sExp.preflightId, "timeout");
        currentSlot = 1500; // > ttl 1000
        const rExp = await (
          await fetch(`${baseUrl}/api/tx/reconcile`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ preflightId: sExp.preflightId }),
          })
        ).json() as { reconciliation: { outcome: string; newStatus: string; locksReleased: boolean } };
        expect(rExp.reconciliation.outcome).toBe("EXPIRED_UNCONFIRMED_RELEASED");
        expect(rExp.reconciliation.newStatus).toBe("REJECTED");
        expect(rExp.reconciliation.locksReleased).toBe(true);
      },
    );
  });

  it("SC007: saturation of active protected locks triggers explicit backpressure (PreflightStoreSaturatedError)", () => {
    const kp = makeEd25519Keypair();
    const store = new PreflightSessionStore(60_000, 2);

    const b1 = makeTxBundle({ kp, inputHash: "1".repeat(64) });
    const b2 = makeTxBundle({ kp, inputHash: "2".repeat(64) });
    const b3 = makeTxBundle({ kp, inputHash: "3".repeat(64) });

    const s1 = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: b1.built,
      inspection: b1.inspection,
    });
    const s2 = store.create({
      operation: "spend",
      network: "devnet",
      vaultAddress: null,
      vaultUtxoRef: null,
      payerAddress: ADDR_A,
      built: b2.built,
      inspection: b2.inspection,
    });
    expect(store.acquireForSubmission(s1.preflightId).ok).toBe(true); // IN_FLIGHT
    expect(store.acquireForSubmission(s2.preflightId).ok).toBe(true);
    store.markUnknown(s2.preflightId, "timeout"); // UNKNOWN

    // All 2 slots hold active protected locks -> MUST throw backpressure error!
    expect(() =>
      store.create({
        operation: "spend",
        network: "devnet",
        vaultAddress: null,
        vaultUtxoRef: null,
        payerAddress: ADDR_A,
        built: b3.built,
        inspection: b3.inspection,
      }),
    ).toThrow(PreflightStoreSaturatedError);
    expect(store.getRecord(s1.preflightId)?.status).toBe("IN_FLIGHT");
    expect(store.getRecord(s2.preflightId)?.status).toBe("UNKNOWN");
  });

  it("SC009: concurrency regression 20 parallel x 5 rounds with single-instance scope disclosure", async () => {
    const kp = makeEd25519Keypair();
    let totalSubmitCalls = 0;

    for (let round = 1; round <= 5; round++) {
      const opHash = `${round}`.repeat(64);
      const b = makeTxBundle({ kp, inputHash: opHash });
      let roundSubmits = 0;
      const mockProvider = {
        fetchAddressUTxOs: async () => [
          {
            input: { txHash: opHash, outputIndex: 0 },
            output: { address: ADDR_A, amount: [{ unit: "lovelace", quantity: "50000000" }] },
          },
        ],
        submitTx: async () => {
          roundSubmits += 1;
          totalSubmitCalls += 1;
          await new Promise((r) => setTimeout(r, 25));
          return b.txHash;
        },
      } as unknown as FirewallProvider;

      await withServer(
        { providerOverride: mockProvider, networkOverride: "devnet", providerKindOverride: "yaci" },
        async (baseUrl, { preflightStore }) => {
          const s = preflightStore.create({
            operation: "deposit",
            network: "devnet",
            vaultAddress: null,
            vaultUtxoRef: null,
            payerAddress: ADDR_A,
            payerAddresses: [ADDR_A],
            built: b.built,
            inspection: b.inspection,
          });
          const resps = await Promise.all(
            Array.from({ length: 20 }, () =>
              fetch(`${baseUrl}/api/tx/submit`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ preflightId: s.preflightId, witnessSetCbor: b.witnessSetCbor }),
              }),
            ),
          );
          expect(resps.filter((r) => r.status === 200).length).toBe(1);
          expect(resps.filter((r) => r.status === 409).length).toBe(19);
          expect(roundSubmits).toBe(1);
          const locksInfo = (await (await fetch(`${baseUrl}/api/tx/locks`)).json()) as {
            scopeDisclosure: string;
          };
          expect(locksInfo.scopeDisclosure).toMatch(/Single-instance/i);
        },
      );
    }
    expect(totalSubmitCalls).toBe(5);
  });
});

describe("RUN009.01 QA009-02 — Field-Level Evidence Provenance Closure (SC010–SC018)", () => {
  it("SC010, SC011, SC013, SC014, SC015: reconstructs authority & recipient from verified preflight and blocks expired/consumed/rejected/missing preflights", async () => {
    const kp = makeEd25519Keypair();
    const mockProvider = { fetchAddressUTxOs: async () => [] } as unknown as FirewallProvider;

    await withServer(
      {
        providerOverride: mockProvider,
        networkOverride: "preprod",
        providerKindOverride: "koios",
        preflightTtlMs: 120,
        sentinelServiceOverride: new AiRiskSentinelService({
          config: resolveAiProviderConfig({ AI_PROVIDER: "none" }),
        }),
      },
      async (baseUrl, { preflightStore }) => {
        const b = makeTxBundle({ kp, inputHash: "4".repeat(64) });
        const sReady = preflightStore.create({
          operation: "spend",
          network: "preprod",
          vaultAddress: DEMO_MANIFEST.vaultAddress,
          vaultPolicyId: DEMO_MANIFEST.policyId,
          vaultUtxoRef: `${"4".repeat(64)}#0`,
          vaultRoles: DEMO_MANIFEST.roles,
          requiredAuthority: "OPERATOR",
          authorizationEpoch: "1",
          amountLovelace: "15000000",
          remainingMaobLovelace: "100000000",
          initialMaobLovelace: "100000000",
          vaultCapitalLovelace: "1000000000",
          recipientAddress: ADDR_A,
          payerAddress: ADDR_A,
          walletAccountKeyHash: DEMO_MANIFEST.roles.operatorKeyHash,
          settingsPausedAtReview: false,
          built: b.built,
          inspection: b.inspection,
        });

        // SC010 + SC011: Client spoofs recipientAddress, connectedAuthority, requiredAuthority, initiatorKeyHash!
        const rTampered = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              preflightId: sReady.preflightId,
              requestedAmountLovelace: "15000000",
              remainingMaobLovelace: "100000000",
              vaultCapitalLovelace: "1000000000",
              recipientAddress: ADDR_B, // Spoofed recipient!
              connectedAuthority: "RECOVERY_AUTHORITY", // Spoofed role!
              requiredAuthority: "RECOVERY_AUTHORITY", // Spoofed required role!
              initiatorKeyHash: "f".repeat(56), // Spoofed key hash!
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };

        const bd = rTampered.assessment.provenance.breakdown;
        expect(rTampered.assessment.provenance.primarySource).toBe("VERIFIED_PREFLIGHT");
        expect(bd.clientDeclaredTransactionIntent.recipientAddress).toBe(ADDR_A); // Reconstructed from preflight!
        expect(bd.clientDeclaredTransactionIntent.declaredAuthority).toBe("OPERATOR"); // Derived from vaultRoles!
        expect(bd.clientDeclaredTransactionIntent.cryptographicControlVerified).toBe(false);
        expect(bd.verifiedWitnessAuthorization.verified).toBe(false);
        expect(bd.fieldProvenance.recipientAddress).toBe("VERIFIED_PREFLIGHT");
        expect(bd.fieldProvenance.authorityRole).toBe("CLIENT_DECLARED");
        const disc: string[] = rTampered.assessment.provenance.clientDeclaredDiscrepancies;
        expect(disc.some((d) => d.startsWith("CLIENT_RECIPIENT_MISMATCH"))).toBe(true);
        expect(disc.some((d) => d.startsWith("CLIENT_AUTHORITY_MISMATCH"))).toBe(true);
        expect(disc.some((d) => d.startsWith("CLIENT_REQUIRED_AUTHORITY_MISMATCH"))).toBe(true);
        expect(disc.some((d) => d.startsWith("CLIENT_INITIATOR_MISMATCH"))).toBe(true);

        // SC015: Consumed (SUBMITTED) preflight CANNOT be presented as READY_FOR_SIGNATURE
        expect(preflightStore.acquireForSubmission(sReady.preflightId).ok).toBe(true);
        preflightStore.markSubmitted(sReady.preflightId, b.txHash);
        const rConsumed = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              preflightId: sReady.preflightId,
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rConsumed.assessment.provenance.primarySource).toBe("UNVERIFIED");
        expect(rConsumed.assessment.onChainValidation.reviewState).toBe("STALE_STATE");
        expect(rConsumed.assessment.onChainValidation.passed).toBe(false);
        expect(rConsumed.assessment.provenance.clientDeclaredDiscrepancies).toContain(
          "PREFLIGHT_NOT_READY_FOR_SIGNATURE:SUBMITTED",
        );

        // SC015b: REJECTED preflight cannot be presented as signable
        const sRej = preflightStore.create({
          operation: "spend",
          network: "preprod",
          vaultAddress: DEMO_MANIFEST.vaultAddress,
          vaultPolicyId: DEMO_MANIFEST.policyId,
          vaultUtxoRef: `${"5".repeat(64)}#0`,
          payerAddress: ADDR_A,
          built: b.built,
          inspection: b.inspection,
        });
        preflightStore.markRejected(sRej.preflightId, "test reject", true);
        const rRej = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              preflightId: sRej.preflightId,
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rRej.assessment.onChainValidation.reviewState).toBe("BLOCKED_BY_POLICY");
        expect(rRej.assessment.onChainValidation.passed).toBe(false);

        // SC014: Expired preflight cannot be presented as READY_FOR_SIGNATURE
        const sExp = preflightStore.create({
          operation: "spend",
          network: "preprod",
          vaultAddress: DEMO_MANIFEST.vaultAddress,
          vaultPolicyId: DEMO_MANIFEST.policyId,
          vaultUtxoRef: `${"6".repeat(64)}#0`,
          payerAddress: ADDR_A,
          built: b.built,
          inspection: b.inspection,
        });
        await new Promise((r) => setTimeout(r, 150));
        const rExp = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              preflightId: sExp.preflightId,
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rExp.assessment.onChainValidation.reviewState).toBe("STALE_STATE");
        expect(rExp.assessment.onChainValidation.passed).toBe(false);
        expect(rExp.assessment.provenance.clientDeclaredDiscrepancies).toContain(
          "PREFLIGHT_NOT_READY_FOR_SIGNATURE:EXPIRED",
        );

        // SC013: Missing preflightId
        const rMissing = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              preflightId: "pf_does_not_exist",
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rMissing.assessment.provenance.primarySource).toBe("UNVERIFIED");
        expect(rMissing.assessment.onChainValidation.passed).toBe(false);
      },
    );
  });

  it("SC012 & SC016: rejects mismatched vault manifest and NEVER labels client-declared or read-only checks as PLUTUS_V3_REAL or READY_FOR_SIGNATURE", async () => {
    const mockProvider = { fetchAddressUTxOs: async () => [] } as unknown as FirewallProvider;
    await withServer(
      {
        providerOverride: mockProvider,
        networkOverride: "preprod",
        providerKindOverride: "koios",
        sentinelServiceOverride: new AiRiskSentinelService({
          config: resolveAiProviderConfig({ AI_PROVIDER: "none" }),
        }),
      },
      async (baseUrl) => {
        // SC012: Requesting DEMO_MANIFEST.policyId while supplying CERT_MANIFEST (different vault!)
        const rMismatch = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              verifyOnChain: true,
              vaultManifest: CERT_MANIFEST, // DIFFERENT VAULT!
              requestedAmountLovelace: "10000000",
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rMismatch.assessment.provenance.primarySource).toBe("UNVERIFIED");
        expect(rMismatch.assessment.provenance.verifiedServerSide).toBe(false);
        expect(
          rMismatch.assessment.provenance.clientDeclaredDiscrepancies.some((d: string) =>
            d.startsWith("VAULT_POLICY_MANIFEST_MISMATCH"),
          ),
        ).toBe(true);
        expect(rMismatch.assessment.onChainValidation.reviewState).not.toBe("READY_FOR_SIGNATURE");

        // SC016: Pure client-declared advisory check -> ADVISORY_ONLY, never READY_FOR_SIGNATURE or PLUTUS_V3_REAL
        const rDecl = await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              requestedAmountLovelace: "15000000",
              remainingMaobLovelace: "100000000",
              vaultCapitalLovelace: "1000000000",
              reviewState: "READY_FOR_SIGNATURE", // Client tries to spoof READY_FOR_SIGNATURE
              evaluationPassed: true,
              skipAi: true,
            }),
          })
        ).json() as { assessment: any };
        expect(rDecl.assessment.onChainValidation.reviewState).toBe("ADVISORY_ONLY");
        expect(rDecl.assessment.onChainValidation.passed).toBe(false);
        expect(rDecl.assessment.onChainValidation.evaluationKind).toBe("OFFCHAIN_PREFLIGHT");
        expect(rDecl.assessment.provenance.breakdown.verifiedTransactionPreflight.verified).toBe(false);
        expect(rDecl.assessment.provenance.breakdown.verifiedWitnessAuthorization.verified).toBe(false);
      },
    );
  });
});

describe("RUN009.01 QA009-03 — Decoupled Async AI, Binding, Invalidation & Bounded Queue (SC019–SC023)", () => {
  it("SC019, SC020, SC021, SC022, SC023: decouples preflight from slow AI, resolves asynchronously, cancels/discards stale results, and enforces queue backpressure", async () => {
    let fetchCount = 0;
    const slowValidAiFetch: FetchLike = async (_url, init) => {
      fetchCount += 1;
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, 180);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new DOMException("Aborted", "AbortError"));
        });
      });
      return new Response(
        JSON.stringify({
          model: "qwen2.5-1.5b-instruct-q4_k_m",
          choices: [
            {
              message: {
                content: JSON.stringify({
                  severity: "LOW",
                  contextualExplanation:
                    "Spend of 15 tADA within 100 tADA remaining MAOB on epoch 1 has insufficient prior history.",
                  detectedPatterns: ["INSUFFICIENT_HISTORY"],
                  evidenceReferences: ["EVID_REQUESTED_AMOUNT", "EVID_MAOB_REMAINING", "INSUFFICIENT_HISTORY"],
                  uncertainties: ["INSUFFICIENT_HISTORY"],
                  recommendation: "ALLOW_UNDER_ONCHAIN_MAOB",
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const svc = new AiRiskSentinelService({
      config: resolveAiProviderConfig({
        AI_PROVIDER: "llama_cpp",
        AI_BASE_URL: "http://127.0.0.1:8088/v1",
        AI_REQUEST_TIMEOUT_MS: "5000",
      }),
      fetchImpl: slowValidAiFetch,
      maxConcurrentAsyncJobs: 1,
      maxAsyncQueueSize: 2,
    });

    // SC019: Immediate return (< 50ms) even though AI takes 180ms
    const t0 = Date.now();
    const { assessment: pending, jobQueued } = svc.assessAsync(makeSampleRiskInput({ requestId: "async_1" }));
    const elapsedImmediate = Date.now() - t0;
    expect(jobQueued).toBe(true);
    expect(elapsedImmediate).toBeLessThan(80);
    expect(pending.aiStatus).toBe("AI_PENDING");
    expect(pending.deterministicScore).toBe(0);

    // SC020: Wait for completion -> AI_AVAILABLE bound to exact fingerprint
    const completed = await svc.waitForAssessment("async_1", 3000);
    expect(completed?.aiStatus).toBe("AI_AVAILABLE");
    expect(completed?.binding.inputFingerprint).toBe(pending.binding.inputFingerprint);
    expect(completed?.aiAssessment.groundingVerified).toBe(true);
    expect(fetchCount).toBeGreaterThanOrEqual(1);

    // SC021: Start assessment for 20 tADA, then supersede/cancel because amount changed to 50 tADA
    const { assessment: staleCandidate } = svc.assessAsync(
      makeSampleRiskInput({ requestId: "async_stale", requestedAmountLovelace: 20_000_000n }),
    );
    expect(staleCandidate.aiStatus).toBe("AI_PENDING");
    // New assessment with different amount on same vault automatically invalidates the prior pending job!
    const { assessment: newer } = svc.assessAsync(
      makeSampleRiskInput({ requestId: "async_newer", requestedAmountLovelace: 50_000_000n }),
    );
    const afterInvalidation = svc.getAssessmentById("async_stale");
    expect(afterInvalidation?.aiStatus).toBe("STALE_ASSESSMENT");
    expect(afterInvalidation?.binding.stale).toBe(true);
    await svc.waitForAssessment(newer.requestId, 3000);
    // Stale assessment MUST remain STALE_ASSESSMENT even after worker settles!
    expect(svc.getAssessmentById("async_stale")?.aiStatus).toBe("STALE_ASSESSMENT");

    // SC022: Emergency recover decoupled immediately even if AI provider is offline
    const offlineSvc = new AiRiskSentinelService({
      config: resolveAiProviderConfig({ AI_PROVIDER: "llama_cpp", AI_BASE_URL: "http://127.0.0.1:8088/v1" }),
      fetchImpl: async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    const tRec = Date.now();
    const { assessment: recPending } = offlineSvc.assessAsync(
      makeSampleRiskInput({
        requestId: "rec_indep",
        operation: "recover",
        connectedAuthority: "RECOVERY_AUTHORITY",
        requiredAuthority: "RECOVERY_AUTHORITY",
        settingsPaused: true,
        remainingMaobLovelace: 0n,
      }),
    );
    expect(Date.now() - tRec).toBeLessThan(80);
    expect(recPending.onChainValidation.reviewState).toBe("READY_FOR_SIGNATURE");
    const recFinal = await offlineSvc.waitForAssessment("rec_indep", 3000);
    expect(recFinal?.aiStatus).toBe("AI_UNAVAILABLE");

    // SC023: Bounded queue backpressure (maxConcurrent=1, maxQueue=2 -> 4th simultaneous job hits backpressure)
    const bpResults = [
      svc.assessAsync(makeSampleRiskInput({ requestId: "bp_1", vaultPolicyId: "1".repeat(56) })),
      svc.assessAsync(makeSampleRiskInput({ requestId: "bp_2", vaultPolicyId: "2".repeat(56) })),
      svc.assessAsync(makeSampleRiskInput({ requestId: "bp_3", vaultPolicyId: "3".repeat(56) })),
      svc.assessAsync(makeSampleRiskInput({ requestId: "bp_4", vaultPolicyId: "4".repeat(56) })),
    ];
    expect(bpResults[3].jobQueued).toBe(false);
    expect(bpResults[3].assessment.aiStatus).toBe("AI_UNAVAILABLE");
    expect(bpResults[3].assessment.aiAssessment.degradedReason).toMatch(/backpressure/i);
    // Cancel pending bp jobs cleanly
    for (const r of bpResults) svc.cancelAssessment(r.assessment.requestId);
  });

  it("SC020 & SC021 (BFF endpoints): polls /api/sentinel/assessment/:id and invalidates on fingerprint or UTxO change", async () => {
    const fastAiFetch: FetchLike = async () => {
      await new Promise((r) => setTimeout(r, 120));
      return new Response(
        JSON.stringify({
          model: "qwen2.5-1.5b-instruct-q4_k_m",
          choices: [
            {
              message: {
                content: JSON.stringify({
                  severity: "LOW",
                  contextualExplanation:
                    "Client-declared spend of 15 tADA within 100 tADA remaining MAOB on epoch 1 with insufficient history.",
                  detectedPatterns: ["INSUFFICIENT_HISTORY"],
                  evidenceReferences: ["EVID_REQUESTED_AMOUNT", "INSUFFICIENT_HISTORY"],
                  uncertainties: ["INSUFFICIENT_HISTORY"],
                  recommendation: "ALLOW_UNDER_ONCHAIN_MAOB",
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const mockProvider = { fetchAddressUTxOs: async () => [] } as unknown as FirewallProvider;
    await withServer(
      {
        providerOverride: mockProvider,
        networkOverride: "devnet",
        providerKindOverride: "yaci",
        sentinelServiceOverride: new AiRiskSentinelService({
          config: resolveAiProviderConfig({ AI_PROVIDER: "llama_cpp", AI_BASE_URL: "http://127.0.0.1:8088/v1" }),
          fetchImpl: fastAiFetch,
        }),
      },
      async (baseUrl) => {
        const initResp = (await (
          await fetch(`${baseUrl}/api/sentinel/assess`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              vaultPolicyId: DEMO_MANIFEST.policyId,
              operation: "spend",
              requestedAmountLovelace: "15000000",
              remainingMaobLovelace: "100000000",
              vaultCapitalLovelace: "1000000000",
              asyncAi: true,
            }),
          })
        ).json()) as { assessment: any };

        expect(initResp.assessment.aiStatus).toBe("AI_PENDING");
        const id = initResp.assessment.requestId;
        const fp = initResp.assessment.binding.inputFingerprint;

        await new Promise((r) => setTimeout(r, 220));
        const pollOk = (await (
          await fetch(`${baseUrl}/api/sentinel/assessment/${encodeURIComponent(id)}?expectedFingerprint=${fp}`)
        ).json()) as { valid: boolean; assessment: any };
        expect(pollOk.valid).toBe(true);
        expect(pollOk.assessment.aiStatus).toBe("AI_AVAILABLE");

        // Poll with altered fingerprint -> invalidated as STALE_ASSESSMENT!
        const pollStale = (await (
          await fetch(`${baseUrl}/api/sentinel/assessment/${encodeURIComponent(id)}?expectedFingerprint=0000000000`)
        ).json()) as { valid: boolean; invalidationReason: string; assessment: any };
        expect(pollStale.valid).toBe(false);
        expect(pollStale.invalidationReason).toMatch(/STALE_ASSESSMENT/);
        expect(pollStale.assessment.aiStatus).toBe("STALE_ASSESSMENT");
      },
    );
  });
});

describe("RUN009.01 QA009-06 — Preventive Rejection Classification Integrity (SC028)", () => {
  it("SC028: classifies BFF preventive rejections as BFF_POLICY_REJECTION (never LEDGER_PHASE1 or VALIDATOR_PHASE2) and distinguishes SDK_REJECTION", async () => {
    expect(classifyError(new Error("Server policy violation: PUBLIC_INSTANCE_PROTECTED")).category).toBe(
      "BFF_POLICY_REJECTION",
    );
    expect(classifyError(new Error("Mesh TxBuilder coin selection failed")).category).toBe(
      "SDK_REJECTION",
    );
    expect(classifyError(new Error("Script evaluation failed: Plutus script failed")).category).toBe(
      "VALIDATOR_PHASE2",
    );
    expect(classifyError(new Error("BadInputsUTxO: all inputs are spent")).category).toBe(
      "LEDGER_PHASE1",
    );

    // BFF stale wallet UTxO preventive rejection MUST be BFF_POLICY_REJECTION (not LEDGER_PHASE1)
    const liveUtxo = {
      input: { txHash: "a".repeat(64), outputIndex: 0 },
      output: { address: ADDR_A, amount: [{ unit: "lovelace", quantity: "50000000" }] },
    };
    const staleUtxo = {
      input: { txHash: "b".repeat(64), outputIndex: 0 },
      output: { address: ADDR_A, amount: [{ unit: "lovelace", quantity: "10000000" }] },
    };
    const mockProvider = {
      fetchAddressUTxOs: async () => [liveUtxo],
    } as unknown as FirewallProvider;

    await withServer(
      { providerOverride: mockProvider, networkOverride: "devnet", providerKindOverride: "yaci" },
      async (baseUrl) => {
        const res = await fetch(`${baseUrl}/api/tx/preflight`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            operation: "deposit",
            payerAddress: ADDR_A,
            amountLovelace: "5000000",
            walletUtxoCborHexes: [encodeUtxoToCip30Cbor(liveUtxo), encodeUtxoToCip30Cbor(staleUtxo)],
          }),
        });
        expect(res.status).toBe(409);
        const body = (await res.json()) as { category?: string; rejectionLayer?: string };
        expect(body.category).toBe("BFF_POLICY_REJECTION");
        expect(body.rejectionLayer).toBe("BFF_PREVENTIVE");
      },
    );
  });
});
