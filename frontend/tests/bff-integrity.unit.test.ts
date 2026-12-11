import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  encodeUtxoToCip30Cbor,
  type FirewallProvider,
} from "ai-financial-firewall-off-chain";

import { createApp, DEMO_MANIFEST, SETTINGS_MANIFEST } from "../server/index.js";

const OP_ADDR =
  "addr_test1qqf9a7fun94zyq0ks4dhftfv4qu5zt0r45cfa8z2m7zchyxarwvkeegacecss56lhcyjrpm7r8ndd7swhw9s4qr9z45s3sdxd9";
const ALT_ADDR =
  "addr_test1qrzh8e928hvyycm7j5tm838dmrpsd88q2u9nf8066uqpdvdaman5hm9q95wrpg49dpkkpkl2rd5dwjlxq0v5wjkslpwslze9ux";

const VALID_UTXO = {
  input: { txHash: "11".repeat(32), outputIndex: 0 },
  output: {
    address: OP_ADDR,
    amount: [{ unit: "lovelace", quantity: "10000000" }],
  },
};
const VALID_OP_UTXO = {
  input: { txHash: "22".repeat(32), outputIndex: 1 },
  output: {
    address: OP_ADDR,
    amount: [{ unit: "lovelace", quantity: "500000000" }],
  },
};
const STALE_UTXO = {
  input: { txHash: "99".repeat(32), outputIndex: 0 },
  output: {
    address: OP_ADDR,
    amount: [{ unit: "lovelace", quantity: "7749662926" }],
  },
};

describe("QA007-02 & QA007-05: BFF Pre-Submission Integrity, Server-Side Preprod Protection & Instrumented Zero Provider Calls", () => {
  let server: Server;
  let baseUrl = "";
  let submitTxCalls = 0;
  let liveProviderUtxos = [VALID_UTXO, VALID_OP_UTXO];

  const instrumentedProvider = {
    fetchAddressUTxOs: async (addr: string) =>
      addr === OP_ADDR ? liveProviderUtxos : [],
    fetchProtocolParameters: async () => ({
      minFeeA: 44,
      minFeeB: 155381,
      maxTxSize: 16384,
      maxValSize: 5000,
      keyDeposit: 2000000,
      poolDeposit: 500000000,
      priceMem: 0.0577,
      priceStep: 0.0000721,
      maxTxExMem: 17500000,
      maxTxExSteps: 10000000000,
      collateralPercent: 150,
      maxCollateralInputs: 3,
      coinsPerUtxoSize: 4310,
      costModels: {},
    }),
    submitTx: async (_cbor: string) => {
      submitTxCalls += 1;
      return "ff".repeat(32);
    },
    get: async () => ({}),
  } as unknown as FirewallProvider;

  beforeAll(async () => {
    const { app } = createApp({
      providerOverride: instrumentedProvider,
      networkOverride: "preprod",
      providerKindOverride: "koios",
    });
    await new Promise<void>((resolve) => {
      server = app.listen(0, "127.0.0.1", () => {
        const addr = server.address() as { port: number };
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("FC009: rejects direct /api/tx/submit without valid preflightId BEFORE calling provider (submitTxCalls === 0)", async () => {
    submitTxCalls = 0;

    // Missing preflightId
    const r1 = await fetch(`${baseUrl}/api/tx/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ signedTxCbor: "84a30081825820" + "aa".repeat(40) }),
    });
    expect(r1.status).toBe(400);
    const j1 = (await r1.json()) as { code?: string };
    expect(j1.code).toBe("PREFLIGHT_REQUIRED");

    // Unknown/fabricated preflightId
    const r2 = await fetch(`${baseUrl}/api/tx/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        preflightId: "pf_forged_nonexistent",
        signedTxCbor: "84a30081825820" + "aa".repeat(40),
      }),
    });
    expect(r2.status).toBe(409);
    const j2 = (await r2.json()) as { code?: string };
    expect(j2.code).toBe("PREFLIGHT_NOT_FOUND");

    // Critical QA007-02 proof: provider.submitTx was NEVER invoked!
    expect(submitTxCalls).toBe(0);
  });

  it("FC010: unconditionally blocks mutation of public Preprod Demo Vault & Settings server-side regardless of client flags (submitTxCalls === 0)", async () => {
    submitTxCalls = 0;

    // Attempt Spend on public Preprod Demo Vault passing spoofed client flags
    const rDemo = await fetch(`${baseUrl}/api/tx/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        operation: "spend",
        targetScope: "custom_spoofed",
        isPublicDemoProtected: false,
        payerAddress: OP_ADDR,
        vaultManifest: DEMO_MANIFEST,
        settingsManifest: SETTINGS_MANIFEST,
        amountLovelace: "10000000",
        recipientAddress: ALT_ADDR,
      }),
    });
    expect(rDemo.status).toBe(403);
    const jDemo = (await rDemo.json()) as { code?: string };
    expect(jDemo.code).toBe("PUBLIC_INSTANCE_PROTECTED");

    // Attempt Settings Propose on public Preprod Settings
    const rSettings = await fetch(`${baseUrl}/api/tx/preflight`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        operation: "settings_propose",
        payerAddress: OP_ADDR,
        settingsManifest: SETTINGS_MANIFEST,
        paused: true,
      }),
    });
    expect(rSettings.status).toBe(403);
    const jSettings = (await rSettings.json()) as { code?: string };
    expect(jSettings.code).toBe("PUBLIC_SETTINGS_PROTECTED");

    expect(submitTxCalls).toBe(0);
  });

  it("FC021: detects mixed valid + stale CBOR UTxOs (reproducing RUN006-OBS-LACE-001) via /api/wallet/reconcile", async () => {
    liveProviderUtxos = [VALID_UTXO, VALID_OP_UTXO];
    const validCbor = encodeUtxoToCip30Cbor(VALID_UTXO);
    const staleCbor = encodeUtxoToCip30Cbor(STALE_UTXO);

    const resp = await fetch(`${baseUrl}/api/wallet/reconcile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        addresses: [OP_ADDR, ALT_ADDR],
        walletUtxoCborHexes: [validCbor, staleCbor],
      }),
    });
    expect(resp.status).toBe(200);
    const data = (await resp.json()) as {
      reconciled: boolean;
      mixedValidAndStale: boolean;
      validRefs: string[];
      staleRefs: string[];
      reason: string;
    };
    expect(data.reconciled).toBe(false);
    expect(data.mixedValidAndStale).toBe(true);
    expect(data.validRefs).toEqual([`${"11".repeat(32)}#0`]);
    expect(data.staleRefs).toEqual([`${"99".repeat(32)}#0`]);
    expect(data.reason).toContain("RUN006-OBS-LACE-001");
  });

  it("FC022: detects Preview/Preprod mismatch when wallet reports Testnet UTxOs absent from Preprod", async () => {
    liveProviderUtxos = [];
    const previewCbor = encodeUtxoToCip30Cbor(STALE_UTXO);

    const resp = await fetch(`${baseUrl}/api/wallet/reconcile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        addresses: [OP_ADDR],
        walletUtxoCborHexes: [previewCbor],
      }),
    });
    expect(resp.status).toBe(200);
    const data = (await resp.json()) as {
      reconciled: boolean;
      previewPreprodMismatch: boolean;
      reason: string;
    };
    expect(data.reconciled).toBe(false);
    expect(data.previewPreprodMismatch).toBe(true);
    expect(data.reason).toContain("Preview vs Preprod");
  });
});
