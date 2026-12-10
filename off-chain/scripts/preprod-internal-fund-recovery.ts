// Internal Preprod funding fallback (CP042.03 / RUN006-OBS-LACE-001):
// Transfers 30 tADA from renewal_authority to recovery_authority using MeshJS
// and authenticated Koios Preprod, avoiding Lace stale-UTxO UI cache without
// touching Lace seed or triggering any new Lace movement.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

import { MeshWallet, output, TxBuilder } from "@meshsdk/core";

import {
  createFirewallProvider,
  executeTxLifecycle,
  utxoLovelace,
  verifyPreprodNetwork,
} from "../src/index.js";

const ADA = 1_000_000n;
const CUSTODY_DIR =
  process.env.DEVEX_CUSTODY_DIR ?? join(homedir(), ".devex-run006-custody");
const AUTHORITIES_FILE = join(CUSTODY_DIR, "authorities.json");
const KOIOS_ENV_FILE = join(CUSTODY_DIR, "koios.env");
const EVIDENCE_LOGS =
  "/home/pabme/devex-hackathon-2026/evidence/run006/logs";

function loadKoiosToken(): string {
  const envTok = (process.env.KOIOS_API_TOKEN ?? "").trim();
  if (envTok) return envTok;
  if (existsSync(KOIOS_ENV_FILE)) {
    const m = /^KOIOS_API_TOKEN=(.+)$/m.exec(readFileSync(KOIOS_ENV_FILE, "utf-8"));
    if (m?.[1]?.trim()) return m[1].trim();
  }
  throw new Error("KOIOS_API_TOKEN missing");
}

async function sumLovelace(
  provider: ReturnType<typeof createFirewallProvider>,
  address: string,
): Promise<bigint> {
  const utxos = await provider.fetchAddressUTxOs(address);
  return utxos.reduce((acc, u) => acc + utxoLovelace(u), 0n);
}

async function main() {
  const token = loadKoiosToken();
  const provider = createFirewallProvider({
    kind: "koios",
    network: "preprod",
    token,
    requireAuth: true,
  });

  const net = await verifyPreprodNetwork(provider, "koios");
  const store = JSON.parse(readFileSync(AUTHORITIES_FILE, "utf-8")) as {
    roles: Record<string, { words: string[]; address: string; pubKeyHash: string }>;
  };

  const renEntry = store.roles.renewal_authority;
  const recEntry = store.roles.recovery_authority;
  const opEntry = store.roles.operator;
  const setEntry = store.roles.settings_authority;

  const renBefore = await sumLovelace(provider, renEntry.address);
  const recBefore = await sumLovelace(provider, recEntry.address);
  const opBefore = await sumLovelace(provider, opEntry.address);
  const setBefore = await sumLovelace(provider, setEntry.address);

  console.log("Pre-transfer balances (lovelace):", {
    renewal_authority: renBefore.toString(),
    recovery_authority: recBefore.toString(),
    operator: opBefore.toString(),
    settings_authority: setBefore.toString(),
  });

  if (recBefore >= 30n * ADA) {
    console.log("recovery_authority already funded (>= 30 tADA); skipping duplicate transfer.");
    return;
  }

  // Verify renewal_authority retains >= 2,050 tADA after sending 30 tADA + ~0.2 tADA fee
  const transferAmount = 30n * ADA;
  const minPostBalance = 2050n * ADA;
  if (renBefore - transferAmount - 1n * ADA < minPostBalance) {
    throw new Error(
      `Insufficient renewal_authority buffer: has ${renBefore}, cannot send ${transferAmount} and retain >= ${minPostBalance}`,
    );
  }

  const renewalWallet = new MeshWallet({
    networkId: 0,
    fetcher: provider,
    submitter: provider,
    key: { type: "mnemonic", words: renEntry.words },
  });
  await renewalWallet.init();

  const builder = new TxBuilder({ network: "preprod", provider });
  const built = await builder.build(
    [
      output({
        address: recEntry.address,
        value: { lovelace: transferAmount },
        label: "internalFundRecoveryAuthority",
      }),
    ],
    { payer: renewalWallet },
  );

  const report = await executeTxLifecycle({
    built,
    provider,
    expectedIndexedAddress: recEntry.address,
    expectedPayerAddress: renEntry.address,
    maxPolls: 60,
    initialDelayMs: 5_000,
    maxDelayMs: 12_000,
  });

  if (report.state !== "INDEXED" && report.state !== "CONFIRMED") {
    throw new Error(`Internal funding tx failed: ${report.state} ${report.error?.sanitizedMessage ?? ""}`);
  }

  const renAfter = await sumLovelace(provider, renEntry.address);
  const recAfter = await sumLovelace(provider, recEntry.address);

  const record = {
    incidentId: "RUN006-OBS-LACE-001",
    executedAtUtc: new Date().toISOString(),
    network: { name: "preprod", magic: net.networkMagic, tipHeightBefore: net.tip.height },
    fromRole: "renewal_authority",
    fromAddress: renEntry.address,
    toRole: "recovery_authority",
    toAddress: recEntry.address,
    amountLovelace: transferAmount.toString(),
    txHash: report.txHash,
    blockHash: report.blockHash,
    blockHeight: report.blockHeight,
    slot: report.slot,
    feeLovelace: report.feeLovelace,
    renewalBeforeLovelace: renBefore.toString(),
    renewalAfterLovelace: renAfter.toString(),
    recoveryBeforeLovelace: recBefore.toString(),
    recoveryAfterLovelace: recAfter.toString(),
    conservationExact:
      renBefore - renAfter === transferAmount + BigInt(report.feeLovelace ?? "0") &&
      recAfter - recBefore === transferAmount,
  };

  mkdirSync(EVIDENCE_LOGS, { recursive: true });
  writeFileSync(
    resolve(EVIDENCE_LOGS, "internal_funding_recovery.json"),
    JSON.stringify(record, null, 2) + "\n",
  );
  console.log("=== INTERNAL FUNDING CONFIRMED ===");
  console.log(JSON.stringify(record, null, 2));
}

main().catch((err) => {
  console.error("Internal funding failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
