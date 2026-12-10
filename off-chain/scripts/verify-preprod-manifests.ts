// Public read-only verifier for deployments/preprod/*.json manifests.
// Re-derives script hashes & addresses from public parameters, queries live
// Preprod state via MeshJS KoiosProvider AND independent Koios REST endpoints,
// and reconciles both sources (PP015, PP036, PP037, PP038).
// Requires ZERO private keys or mnemonics.
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

import {
  createFirewallProvider,
  verifyDeploymentManifest,
  verifyPreprodNetwork,
  verifySettingsManifestDerivation,
  type SettingsManifest,
  type VaultDeploymentManifest,
} from "../src/index.js";

const REPO_ROOT = resolve(process.cwd(), "..");
const DEPLOYMENTS_DIR = resolve(REPO_ROOT, "deployments", "preprod");
const KOIOS_ENV_FILE = join(
  process.env.DEVEX_CUSTODY_DIR ?? join(homedir(), ".devex-run006-custody"),
  "koios.env",
);

function getOptionalKoiosToken(): string {
  const envTok = (process.env.KOIOS_API_TOKEN ?? "").trim();
  if (envTok) return envTok;
  if (existsSync(KOIOS_ENV_FILE)) {
    const raw = readFileSync(KOIOS_ENV_FILE, "utf-8");
    const m = /^KOIOS_API_TOKEN=(.+)$/m.exec(raw);
    if (m?.[1]?.trim()) return m[1].trim();
  }
  return "";
}

async function main() {
  const token = getOptionalKoiosToken();
  const provider = createFirewallProvider({
    kind: "koios",
    network: "preprod",
    token,
    requireAuth: false,
  });

  const net = await verifyPreprodNetwork(provider, "koios");

  const settingsManifest = JSON.parse(
    readFileSync(resolve(DEPLOYMENTS_DIR, "settings.json"), "utf-8"),
  ) as SettingsManifest;
  const certManifest = JSON.parse(
    readFileSync(resolve(DEPLOYMENTS_DIR, "certification-vault.json"), "utf-8"),
  ) as VaultDeploymentManifest;
  const demoManifest = JSON.parse(
    readFileSync(resolve(DEPLOYMENTS_DIR, "demo-vault.json"), "utf-8"),
  ) as VaultDeploymentManifest;

  const settingsRes = verifySettingsManifestDerivation(settingsManifest);
  const certRes = await verifyDeploymentManifest(certManifest, { provider, network: "preprod" });
  const demoRes = await verifyDeploymentManifest(demoManifest, { provider, network: "preprod" });

  // Independent direct Koios REST cross-check (PP037)
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const restDemoResp = await fetch("https://preprod.koios.rest/api/v1/address_info", {
    method: "POST",
    headers,
    body: JSON.stringify({ _addresses: [demoManifest.vaultAddress] }),
  });
  const restDemoJson = (await restDemoResp.json()) as Array<{
    balance?: string;
    utxo_set?: Array<{ tx_hash: string; tx_index: number; value: string }>;
  }>;
  const restDemoBalance = restDemoJson?.[0]?.balance ?? "0";
  const restDemoMatchesMesh =
    demoRes.liveState !== null &&
    demoRes.liveState !== undefined &&
    restDemoBalance === demoRes.liveState.lovelace;

  const summary = {
    verifiedAtUtc: new Date().toISOString(),
    network: { magic: net.networkMagic, epoch: net.tip.epoch, height: net.tip.height },
    settings: settingsRes,
    certificationVault: certRes,
    demoVault: demoRes,
    restVsMeshReconciliation: {
      restHttpStatus: restDemoResp.status,
      restDemoVaultBalanceLovelace: restDemoBalance,
      meshDemoVaultBalanceLovelace: demoRes.liveState?.lovelace ?? "0",
      matches: restDemoMatchesMesh,
    },
    allPassed: settingsRes.ok && certRes.ok && demoRes.ok && restDemoMatchesMesh,
  };

  console.log(
    JSON.stringify(
      summary,
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
      2,
    ),
  );
  if (!summary.allPassed) process.exit(1);
}

main().catch((err) => {
  console.error("Manifest verification failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
