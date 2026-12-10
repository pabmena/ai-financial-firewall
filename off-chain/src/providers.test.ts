import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { KoiosProvider, BlockfrostProvider, YaciProvider, MeshWallet, deserializeAddress } from "@meshsdk/core";

import {
  classifyError,
  createFirewallProvider,
  DEFAULT_STATE_TOKEN_NAME_HEX,
  expectClassifiedRejection,
  FinancialFirewallContract,
  sanitizeErrorMessage,
  validateNetworkGate,
  verifyDeploymentManifest,
  type FirewallConfig,
  type VaultDeploymentManifest,
} from "./index.js";

const here = dirname(fileURLToPath(import.meta.url));

describe("RUN006 Network Gate, Providers, Error Classifier & Manifest Verification", () => {
  it("PP005: strictly rejects Preview network configuration", () => {
    expect(() => validateNetworkGate("preview")).toThrow(/Preview is rejected/);
    expect(() =>
      createFirewallProvider({
        kind: "koios",
        network: "preview" as never,
        token: "dummy",
      }),
    ).toThrow(/Preview is rejected/);
  });

  it("PP006: strictly rejects Mainnet configuration unconditionally", () => {
    expect(() => validateNetworkGate("mainnet")).toThrow(/Mainnet is strictly prohibited/);
    expect(() =>
      createFirewallProvider({
        kind: "blockfrost",
        network: "preprod",
        projectId: "mainnet1234567890",
      }),
    ).toThrow(/Network gate violation/);
  });

  it("PP014: constructs Koios, Blockfrost, and Yaci providers with explicit validation", () => {
    const koios = createFirewallProvider({
      kind: "koios",
      network: "preprod",
      token: "test_token_placeholder",
      requireAuth: true,
    });
    expect(koios).toBeInstanceOf(KoiosProvider);

    expect(() =>
      createFirewallProvider({
        kind: "koios",
        network: "preprod",
        token: "",
        requireAuth: true,
      }),
    ).toThrow(/requires a valid KOIOS_API_TOKEN/);

    const bf = createFirewallProvider({
      kind: "blockfrost",
      network: "preprod",
      projectId: "preprod_dummy_project_id",
    });
    expect(bf).toBeInstanceOf(BlockfrostProvider);

    const yaci = createFirewallProvider({
      kind: "yaci",
      network: "devnet",
      url: "http://localhost:8080/api/v1/",
    });
    expect(yaci).toBeInstanceOf(YaciProvider);
  });

  it("OBS01: classifies all rejection categories accurately and redacts secrets", async () => {
    expect(
      classifyError(new Error('spend "vaultSpend": script evaluation failed: Error evaluated')).category,
    ).toBe("VALIDATOR_PHASE2");
    expect(
      classifyError(new Error("All inputs are spent (BadInputsUTxO)")).category,
    ).toBe("LEDGER_PHASE1");
    expect(
      classifyError(new Error("the ledger refused the transaction, and no delivery went through")).category,
    ).toBe("LEDGER_PHASE1");
    expect(
      classifyError(new Error("Network gate violation: Mainnet is strictly prohibited")).category,
    ).toBe("OFFCHAIN_VALIDATION");
    expect(
      classifyError(new Error("Insufficient ADA to cover min UTxO")).category,
    ).toBe("INSUFFICIENT_FUNDS");
    expect(
      classifyError(new Error("Request timed out after 30000ms")).category,
    ).toBe("NETWORK_TIMEOUT");
    expect(
      classifyError({ status: 429, message: "Rate limited" }).category,
    ).toBe("PROVIDER_ERROR");
    expect(
      classifyError(new Error("Something completely unexpected")).category,
    ).toBe("UNKNOWN");

    const redacted = sanitizeErrorMessage(
      "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
    );
    expect(redacted).not.toContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");
    expect(redacted).toContain("[REDACTED]");

    // Network error must NEVER pass an expectation for VALIDATOR_PHASE2
    await expect(
      expectClassifiedRejection(
        async () => {
          throw new Error("Request timed out after 30000ms");
        },
        "VALIDATOR_PHASE2",
      ),
    ).rejects.toThrow(/Expected rejection category \[VALIDATOR_PHASE2\] but got NETWORK_TIMEOUT/);
  });

  it("PP038: verifies authentic deployment manifest and detects tampered identifiers", async () => {
    const mkKey = async () => {
      const brewed = MeshWallet.brew();
      const words = Array.isArray(brewed) ? brewed : String(brewed).split(" ");
      const w = new MeshWallet({ networkId: 0, key: { type: "mnemonic", words } });
      await w.init();
      const addr = await w.getChangeAddress();
      return { addr, hash: deserializeAddress(addr).pubKeyHash };
    };
    const [op, ren, rec, dest] = await Promise.all([mkKey(), mkKey(), mkKey(), mkKey()]);

    const config: FirewallConfig = {
      seedUtxo: { txHash: "b".repeat(64), outputIndex: 0 },
      stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
      operator: { kind: "key", hash: op.hash },
      renewalAuthority: { kind: "key", hash: ren.hash },
      recoveryAuthority: { kind: "key", hash: rec.hash },
      recoveryDestination: dest.addr,
      settingsPolicyId: "1".repeat(56),
      settingsTokenNameHex: "73657474696e6773",
    };

    const contract = new FinancialFirewallContract({
      provider: {} as never,
      network: "preprod",
    });
    const scripts = contract.getScripts(config);

    const manifest: VaultDeploymentManifest = {
      schemaVersion: "1.0.0",
      instanceRole: "demo_vault",
      network: "preprod",
      networkMagic: 1,
      deployedAtUtc: "2026-12-10T18:00:00Z",
      sourceCommit: "81dc505e6e7e9779723a1d67e7bb14eb833d9299",
      blueprintSha256: "0".repeat(64),
      unparameterizedScriptHash: "7c6b614ed81db652e7e299d276aa974fcec4eeab88f0e5949a22dade",
      policyId: scripts.policyId,
      scriptHash: scripts.scriptHash,
      vaultAddress: scripts.vaultAddress,
      stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
      stateAssetUnit: scripts.stateAssetUnit,
      seedUtxo: config.seedUtxo,
      roles: {
        operatorKeyHash: op.hash,
        renewalAuthorityKeyHash: ren.hash,
        recoveryAuthorityKeyHash: rec.hash,
        recoveryDestinationAddress: dest.addr,
      },
      settings: {
        policyId: config.settingsPolicyId,
        tokenNameHex: config.settingsTokenNameHex,
        scriptAddress: "addr_test1wexample",
      },
      initialCapitalLovelace: "1000000000",
      initialBudgetLovelace: "100000000",
      initializationTxHash: "c".repeat(64),
      status: "ACTIVE",
      representativeTxs: {},
    };

    const okRes = await verifyDeploymentManifest(manifest);
    expect(okRes.ok).toBe(true);

    const tampered = await verifyDeploymentManifest({
      ...manifest,
      policyId: "f".repeat(56),
    });
    expect(tampered.ok).toBe(false);
    expect(tampered.checks.derivedPolicyMatches).toBe(false);
  });

  it("keeps the browser-facing root entrypoint free of Node-only imports and testing overrides", () => {
    const rootSrc = readFileSync(resolve(here, "index.ts"), "utf-8");
    const firewallIndexSrc = readFileSync(resolve(here, "firewall", "index.ts"), "utf-8");
    const browserModules = [
      "index.ts",
      "contract.ts",
      "settings.ts",
      "firewall/index.ts",
      "firewall/types.ts",
      "firewall/errors.ts",
      "firewall/providers.ts",
      "firewall/lifecycle.ts",
      "firewall/contract.ts",
      "firewall/manifest.ts",
      "firewall/vault-service.ts",
    ];
    for (const rel of browserModules) {
      const src = readFileSync(resolve(here, rel), "utf-8");
      expect(src, `${rel} must not import node:fs`).not.toMatch(/from\s+["']node:fs["']/);
      expect(src, `${rel} must not import dotenv`).not.toMatch(/from\s+["']dotenv["']/);
    }
    expect(rootSrc).not.toContain("testing");
    expect(firewallIndexSrc).not.toContain("testing");
  });
});
