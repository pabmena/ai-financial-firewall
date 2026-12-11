import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import cors from "cors";
import dotenv from "dotenv";
import express from "express";

import {
  assembleSignedTxFromWitnessSet,
  assessCollateralSafety,
  classifyError,
  createFirewallProvider,
  decodeCip30UtxoCbor,
  DEFAULT_STATE_TOKEN_NAME_HEX,
  FinancialFirewallContract,
  FirewallVaultService,
  getChainTimeMs,
  inspectTransactionCbor,
  launchSettings,
  manifestToFirewallConfig,
  ProtocolSettings,
  safeJsonStringify,
  sanitizeErrorMessage,
  settingsRefFor,
  TxIntegrityError,
  validateNetworkGate,
  verifyDeploymentManifest,
  verifyPreprodNetwork,
  verifySettingsManifestDerivation,
  verifySignedTxBeforeSubmission,
  type FirewallConfig,
  type FirewallProvider,
  type SettingsManifest,
  type VaultDeploymentManifest,
} from "ai-financial-firewall-off-chain";

import { resolveNetwork } from "ai-financial-firewall-off-chain/node";
import type {
  AuthorityRole,
  DataProvenance,
  EvidenceProvenanceBreakdown,
  ReviewState,
  RiskAssessmentResult,
  VaultRolesPublic,
} from "../src/domain/types.js";
import {
  PreflightSessionStore,
  PreflightStoreSaturatedError,
} from "./preflight-store.js";
import {
  AiRiskSentinelService,
  COMPETITIVE_DEMO_SCENARIOS,
} from "./risk/sentinel-service.js";
import { resolveAiProviderConfig } from "./risk/ai-provider.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIR = path.resolve(__dirname, "..");
const REPO_DIR = path.resolve(FRONTEND_DIR, "..");

dotenv.config({ path: path.join(FRONTEND_DIR, ".env") });
dotenv.config({ path: path.join(REPO_DIR, "off-chain", ".env") });

const CUSTODY_KOIOS_ENV = "/home/pabme/.devex-run006-custody/koios.env";
if (!process.env.KOIOS_API_TOKEN && fs.existsSync(CUSTODY_KOIOS_ENV)) {
  dotenv.config({ path: CUSTODY_KOIOS_ENV });
}

const PORT = Number(process.env.BFF_PORT ?? 4310);

function loadJsonFile<T>(relPath: string): T {
  const full = path.join(REPO_DIR, relPath);
  return JSON.parse(fs.readFileSync(full, "utf8")) as T;
}

export const SETTINGS_MANIFEST = loadJsonFile<SettingsManifest>("deployments/preprod/settings.json");
export const CERT_MANIFEST = loadJsonFile<VaultDeploymentManifest>("deployments/preprod/certification-vault.json");
export const DEMO_MANIFEST = loadJsonFile<VaultDeploymentManifest>("deployments/preprod/demo-vault.json");

const HISTORICAL_CERTIFICATION_JOURNEY = [
  { step: 1, operation: "Initialize", epoch: 1, deltaAda: "+1,000", capitalAfterAda: "1,000", maobAfterAda: "100", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.initialize },
  { step: 2, operation: "Spend 40 tADA", epoch: 1, deltaAda: "-40", capitalAfterAda: "960", maobAfterAda: "60", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.spend1_40 },
  { step: 3, operation: "Spend 35 tADA", epoch: 1, deltaAda: "-35", capitalAfterAda: "925", maobAfterAda: "25", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.spend2_35 },
  { step: 4, operation: "Spend 30 tADA (> MAOB)", epoch: 1, deltaAda: "0", capitalAfterAda: "925", maobAfterAda: "25", status: "REJECTED_PHASE2_NOT_SUBMITTED", txHash: null },
  { step: 5, operation: "Spend 25 tADA (Exact)", epoch: 1, deltaAda: "-25", capitalAfterAda: "900", maobAfterAda: "0", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.spend4_25 },
  { step: 6, operation: "Spend 1 tADA (MAOB=0)", epoch: 1, deltaAda: "0", capitalAfterAda: "900", maobAfterAda: "0", status: "REJECTED_PHASE2_NOT_SUBMITTED", txHash: null },
  { step: 7, operation: "Renew by Operator", epoch: 1, deltaAda: "0", capitalAfterAda: "900", maobAfterAda: "0", status: "REJECTED_PHASE2_NOT_SUBMITTED", txHash: null },
  { step: 8, operation: "Deposit +50 tADA", epoch: 1, deltaAda: "+50", capitalAfterAda: "950", maobAfterAda: "0", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.deposit_50 },
  { step: 9, operation: "RenewBudget 80 tADA", epoch: 2, deltaAda: "0", capitalAfterAda: "950", maobAfterAda: "80", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.renew_epoch2_80 },
  { step: 10, operation: "Spend 20 tADA (Epoch 2)", epoch: 2, deltaAda: "-20", capitalAfterAda: "930", maobAfterAda: "60", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.spend5_20 },
  { step: 11, operation: "Spend 10 tADA (Paused, MAOB=60)", epoch: 2, deltaAda: "0", capitalAfterAda: "930", maobAfterAda: "60", status: "REJECTED_PHASE2_NOT_SUBMITTED", txHash: null },
  { step: 12, operation: "Spend 60 tADA (Exhaust E2)", epoch: 2, deltaAda: "-60", capitalAfterAda: "870", maobAfterAda: "0", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.spend6_60 },
  { step: 13, operation: "Recover 870 tADA + Burn NFT (MAOB=0 & Paused)", epoch: 2, deltaAda: "-870", capitalAfterAda: "0", maobAfterAda: "CLOSED", status: "CONFIRMED", txHash: CERT_MANIFEST.representativeTxs.recover_terminal_870 },
];

const TESTNET_ADDR_RE = /^addr_test1[0-9a-z]{20,120}$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX56_RE = /^[0-9a-f]{56}$/i;

function validateTestnetAddress(addr: unknown, label: string): string {
  if (typeof addr !== "string") {
    throw new Error(`${label} must be a Bech32 testnet address string.`);
  }
  const trimmed = addr.trim();
  if (trimmed.startsWith("addr1")) {
    throw new Error(`Network gate violation: Mainnet address rejected for ${label}.`);
  }
  if (!TESTNET_ADDR_RE.test(trimmed)) {
    throw new Error(`Invalid Preprod/Testnet Bech32 address for ${label}.`);
  }
  return trimmed;
}

function validatePositiveLovelace(raw: unknown, label: string): bigint {
  if (typeof raw !== "string" && typeof raw !== "number") {
    throw new Error(`${label} must be a decimal integer lovelace string.`);
  }
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`${label} must be an integer lovelace value (no floating point).`);
  }
  const val = BigInt(s);
  if (val <= 0n) {
    throw new Error(`${label} must be strictly greater than zero.`);
  }
  return val;
}

type ServerTxWallet = Parameters<FinancialFirewallContract["buildSpend"]>[0]["payerWallet"];
type ServerUtxo = Parameters<typeof assessCollateralSafety>[0][number];

function createReadOnlyPayerWallet(params: {
  changeAddress: string;
  utxos: ServerUtxo[];
  collateralUtxo: ServerUtxo;
}): ServerTxWallet {
  // Pure MeshFormatWallet: operational UTxOs first (so seed selection never picks
  // the dedicated collateral UTxO), plus the verified pure-ADA collateral UTxO
  // available for MeshJS v2 automatic Plutus V3 collateral selection.
  return {
    getNetworkId: async () => 0,
    getChangeAddress: async () => params.changeAddress,
    getUtxos: async () => [...params.utxos, params.collateralUtxo],
  } as unknown as ServerTxWallet;
}

type ServerNetworkInput = ConstructorParameters<typeof FinancialFirewallContract>[0]["network"];

function buildDefaultServerProvider(): {
  provider: FirewallProvider;
  activeNetwork: "preprod" | "devnet";
  kind: "koios" | "blockfrost" | "yaci";
  tokenConfigured: boolean;
} {
  const rawNetwork = (process.env.CARDANO_NETWORK ?? "preprod").trim().toLowerCase();
  const rawProvider = (process.env.CARDANO_PROVIDER ?? "koios").trim().toLowerCase();
  const activeNetwork = validateNetworkGate(rawNetwork, { allowDevnet: true });

  if (activeNetwork === "devnet" || rawProvider === "yaci") {
    const url = process.env.YACI_URL ?? "http://127.0.0.1:8080/api/v1";
    const adminUrl = process.env.YACI_ADMIN_URL ?? "http://127.0.0.1:10000";
    return {
      provider: createFirewallProvider({ kind: "yaci", network: "devnet", url, adminUrl }),
      activeNetwork: "devnet",
      kind: "yaci",
      tokenConfigured: true,
    };
  }

  if (rawProvider === "blockfrost") {
    const projectId = (process.env.BLOCKFROST_PROJECT_ID ?? "").trim();
    return {
      provider: createFirewallProvider({ kind: "blockfrost", network: "preprod", projectId }),
      activeNetwork: "preprod",
      kind: "blockfrost",
      tokenConfigured: Boolean(projectId),
    };
  }

  const token = (process.env.KOIOS_API_TOKEN ?? "").trim();
  return {
    provider: createFirewallProvider({ kind: "koios", network: "preprod", token, requireAuth: false }),
    activeNetwork: "preprod",
    kind: "koios",
    tokenConfigured: Boolean(token),
  };
}

export interface CreateAppOptions {
  providerOverride?: FirewallProvider;
  networkOverride?: "preprod" | "devnet";
  providerKindOverride?: "koios" | "blockfrost" | "yaci";
  tokenConfiguredOverride?: boolean;
  preflightTtlMs?: number;
  maxPreflightRecords?: number;
  customNetworkInput?: ServerNetworkInput;
  sentinelServiceOverride?: AiRiskSentinelService;
}

function requiredAuthorityForOperation(op: string): AuthorityRole {
  switch (op) {
    case "renew_budget":
      return "RENEWAL_AUTHORITY";
    case "recover":
      return "RECOVERY_AUTHORITY";
    case "settings_launch":
    case "settings_propose":
    case "settings_apply":
      return "SETTINGS_AUTHORITY";
    case "spend":
    case "deposit":
    default:
      return "OPERATOR";
  }
}

function deriveRoleFromKeyHash(
  keyHash: string | null | undefined,
  roles?: VaultRolesPublic | null,
  settingsAuthKeyHash?: string | null,
): AuthorityRole {
  if (!keyHash || !HEX56_RE.test(keyHash.trim())) return "READ_ONLY";
  const norm = keyHash.trim().toLowerCase();
  if (roles) {
    if (norm === roles.operatorKeyHash.toLowerCase()) return "OPERATOR";
    if (norm === roles.renewalAuthorityKeyHash.toLowerCase()) return "RENEWAL_AUTHORITY";
    if (norm === roles.recoveryAuthorityKeyHash.toLowerCase()) return "RECOVERY_AUTHORITY";
  }
  if (settingsAuthKeyHash && norm === settingsAuthKeyHash.toLowerCase()) {
    return "SETTINGS_AUTHORITY";
  }
  return "UNPRIVILEGED";
}

/**
 * Unconditional server-side guard protecting the certified public Preprod
 * Demo Vault and public Settings instance from mutation (QA007-02 / FC010).
 * Never trusts client-supplied flags.
 */
function assertNotProtectedPublicPreprodTarget(params: {
  activeNetwork: "preprod" | "devnet";
  operation: string;
  vaultAddress?: string | null;
  vaultPolicyId?: string | null;
  settingsAddress?: string | null;
  settingsPolicyId?: string | null;
}): void {
  if (params.activeNetwork !== "preprod") return;

  const isPublicVault =
    params.vaultAddress === DEMO_MANIFEST.vaultAddress ||
    params.vaultPolicyId === DEMO_MANIFEST.policyId ||
    params.vaultAddress === CERT_MANIFEST.vaultAddress ||
    params.vaultPolicyId === CERT_MANIFEST.policyId;

  if (isPublicVault && ["spend", "deposit", "renew_budget", "recover"].includes(params.operation)) {
    throw new TxIntegrityError(
      "PUBLIC_INSTANCE_PROTECTED",
      "Server policy violation: Public Preprod Demo Vault is strictly read-only. Create your own Preprod vault or use local Yaci Devnet to execute mutations.",
    );
  }

  const isPublicSettings =
    params.settingsAddress === SETTINGS_MANIFEST.scriptAddress ||
    params.settingsPolicyId === SETTINGS_MANIFEST.policyId;

  if (isPublicSettings && ["settings_propose", "settings_apply"].includes(params.operation)) {
    throw new TxIntegrityError(
      "PUBLIC_SETTINGS_PROTECTED",
      "Server policy violation: Public Preprod ContractsLibrary Settings is strictly read-only. Launch your own Settings instance or use local Yaci Devnet.",
    );
  }
}

export function createApp(options: CreateAppOptions = {}) {
  const defaults = options.providerOverride
    ? {
        provider: options.providerOverride,
        activeNetwork: options.networkOverride ?? "devnet",
        kind: options.providerKindOverride ?? "yaci",
        tokenConfigured: options.tokenConfiguredOverride ?? true,
      }
    : buildDefaultServerProvider();

  const provider = defaults.provider;
  const ACTIVE_NETWORK = defaults.activeNetwork;
  const PROVIDER_KIND = defaults.kind;
  const tokenConfigured = defaults.tokenConfigured;

  const preflightStore = new PreflightSessionStore(
    options.preflightTtlMs,
    options.maxPreflightRecords,
  );
  const sentinelService = options.sentinelServiceOverride ?? new AiRiskSentinelService();
  let lastLiveVaultPayload: Record<string, unknown> | null = null;
  let cachedDevnetNetwork: ServerNetworkInput | null =
    options.customNetworkInput ?? null;

  const primaryProvenance: DataProvenance =
    ACTIVE_NETWORK === "preprod" ? "ON_CHAIN_CONFIRMED" : "DEVNET_CONFIRMED";

  function parseRoleFromRequest(
    raw: unknown,
    fallback: AuthorityRole,
  ): AuthorityRole {
    if (
      raw === "OPERATOR" ||
      raw === "RENEWAL_AUTHORITY" ||
      raw === "RECOVERY_AUTHORITY" ||
      raw === "SETTINGS_AUTHORITY" ||
      raw === "UNPRIVILEGED" ||
      raw === "READ_ONLY"
    ) {
      return raw;
    }
    return fallback;
  }

  async function getMeshNetworkInput(): Promise<ServerNetworkInput> {
    if (ACTIVE_NETWORK === "preprod") return "preprod";
    if (cachedDevnetNetwork) return cachedDevnetNetwork;
    cachedDevnetNetwork = await resolveNetwork(
      {
        network: "preprod",
        networkId: 0,
        provider: { kind: "yaci", url: process.env.YACI_URL ?? "http://127.0.0.1:8080/api/v1" },
        mnemonic: [],
      },
      provider as unknown as Parameters<typeof resolveNetwork>[1],
    );
    return cachedDevnetNetwork;
  }

  const MAX_RATE_KEYS = 2_000;
  const rateHits = new Map<string, { count: number; resetAt: number }>();
  function rateLimit(req: express.Request, res: express.Response, next: express.NextFunction) {
    const ip = req.ip ?? "127.0.0.1";
    const now = Date.now();
    if (rateHits.size >= MAX_RATE_KEYS) {
      for (const [k, v] of rateHits.entries()) {
        if (v.resetAt < now) rateHits.delete(k);
      }
      if (rateHits.size >= MAX_RATE_KEYS) {
        const oldest = rateHits.keys().next().value;
        if (oldest) rateHits.delete(oldest);
      }
    }
    const entry = rateHits.get(ip);
    if (!entry || entry.resetAt < now) {
      rateHits.set(ip, { count: 1, resetAt: now + 60_000 });
      return next();
    }
    entry.count += 1;
    if (entry.count > 300) {
      return res.status(429).json({
        ok: false,
        error: "Rate limit exceeded on local BFF",
        category: "PROVIDER_ERROR",
      });
    }
    return next();
  }

  const app = express();
  app.disable("x-powered-by");
  app.use(cors({ origin: [/^http:\/\/127\.0\.0\.1:\d+$/, /^http:\/\/localhost:\d+$/] }));
  app.use(express.json({ limit: "512kb" }));
  app.use(rateLimit);

  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    next();
  });

  // 1. Health endpoint
  app.get("/api/health", (_req, res) => {
    res.json({
      ok: true,
      network: ACTIVE_NETWORK,
      networkMagic: ACTIVE_NETWORK === "preprod" ? 1 : 42,
      providerKind: PROVIDER_KIND,
      tokenConfigured,
      serverTimeUtc: new Date().toISOString(),
    });
  });

  // 2. Network status
  app.get("/api/network/status", async (_req, res) => {
    try {
      if (ACTIVE_NETWORK === "preprod" && (PROVIDER_KIND === "koios" || PROVIDER_KIND === "blockfrost")) {
        const verified = await verifyPreprodNetwork(provider, PROVIDER_KIND);
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            source: `Cardano Preprod via ${PROVIDER_KIND.toUpperCase()}`,
            verifiedAtUtc: new Date().toISOString(),
            ...verified,
          }),
        );
      }
      const block = (await provider.get("blocks/latest")) as {
        hash?: string;
        height?: number;
        slot?: number;
        epoch?: number;
        time?: number;
      };
      const protocolParameters = await provider.fetchProtocolParameters();
      return res.type("application/json").send(
        safeJsonStringify({
          ok: true,
          network: "devnet",
          networkMagic: 42,
          networkId: 0,
          providerKind: "yaci",
          source: "Local Yaci DevKit",
          verifiedAtUtc: new Date().toISOString(),
          tip: {
            hash: block?.hash ?? "",
            epoch: Number(block?.epoch ?? 0),
            height: Number(block?.height ?? 0),
            slot: Number(block?.slot ?? 0),
            timeSec: Number(block?.time ?? Math.floor(Date.now() / 1000)),
            era: "Conway",
          },
          protocolParameters,
        }),
      );
    } catch (err) {
      const classified = classifyError(err);
      return res.status(503).json({
        ok: false,
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  async function inspectVaultAndSettings(
    vaultManifest: VaultDeploymentManifest,
    settingsManifest: SettingsManifest,
  ) {
    const netInput = await getMeshNetworkInput();
    const vaultService = new FirewallVaultService({ provider, network: netInput });
    const config = manifestToFirewallConfig(vaultManifest);
    const settingsRef = {
      policyId: settingsManifest.policyId,
      tokenName: settingsManifest.tokenNameHex,
      address: settingsManifest.scriptAddress,
    };

    const [snap, vaultVerify] = await Promise.all([
      vaultService.readVaultSnapshot(config, settingsRef),
      verifyDeploymentManifest(vaultManifest, { provider, network: netInput }),
    ]);
    const settingsVerify = verifySettingsManifestDerivation(settingsManifest);

    // For custom/devnet vaults, ignore Preprod networkMagic mismatch if running on Devnet
    const derivedChecksOk =
      vaultVerify.checks.derivedPolicyMatches &&
      vaultVerify.checks.derivedAddressMatches &&
      vaultVerify.checks.derivedAssetUnitMatches;

    const capital = snap.capitalLovelace;
    const availableMaob = snap.datum?.remainingBudget ?? 0n;
    const ordinaryExposure = availableMaob < capital ? availableMaob : capital;
    const capitalOutsideBudget = capital > ordinaryExposure ? capital - ordinaryExposure : 0n;

    return {
      ok: true,
      stale: false,
      fetchedAtUtc: new Date().toISOString(),
      network: ACTIVE_NETWORK,
      networkMagic: ACTIVE_NETWORK === "preprod" ? 1 : 42,
      source:
        ACTIVE_NETWORK === "preprod"
          ? `Cardano Preprod (${PROVIDER_KIND.toUpperCase()} Live)`
          : "Local Yaci DevKit (Live)",
      isPublicDemoInstance:
        ACTIVE_NETWORK === "preprod" && vaultManifest.policyId === DEMO_MANIFEST.policyId,
      isPublicSettingsInstance:
        ACTIVE_NETWORK === "preprod" && settingsManifest.policyId === SETTINGS_MANIFEST.policyId,
      demoVault: {
        active: snap.active,
        status: snap.active ? "ACTIVE" : "CLOSED",
        policyId: snap.scripts.policyId,
        scriptHash: snap.scripts.scriptHash,
        vaultAddress: snap.scripts.vaultAddress,
        stateAssetUnit: snap.scripts.stateAssetUnit,
        utxoRef: snap.utxoRef,
        capitalLovelace: capital.toString(),
        initialBudgetLovelace: (snap.datum?.initialBudget ?? 0n).toString(),
        remainingBudgetLovelace: availableMaob.toString(),
        authorizationEpoch: (snap.datum?.epoch ?? 0n).toString(),
        stateVersion: (snap.datum?.stateVersion ?? 0n).toString(),
        ordinaryExposureLovelace: ordinaryExposure.toString(),
        capitalOutsideBudgetLovelace: capitalOutsideBudget.toString(),
        roles: vaultManifest.roles,
        manifestVerification: {
          ...vaultVerify,
          ok: ACTIVE_NETWORK === "devnet" ? derivedChecksOk : vaultVerify.ok,
        },
      },
      settings: {
        policyId: settingsManifest.policyId,
        tokenNameHex: settingsManifest.tokenNameHex,
        scriptAddress: settingsManifest.scriptAddress,
        authKeyHash: settingsManifest.authKeyHash,
        applyDelayMs: settingsManifest.applyDelayMs,
        utxoRef: snap.settingsUtxoRef,
        paused: snap.settings?.paused ?? null,
        pending: snap.settings?.pending ?? null,
        status:
          snap.settings === null
            ? "UNKNOWN"
            : snap.settings.paused
              ? "PAUSED"
              : "OPERATIONAL",
        manifestVerification:
          ACTIVE_NETWORK === "devnet"
            ? { ok: settingsVerify.errors.every((e) => e.includes("Preprod")), errors: [] }
            : settingsVerify,
      },
    };
  }

  // 3. Default live Preprod Demo Vault + Settings + Certification Vault
  app.get("/api/vaults/live", async (_req, res) => {
    try {
      const inspected = await inspectVaultAndSettings(DEMO_MANIFEST, SETTINGS_MANIFEST);
      const netInput = await getMeshNetworkInput();
      const certVerify = await verifyDeploymentManifest(CERT_MANIFEST, {
        provider,
        network: netInput,
      });

      const payload = {
        ...inspected,
        certificationVault: {
          status: CERT_MANIFEST.status,
          policyId: CERT_MANIFEST.policyId,
          vaultAddress: CERT_MANIFEST.vaultAddress,
          manifestVerification: certVerify,
        },
      };

      lastLiveVaultPayload = payload;
      return res.type("application/json").send(safeJsonStringify(payload));
    } catch (err) {
      const classified = classifyError(err);
      return res.status(503).type("application/json").send(
        safeJsonStringify({
          ok: false,
          stale: true,
          category: classified.category,
          error: classified.sanitizedMessage,
          lastKnownSnapshot: lastLiveVaultPayload,
        }),
      );
    }
  });

  // 3b. Inspect & verify ANY custom Vault + Settings manifest on-chain (QA007-03 / FC012)
  app.post("/api/vaults/inspect", async (req, res) => {
    try {
      const body = req.body as {
        vaultManifest?: VaultDeploymentManifest;
        settingsManifest?: SettingsManifest;
      };
      if (!body.vaultManifest || !body.vaultManifest.seedUtxo || !body.vaultManifest.roles) {
        return res.status(400).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: "Valid public vaultManifest with seedUtxo and roles is required.",
        });
      }
      const settingsM = body.settingsManifest ?? SETTINGS_MANIFEST;
      const inspected = await inspectVaultAndSettings(body.vaultManifest, settingsM);
      if (!inspected.demoVault.manifestVerification.checks.derivedPolicyMatches || !inspected.demoVault.manifestVerification.checks.derivedAddressMatches) {
        return res.status(400).type("application/json").send(
          safeJsonStringify({
            ok: false,
            category: "OFFCHAIN_VALIDATION",
            error: "Imported manifest failed cryptographic derivation check (policyId/address mismatch).",
            verification: inspected.demoVault.manifestVerification,
          }),
        );
      }
      return res.type("application/json").send(safeJsonStringify(inspected));
    } catch (err) {
      const classified = classifyError(err);
      return res.status(400).json({
        ok: false,
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 4. Public manifests & historical audit
  app.get("/api/manifests", (_req, res) => {
    res.type("application/json").send(
      safeJsonStringify({
        ok: true,
        source: "Repository Public Manifests (deployments/preprod)",
        settings: SETTINGS_MANIFEST,
        certificationVault: CERT_MANIFEST,
        demoVault: DEMO_MANIFEST,
        certificationJourney: HISTORICAL_CERTIFICATION_JOURNEY,
        reconciliationEquation: {
          initialCapitalAda: 1000,
          depositAda: 50,
          epoch1SpentAda: 100,
          epoch2SpentAda: 80,
          terminalRecoveredAda: 870,
          remainingVaultAda: 0,
          discrepancyLovelace: "0",
          formula: "1,000 + 50 - 100 - 80 - 870 = 0 tADA",
        },
        historicalRuns: {
          run005: {
            verdict: "PASS OBS",
            casesPassed: "40/40",
            aikenTests: "46 own + 7 scaffold",
            devnetE2e: "14/14 MeshJS Devnet",
          },
          run006: {
            verdict: "PASS OBS",
            casesPassed: "40/40 (38 PASS + 2 PASS OBS)",
            preprodTxsAudited: 28,
            discrepancyLovelace: "0",
            laceIncident: "RUN006-OBS-LACE-001 (resolved via internal 30 tADA transfer CP042.03)",
          },
        },
      }),
    );
  });

  // 5. Pure-ADA collateral check (single address)
  app.get("/api/collateral/check", async (req, res) => {
    try {
      const address = validateTestnetAddress(req.query.address, "address");
      const utxos = await provider.fetchAddressUTxOs(address);
      const assessment = assessCollateralSafety(utxos);
      const totalLovelace = utxos.reduce((acc, u) => {
        const l = u.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0";
        return acc + BigInt(l);
      }, 0n);

      return res.type("application/json").send(
        safeJsonStringify({
          ok: true,
          checkedAtUtc: new Date().toISOString(),
          network: ACTIVE_NETWORK,
          address,
          totalBalanceLovelace: totalLovelace.toString(),
          utxoRefs: utxos.map((u) => `${u.input.txHash}#${u.input.outputIndex}`),
          collateral: {
            ok: assessment.ok,
            reason: assessment.reason ?? null,
            selectedCollateralRef: assessment.selectedCollateralRef,
            selectedCollateralLovelace: assessment.selectedCollateralLovelace,
            operationalBalanceLovelace: assessment.operationalBalanceLovelace,
            pureAdaUtxoCount: assessment.pureAdaUtxoCount,
            totalUtxoCount: assessment.totalUtxoCount,
            hasDedicatedRecommendedCollateral: assessment.hasDedicatedRecommendedCollateral,
          },
        }),
      );
    } catch (err) {
      const classified = classifyError(err);
      return res.status(classified.category === "OFFCHAIN_VALIDATION" ? 400 : 503).json({
        ok: false,
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 5b. Real CIP-30 UTxO CBOR Reconciliation across multiple wallet addresses (QA007-05 / FC021-FC024)
  app.post("/api/wallet/reconcile", async (req, res) => {
    try {
      const body = req.body as {
        addresses?: unknown;
        walletUtxoCborHexes?: unknown;
        walletUtxoRefs?: unknown;
      };
      if (!Array.isArray(body.addresses) || body.addresses.length === 0) {
        return res.status(400).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: "addresses array with at least one Bech32 testnet address is required.",
        });
      }
      const uniqueAddresses = Array.from(
        new Set(body.addresses.map((a, idx) => validateTestnetAddress(a, `addresses[${idx}]`))),
      );

      // Decode real CIP-30 UTxO CBOR hex strings reported by the wallet
      const decodedWalletUtxos: ReturnType<typeof decodeCip30UtxoCbor>[] = [];
      const reportedRefs = new Set<string>();
      if (Array.isArray(body.walletUtxoCborHexes)) {
        for (const hex of body.walletUtxoCborHexes) {
          if (typeof hex !== "string") continue;
          const decoded = decodeCip30UtxoCbor(hex);
          decodedWalletUtxos.push(decoded);
          reportedRefs.add(decoded.ref);
        }
      }
      if (Array.isArray(body.walletUtxoRefs)) {
        for (const r of body.walletUtxoRefs) {
          if (typeof r === "string" && /^[0-9a-f]{64}#\d+$/i.test(r.trim())) {
            reportedRefs.add(r.trim().toLowerCase());
          }
        }
      }

      // Query authoritative provider across ALL wallet addresses
      const providerUtxoMap = new Map<string, ServerUtxo>();
      for (const addr of uniqueAddresses) {
        const list = await provider.fetchAddressUTxOs(addr);
        for (const u of list) {
          providerUtxoMap.set(`${u.input.txHash.toLowerCase()}#${u.input.outputIndex}`, u);
        }
      }

      const providerUtxos = Array.from(providerUtxoMap.values());
      const providerRefs = Array.from(providerUtxoMap.keys());
      const walletRefsList = Array.from(reportedRefs);

      const validRefs = walletRefsList.filter((r) => providerUtxoMap.has(r));
      const staleRefs = walletRefsList.filter((r) => !providerUtxoMap.has(r));
      const previewPreprodMismatch = walletRefsList.length > 0 && providerRefs.length === 0;
      const mixedValidAndStale = validRefs.length > 0 && staleRefs.length > 0;
      const reconciled = staleRefs.length === 0;

      const assessment = assessCollateralSafety(providerUtxos);
      const totalProviderLovelace = providerUtxos.reduce((acc, u) => {
        const l = u.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0";
        return acc + BigInt(l);
      }, 0n);
      const totalWalletReportedLovelace = decodedWalletUtxos.reduce(
        (acc, u) => acc + BigInt(u.lovelace),
        0n,
      );

      return res.type("application/json").send(
        safeJsonStringify({
          ok: true,
          reconciled,
          checkedAtUtc: new Date().toISOString(),
          network: ACTIVE_NETWORK,
          addressesChecked: uniqueAddresses,
          walletReportedRefs: walletRefsList,
          providerLiveRefs: providerRefs,
          validRefs,
          staleRefs,
          mixedValidAndStale,
          previewPreprodMismatch,
          totalProviderBalanceLovelace: totalProviderLovelace.toString(),
          totalWalletReportedBalanceLovelace: totalWalletReportedLovelace.toString(),
          reason: previewPreprodMismatch
            ? `NETWORK MISMATCH (Preview vs Preprod): Wallet reports ${walletRefsList.length} Testnet UTxO(s), none of which exist on ${ACTIVE_NETWORK}.`
            : mixedValidAndStale
              ? `STALE UTXO DETECTED (RUN006-OBS-LACE-001 pattern): Wallet reports ${validRefs.length} valid and ${staleRefs.length} spent/stale UTxO(s) (${staleRefs.join(", ")}). Signing blocked until wallet resyncs.`
              : staleRefs.length > 0
                ? `STALE UTXO DETECTED: ${staleRefs.length} wallet-reported UTxO(s) are already spent or missing on ${ACTIVE_NETWORK}.`
                : null,
          collateral: {
            ok: assessment.ok,
            reason: assessment.reason ?? null,
            selectedCollateralRef: assessment.selectedCollateralRef,
            selectedCollateralLovelace: assessment.selectedCollateralLovelace,
            operationalBalanceLovelace: assessment.operationalBalanceLovelace,
            pureAdaUtxoCount: assessment.pureAdaUtxoCount,
            totalUtxoCount: assessment.totalUtxoCount,
            hasDedicatedRecommendedCollateral: assessment.hasDedicatedRecommendedCollateral,
          },
        }),
      );
    } catch (err) {
      const classified = classifyError(err);
      return res.status(400).json({
        ok: false,
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 6. Real MeshJS transaction build, Plutus V3 evaluation & Preflight Session Binding (QA007-01..04)
  app.post("/api/tx/preflight", async (req, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const operation = String(body.operation ?? "").trim();
      const payerAddress = validateTestnetAddress(body.payerAddress, "payerAddress");
      const expectedVaultUtxoRef =
        typeof body.expectedVaultUtxoRef === "string" ? body.expectedVaultUtxoRef.trim() : null;

      const activeVaultManifest = (body.vaultManifest as VaultDeploymentManifest | undefined) ?? DEMO_MANIFEST;
      const activeSettingsManifest = (body.settingsManifest as SettingsManifest | undefined) ?? SETTINGS_MANIFEST;

      // Unconditional server-side guard on public Preprod Demo Vault & Settings (FC010)
      assertNotProtectedPublicPreprodTarget({
        activeNetwork: ACTIVE_NETWORK,
        operation,
        vaultAddress: activeVaultManifest.vaultAddress,
        vaultPolicyId: activeVaultManifest.policyId,
        settingsAddress: activeSettingsManifest.scriptAddress,
        settingsPolicyId: activeSettingsManifest.policyId,
      });

      // Fetch live UTxOs across payerAddress (and optional extra wallet addresses)
      const payerAddresses = Array.isArray(body.payerAddresses)
        ? Array.from(
            new Set([
              payerAddress,
              ...(body.payerAddresses as string[]).map((a, i) =>
                validateTestnetAddress(a, `payerAddresses[${i}]`),
              ),
            ]),
          )
        : [payerAddress];

      const payerUtxoMap = new Map<string, ServerUtxo>();
      for (const a of payerAddresses) {
        const list = await provider.fetchAddressUTxOs(a);
        for (const u of list) {
          payerUtxoMap.set(`${u.input.txHash.toLowerCase()}#${u.input.outputIndex}`, u);
        }
      }
      const payerUtxos = Array.from(payerUtxoMap.values());
      if (payerUtxos.length === 0) {
        return res.status(400).json({
          ok: false,
          reviewState: "PROVIDER_UNAVAILABLE",
          category: "INSUFFICIENT_FUNDS",
          error: `No live UTxOs found on ${ACTIVE_NETWORK} for ${payerAddress}.`,
        });
      }

      // Real CIP-30 UTxO CBOR / ref freshness check before building (QA007-05)
      const reportedRefs: string[] = [];
      if (Array.isArray(body.walletUtxoCborHexes)) {
        for (const hex of body.walletUtxoCborHexes) {
          if (typeof hex === "string") reportedRefs.push(decodeCip30UtxoCbor(hex).ref);
        }
      }
      if (Array.isArray(body.walletReportedUtxoRefs)) {
        for (const r of body.walletReportedUtxoRefs) {
          if (typeof r === "string") reportedRefs.push(r.trim().toLowerCase());
        }
      }
      if (reportedRefs.length > 0) {
        const staleRefs = reportedRefs.filter((r) => !payerUtxoMap.has(r));
        if (staleRefs.length > 0) {
          return res.status(409).json({
            ok: false,
            reviewState: "STALE_STATE",
            category: "BFF_POLICY_REJECTION",
            rejectionLayer: "BFF_PREVENTIVE",
            error: `Wallet reports ${staleRefs.length} spent/stale UTxO(s) absent from ${ACTIVE_NETWORK} (${staleRefs.join(", ")}). Operation blocked safely before transaction build.`,
            staleRefs,
          });
        }
      }

      const collateralCheck = assessCollateralSafety(payerUtxos);
      if (!collateralCheck.ok || !collateralCheck.selectedCollateral) {
        return res.status(400).json({
          ok: false,
          reviewState: "BLOCKED_BY_POLICY",
          category: "OFFCHAIN_VALIDATION",
          error: collateralCheck.reason ?? "Pure-ADA collateral requirement not satisfied (QA006-01).",
        });
      }

      const readOnlyWallet = createReadOnlyPayerWallet({
        changeAddress: payerAddress,
        utxos: collateralCheck.operationalUtxos,
        collateralUtxo: collateralCheck.selectedCollateral,
      });

      const netInput = await getMeshNetworkInput();
      const contract = new FinancialFirewallContract({ provider, network: netInput });

      // 6a. Launch Own Independent ContractsLibrary Settings (QA007-03 & QA007-04)
      if (operation === "settings_launch") {
        const applyDelayMs = Math.max(0, Number(body.applyDelayMs ?? 0));
        const { built, deployment } = await launchSettings({
          provider,
          wallet: readOnlyWallet,
          network: netInput,
          applyDelay: applyDelayMs,
          paused: false,
        });
        const ref = settingsRefFor(deployment, 0);
        const inspection = inspectTransactionCbor(built.tx);
        const pendingSettingsManifest: SettingsManifest = {
          schemaVersion: "1.0.0",
          network: "preprod",
          networkMagic: 1,
          deployedAtUtc: new Date().toISOString(),
          policyId: ref.policyId,
          tokenNameHex: ref.tokenName,
          scriptAddress: ref.address,
          seedUtxo: deployment.seedUtxo,
          authKeyHash: deployment.authKeyHash,
          applyDelayMs: deployment.applyDelay,
          launchTxHash: built.txHash,
          status: "ACTIVE",
          representativeTxs: { launch: built.txHash },
        };
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: ref.address,
          vaultUtxoRef: null,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash:
            typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
              ? body.initiatorKeyHash.trim().toLowerCase()
              : null,
          collateralRef: collateralCheck.selectedCollateralRef,
          built,
          inspection,
          pendingSettingsManifest: pendingSettingsManifest as unknown as Record<string, unknown>,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            pendingSettingsManifest,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "ContractsLibrary Settings launch evaluated against Plutus V3.",
            },
          }),
        );
      }

      // 6b. Settings Propose Pause / Unpause (QA007-04 / FC017, FC020)
      if (operation === "settings_propose") {
        const paused = Boolean(body.paused);
        const settingsContract = new ProtocolSettings({
          provider,
          wallet: readOnlyWallet,
          network: netInput,
          deployment: {
            seedUtxo: activeSettingsManifest.seedUtxo,
            authKeyHash: activeSettingsManifest.authKeyHash,
            applyDelay: activeSettingsManifest.applyDelayMs,
          },
        });
        const { built, applyAfter } = await settingsContract.proposePaused(paused);
        const inspection = inspectTransactionCbor(built.tx);
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: activeSettingsManifest.scriptAddress,
          vaultUtxoRef: null,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash:
            typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
              ? body.initiatorKeyHash.trim().toLowerCase()
              : null,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          built,
          inspection,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            applyAfter,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: `ContractsLibrary Settings propose(paused=${paused}) evaluated; applyAfter=${applyAfter}.`,
            },
          }),
        );
      }

      // 6c. Settings Apply Pending Proposal respecting real chain-time delay (QA007-04 / FC018, FC020)
      if (operation === "settings_apply") {
        const settingsContract = new ProtocolSettings({
          provider,
          wallet: readOnlyWallet,
          network: netInput,
          deployment: {
            seedUtxo: activeSettingsManifest.seedUtxo,
            authKeyHash: activeSettingsManifest.authKeyHash,
            applyDelay: activeSettingsManifest.applyDelayMs,
          },
        });
        const current = await settingsContract.read();
        if (!current.pending) {
          return res.status(400).json({
            ok: false,
            reviewState: "BLOCKED_BY_POLICY",
            category: "OFFCHAIN_VALIDATION",
            error: "No pending Settings proposal exists on-chain. Execute Propose first.",
          });
        }
        const nowChainMs = await getChainTimeMs(provider);
        if (nowChainMs < current.pending.applyAfter) {
          const waitSec = Math.ceil((current.pending.applyAfter - nowChainMs) / 1000);
          return res.status(409).json({
            ok: false,
            reviewState: "BLOCKED_BY_POLICY",
            category: "OFFCHAIN_VALIDATION",
            error: `ContractsLibrary temporal apply window not yet reached. Wait ~${waitSec}s of chain time (applyAfter=${current.pending.applyAfter}, chainTime=${nowChainMs}).`,
            applyAfter: current.pending.applyAfter,
            chainTimeMs: nowChainMs,
          });
        }
        const built = await settingsContract.apply(nowChainMs);
        const inspection = inspectTransactionCbor(built.tx);
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: activeSettingsManifest.scriptAddress,
          vaultUtxoRef: null,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash:
            typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
              ? body.initiatorKeyHash.trim().toLowerCase()
              : null,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          built,
          inspection,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: `ContractsLibrary Settings apply(paused=${current.pending.paused}) evaluated after chain-time window elapsed.`,
            },
          }),
        );
      }

      // 6d. Create New Custom Vault Instance (QA007-03 / FC011)
      if (operation === "create_vault") {
        const capitalLovelace = validatePositiveLovelace(body.capitalLovelace, "capitalLovelace");
        const initialBudgetLovelace = validatePositiveLovelace(
          body.initialBudgetLovelace,
          "initialBudgetLovelace",
        );
        if (initialBudgetLovelace > capitalLovelace) {
          return res.status(400).json({
            ok: false,
            reviewState: "BLOCKED_BY_POLICY",
            category: "OFFCHAIN_VALIDATION",
            error: "Initial MAOB cannot exceed initial vault capital.",
          });
        }
        const operatorKeyHash = String(body.operatorKeyHash ?? "").trim().toLowerCase();
        const renewalKeyHash = String(body.renewalAuthorityKeyHash ?? "").trim().toLowerCase();
        const recoveryKeyHash = String(body.recoveryAuthorityKeyHash ?? "").trim().toLowerCase();
        if (!HEX56_RE.test(operatorKeyHash) || !HEX56_RE.test(renewalKeyHash) || !HEX56_RE.test(recoveryKeyHash)) {
          return res.status(400).json({
            ok: false,
            reviewState: "BLOCKED_BY_POLICY",
            category: "OFFCHAIN_VALIDATION",
            error: "All authority payment key hashes must be valid 56-character hex strings.",
          });
        }
        if (new Set([operatorKeyHash, renewalKeyHash, recoveryKeyHash]).size !== 3) {
          return res.status(400).json({
            ok: false,
            reviewState: "BLOCKED_BY_POLICY",
            category: "OFFCHAIN_VALIDATION",
            error: "Operator, Renewal Authority, and Recovery Authority MUST be 3 cryptographically independent credentials.",
          });
        }
        const recoveryDestination = validateTestnetAddress(
          body.recoveryDestination,
          "recoveryDestination",
        );

        const seedUtxo = collateralCheck.operationalUtxos[0];
        const config: FirewallConfig = {
          seedUtxo: { txHash: seedUtxo.input.txHash, outputIndex: seedUtxo.input.outputIndex },
          stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
          operator: { kind: "key", hash: operatorKeyHash },
          renewalAuthority: { kind: "key", hash: renewalKeyHash },
          recoveryAuthority: { kind: "key", hash: recoveryKeyHash },
          recoveryDestination,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
        };

        const { built, scripts } = await contract.buildInitialize({
          config,
          payerWallet: readOnlyWallet,
          seedUtxo,
          capitalLovelace,
          initialBudgetLovelace,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const pendingVaultManifest: VaultDeploymentManifest = {
          schemaVersion: "1.0.0",
          instanceRole: "demo_vault",
          network: "preprod",
          networkMagic: 1,
          deployedAtUtc: new Date().toISOString(),
          sourceCommit: DEMO_MANIFEST.sourceCommit,
          blueprintSha256: DEMO_MANIFEST.blueprintSha256,
          unparameterizedScriptHash: DEMO_MANIFEST.unparameterizedScriptHash,
          policyId: scripts.policyId,
          scriptHash: scripts.scriptHash,
          vaultAddress: scripts.vaultAddress,
          stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
          stateAssetUnit: scripts.stateAssetUnit,
          seedUtxo: config.seedUtxo,
          roles: {
            operatorKeyHash,
            renewalAuthorityKeyHash: renewalKeyHash,
            recoveryAuthorityKeyHash: recoveryKeyHash,
            recoveryDestinationAddress: recoveryDestination,
          },
          settings: {
            policyId: activeSettingsManifest.policyId,
            tokenNameHex: activeSettingsManifest.tokenNameHex,
            scriptAddress: activeSettingsManifest.scriptAddress,
          },
          initialCapitalLovelace: capitalLovelace.toString(),
          initialBudgetLovelace: initialBudgetLovelace.toString(),
          initializationTxHash: built.txHash,
          status: "ACTIVE",
          representativeTxs: { initialize: built.txHash },
        };

        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: scripts.vaultAddress,
          vaultPolicyId: scripts.policyId,
          vaultUtxoRef: null,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash:
            typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
              ? body.initiatorKeyHash.trim().toLowerCase()
              : null,
          collateralRef: collateralCheck.selectedCollateralRef,
          built,
          inspection,
          pendingVaultManifest: pendingVaultManifest as unknown as Record<string, unknown>,
        });

        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            scripts,
            pendingVaultManifest,
            settingsOwnershipModel:
              activeSettingsManifest.policyId === SETTINGS_MANIFEST.policyId
                ? "SHARED_SETTINGS"
                : "OWN_SETTINGS",
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Unsigned Create Vault transaction built and evaluated against Plutus V3.",
            },
            before: { capitalLovelace: "0", remainingBudgetLovelace: "0", epoch: "0" },
            after: {
              capitalLovelace: capitalLovelace.toString(),
              remainingBudgetLovelace: initialBudgetLovelace.toString(),
              epoch: "1",
            },
          }),
        );
      }

      // 6e. Operations on Selected Vault Instance (Spend, Deposit, RenewBudget, Recover)
      const config = manifestToFirewallConfig(activeVaultManifest);
      const vaultService = new FirewallVaultService({ provider, network: netInput });
      const settingsRef = {
        policyId: activeSettingsManifest.policyId,
        tokenName: activeSettingsManifest.tokenNameHex,
        address: activeSettingsManifest.scriptAddress,
      };
      const snap = await vaultService.readVaultSnapshot(config, settingsRef);
      if (!snap.active || !snap.utxo || !snap.datum) {
        return res.status(409).json({
          ok: false,
          reviewState: "STALE_STATE",
          category: "OFFCHAIN_VALIDATION",
          error: "Selected vault instance is no longer active on-chain.",
        });
      }
      if (expectedVaultUtxoRef && snap.utxoRef !== expectedVaultUtxoRef) {
        return res.status(409).json({
          ok: false,
          reviewState: "STALE_STATE",
          category: "BFF_POLICY_REJECTION",
          rejectionLayer: "BFF_PREVENTIVE",
          error: `Vault UTxO changed since last refresh (expected ${expectedVaultUtxoRef}, live ${snap.utxoRef}). Blocked preventively before build.`,
        });
      }

      if (operation === "spend") {
        const amountLovelace = validatePositiveLovelace(body.amountLovelace, "amountLovelace");
        const recipientAddress = validateTestnetAddress(body.recipientAddress, "recipientAddress");
        const initiatorKeyHash =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? body.initiatorKeyHash.trim().toLowerCase()
            : activeVaultManifest.roles.operatorKeyHash;
        const connectedRole =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? deriveRoleFromKeyHash(initiatorKeyHash, activeVaultManifest.roles, activeSettingsManifest.authKeyHash)
            : parseRoleFromRequest(body.connectedAuthority, "OPERATOR");
        const skipAi = Boolean(body.skipAi);
        const syncAi = body.syncAi === true;
        const untrustedMemo =
          typeof body.untrustedMemo === "string" ? body.untrustedMemo : undefined;

        const buildPreflightBreakdown = (params: {
          preflightId: string | null;
          txBodyHash: string | null;
          requiredSigners: string[];
          evalKind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT" | "NONE";
          evalPassed: boolean;
          sessionStatus: string | null;
        }): EvidenceProvenanceBreakdown => ({
          verifiedOnChainFinancialState: {
            verified: true,
            source: primaryProvenance,
            vaultPolicyId: snap.scripts.policyId,
            vaultAddress: snap.scripts.vaultAddress,
            settingsPolicyId: activeSettingsManifest.policyId,
            settingsAddress: activeSettingsManifest.scriptAddress,
            utxoRef: snap.utxoRef,
            capitalLovelace: snap.capitalLovelace.toString(),
            remainingMaobLovelace: snap.datum!.remainingBudget.toString(),
            authorizationEpoch: snap.datum!.epoch.toString(),
            settingsPaused: snap.settings?.paused ?? null,
          },
          clientDeclaredTransactionIntent: {
            source: params.preflightId ? "VERIFIED_PREFLIGHT" : "CLIENT_DECLARED",
            operation: "spend",
            requestedAmountLovelace: amountLovelace.toString(),
            recipientAddress,
            declaredInitiatorKeyHash: initiatorKeyHash,
            declaredAuthority: connectedRole,
            cryptographicControlVerified: false,
          },
          verifiedTransactionPreflight: {
            verified: Boolean(params.preflightId && params.evalPassed),
            preflightId: params.preflightId,
            sessionStatus: params.sessionStatus,
            txBodyHash: params.txBodyHash,
            requiredSigners: params.requiredSigners,
            evaluationKind: params.evalKind,
            evaluationPassed: params.evalPassed,
          },
          verifiedWitnessAuthorization: {
            verified: false,
            verifiedSignerKeyHashes: [],
            note: "CIP-30 cryptographic witness signatures are verified only upon /api/tx/submit.",
          },
          ledgerConfirmedTransaction: {
            confirmed: false,
            txHash: null,
            blockHash: null,
            slot: null,
          },
          fieldProvenance: {
            vaultPolicyId: primaryProvenance,
            vaultAddress: primaryProvenance,
            settingsState: primaryProvenance,
            capitalLovelace: primaryProvenance,
            remainingMaobLovelace: primaryProvenance,
            authorizationEpoch: primaryProvenance,
            requestedAmountLovelace: params.preflightId ? "VERIFIED_PREFLIGHT" : "CLIENT_DECLARED",
            recipientAddress: params.preflightId ? "VERIFIED_PREFLIGHT" : "CLIENT_DECLARED",
            authorityRole: "CLIENT_DECLARED",
            requiredSigners: params.preflightId ? "VERIFIED_PREFLIGHT" : "UNVERIFIED",
            vaultUtxoRef: primaryProvenance,
            txBodyHash: params.txBodyHash ? "VERIFIED_PREFLIGHT" : "UNVERIFIED",
            preflightId: params.preflightId ? "VERIFIED_PREFLIGHT" : "UNVERIFIED",
            evaluationStatus: params.preflightId ? "VERIFIED_PREFLIGHT" : primaryProvenance,
          },
        });

        if (snap.settings?.paused) {
          sentinelService.recordRejectedAttempt({
            vaultPolicyId: snap.scripts.policyId,
            operation: "spend",
            reason: "Protocol paused (preventive BFF check)",
            reviewState: "PROTOCOL_PAUSED",
            timestampMs: Date.now(),
            provenance: primaryProvenance,
          });
          const riskInput = {
            requestId: `pf_rej_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "spend" as const,
            requestedAmountLovelace: amountLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            recipientAddress,
            initiatorKeyHash,
            connectedAuthority: connectedRole,
            requiredAuthority: "OPERATOR" as const,
            settingsPaused: true,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: null,
            preflightId: null,
            reviewState: "PROTOCOL_PAUSED" as const,
            evaluationKind: "OFFCHAIN_PREFLIGHT" as const,
            evaluationPassed: false,
            evaluationMessage:
              "BFF preventive check: Protocol Settings pause_protocol is TRUE. Ordinary Spend is blocked before Plutus evaluator.",
            requestedAtMs: Date.now(),
            dataFetchedAtMs: Date.now(),
            network: ACTIVE_NETWORK,
            primarySource: primaryProvenance,
            staleUtxoDetected: false,
            networkMismatchDetected: false,
            providerInconsistent: false,
            history: [],
            rejectedAttempts: [],
            untrustedMemo,
            verifiedServerSide: true,
            provenanceBreakdown: buildPreflightBreakdown({
              preflightId: null,
              txBodyHash: null,
              requiredSigners: [],
              evalKind: "OFFCHAIN_PREFLIGHT",
              evalPassed: false,
              sessionStatus: null,
            }),
          };
          const riskAssessment = syncAi
            ? await sentinelService.assess(riskInput, { skipAi })
            : sentinelService.assessAsync(riskInput, { skipAi }).assessment;
          return res.status(400).type("application/json").send(
            safeJsonStringify({
              ok: false,
              reviewState: "PROTOCOL_PAUSED",
              category: "BFF_POLICY_REJECTION",
              rejectionLayer: "BFF_PREVENTIVE",
              assessmentId: riskAssessment.requestId,
              error: "Protocol Settings pause_protocol is TRUE. Ordinary Spend is blocked preventively by BFF (on-chain validator also enforces INV09).",
              riskAssessment,
            }),
          );
        }
        if (amountLovelace > snap.datum.remainingBudget) {
          sentinelService.recordRejectedAttempt({
            vaultPolicyId: snap.scripts.policyId,
            operation: "spend",
            reason: "Requested debit exceeds remaining MAOB (preventive BFF check)",
            reviewState: "INSUFFICIENT_BUDGET",
            timestampMs: Date.now(),
            provenance: primaryProvenance,
          });
          const riskInput = {
            requestId: `pf_rej_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "spend" as const,
            requestedAmountLovelace: amountLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            recipientAddress,
            initiatorKeyHash,
            connectedAuthority: connectedRole,
            requiredAuthority: "OPERATOR" as const,
            settingsPaused: snap.settings?.paused ?? false,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: null,
            preflightId: null,
            reviewState: "INSUFFICIENT_BUDGET" as const,
            evaluationKind: "OFFCHAIN_PREFLIGHT" as const,
            evaluationPassed: false,
            evaluationMessage: `BFF preventive check: Requested debit (${amountLovelace.toString()} lovelace) exceeds remaining MAOB (${snap.datum.remainingBudget.toString()} lovelace).`,
            requestedAtMs: Date.now(),
            dataFetchedAtMs: Date.now(),
            network: ACTIVE_NETWORK,
            primarySource: primaryProvenance,
            staleUtxoDetected: false,
            networkMismatchDetected: false,
            providerInconsistent: false,
            history: [],
            rejectedAttempts: [],
            untrustedMemo,
            verifiedServerSide: true,
            provenanceBreakdown: buildPreflightBreakdown({
              preflightId: null,
              txBodyHash: null,
              requiredSigners: [],
              evalKind: "OFFCHAIN_PREFLIGHT",
              evalPassed: false,
              sessionStatus: null,
            }),
          };
          const riskAssessment = syncAi
            ? await sentinelService.assess(riskInput, { skipAi })
            : sentinelService.assessAsync(riskInput, { skipAi }).assessment;
          return res.status(400).type("application/json").send(
            safeJsonStringify({
              ok: false,
              reviewState: "INSUFFICIENT_BUDGET",
              category: "BFF_POLICY_REJECTION",
              rejectionLayer: "BFF_PREVENTIVE",
              assessmentId: riskAssessment.requestId,
              error: `Requested debit (${amountLovelace.toString()} lovelace) exceeds remaining MAOB (${snap.datum.remainingBudget.toString()} lovelace). Blocked preventively by BFF before Plutus evaluator.`,
              riskAssessment,
            }),
          );
        }
        const settingsUtxoInfo = await vaultService.readSettings(settingsRef);
        if (!settingsUtxoInfo) {
          return res.status(503).json({
            ok: false,
            reviewState: "PROVIDER_UNAVAILABLE",
            category: "PROVIDER_ERROR",
            error: "Authenticated ContractsLibrary Settings UTxO not found on-chain.",
          });
        }
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildSpend({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          debitLovelace: amountLovelace,
          recipientAddress,
          settingsUtxo: settingsUtxoInfo.utxo,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          vaultRoles: activeVaultManifest.roles,
          requiredAuthority: "OPERATOR",
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: amountLovelace.toString(),
          remainingMaobLovelace: snap.datum.remainingBudget.toString(),
          initialMaobLovelace: snap.datum.initialBudget.toString(),
          vaultCapitalLovelace: snap.capitalLovelace.toString(),
          recipientAddress,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash: initiatorKeyHash,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          settingsUtxoRef: snap.settingsUtxoRef,
          settingsPausedAtReview: snap.settings?.paused ?? false,
          built,
          inspection,
        });
        const spendRiskInput = {
          requestId: session.preflightId,
          vaultPolicyId: snap.scripts.policyId,
          authorizationEpoch: snap.datum.epoch.toString(),
          operation: "spend" as const,
          requestedAmountLovelace: amountLovelace,
          remainingMaobLovelace: snap.datum.remainingBudget,
          initialMaobLovelace: snap.datum.initialBudget,
          vaultCapitalLovelace: snap.capitalLovelace,
          recipientAddress,
          initiatorKeyHash,
          connectedAuthority: connectedRole,
          requiredAuthority: "OPERATOR" as const,
          settingsPaused: snap.settings?.paused ?? false,
          vaultUtxoRef: snap.utxoRef,
          txBodyHash: built.txHash,
          preflightId: session.preflightId,
          reviewState: "READY_FOR_SIGNATURE" as const,
          evaluationKind: "PLUTUS_V3_REAL" as const,
          evaluationPassed: true,
          evaluationMessage: "Plutus V3 spend validator evaluated successfully.",
          requestedAtMs: Date.now(),
          dataFetchedAtMs: Date.now(),
          network: ACTIVE_NETWORK,
          primarySource: primaryProvenance,
          staleUtxoDetected: false,
          networkMismatchDetected: false,
          providerInconsistent: false,
          history: [],
          rejectedAttempts: [],
          untrustedMemo,
          verifiedServerSide: true,
          provenanceBreakdown: buildPreflightBreakdown({
            preflightId: session.preflightId,
            txBodyHash: built.txHash,
            requiredSigners: inspection.requiredSigners,
            evalKind: "PLUTUS_V3_REAL",
            evalPassed: true,
            sessionStatus: session.status,
          }),
        };
        const riskAssessment = syncAi
          ? await sentinelService.assess(spendRiskInput, { skipAi })
          : sentinelService.assessAsync(spendRiskInput, { skipAi }).assessment;
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            assessmentId: riskAssessment.requestId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
            riskAssessment,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Plutus V3 spend validator evaluated successfully.",
            },
            before: {
              capitalLovelace: snap.capitalLovelace.toString(),
              remainingBudgetLovelace: snap.datum.remainingBudget.toString(),
              epoch: snap.datum.epoch.toString(),
            },
            after: {
              capitalLovelace: nextCapitalLovelace.toString(),
              remainingBudgetLovelace: nextDatum.remainingBudget.toString(),
              epoch: nextDatum.epoch.toString(),
            },
          }),
        );
      }

      if (operation === "deposit") {
        const amountLovelace = validatePositiveLovelace(body.amountLovelace, "amountLovelace");
        const skipAi = Boolean(body.skipAi);
        const syncAi = body.syncAi === true;
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildDeposit({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          depositLovelace: amountLovelace,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const depKeyHash =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? body.initiatorKeyHash.trim().toLowerCase()
            : activeVaultManifest.roles.operatorKeyHash;
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          vaultRoles: activeVaultManifest.roles,
          requiredAuthority: "OPERATOR",
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: amountLovelace.toString(),
          remainingMaobLovelace: snap.datum.remainingBudget.toString(),
          initialMaobLovelace: snap.datum.initialBudget.toString(),
          vaultCapitalLovelace: snap.capitalLovelace.toString(),
          payerAddress,
          payerAddresses,
          walletAccountKeyHash: depKeyHash,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          settingsUtxoRef: snap.settingsUtxoRef,
          settingsPausedAtReview: snap.settings?.paused ?? false,
          built,
          inspection,
        });
        const depRiskInput = {
          requestId: session.preflightId,
          vaultPolicyId: snap.scripts.policyId,
          authorizationEpoch: snap.datum.epoch.toString(),
          operation: "deposit" as const,
          requestedAmountLovelace: amountLovelace,
          remainingMaobLovelace: snap.datum.remainingBudget,
          initialMaobLovelace: snap.datum.initialBudget,
          vaultCapitalLovelace: snap.capitalLovelace,
          initiatorKeyHash: depKeyHash,
          connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "OPERATOR"),
          requiredAuthority: "OPERATOR" as const,
          settingsPaused: snap.settings?.paused ?? false,
          vaultUtxoRef: snap.utxoRef,
          txBodyHash: built.txHash,
          preflightId: session.preflightId,
          reviewState: "READY_FOR_SIGNATURE" as const,
          evaluationKind: "PLUTUS_V3_REAL" as const,
          evaluationPassed: true,
          evaluationMessage: "Plutus V3 deposit validator evaluated successfully (MAOB unchanged per INV04).",
          requestedAtMs: Date.now(),
          dataFetchedAtMs: Date.now(),
          network: ACTIVE_NETWORK,
          primarySource: primaryProvenance,
          staleUtxoDetected: false,
          networkMismatchDetected: false,
          providerInconsistent: false,
          history: [],
          rejectedAttempts: [],
          verifiedServerSide: true,
        };
        const riskAssessment = syncAi
          ? await sentinelService.assess(depRiskInput, { skipAi })
          : sentinelService.assessAsync(depRiskInput, { skipAi }).assessment;
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            assessmentId: riskAssessment.requestId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
            riskAssessment,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Plutus V3 deposit validator evaluated successfully (MAOB unchanged per INV04).",
            },
            before: {
              capitalLovelace: snap.capitalLovelace.toString(),
              remainingBudgetLovelace: snap.datum.remainingBudget.toString(),
              epoch: snap.datum.epoch.toString(),
            },
            after: {
              capitalLovelace: nextCapitalLovelace.toString(),
              remainingBudgetLovelace: nextDatum.remainingBudget.toString(),
              epoch: nextDatum.epoch.toString(),
            },
          }),
        );
      }

      if (operation === "renew_budget") {
        const newBudgetLovelace = validatePositiveLovelace(
          body.newBudgetLovelace,
          "newBudgetLovelace",
        );
        const skipAi = Boolean(body.skipAi);
        const syncAi = body.syncAi === true;
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildRenewBudget({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          newBudgetLovelace,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const renKeyHash =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? body.initiatorKeyHash.trim().toLowerCase()
            : activeVaultManifest.roles.renewalAuthorityKeyHash;
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          vaultRoles: activeVaultManifest.roles,
          requiredAuthority: "RENEWAL_AUTHORITY",
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: newBudgetLovelace.toString(),
          remainingMaobLovelace: snap.datum.remainingBudget.toString(),
          initialMaobLovelace: snap.datum.initialBudget.toString(),
          vaultCapitalLovelace: snap.capitalLovelace.toString(),
          payerAddress,
          payerAddresses,
          walletAccountKeyHash: renKeyHash,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          settingsUtxoRef: snap.settingsUtxoRef,
          settingsPausedAtReview: snap.settings?.paused ?? false,
          built,
          inspection,
        });
        const renRiskInput = {
          requestId: session.preflightId,
          vaultPolicyId: snap.scripts.policyId,
          authorizationEpoch: snap.datum.epoch.toString(),
          operation: "renew_budget" as const,
          requestedAmountLovelace: newBudgetLovelace,
          remainingMaobLovelace: snap.datum.remainingBudget,
          initialMaobLovelace: snap.datum.initialBudget,
          vaultCapitalLovelace: snap.capitalLovelace,
          initiatorKeyHash: renKeyHash,
          connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "RENEWAL_AUTHORITY"),
          requiredAuthority: "RENEWAL_AUTHORITY" as const,
          settingsPaused: snap.settings?.paused ?? false,
          vaultUtxoRef: snap.utxoRef,
          txBodyHash: built.txHash,
          preflightId: session.preflightId,
          reviewState: "READY_FOR_SIGNATURE" as const,
          evaluationKind: "PLUTUS_V3_REAL" as const,
          evaluationPassed: true,
          evaluationMessage: "Plutus V3 RenewBudget validator evaluated successfully.",
          requestedAtMs: Date.now(),
          dataFetchedAtMs: Date.now(),
          network: ACTIVE_NETWORK,
          primarySource: primaryProvenance,
          staleUtxoDetected: false,
          networkMismatchDetected: false,
          providerInconsistent: false,
          history: [],
          rejectedAttempts: [],
          verifiedServerSide: true,
        };
        const riskAssessment = syncAi
          ? await sentinelService.assess(renRiskInput, { skipAi })
          : sentinelService.assessAsync(renRiskInput, { skipAi }).assessment;
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            assessmentId: riskAssessment.requestId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
            riskAssessment,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Plutus V3 RenewBudget validator evaluated successfully.",
            },
            before: {
              capitalLovelace: snap.capitalLovelace.toString(),
              remainingBudgetLovelace: snap.datum.remainingBudget.toString(),
              epoch: snap.datum.epoch.toString(),
            },
            after: {
              capitalLovelace: nextCapitalLovelace.toString(),
              remainingBudgetLovelace: nextDatum.remainingBudget.toString(),
              epoch: nextDatum.epoch.toString(),
            },
          }),
        );
      }

      if (operation === "recover") {
        const skipAi = Boolean(body.skipAi);
        const { built, recoveredLovelace } = await contract.buildRecover({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const recKeyHash =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? body.initiatorKeyHash.trim().toLowerCase()
            : activeVaultManifest.roles.recoveryAuthorityKeyHash;
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          vaultRoles: activeVaultManifest.roles,
          requiredAuthority: "RECOVERY_AUTHORITY",
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: recoveredLovelace.toString(),
          remainingMaobLovelace: snap.datum.remainingBudget.toString(),
          initialMaobLovelace: snap.datum.initialBudget.toString(),
          vaultCapitalLovelace: snap.capitalLovelace.toString(),
          recipientAddress: config.recoveryDestination,
          payerAddress,
          payerAddresses,
          walletAccountKeyHash: recKeyHash,
          collateralRef: collateralCheck.selectedCollateralRef,
          settingsAddress: activeSettingsManifest.scriptAddress,
          settingsPolicyId: activeSettingsManifest.policyId,
          settingsTokenNameHex: activeSettingsManifest.tokenNameHex,
          settingsUtxoRef: snap.settingsUtxoRef,
          settingsPausedAtReview: snap.settings?.paused ?? false,
          built,
          inspection,
        });
        // QA009-03: Emergency Recovery NEVER blocks waiting for the AI model!
        // Always decoupled via assessAsync (returns instant deterministic Layer A).
        const { assessment: riskAssessment } = sentinelService.assessAsync(
          {
            requestId: session.preflightId,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "recover",
            requestedAmountLovelace: recoveredLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            recipientAddress: config.recoveryDestination,
            initiatorKeyHash: recKeyHash,
            connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "RECOVERY_AUTHORITY"),
            requiredAuthority: "RECOVERY_AUTHORITY",
            settingsPaused: snap.settings?.paused ?? false,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: built.txHash,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            evaluationKind: "PLUTUS_V3_REAL",
            evaluationPassed: true,
            evaluationMessage: "Plutus V3 terminal recovery + state NFT burn evaluated successfully.",
            requestedAtMs: Date.now(),
            dataFetchedAtMs: Date.now(),
            network: ACTIVE_NETWORK,
            primarySource: primaryProvenance,
            staleUtxoDetected: false,
            networkMismatchDetected: false,
            providerInconsistent: false,
            history: [],
            rejectedAttempts: [],
            verifiedServerSide: true,
          },
          { skipAi },
        );
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            preflightId: session.preflightId,
            assessmentId: riskAssessment.requestId,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            estimatedFeeLovelace: inspection.feeLovelace,
            requiredSigners: inspection.requiredSigners,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
            fixedRecoveryDestination: config.recoveryDestination,
            riskAssessment,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Plutus V3 terminal recovery + state NFT burn evaluated successfully.",
            },
            before: {
              capitalLovelace: snap.capitalLovelace.toString(),
              remainingBudgetLovelace: snap.datum.remainingBudget.toString(),
              epoch: snap.datum.epoch.toString(),
            },
            after: {
              capitalLovelace: "0",
              remainingBudgetLovelace: "0",
              epoch: "CLOSED",
              recoveredLovelace: recoveredLovelace.toString(),
            },
          }),
        );
      }

      return res.status(400).json({
        ok: false,
        reviewState: "BLOCKED_BY_POLICY",
        category: "OFFCHAIN_VALIDATION",
        error: `Unsupported operation "${operation}".`,
      });
    } catch (err) {
      if (err instanceof PreflightStoreSaturatedError) {
        return res.status(503).json({
          ok: false,
          reviewState: "PROVIDER_UNAVAILABLE",
          category: "BFF_POLICY_REJECTION",
          rejectionLayer: "BFF_PREVENTIVE",
          code: err.code,
          error: err.message,
          lockMetrics: preflightStore.getLockMetrics(),
        });
      }
      if (err instanceof TxIntegrityError) {
        return res.status(403).json({
          ok: false,
          reviewState: "BLOCKED_BY_POLICY",
          category: "BFF_POLICY_REJECTION",
          rejectionLayer: "BFF_PREVENTIVE",
          code: err.code,
          error: err.message,
        });
      }
      const classified = classifyError(err);
      return res.status(400).json({
        ok: false,
        reviewState:
          classified.category === "VALIDATOR_PHASE2"
            ? "EVALUATION_FAILED"
            : classified.category === "PROVIDER_ERROR"
              ? "PROVIDER_UNAVAILABLE"
              : "BLOCKED_BY_POLICY",
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 7. Cryptographically Verified Pre-Submission Assembly, Atomic Locking & Integral Freshness (QA007.01-01..04)
  app.post("/api/tx/submit", async (req, res) => {
    let acquiredPreflightId: string | null = null;
    let reachedProviderSubmit = false;
    try {
      const body = req.body as {
        preflightId?: unknown;
        witnessSetCbor?: unknown;
        signedTxCbor?: unknown;
        walletAccountKeyHash?: unknown;
        expectedNetwork?: unknown;
      };

      // Step 1: Validate short-lived preflightId presence BEFORE touching provider (FC009)
      if (typeof body.preflightId !== "string" || !body.preflightId.trim()) {
        return res.status(400).json({
          ok: false,
          code: "PREFLIGHT_REQUIRED",
          category: "OFFCHAIN_VALIDATION",
          error: "Direct submission rejected: valid preflightId from /api/tx/preflight is mandatory.",
        });
      }

      // Step 1b: Pre-check session existence/validity before payload routing so unknown/expired IDs return 409
      const preCheck = preflightStore.getValid(body.preflightId.trim());
      if (!preCheck.ok) {
        return res.status(409).json({
          ok: false,
          code: preCheck.code,
          category: "OFFCHAIN_VALIDATION",
          error: preCheck.reason,
        });
      }

      // Step 1c (QA007.01-01): Reject external signedTxCbor route before acquiring session locks.
      // Production submission exclusively accepts CIP-30 witnessSetCbor assembled via BuiltTx.addWitnesses().
      if (
        (typeof body.witnessSetCbor !== "string" || body.witnessSetCbor.trim().length === 0) &&
        typeof body.signedTxCbor === "string" &&
        body.signedTxCbor.trim().length > 0
      ) {
        return res.status(400).json({
          ok: false,
          code: "EXTERNAL_SIGNED_TX_ROUTE_DISABLED",
          category: "OFFCHAIN_VALIDATION",
          error:
            "External signedTxCbor submission route is disabled for security (QA007.01-01). Submit CIP-30 witnessSetCbor bound to preflightId so the server verifies cryptographic witnesses via BuiltTx.addWitnesses().",
        });
      }

      if (typeof body.witnessSetCbor !== "string" || body.witnessSetCbor.trim().length === 0) {
        return res.status(400).json({
          ok: false,
          code: "MISSING_SIGNATURE_PAYLOAD",
          category: "OFFCHAIN_VALIDATION",
          error: "Provide CIP-30 witnessSetCbor returned by api.signTx(unsignedTxCbor, true).",
        });
      }

      // Step 2 (QA007.01-02): Synchronous atomic session acquisition (READY -> IN_FLIGHT + TXID & input UTxO locks).
      // Zero awaits occur before this point so concurrent requests cannot race into provider.submitTx().
      const acquired = preflightStore.acquireForSubmission(body.preflightId.trim());
      if (!acquired.ok) {
        return res.status(409).json({
          ok: false,
          code: acquired.code,
          category: "OFFCHAIN_VALIDATION",
          error: acquired.reason,
        });
      }
      const session = acquired.record;
      acquiredPreflightId = session.preflightId;

      const rejectBeforeSubmit = (statusCode: number, code: string, category: string, error: string) => {
        preflightStore.markRejected(session.preflightId, `${code}: ${error}`, true);
        acquiredPreflightId = null;
        return res.status(statusCode).json({
          ok: false,
          code,
          category,
          rejectionLayer: "BFF_PREVENTIVE",
          error,
        });
      };

      // Step 2b (QA007.01-04): Network & wallet account consistency check
      if (
        session.network !== ACTIVE_NETWORK ||
        (typeof body.expectedNetwork === "string" &&
          body.expectedNetwork.trim().toLowerCase() !== ACTIVE_NETWORK)
      ) {
        return rejectBeforeSubmit(
          409,
          "NETWORK_MISMATCH",
          "OFFCHAIN_VALIDATION",
          `Network mismatch: session targets "${session.network}", server active network is "${ACTIVE_NETWORK}".`,
        );
      }

      if (
        typeof body.walletAccountKeyHash === "string" &&
        body.walletAccountKeyHash.trim().length > 0 &&
        session.walletAccountKeyHash &&
        body.walletAccountKeyHash.trim().toLowerCase() !== session.walletAccountKeyHash.toLowerCase()
      ) {
        return rejectBeforeSubmit(
          409,
          "WALLET_ACCOUNT_MISMATCH",
          "OFFCHAIN_VALIDATION",
          "Connected wallet account changed after preflight review. Re-run preflight with the active account.",
        );
      }

      // Step 3: Re-enforce unconditional server-side public Preprod protection (FC010)
      assertNotProtectedPublicPreprodTarget({
        activeNetwork: ACTIVE_NETWORK,
        operation: session.operation,
        vaultAddress: session.vaultAddress,
        vaultPolicyId: session.vaultPolicyId,
        settingsAddress: session.settingsAddress ?? session.vaultAddress,
        settingsPolicyId: session.settingsPolicyId,
      });

      // Step 4 (QA007.01-01 & QA007.01-03): Assemble strictly via BuiltTx.addWitnesses() + verify exact digests & 28-byte signers
      const assembled = await assembleSignedTxFromWitnessSet({
        built: session.built,
        witnessSetCbor: body.witnessSetCbor.trim(),
      });
      const finalSignedCbor = assembled.signedTxCbor;
      const verifiedInspection = verifySignedTxBeforeSubmission({
        expected: session.inspection,
        signedTxCbor: finalSignedCbor,
        authorizedNetwork: ACTIVE_NETWORK,
      });

      // Step 5 (QA007.01-04): Integral Pre-Submission Freshness Check BEFORE provider.submitTx()
      // 5a. Vault UTxO freshness
      if (session.vaultUtxoRef && session.vaultAddress) {
        const liveVaultUtxos = await provider.fetchAddressUTxOs(session.vaultAddress);
        const stillUnspent = liveVaultUtxos.some(
          (u) => `${u.input.txHash.toLowerCase()}#${u.input.outputIndex}` === session.vaultUtxoRef?.toLowerCase(),
        );
        if (!stillUnspent) {
          return rejectBeforeSubmit(
            409,
            "UTXO_SPENT_AFTER_REVIEW",
            "BFF_POLICY_REJECTION",
            `Vault input UTxO ${session.vaultUtxoRef} was spent after preflight review. Submission aborted preventively before provider.`,
          );
        }
      }

      // 5b. Operational inputs & Collateral freshness
      const payerAddrs =
        session.payerAddresses && session.payerAddresses.length > 0
          ? session.payerAddresses
          : [session.payerAddress];
      const livePayerRefSet = new Set<string>();
      for (const addr of payerAddrs) {
        const list = await provider.fetchAddressUTxOs(addr);
        for (const u of list) {
          livePayerRefSet.add(`${u.input.txHash.toLowerCase()}#${u.input.outputIndex}`);
        }
      }
      const vaultRefLower = session.vaultUtxoRef?.toLowerCase() ?? null;
      const settingsRefLower = session.settingsUtxoRef?.toLowerCase() ?? null;
      for (const inpRef of verifiedInspection.inputs) {
        const r = inpRef.toLowerCase();
        if (r === vaultRefLower || r === settingsRefLower) continue;
        // For settings_propose / settings_apply, settings UTxO is spent from settingsAddress
        if (
          (session.operation === "settings_propose" || session.operation === "settings_apply") &&
          session.settingsAddress
        ) {
          const settingsUtxos = await provider.fetchAddressUTxOs(session.settingsAddress);
          const isSettingsInput = settingsUtxos.some(
            (u) => `${u.input.txHash.toLowerCase()}#${u.input.outputIndex}` === r,
          );
          if (isSettingsInput) continue;
        }
        if (!livePayerRefSet.has(r)) {
          return rejectBeforeSubmit(
            409,
            "OPERATIONAL_INPUT_SPENT",
            "BFF_POLICY_REJECTION",
            `Operational input UTxO ${r} was spent or unavailable after preflight review. Submission aborted preventively before provider.`,
          );
        }
      }

      const collateralRefsToCheck = new Set<string>(
        verifiedInspection.collateralInputs.map((c) => c.toLowerCase()),
      );
      if (session.collateralRef) {
        collateralRefsToCheck.add(session.collateralRef.toLowerCase());
      }
      for (const colRef of collateralRefsToCheck) {
        if (!livePayerRefSet.has(colRef)) {
          return rejectBeforeSubmit(
            409,
            "COLLATERAL_INPUT_SPENT",
            "BFF_POLICY_REJECTION",
            `Collateral UTxO ${colRef} was spent after preflight review. Submission aborted preventively before provider.`,
          );
        }
      }

      // 5c. Reference inputs & live Settings state freshness (when applicable)
      if (
        (verifiedInspection.referenceInputs.length > 0 || session.operation === "spend") &&
        session.settingsAddress &&
        session.settingsPolicyId &&
        session.settingsTokenNameHex
      ) {
        const netInput = await getMeshNetworkInput();
        const freshVaultService = new FirewallVaultService({ provider, network: netInput });
        const freshSettings = await freshVaultService.readSettings({
          policyId: session.settingsPolicyId,
          tokenName: session.settingsTokenNameHex,
          address: session.settingsAddress,
        });
        if (!freshSettings) {
          return rejectBeforeSubmit(
            409,
            "REFERENCE_INPUT_SPENT",
            "BFF_POLICY_REJECTION",
            "Settings reference input UTxO is missing or spent on-chain. Submission aborted preventively before provider.",
          );
        }
        const liveSettingsRef = `${freshSettings.utxo.input.txHash.toLowerCase()}#${freshSettings.utxo.input.outputIndex}`;
        if (
          verifiedInspection.referenceInputs.length > 0 &&
          !verifiedInspection.referenceInputs.some((r) => r.toLowerCase() === liveSettingsRef)
        ) {
          return rejectBeforeSubmit(
            409,
            "REFERENCE_INPUT_SPENT",
            "BFF_POLICY_REJECTION",
            `Settings reference input changed after review (live=${liveSettingsRef}). Submission aborted preventively before provider.`,
          );
        }
        if (session.operation === "spend" && freshSettings.state.paused) {
          return rejectBeforeSubmit(
            409,
            "SETTINGS_STATE_CHANGED",
            "BFF_POLICY_REJECTION",
            "Protocol Settings transitioned to PAUSED after preflight review. Ordinary Spend aborted preventively before provider.",
          );
        }
      }

      // 5d. Transaction validity interval (TTL / validityStart) check when present
      if (verifiedInspection.ttlSlot !== null || verifiedInspection.validityStartSlot !== null) {
        try {
          const latestBlock = (await provider.get("blocks/latest")) as { slot?: number | string };
          const currentSlot = Number(latestBlock?.slot ?? NaN);
          if (Number.isFinite(currentSlot) && currentSlot > 0) {
            if (
              verifiedInspection.ttlSlot !== null &&
              currentSlot > Number(verifiedInspection.ttlSlot)
            ) {
              return rejectBeforeSubmit(
                409,
                "TX_VALIDITY_EXPIRED",
                "BFF_POLICY_REJECTION",
                `Transaction TTL slot (${verifiedInspection.ttlSlot}) already passed (current slot ${currentSlot}). Aborted preventively before provider.`,
              );
            }
            if (
              verifiedInspection.validityStartSlot !== null &&
              currentSlot < Number(verifiedInspection.validityStartSlot)
            ) {
              return rejectBeforeSubmit(
                409,
                "TX_NOT_YET_VALID",
                "BFF_POLICY_REJECTION",
                `Transaction validityStart slot (${verifiedInspection.validityStartSlot}) not yet reached (current slot ${currentSlot}). Aborted preventively before provider.`,
              );
            }
          }
        } catch {
          // If slot lookup unavailable on mock provider, continue without false rejection
        }
      }

      // Step 6: Submit verified signed CBOR (session is already atomically IN_FLIGHT)
      reachedProviderSubmit = true;
      const txHash = await provider.submitTx(finalSignedCbor);
      preflightStore.markSubmitted(session.preflightId, txHash);
      acquiredPreflightId = null;

      // QA008-02: Record as SUBMITTED (NEVER CONFIRMED until verified via /api/tx/status or chain confirmation!)
      if (
        session.vaultPolicyId &&
        session.amountLovelace &&
        (session.operation === "spend" ||
          session.operation === "deposit" ||
          session.operation === "renew_budget" ||
          session.operation === "recover")
      ) {
        sentinelService.recordLifecycleEvent({
          id: `tx_${txHash.slice(0, 12)}`,
          vaultPolicyId: session.vaultPolicyId,
          operation: session.operation,
          amountLovelace: session.amountLovelace,
          recipientAddress: session.recipientAddress ?? null,
          authorizationEpoch: session.authorizationEpoch ?? "1",
          timestampMs: Date.now(),
          txHash,
          provenance: primaryProvenance,
          status: "SUBMITTED",
        });
      }

      return res.json({
        ok: true,
        txHash,
        sessionStatus: "SUBMITTED",
        historyStatus: "SUBMITTED",
        verifiedTxHash: verifiedInspection.txHash,
        bodyHashVerifiedBeforeSubmit: true,
        requiredSignersVerified: verifiedInspection.requiredSigners,
        verifiedVkeySignerHashes: verifiedInspection.verifiedVkeySignerHashes,
        vkeyWitnessCount: verifiedInspection.vkeyWitnessCount,
        plutusV3ScriptsPreserved: verifiedInspection.plutusV3ScriptsCount,
        redeemersPreserved: verifiedInspection.redeemersCount,
        pendingVaultManifest: session.pendingVaultManifest ?? null,
        pendingSettingsManifest: session.pendingSettingsManifest ?? null,
        explorerUrl:
          ACTIVE_NETWORK === "preprod"
            ? `https://preprod.cardanoscan.io/transaction/${txHash}`
            : null,
      });
    } catch (err) {
      if (err instanceof TxIntegrityError) {
        if (acquiredPreflightId && !reachedProviderSubmit) {
          preflightStore.markRejected(acquiredPreflightId, `${err.code}: ${err.message}`, true);
        }
        return res.status(400).json({
          ok: false,
          code: err.code,
          category: "OFFCHAIN_VALIDATION",
          error: err.message,
        });
      }
      const classified = classifyError(err);
      const isAmbiguous =
        reachedProviderSubmit &&
        (classified.category === "NETWORK_TIMEOUT" || classified.category === "PROVIDER_ERROR");
      if (acquiredPreflightId) {
        if (isAmbiguous) {
          preflightStore.markUnknown(acquiredPreflightId, classified.sanitizedMessage);
          const rec = preflightStore.getRecord(acquiredPreflightId);
          if (
            rec?.vaultPolicyId &&
            rec.amountLovelace &&
            (rec.operation === "spend" ||
              rec.operation === "deposit" ||
              rec.operation === "renew_budget" ||
              rec.operation === "recover")
          ) {
            sentinelService.recordLifecycleEvent({
              id: `tx_${rec.inspection.txHash.slice(0, 12)}`,
              vaultPolicyId: rec.vaultPolicyId,
              operation: rec.operation,
              amountLovelace: rec.amountLovelace,
              recipientAddress: rec.recipientAddress ?? null,
              authorizationEpoch: rec.authorizationEpoch ?? "1",
              timestampMs: Date.now(),
              txHash: rec.inspection.txHash,
              provenance: primaryProvenance,
              status: "UNKNOWN",
            });
          }
        } else {
          preflightStore.markRejected(acquiredPreflightId, classified.sanitizedMessage, true);
          const rec = preflightStore.getRecord(acquiredPreflightId);
          if (
            reachedProviderSubmit &&
            rec?.vaultPolicyId &&
            rec.amountLovelace &&
            (rec.operation === "spend" ||
              rec.operation === "deposit" ||
              rec.operation === "renew_budget" ||
              rec.operation === "recover")
          ) {
            sentinelService.recordLifecycleEvent({
              id: `tx_${rec.inspection.txHash.slice(0, 12)}`,
              vaultPolicyId: rec.vaultPolicyId,
              operation: rec.operation,
              amountLovelace: rec.amountLovelace,
              recipientAddress: rec.recipientAddress ?? null,
              authorizationEpoch: rec.authorizationEpoch ?? "1",
              timestampMs: Date.now(),
              txHash: rec.inspection.txHash,
              provenance: primaryProvenance,
              status: "REJECTED",
            });
          }
        }
      }
      const httpCode = isAmbiguous ? 504 : 400;
      return res.status(httpCode).json({
        ok: false,
        sessionStatus: isAmbiguous ? "UNKNOWN" : "REJECTED",
        category: classified.category,
        ambiguousSubmission: isAmbiguous,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 8. Transaction confirmation status lookup (QA008-02: promotes SUBMITTED -> CONFIRMED)
  app.get("/api/tx/status/:txHash", async (req, res) => {
    try {
      const { txHash } = req.params;
      if (!HEX64_RE.test(txHash)) {
        return res.status(400).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: "Invalid 64-char hex txHash.",
        });
      }
      try {
        const txInfo = await provider.fetchTxInfo(txHash);
        if (txInfo && txInfo.hash) {
          const slotNum =
            typeof txInfo.slot === "number" ? txInfo.slot : Number(txInfo.slot ?? 0) || null;
          sentinelService.confirmEventByTxHash(txInfo.hash, {
            blockHash: txInfo.block ?? null,
            slot: slotNum,
          });
          // QA009-01: Promote SUBMITTED/UNKNOWN session -> CONFIRMED and safely release input/collateral locks
          preflightStore.markConfirmedByTxHash(txInfo.hash, {
            blockHash: txInfo.block ?? null,
            slot: slotNum,
          });
          return res.json({
            ok: true,
            state: "CONFIRMED",
            txHash: txInfo.hash,
            blockHash: txInfo.block ?? null,
            blockHeight: (txInfo as { blockHeight?: number }).blockHeight ?? null,
            slot: txInfo.slot ?? null,
            feeLovelace: txInfo.fees ?? null,
          });
        }
      } catch {
        // Not indexed yet
      }
      return res.json({ ok: true, state: "PENDING", txHash });
    } catch (err) {
      const classified = classifyError(err);
      return res.status(503).json({
        ok: false,
        category: classified.category,
        error: sanitizeErrorMessage(classified.sanitizedMessage),
      });
    }
  });

  // 8b. QA009-01: Explicit verifiable lock reconciliation for SUBMITTED / UNKNOWN sessions
  app.post("/api/tx/reconcile", async (req, res) => {
    try {
      const body = req.body as { preflightId?: unknown; txHash?: unknown };
      const target =
        typeof body.preflightId === "string" && body.preflightId.trim()
          ? body.preflightId.trim()
          : typeof body.txHash === "string" && HEX64_RE.test(body.txHash.trim())
            ? body.txHash.trim().toLowerCase()
            : null;
      if (!target) {
        return res.status(400).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: "Provide preflightId or valid 64-char hex txHash to reconcile.",
        });
      }
      const result = await preflightStore.reconcileSession(target, provider);
      if (result.outcome === "CONFIRMED" && result.txHash) {
        sentinelService.confirmEventByTxHash(result.txHash);
      }
      return res.json({
        ok: true,
        reconciliation: result,
        lockMetrics: preflightStore.getLockMetrics(),
      });
    } catch (err) {
      const classified = classifyError(err);
      return res.status(503).json({
        ok: false,
        category: classified.category,
        error: sanitizeErrorMessage(classified.sanitizedMessage),
      });
    }
  });

  app.get("/api/tx/locks", (_req, res) => {
    return res.json({ ok: true, ...preflightStore.getLockMetrics() });
  });

  // 9. RUN008 / RUN009 / RUN009.01 — AI Risk Sentinel Endpoints (Strictly Read-Only, Advisory, Zero Wallet/Submit Access)
  app.get("/api/sentinel/health", async (_req, res) => {
    const health = await sentinelService.checkHealth();
    return res.json({ ...health, queueStats: sentinelService.getQueueStats() });
  });

  // 9b. QA009-03: Poll asynchronous Layer B AI contextual assessment with staleness validation
  app.get("/api/sentinel/assessment/:assessmentId", (req, res) => {
    const assessmentId = String(req.params.assessmentId ?? "").trim();
    if (!assessmentId) {
      return res.status(400).json({ ok: false, error: "assessmentId is required." });
    }
    const assessment = sentinelService.getAssessmentById(assessmentId);
    if (!assessment) {
      return res.status(404).json({ ok: false, error: "Assessment not found or evicted." });
    }

    let valid = !assessment.binding.stale;
    let invalidationReason: string | null = valid
      ? null
      : assessment.aiAssessment.degradedReason ?? "STALE_ASSESSMENT: assessment was invalidated.";

    const expectedFingerprint =
      typeof req.query.expectedFingerprint === "string" && req.query.expectedFingerprint.trim()
        ? req.query.expectedFingerprint.trim()
        : null;
    if (expectedFingerprint && expectedFingerprint !== assessment.binding.inputFingerprint) {
      valid = false;
      invalidationReason =
        "STALE_ASSESSMENT: transaction parameters (amount, recipient, epoch, UTxO, or Settings state) changed.";
      sentinelService.cancelAssessment(assessmentId, invalidationReason);
    }

    const expectedUtxo =
      typeof req.query.vaultUtxoRef === "string" && req.query.vaultUtxoRef.trim()
        ? req.query.vaultUtxoRef.trim()
        : null;
    if (expectedUtxo && assessment.binding.vaultUtxoRef && expectedUtxo !== assessment.binding.vaultUtxoRef) {
      valid = false;
      invalidationReason = `STALE_ASSESSMENT: vault UTxO changed (assessed=${assessment.binding.vaultUtxoRef}, current=${expectedUtxo}).`;
      sentinelService.cancelAssessment(assessmentId, invalidationReason);
    }

    if (assessment.binding.preflightId) {
      const rec = preflightStore.getRecord(assessment.binding.preflightId);
      if (rec && rec.status === "EXPIRED") {
        valid = false;
        invalidationReason = "STALE_ASSESSMENT: bound preflight session expired.";
        sentinelService.cancelAssessment(assessmentId, invalidationReason);
      }
    }

    const latest = sentinelService.getAssessmentById(assessmentId) ?? assessment;
    return res.type("application/json").send(
      safeJsonStringify({
        ok: true,
        valid,
        invalidationReason,
        assessment: latest,
        queueStats: sentinelService.getQueueStats(),
      }),
    );
  });

  app.post("/api/sentinel/assessment/:assessmentId/cancel", (req, res) => {
    const assessmentId = String(req.params.assessmentId ?? "").trim();
    const reason =
      typeof (req.body as { reason?: unknown })?.reason === "string"
        ? String((req.body as { reason: string }).reason).slice(0, 180)
        : "Cancelled by client due to review close or parameter edit.";
    const cancelled = sentinelService.cancelAssessment(assessmentId, reason);
    return res.json({ ok: true, assessmentId, cancelled });
  });

  app.get("/api/sentinel/history", async (req, res) => {
    const vaultPolicyId =
      typeof req.query.vaultPolicyId === "string" && HEX56_RE.test(req.query.vaultPolicyId.trim())
        ? req.query.vaultPolicyId.trim().toLowerCase()
        : DEMO_MANIFEST.policyId;
    const health = await sentinelService.checkHealth();
    const breakdown = sentinelService.getVaultHistoryBreakdown(vaultPolicyId);
    return res.type("application/json").send(
      safeJsonStringify({
        ok: true,
        health,
        assessments: sentinelService.getRecentAssessments(20),
        syntheticAssessments: sentinelService.getRecentSyntheticAssessments(10),
        scenarios: COMPETITIVE_DEMO_SCENARIOS.map((s) => ({
          id: s.id,
          title: s.title,
          subtitle: s.subtitle,
          provenance: s.provenance,
          narrative: s.narrative,
        })),
        vaultHistoryCount: breakdown.confirmed.length,
        vaultHistoryBreakdown: {
          confirmedCount: breakdown.confirmed.length,
          submittedCount: breakdown.submitted.length,
          pendingCount: breakdown.pending.length,
          rejectedCount: breakdown.rejected.length,
          unknownCount: breakdown.unknown.length,
          sessionScopedDisclosure: breakdown.sessionScopedDisclosure,
        },
        rejectedAttemptsCount: sentinelService.getRejectedAttempts(vaultPolicyId).length,
        securityEvents: sentinelService.getSecurityEvents(20),
      }),
    );
  });

  // QA008-01 (P0) & QA009-02: Field-Level Data Provenance, Strict Server-Side Reconstruction & Anti-Poisoning
  app.post("/api/sentinel/assess", async (req, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const op = String(body.operation ?? "spend").trim();
      if (!["spend", "deposit", "renew_budget", "recover"].includes(op)) {
        return res.status(400).json({ ok: false, error: `Unsupported risk assessment operation "${op}".` });
      }
      const vaultPolicyId = String(body.vaultPolicyId ?? DEMO_MANIFEST.policyId).trim().toLowerCase();
      if (!HEX56_RE.test(vaultPolicyId)) {
        return res.status(400).json({ ok: false, error: "vaultPolicyId must be a 56-char hex string." });
      }

      const clientReqAmt = BigInt(String(body.requestedAmountLovelace ?? "0").replace(/\D/g, "") || "0");
      const clientRemMaob = BigInt(String(body.remainingMaobLovelace ?? "0").replace(/\D/g, "") || "0");
      const clientInitMaob = BigInt(
        String(body.initialMaobLovelace ?? body.remainingMaobLovelace ?? "0").replace(/\D/g, "") || "0",
      );
      const clientCap = BigInt(String(body.vaultCapitalLovelace ?? "0").replace(/\D/g, "") || "0");
      const clientRecipient =
        typeof body.recipientAddress === "string" && body.recipientAddress.trim().length > 0
          ? validateTestnetAddress(body.recipientAddress, "recipientAddress")
          : null;
      const clientEpoch = String(body.authorizationEpoch ?? "1").trim();
      const clientSettingsPaused =
        typeof body.settingsPaused === "boolean" ? body.settingsPaused : null;
      const clientPreflightId =
        typeof body.preflightId === "string" && body.preflightId.trim().length > 0
          ? body.preflightId.trim()
          : null;
      const clientInitiatorKeyHash =
        typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
          ? body.initiatorKeyHash.trim().toLowerCase()
          : null;
      const clientConnectedAuthority = parseRoleFromRequest(body.connectedAuthority, "READ_ONLY");
      const clientRequiredAuthority =
        typeof body.requiredAuthority === "string"
          ? parseRoleFromRequest(body.requiredAuthority, requiredAuthorityForOperation(op))
          : null;

      // QA009-02: Always derive requiredAuthority server-side from operation!
      const effRequiredAuthority: AuthorityRole = requiredAuthorityForOperation(op);
      const discrepancies: string[] = [];
      if (clientRequiredAuthority && clientRequiredAuthority !== effRequiredAuthority) {
        discrepancies.push(
          `CLIENT_REQUIRED_AUTHORITY_MISMATCH: client=${clientRequiredAuthority} vs server=${effRequiredAuthority}`,
        );
      }

      let resolvedProvenance: DataProvenance = "CLIENT_DECLARED";
      let verifiedServerSide = false;
      let financialStateVerified = false;
      let financialStateSource: DataProvenance = "CLIENT_DECLARED";
      let preflightVerified = false;
      let preflightSessionStatus: string | null = null;

      let effVaultAddress: string | null = null;
      let effSettingsPolicyId: string | null = null;
      let effSettingsAddress: string | null = null;
      let effReqAmt = clientReqAmt;
      let effRemMaob = clientRemMaob;
      let effInitMaob = clientInitMaob;
      let effCap = clientCap;
      let effEpoch = clientEpoch;
      let effSettingsPaused: boolean | null = clientSettingsPaused;
      let effRecipient: string | null = clientRecipient;
      let effInitiatorKeyHash: string = clientInitiatorKeyHash ?? "0".repeat(56);
      let effConnectedAuthority: AuthorityRole = clientConnectedAuthority;
      let effRequiredSigners: string[] = [];
      let effVaultUtxoRef: string | null = null;
      let effTxBodyHash: string | null = null;
      let effPreflightId: string | null = null;
      let effReviewState: ReviewState = "ADVISORY_ONLY";
      let effEvalKind: "PLUTUS_V3_REAL" | "OFFCHAIN_PREFLIGHT" = "OFFCHAIN_PREFLIGHT";
      let effEvalPassed = false;
      let effEvalMessage =
        "Unverified client-declared advisory telemetry (no Plutus preflight evaluated).";
      let effDataFetchedAtMs = Date.now();
      let ledgerConfirmed = false;
      let ledgerConfirmedTxHash: string | null = null;
      let ledgerConfirmedBlockHash: string | null = null;
      let ledgerConfirmedSlot: number | null = null;

      let fieldProvenance: EvidenceProvenanceBreakdown["fieldProvenance"] = {
        vaultPolicyId: "CLIENT_DECLARED",
        vaultAddress: "UNVERIFIED",
        settingsState: "CLIENT_DECLARED",
        capitalLovelace: "CLIENT_DECLARED",
        remainingMaobLovelace: "CLIENT_DECLARED",
        authorizationEpoch: "CLIENT_DECLARED",
        requestedAmountLovelace: "CLIENT_DECLARED",
        recipientAddress: "CLIENT_DECLARED",
        authorityRole: "CLIENT_DECLARED",
        requiredSigners: "UNVERIFIED",
        vaultUtxoRef: "UNVERIFIED",
        txBodyHash: "UNVERIFIED",
        preflightId: "UNVERIFIED",
        evaluationStatus: "CLIENT_DECLARED",
      };

      // Path A: Client references a server-side preflightId -> reconstruct ALL fields strictly from preflightStore
      if (clientPreflightId) {
        const rec = preflightStore.getRecord(clientPreflightId);
        if (!rec) {
          resolvedProvenance = "UNVERIFIED";
          financialStateSource = "UNVERIFIED";
          discrepancies.push("UNVERIFIED_OR_UNKNOWN_PREFLIGHT_ID");
          effPreflightId = null;
          effEvalPassed = false;
          effReviewState = "BLOCKED_BY_POLICY";
          effEvalMessage =
            "Client referenced unknown or evicted preflightId; downgraded to UNVERIFIED (not signable).";
          fieldProvenance = {
            ...fieldProvenance,
            preflightId: "UNVERIFIED",
            evaluationStatus: "UNVERIFIED",
          };
        } else if (rec.vaultPolicyId?.toLowerCase() !== vaultPolicyId || rec.operation !== op) {
          resolvedProvenance = "UNVERIFIED";
          financialStateSource = "UNVERIFIED";
          discrepancies.push("PREFLIGHT_VAULT_OR_OPERATION_MISMATCH");
          effPreflightId = null;
          effEvalPassed = false;
          effReviewState = "BLOCKED_BY_POLICY";
          effEvalMessage =
            "Preflight session belongs to a different vault or operation; downgraded to UNVERIFIED.";
          fieldProvenance = {
            ...fieldProvenance,
            vaultPolicyId: "UNVERIFIED",
            preflightId: "UNVERIFIED",
            evaluationStatus: "UNVERIFIED",
          };
        } else if (rec.status !== "READY") {
          // QA009-02: Expired, consumed, submitted, in-flight, unknown, confirmed, or rejected preflights
          // can NEVER be presented as a fresh READY_FOR_SIGNATURE authorization!
          preflightSessionStatus = rec.status;
          resolvedProvenance = "UNVERIFIED";
          financialStateSource = "UNVERIFIED";
          effPreflightId = rec.preflightId;
          effVaultAddress = rec.vaultAddress;
          effSettingsPolicyId = rec.settingsPolicyId ?? null;
          effSettingsAddress = rec.settingsAddress ?? null;
          effVaultUtxoRef = rec.vaultUtxoRef;
          effTxBodyHash = rec.inspection.txHash;
          effRequiredSigners = [...rec.inspection.requiredSigners];
          effEvalPassed = false;
          effEvalKind = "OFFCHAIN_PREFLIGHT";
          effReviewState = rec.status === "REJECTED" ? "BLOCKED_BY_POLICY" : "STALE_STATE";
          discrepancies.push(`PREFLIGHT_NOT_READY_FOR_SIGNATURE:${rec.status}`);
          effEvalMessage = `Preflight session ${rec.preflightId} is ${rec.status} and CANNOT be used as a new signing authorization.`;
          if (rec.status === "CONFIRMED") {
            ledgerConfirmed = true;
            ledgerConfirmedTxHash = rec.submittedTxHash ?? rec.inspection.txHash;
            ledgerConfirmedBlockHash = rec.confirmedBlockHash ?? null;
            ledgerConfirmedSlot = rec.confirmedSlot ?? null;
          }
          fieldProvenance = {
            ...fieldProvenance,
            vaultPolicyId: "VERIFIED_PREFLIGHT",
            vaultAddress: rec.vaultAddress ? "VERIFIED_PREFLIGHT" : "UNVERIFIED",
            vaultUtxoRef: rec.vaultUtxoRef ? "VERIFIED_PREFLIGHT" : "UNVERIFIED",
            txBodyHash: "VERIFIED_PREFLIGHT",
            preflightId: "UNVERIFIED",
            requiredSigners: "VERIFIED_PREFLIGHT",
            evaluationStatus: "UNVERIFIED",
          };
        } else {
          // Verified active READY preflight session -> reconstruct every field strictly server-side
          preflightVerified = true;
          preflightSessionStatus = rec.status;
          financialStateVerified = true;
          financialStateSource = primaryProvenance;
          resolvedProvenance = "VERIFIED_PREFLIGHT";
          verifiedServerSide = true;
          effPreflightId = rec.preflightId;
          effVaultAddress = rec.vaultAddress;
          effSettingsPolicyId = rec.settingsPolicyId ?? null;
          effSettingsAddress = rec.settingsAddress ?? null;
          effVaultUtxoRef = rec.vaultUtxoRef;
          effTxBodyHash = rec.inspection.txHash;
          effRequiredSigners = [...rec.inspection.requiredSigners];
          effEvalKind = "PLUTUS_V3_REAL";
          effEvalPassed = true;
          effReviewState = "READY_FOR_SIGNATURE";
          effEvalMessage =
            "Verified against active READY server-side PreflightSessionStore record (Plutus V3 evaluated; CIP-30 witness signature still pending).";
          effDataFetchedAtMs = rec.createdAtMs;

          if (rec.amountLovelace) {
            const srvAmt = BigInt(rec.amountLovelace);
            if (clientReqAmt > 0n && clientReqAmt !== srvAmt) {
              discrepancies.push(`CLIENT_AMOUNT_MISMATCH: client=${clientReqAmt} vs preflight=${srvAmt}`);
            }
            effReqAmt = srvAmt;
          }
          if (rec.remainingMaobLovelace) {
            const srvRem = BigInt(rec.remainingMaobLovelace);
            if (clientRemMaob > 0n && clientRemMaob !== srvRem) {
              discrepancies.push(`CLIENT_MAOB_MISMATCH: client=${clientRemMaob} vs preflight=${srvRem}`);
            }
            effRemMaob = srvRem;
          }
          if (rec.initialMaobLovelace) effInitMaob = BigInt(rec.initialMaobLovelace);
          if (rec.vaultCapitalLovelace) {
            const srvCap = BigInt(rec.vaultCapitalLovelace);
            if (clientCap > 0n && clientCap !== srvCap) {
              discrepancies.push(`CLIENT_CAPITAL_MISMATCH: client=${clientCap} vs preflight=${srvCap}`);
            }
            effCap = srvCap;
          }
          if (rec.authorizationEpoch) {
            if (clientEpoch && clientEpoch !== rec.authorizationEpoch) {
              discrepancies.push(`CLIENT_EPOCH_MISMATCH: client=${clientEpoch} vs preflight=${rec.authorizationEpoch}`);
            }
            effEpoch = rec.authorizationEpoch;
          }
          if (typeof rec.settingsPausedAtReview === "boolean") {
            if (
              typeof clientSettingsPaused === "boolean" &&
              clientSettingsPaused !== rec.settingsPausedAtReview
            ) {
              discrepancies.push(
                `CLIENT_SETTINGS_PAUSED_MISMATCH: client=${clientSettingsPaused} vs preflight=${rec.settingsPausedAtReview}`,
              );
            }
            effSettingsPaused = rec.settingsPausedAtReview;
          }
          // QA009-02: Reconstruct recipient strictly from verified preflight!
          if (rec.recipientAddress !== undefined && rec.recipientAddress !== null) {
            if (
              clientRecipient &&
              clientRecipient.trim() !== rec.recipientAddress.trim()
            ) {
              discrepancies.push(
                `CLIENT_RECIPIENT_MISMATCH: client=${clientRecipient} vs preflight=${rec.recipientAddress}`,
              );
            }
            effRecipient = rec.recipientAddress;
          }
          // QA009-02: Reconstruct initiator/role from verified preflight + vault roles (never trust spoofed role!)
          if (rec.walletAccountKeyHash) {
            if (
              clientInitiatorKeyHash &&
              clientInitiatorKeyHash !== rec.walletAccountKeyHash.toLowerCase()
            ) {
              discrepancies.push(
                `CLIENT_INITIATOR_MISMATCH: client=${clientInitiatorKeyHash} vs preflight=${rec.walletAccountKeyHash}`,
              );
            }
            effInitiatorKeyHash = rec.walletAccountKeyHash.toLowerCase();
          }
          const derivedRole = rec.vaultRoles
            ? deriveRoleFromKeyHash(effInitiatorKeyHash, rec.vaultRoles)
            : rec.requiredAuthority ?? effRequiredAuthority;
          if (
            typeof body.connectedAuthority === "string" &&
            clientConnectedAuthority !== derivedRole
          ) {
            discrepancies.push(
              `CLIENT_AUTHORITY_MISMATCH: client=${clientConnectedAuthority} vs derived=${derivedRole}`,
            );
          }
          effConnectedAuthority = derivedRole;

          fieldProvenance = {
            vaultPolicyId: "VERIFIED_PREFLIGHT",
            vaultAddress: "VERIFIED_PREFLIGHT",
            settingsState: primaryProvenance,
            capitalLovelace: primaryProvenance,
            remainingMaobLovelace: primaryProvenance,
            authorizationEpoch: primaryProvenance,
            requestedAmountLovelace: "VERIFIED_PREFLIGHT",
            recipientAddress: rec.recipientAddress ? "VERIFIED_PREFLIGHT" : "CLIENT_DECLARED",
            // Declaring a PKH does NOT prove cryptographic signing control until CIP-30 witness verification
            authorityRole: "CLIENT_DECLARED",
            requiredSigners: "VERIFIED_PREFLIGHT",
            vaultUtxoRef: primaryProvenance,
            txBodyHash: "VERIFIED_PREFLIGHT",
            preflightId: "VERIFIED_PREFLIGHT",
            evaluationStatus: "VERIFIED_PREFLIGHT",
          };
        }
      } else if (body.verifyOnChain === true) {
        // Path B: Server-side on-chain financial state verification (NO Plutus preflight constructed!)
        const suppliedManifest = body.vaultManifest as VaultDeploymentManifest | undefined;
        const targetVaultManifest =
          suppliedManifest ??
          (vaultPolicyId === DEMO_MANIFEST.policyId ? DEMO_MANIFEST : undefined);
        const targetSettingsManifest =
          (body.settingsManifest as SettingsManifest | undefined) ?? SETTINGS_MANIFEST;

        if (!targetVaultManifest) {
          resolvedProvenance = "UNVERIFIED";
          financialStateSource = "UNVERIFIED";
          discrepancies.push("MISSING_VERIFIABLE_VAULT_MANIFEST");
          effReviewState = "BLOCKED_BY_POLICY";
        } else if (targetVaultManifest.policyId?.toLowerCase() !== vaultPolicyId) {
          // QA009-02: Detect manifest belonging to a DIFFERENT vault than requested vaultPolicyId!
          resolvedProvenance = "UNVERIFIED";
          financialStateSource = "UNVERIFIED";
          discrepancies.push(
            `VAULT_POLICY_MANIFEST_MISMATCH: requested=${vaultPolicyId} vs manifest=${targetVaultManifest.policyId}`,
          );
          effReviewState = "BLOCKED_BY_POLICY";
          effEvalPassed = false;
          effEvalMessage =
            "Supplied vault manifest policyId does not match requested vaultPolicyId; downgraded to UNVERIFIED.";
        } else {
          try {
            const inspected = await inspectVaultAndSettings(targetVaultManifest, targetSettingsManifest);
            const checks = inspected.demoVault.manifestVerification.checks;
            if (
              !checks.derivedPolicyMatches ||
              !checks.derivedAddressMatches ||
              inspected.demoVault.policyId.toLowerCase() !== vaultPolicyId
            ) {
              resolvedProvenance = "UNVERIFIED";
              financialStateSource = "UNVERIFIED";
              discrepancies.push("MANIFEST_CRYPTOGRAPHIC_DERIVATION_FAILED");
              effReviewState = "BLOCKED_BY_POLICY";
            } else if (!inspected.demoVault.active) {
              resolvedProvenance = "UNVERIFIED";
              financialStateSource = "UNVERIFIED";
              discrepancies.push("VAULT_INACTIVE_OR_CLOSED_ON_CHAIN");
              effReviewState = "STALE_STATE";
            } else {
              const liveCap = BigInt(inspected.demoVault.capitalLovelace);
              const liveRem = BigInt(inspected.demoVault.remainingBudgetLovelace);
              const liveInit = BigInt(inspected.demoVault.initialBudgetLovelace);
              const liveEpoch = inspected.demoVault.authorizationEpoch;
              const livePaused = inspected.settings.paused;

              if (clientCap > 0n && clientCap !== liveCap) {
                discrepancies.push(`SPOOFED_CAPITAL: client=${clientCap} vs onChain=${liveCap}`);
              }
              if (clientRemMaob > 0n && clientRemMaob !== liveRem) {
                discrepancies.push(`SPOOFED_MAOB: client=${clientRemMaob} vs onChain=${liveRem}`);
              }
              if (clientEpoch && clientEpoch !== liveEpoch) {
                discrepancies.push(`SPOOFED_EPOCH: client=${clientEpoch} vs onChain=${liveEpoch}`);
              }
              if (
                typeof clientSettingsPaused === "boolean" &&
                livePaused !== null &&
                clientSettingsPaused !== livePaused
              ) {
                discrepancies.push(
                  `SPOOFED_SETTINGS_PAUSED: client=${clientSettingsPaused} vs onChain=${livePaused}`,
                );
              }

              // Derive apparent role against verified vault roles; NEVER assume cryptographic control from PKH!
              const derivedRole = clientInitiatorKeyHash
                ? deriveRoleFromKeyHash(
                    clientInitiatorKeyHash,
                    inspected.demoVault.roles,
                    inspected.settings.authKeyHash,
                  )
                : "READ_ONLY";
              if (
                typeof body.connectedAuthority === "string" &&
                clientInitiatorKeyHash &&
                clientConnectedAuthority !== derivedRole
              ) {
                discrepancies.push(
                  `CLIENT_AUTHORITY_MISMATCH: client=${clientConnectedAuthority} vs manifestDerived=${derivedRole}`,
                );
                effConnectedAuthority = derivedRole;
              } else if (clientInitiatorKeyHash) {
                effConnectedAuthority = derivedRole;
              }

              effVaultAddress = inspected.demoVault.vaultAddress;
              effSettingsPolicyId = inspected.settings.policyId;
              effSettingsAddress = inspected.settings.scriptAddress;
              effCap = liveCap;
              effRemMaob = liveRem;
              effInitMaob = liveInit;
              effEpoch = liveEpoch;
              effSettingsPaused = livePaused;
              effVaultUtxoRef = inspected.demoVault.utxoRef;
              financialStateVerified = true;
              financialStateSource = primaryProvenance;
              resolvedProvenance = primaryProvenance;
              verifiedServerSide = true;
              effDataFetchedAtMs = Date.now();

              // QA009-02: A read-only on-chain query is NEVER a Plutus evaluation or READY_FOR_SIGNATURE!
              effEvalKind = "OFFCHAIN_PREFLIGHT";
              effEvalPassed = false;
              if (op === "spend" && livePaused === true) {
                effReviewState = "PROTOCOL_PAUSED";
                effEvalMessage =
                  "Server-verified live Settings is PAUSED (read-only on-chain check; no Plutus preflight constructed).";
              } else if (op === "spend" && effReqAmt > liveRem) {
                effReviewState = "INSUFFICIENT_BUDGET";
                effEvalMessage =
                  "Server-verified live remaining MAOB is insufficient for requested spend (read-only on-chain check).";
              } else {
                effReviewState = "ADVISORY_ONLY";
                effEvalMessage =
                  "Verified on-chain financial state (read-only). Transaction intent is CLIENT_DECLARED; no Plutus V3 preflight has been built or evaluated (NOT ready for signature).";
              }

              fieldProvenance = {
                vaultPolicyId: primaryProvenance,
                vaultAddress: primaryProvenance,
                settingsState: primaryProvenance,
                capitalLovelace: primaryProvenance,
                remainingMaobLovelace: primaryProvenance,
                authorizationEpoch: primaryProvenance,
                requestedAmountLovelace: "CLIENT_DECLARED",
                recipientAddress: "CLIENT_DECLARED",
                authorityRole: "CLIENT_DECLARED",
                requiredSigners: "UNVERIFIED",
                vaultUtxoRef: primaryProvenance,
                txBodyHash: "UNVERIFIED",
                preflightId: "UNVERIFIED",
                evaluationStatus: "UNVERIFIED",
              };
            }
          } catch {
            resolvedProvenance = "INSUFFICIENT_DATA";
            financialStateSource = "INSUFFICIENT_DATA";
            discrepancies.push("ON_CHAIN_VERIFICATION_UNAVAILABLE");
            effReviewState = "PROVIDER_UNAVAILABLE";
          }
        }
      } else {
        // Path C: Pure client-declared advisory request without server preflight or chain proof
        resolvedProvenance =
          body.evaluationKind === "PLUTUS_V3_REAL" ? "UNVERIFIED" : "CLIENT_DECLARED";
        financialStateSource = resolvedProvenance;
        if (body.evaluationKind === "PLUTUS_V3_REAL") {
          discrepancies.push("UNVERIFIED_PLUTUS_EVALUATION_CLAIM");
        }
        effEvalKind = "OFFCHAIN_PREFLIGHT";
        effEvalPassed = false;
        if (op === "spend" && effReqAmt > effRemMaob) {
          effReviewState = "INSUFFICIENT_BUDGET";
        } else if (op === "spend" && effSettingsPaused === true) {
          effReviewState = "PROTOCOL_PAUSED";
        } else {
          effReviewState = "ADVISORY_ONLY";
        }
        effEvalMessage =
          "Advisory assessment over CLIENT_DECLARED inputs (not verified against live chain or preflight session; NOT ready for signature).";
      }

      if (discrepancies.length > 0) {
        sentinelService.recordSecurityEvent({
          kind: "PROVENANCE_DISCREPANCY",
          vaultPolicyId,
          summary: `Client-supplied assessment discrepancies detected: ${discrepancies.join("; ")}`,
        });
      }

      const provenanceBreakdown: EvidenceProvenanceBreakdown = {
        verifiedOnChainFinancialState: {
          verified: financialStateVerified,
          source: financialStateSource,
          vaultPolicyId,
          vaultAddress: effVaultAddress,
          settingsPolicyId: effSettingsPolicyId,
          settingsAddress: effSettingsAddress,
          utxoRef: effVaultUtxoRef,
          capitalLovelace: effCap.toString(),
          remainingMaobLovelace: effRemMaob.toString(),
          authorizationEpoch: effEpoch,
          settingsPaused: effSettingsPaused,
        },
        clientDeclaredTransactionIntent: {
          source: preflightVerified ? "VERIFIED_PREFLIGHT" : "CLIENT_DECLARED",
          operation: op,
          requestedAmountLovelace: effReqAmt.toString(),
          recipientAddress: effRecipient,
          declaredInitiatorKeyHash: clientInitiatorKeyHash,
          declaredAuthority: effConnectedAuthority,
          cryptographicControlVerified: false,
        },
        verifiedTransactionPreflight: {
          verified: preflightVerified,
          preflightId: effPreflightId,
          sessionStatus: preflightSessionStatus,
          txBodyHash: effTxBodyHash,
          requiredSigners: effRequiredSigners,
          evaluationKind: preflightVerified ? "PLUTUS_V3_REAL" : "NONE",
          evaluationPassed: preflightVerified && effEvalPassed,
        },
        verifiedWitnessAuthorization: {
          verified: false,
          verifiedSignerKeyHashes: [],
          note: "Payment key hash declaration never proves cryptographic control; witness signatures are verified strictly in /api/tx/submit via BuiltTx.addWitnesses().",
        },
        ledgerConfirmedTransaction: {
          confirmed: ledgerConfirmed,
          txHash: ledgerConfirmedTxHash,
          blockHash: ledgerConfirmedBlockHash,
          slot: ledgerConfirmedSlot,
        },
        fieldProvenance,
      };

      const assessInput = {
        requestId: effPreflightId ?? `assess_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
        vaultPolicyId,
        authorizationEpoch: effEpoch,
        operation: op as "spend" | "deposit" | "renew_budget" | "recover",
        requestedAmountLovelace: effReqAmt,
        remainingMaobLovelace: effRemMaob,
        initialMaobLovelace: effInitMaob,
        vaultCapitalLovelace: effCap,
        recipientAddress: effRecipient,
        initiatorKeyHash: effInitiatorKeyHash,
        connectedAuthority: effConnectedAuthority,
        requiredAuthority: effRequiredAuthority,
        settingsPaused: effSettingsPaused,
        vaultUtxoRef: effVaultUtxoRef,
        txBodyHash: effTxBodyHash,
        preflightId: effPreflightId,
        reviewState: effReviewState,
        evaluationKind: effEvalKind,
        evaluationPassed: effEvalPassed,
        evaluationMessage: effEvalMessage,
        requestedAtMs: Date.now(),
        dataFetchedAtMs: effDataFetchedAtMs,
        network: ACTIVE_NETWORK,
        primarySource: resolvedProvenance,
        staleUtxoDetected: Boolean(body.staleUtxoDetected),
        networkMismatchDetected: Boolean(body.networkMismatchDetected),
        providerInconsistent: Boolean(body.providerInconsistent) || discrepancies.length > 0,
        history: [],
        rejectedAttempts: [],
        untrustedMemo: typeof body.untrustedMemo === "string" ? body.untrustedMemo : undefined,
        verifiedServerSide,
        clientDeclaredDiscrepancies: discrepancies,
        provenanceBreakdown,
      };

      const assessment: RiskAssessmentResult =
        body.asyncAi === true
          ? sentinelService.assessAsync(assessInput, { skipAi: Boolean(body.skipAi) }).assessment
          : await sentinelService.assess(assessInput, { skipAi: Boolean(body.skipAi) });

      return res.type("application/json").send(safeJsonStringify({ ok: true, assessment }));
    } catch (err) {
      const classified = classifyError(err);
      return res.status(400).json({ ok: false, error: classified.sanitizedMessage });
    }
  });

  app.post("/api/sentinel/scenario", async (req, res) => {
    try {
      const body = req.body as {
        scenarioId?: string;
        vaultPolicyId?: string;
        skipAi?: boolean;
      };
      const scenario = COMPETITIVE_DEMO_SCENARIOS.find((s) => s.id === body.scenarioId);
      if (!scenario) {
        return res.status(400).json({
          ok: false,
          error: "Unknown scenarioId. Use SCENARIO_A, SCENARIO_B, SCENARIO_C, or SCENARIO_D.",
        });
      }
      const policyId =
        typeof body.vaultPolicyId === "string" && HEX56_RE.test(body.vaultPolicyId.trim())
          ? body.vaultPolicyId.trim().toLowerCase()
          : DEMO_MANIFEST.policyId;
      const input = scenario.buildInput(Date.now(), policyId);

      // Scenario C explicitly demonstrates degraded operation when AI provider fails
      const configOverride = scenario.simulateAiFailure
        ? {
            ...resolveAiProviderConfig({ AI_PROVIDER: "llama_cpp", AI_BASE_URL: "http://127.0.0.1:19999/v1", AI_REQUEST_TIMEOUT_MS: "1200" }),
          }
        : undefined;

      const assessment = await sentinelService.assess(input, {
        skipAi: Boolean(body.skipAi),
        configOverride,
      });

      return res.type("application/json").send(
        safeJsonStringify({
          ok: true,
          scenarioId: scenario.id,
          assessment,
        }),
      );
    } catch (err) {
      const classified = classifyError(err);
      return res.status(400).json({ ok: false, error: classified.sanitizedMessage });
    }
  });

  return { app, preflightStore, sentinelService };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { app, sentinelService } = createApp();
  app.listen(PORT, "127.0.0.1", () => {
    const net = (process.env.CARDANO_NETWORK ?? "preprod").trim().toLowerCase();
    const prov = (process.env.CARDANO_PROVIDER ?? "koios").trim().toLowerCase();
    console.log(
      `[AI Financial Firewall BFF] listening on http://127.0.0.1:${PORT} (network=${net}, provider=${prov})`,
    );
    // Non-blocking warm-up of local llama.cpp KV cache (QA009-03/04)
    void sentinelService.warmUp();
  });
}
