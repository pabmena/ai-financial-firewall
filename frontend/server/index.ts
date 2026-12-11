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
  ReviewState,
  RiskAssessmentResult,
} from "../src/domain/types.js";
import { PreflightSessionStore } from "./preflight-store.js";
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
  customNetworkInput?: ServerNetworkInput;
  sentinelServiceOverride?: AiRiskSentinelService;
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

  const preflightStore = new PreflightSessionStore(options.preflightTtlMs);
  const sentinelService = options.sentinelServiceOverride ?? new AiRiskSentinelService();
  let lastLiveVaultPayload: Record<string, unknown> | null = null;
  let lastLiveVaultFetchedAtMs = Date.now();
  let cachedDevnetNetwork: ServerNetworkInput | null =
    options.customNetworkInput ?? null;

  const primaryProvenance: DataProvenance =
    ACTIVE_NETWORK === "preprod" ? "ON_CHAIN_CONFIRMED" : "DEVNET_LIVE";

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

  const rateHits = new Map<string, { count: number; resetAt: number }>();
  function rateLimit(req: express.Request, res: express.Response, next: express.NextFunction) {
    const ip = req.ip ?? "127.0.0.1";
    const now = Date.now();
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
      lastLiveVaultFetchedAtMs = Date.now();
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
            category: "LEDGER_PHASE1",
            error: `Wallet reports ${staleRefs.length} spent/stale UTxO(s) absent from ${ACTIVE_NETWORK} (${staleRefs.join(", ")}). Operation blocked safely.`,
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
          vaultUtxoRef: null,
          payerAddress,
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
          category: "LEDGER_PHASE1",
          error: `Vault UTxO changed since last refresh (expected ${expectedVaultUtxoRef}, live ${snap.utxoRef}).`,
        });
      }

      if (operation === "spend") {
        const amountLovelace = validatePositiveLovelace(body.amountLovelace, "amountLovelace");
        const recipientAddress = validateTestnetAddress(body.recipientAddress, "recipientAddress");
        const connectedRole = parseRoleFromRequest(body.connectedAuthority, "OPERATOR");
        const initiatorKeyHash =
          typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
            ? body.initiatorKeyHash.trim().toLowerCase()
            : activeVaultManifest.roles.operatorKeyHash;
        const skipAi = Boolean(body.skipAi);
        const untrustedMemo =
          typeof body.untrustedMemo === "string" ? body.untrustedMemo : undefined;

        if (snap.settings?.paused) {
          sentinelService.recordRejectedAttempt({
            vaultPolicyId: snap.scripts.policyId,
            operation: "spend",
            reason: "Protocol paused",
            reviewState: "PROTOCOL_PAUSED",
            timestampMs: Date.now(),
            provenance: primaryProvenance,
          });
          const riskAssessment = await sentinelService.assess(
            {
              requestId: `pf_rej_${Date.now()}`,
              vaultPolicyId: snap.scripts.policyId,
              authorizationEpoch: snap.datum.epoch.toString(),
              operation: "spend",
              requestedAmountLovelace: amountLovelace,
              remainingMaobLovelace: snap.datum.remainingBudget,
              initialMaobLovelace: snap.datum.initialBudget,
              vaultCapitalLovelace: snap.capitalLovelace,
              recipientAddress,
              initiatorKeyHash,
              connectedAuthority: connectedRole,
              requiredAuthority: "OPERATOR",
              settingsPaused: true,
              vaultUtxoRef: snap.utxoRef,
              txBodyHash: null,
              preflightId: null,
              reviewState: "PROTOCOL_PAUSED",
              evaluationKind: "OFFCHAIN_PREFLIGHT",
              evaluationPassed: false,
              evaluationMessage:
                "Protocol Settings pause_protocol is TRUE. Ordinary Spend is blocked on-chain.",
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
            },
            { skipAi },
          );
          return res.status(400).type("application/json").send(
            safeJsonStringify({
              ok: false,
              reviewState: "PROTOCOL_PAUSED",
              category: "VALIDATOR_PHASE2",
              error: "Protocol Settings pause_protocol is TRUE. Ordinary Spend is blocked on-chain.",
              riskAssessment,
            }),
          );
        }
        if (amountLovelace > snap.datum.remainingBudget) {
          sentinelService.recordRejectedAttempt({
            vaultPolicyId: snap.scripts.policyId,
            operation: "spend",
            reason: "Requested debit exceeds remaining MAOB",
            reviewState: "INSUFFICIENT_BUDGET",
            timestampMs: Date.now(),
            provenance: primaryProvenance,
          });
          const riskAssessment = await sentinelService.assess(
            {
              requestId: `pf_rej_${Date.now()}`,
              vaultPolicyId: snap.scripts.policyId,
              authorizationEpoch: snap.datum.epoch.toString(),
              operation: "spend",
              requestedAmountLovelace: amountLovelace,
              remainingMaobLovelace: snap.datum.remainingBudget,
              initialMaobLovelace: snap.datum.initialBudget,
              vaultCapitalLovelace: snap.capitalLovelace,
              recipientAddress,
              initiatorKeyHash,
              connectedAuthority: connectedRole,
              requiredAuthority: "OPERATOR",
              settingsPaused: snap.settings?.paused ?? false,
              vaultUtxoRef: snap.utxoRef,
              txBodyHash: null,
              preflightId: null,
              reviewState: "INSUFFICIENT_BUDGET",
              evaluationKind: "OFFCHAIN_PREFLIGHT",
              evaluationPassed: false,
              evaluationMessage: `Requested debit (${amountLovelace.toString()} lovelace) exceeds remaining MAOB (${snap.datum.remainingBudget.toString()} lovelace).`,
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
            },
            { skipAi },
          );
          return res.status(400).type("application/json").send(
            safeJsonStringify({
              ok: false,
              reviewState: "INSUFFICIENT_BUDGET",
              category: "VALIDATOR_PHASE2",
              error: `Requested debit (${amountLovelace.toString()} lovelace) exceeds remaining MAOB (${snap.datum.remainingBudget.toString()} lovelace).`,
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
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: amountLovelace.toString(),
          recipientAddress,
          payerAddress,
          built,
          inspection,
        });
        const riskAssessment = await sentinelService.assess(
          {
            requestId: session.preflightId,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "spend",
            requestedAmountLovelace: amountLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            recipientAddress,
            initiatorKeyHash,
            connectedAuthority: connectedRole,
            requiredAuthority: "OPERATOR",
            settingsPaused: snap.settings?.paused ?? false,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: built.txHash,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            evaluationKind: "PLUTUS_V3_REAL",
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
          },
          { skipAi },
        );
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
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
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildDeposit({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          depositLovelace: amountLovelace,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: amountLovelace.toString(),
          payerAddress,
          built,
          inspection,
        });
        const riskAssessment = await sentinelService.assess(
          {
            requestId: session.preflightId,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "deposit",
            requestedAmountLovelace: amountLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            initiatorKeyHash: activeVaultManifest.roles.operatorKeyHash,
            connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "OPERATOR"),
            requiredAuthority: "OPERATOR",
            settingsPaused: snap.settings?.paused ?? false,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: built.txHash,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            evaluationKind: "PLUTUS_V3_REAL",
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
          },
          { skipAi },
        );
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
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
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildRenewBudget({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          newBudgetLovelace,
        });
        const inspection = inspectTransactionCbor(built.tx);
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: newBudgetLovelace.toString(),
          payerAddress,
          built,
          inspection,
        });
        const riskAssessment = await sentinelService.assess(
          {
            requestId: session.preflightId,
            vaultPolicyId: snap.scripts.policyId,
            authorizationEpoch: snap.datum.epoch.toString(),
            operation: "renew_budget",
            requestedAmountLovelace: newBudgetLovelace,
            remainingMaobLovelace: snap.datum.remainingBudget,
            initialMaobLovelace: snap.datum.initialBudget,
            vaultCapitalLovelace: snap.capitalLovelace,
            initiatorKeyHash: activeVaultManifest.roles.renewalAuthorityKeyHash,
            connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "RENEWAL_AUTHORITY"),
            requiredAuthority: "RENEWAL_AUTHORITY",
            settingsPaused: snap.settings?.paused ?? false,
            vaultUtxoRef: snap.utxoRef,
            txBodyHash: built.txHash,
            preflightId: session.preflightId,
            reviewState: "READY_FOR_SIGNATURE",
            evaluationKind: "PLUTUS_V3_REAL",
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
          },
          { skipAi },
        );
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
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
        const session = preflightStore.create({
          operation,
          network: ACTIVE_NETWORK,
          vaultAddress: snap.scripts.vaultAddress,
          vaultPolicyId: snap.scripts.policyId,
          vaultUtxoRef: snap.utxoRef,
          authorizationEpoch: snap.datum.epoch.toString(),
          amountLovelace: recoveredLovelace.toString(),
          recipientAddress: config.recoveryDestination,
          payerAddress,
          built,
          inspection,
        });
        const riskAssessment = await sentinelService.assess(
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
            initiatorKeyHash: activeVaultManifest.roles.recoveryAuthorityKeyHash,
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
          },
          { skipAi },
        );
        session.riskAssessmentId = riskAssessment.requestId;
        session.riskInputFingerprint = riskAssessment.binding.inputFingerprint;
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
      if (err instanceof TxIntegrityError) {
        return res.status(403).json({
          ok: false,
          reviewState: "BLOCKED_BY_POLICY",
          category: "OFFCHAIN_VALIDATION",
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

  // 7. Cryptographically Verified Pre-Submission Assembly & Submit (QA007-01 & QA007-02)
  app.post("/api/tx/submit", async (req, res) => {
    try {
      const body = req.body as {
        preflightId?: unknown;
        witnessSetCbor?: unknown;
        signedTxCbor?: unknown;
      };

      // Step 1: Validate short-lived preflight session BEFORE touching provider (FC009)
      if (typeof body.preflightId !== "string" || !body.preflightId.trim()) {
        return res.status(400).json({
          ok: false,
          code: "PREFLIGHT_REQUIRED",
          category: "OFFCHAIN_VALIDATION",
          error: "Direct submission rejected: valid preflightId from /api/tx/preflight is mandatory.",
        });
      }

      const lookup = preflightStore.getValid(body.preflightId.trim());
      if (!lookup.ok) {
        return res.status(409).json({
          ok: false,
          code: lookup.code,
          category: "OFFCHAIN_VALIDATION",
          error: lookup.reason,
        });
      }
      const session = lookup.record;

      // Step 2: Re-enforce unconditional server-side public Preprod protection (FC010)
      assertNotProtectedPublicPreprodTarget({
        activeNetwork: ACTIVE_NETWORK,
        operation: session.operation,
        vaultAddress: session.vaultAddress,
        settingsAddress: session.vaultAddress,
      });

      // Step 3: Assemble from CIP-30 witness set OR verify externally assembled signedTxCbor BEFORE provider (FC001-FC008)
      let finalSignedCbor: string;
      let verifiedInspection: ReturnType<typeof inspectTransactionCbor>;

      if (typeof body.witnessSetCbor === "string" && body.witnessSetCbor.trim().length > 0) {
        const assembled = await assembleSignedTxFromWitnessSet({
          built: session.built,
          witnessSetCbor: body.witnessSetCbor.trim(),
        });
        finalSignedCbor = assembled.signedTxCbor;
        verifiedInspection = assembled.after;
      } else if (typeof body.signedTxCbor === "string" && body.signedTxCbor.trim().length > 0) {
        verifiedInspection = verifySignedTxBeforeSubmission({
          expected: session.inspection,
          signedTxCbor: body.signedTxCbor.trim(),
          authorizedNetwork: ACTIVE_NETWORK,
        });
        finalSignedCbor = body.signedTxCbor.trim();
      } else {
        return res.status(400).json({
          ok: false,
          code: "MISSING_SIGNATURE_PAYLOAD",
          category: "OFFCHAIN_VALIDATION",
          error: "Provide either CIP-30 witnessSetCbor or assembled signedTxCbor.",
        });
      }

      // Step 4: Re-check live vault UTxO freshness right before submit (FC024)
      if (session.vaultUtxoRef && session.vaultAddress) {
        const liveVaultUtxos = await provider.fetchAddressUTxOs(session.vaultAddress);
        const stillUnspent = liveVaultUtxos.some(
          (u) => `${u.input.txHash.toLowerCase()}#${u.input.outputIndex}` === session.vaultUtxoRef?.toLowerCase(),
        );
        if (!stillUnspent) {
          return res.status(409).json({
            ok: false,
            code: "UTXO_SPENT_AFTER_REVIEW",
            category: "LEDGER_PHASE1",
            error: `Vault input UTxO ${session.vaultUtxoRef} was spent after preflight review. Submission aborted before provider.`,
          });
        }
      }

      // Step 5: Consume single-use preflight session and submit verified full signed CBOR
      preflightStore.markConsumed(session.preflightId);
      const txHash = await provider.submitTx(finalSignedCbor);

      // Record verified submitted operation in AI Risk Sentinel behavioral history
      if (
        session.vaultPolicyId &&
        session.amountLovelace &&
        (session.operation === "spend" ||
          session.operation === "deposit" ||
          session.operation === "renew_budget" ||
          session.operation === "recover")
      ) {
        sentinelService.recordConfirmedEvent({
          id: `tx_${txHash.slice(0, 12)}`,
          vaultPolicyId: session.vaultPolicyId,
          operation: session.operation,
          amountLovelace: session.amountLovelace,
          recipientAddress: session.recipientAddress ?? null,
          authorizationEpoch: session.authorizationEpoch ?? "1",
          timestampMs: Date.now(),
          txHash,
          provenance: primaryProvenance,
        });
      }

      return res.json({
        ok: true,
        txHash,
        verifiedTxHash: verifiedInspection.txHash,
        bodyHashVerifiedBeforeSubmit: true,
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
        return res.status(400).json({
          ok: false,
          code: err.code,
          category: "OFFCHAIN_VALIDATION",
          error: err.message,
        });
      }
      const classified = classifyError(err);
      const httpCode =
        classified.category === "NETWORK_TIMEOUT" || classified.category === "PROVIDER_ERROR"
          ? 504
          : 400;
      return res.status(httpCode).json({
        ok: false,
        category: classified.category,
        ambiguousSubmission:
          classified.category === "NETWORK_TIMEOUT" || classified.category === "PROVIDER_ERROR",
        error: classified.sanitizedMessage,
      });
    }
  });

  // 8. Transaction confirmation status lookup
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

  // 9. RUN008 — AI Risk Sentinel Endpoints (Strictly Read-Only, Advisory, Zero Wallet/Submit Access)
  app.get("/api/sentinel/health", async (_req, res) => {
    const health = await sentinelService.checkHealth();
    return res.json(health);
  });

  app.get("/api/sentinel/history", async (req, res) => {
    const vaultPolicyId =
      typeof req.query.vaultPolicyId === "string" && HEX56_RE.test(req.query.vaultPolicyId.trim())
        ? req.query.vaultPolicyId.trim().toLowerCase()
        : DEMO_MANIFEST.policyId;
    const health = await sentinelService.checkHealth();
    return res.type("application/json").send(
      safeJsonStringify({
        ok: true,
        health,
        assessments: sentinelService.getRecentAssessments(20),
        scenarios: COMPETITIVE_DEMO_SCENARIOS.map((s) => ({
          id: s.id,
          title: s.title,
          subtitle: s.subtitle,
          provenance: s.provenance,
          narrative: s.narrative,
        })),
        vaultHistoryCount: sentinelService.getVaultHistory(vaultPolicyId).length,
        rejectedAttemptsCount: sentinelService.getRejectedAttempts(vaultPolicyId).length,
      }),
    );
  });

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
      const reqAmt = BigInt(String(body.requestedAmountLovelace ?? "0").replace(/\D/g, "") || "0");
      const remMaob = BigInt(String(body.remainingMaobLovelace ?? "0").replace(/\D/g, "") || "0");
      const initMaob = BigInt(
        String(body.initialMaobLovelace ?? body.remainingMaobLovelace ?? "0").replace(/\D/g, "") || "0",
      );
      const cap = BigInt(String(body.vaultCapitalLovelace ?? "0").replace(/\D/g, "") || "0");
      const recipientAddress =
        typeof body.recipientAddress === "string" && body.recipientAddress.trim().length > 0
          ? validateTestnetAddress(body.recipientAddress, "recipientAddress")
          : null;
      const reviewState = (typeof body.reviewState === "string"
        ? body.reviewState
        : "READY_FOR_SIGNATURE") as ReviewState;
      const evalPassed = body.evaluationPassed !== false;

      // Record client-reported rejected preflight for telemetry when verified as policy rejection
      if (!evalPassed && (reviewState === "INSUFFICIENT_BUDGET" || reviewState === "INVALID_AUTHORITY" || reviewState === "PROTOCOL_PAUSED")) {
        sentinelService.recordRejectedAttempt({
          vaultPolicyId,
          operation: op,
          reason: String(body.evaluationMessage ?? reviewState).slice(0, 140),
          reviewState,
          timestampMs: Date.now(),
          provenance: primaryProvenance,
        });
      }

      const assessment: RiskAssessmentResult = await sentinelService.assess(
        {
          requestId:
            typeof body.preflightId === "string" && body.preflightId
              ? body.preflightId
              : `assess_${Date.now()}`,
          vaultPolicyId,
          authorizationEpoch: String(body.authorizationEpoch ?? "1"),
          operation: op as "spend" | "deposit" | "renew_budget" | "recover",
          requestedAmountLovelace: reqAmt,
          remainingMaobLovelace: remMaob,
          initialMaobLovelace: initMaob,
          vaultCapitalLovelace: cap,
          recipientAddress,
          initiatorKeyHash:
            typeof body.initiatorKeyHash === "string" && HEX56_RE.test(body.initiatorKeyHash.trim())
              ? body.initiatorKeyHash.trim().toLowerCase()
              : DEMO_MANIFEST.roles.operatorKeyHash,
          connectedAuthority: parseRoleFromRequest(body.connectedAuthority, "READ_ONLY"),
          requiredAuthority: parseRoleFromRequest(body.requiredAuthority, "OPERATOR"),
          settingsPaused: typeof body.settingsPaused === "boolean" ? body.settingsPaused : false,
          vaultUtxoRef: typeof body.vaultUtxoRef === "string" ? body.vaultUtxoRef : null,
          txBodyHash: typeof body.txBodyHash === "string" ? body.txBodyHash : null,
          preflightId: typeof body.preflightId === "string" ? body.preflightId : null,
          reviewState,
          evaluationKind: "OFFCHAIN_PREFLIGHT",
          evaluationPassed: evalPassed,
          evaluationMessage: String(body.evaluationMessage ?? "Advisory pre-signature assessment."),
          requestedAtMs: Date.now(),
          dataFetchedAtMs: lastLiveVaultFetchedAtMs,
          network: ACTIVE_NETWORK,
          primarySource: primaryProvenance,
          staleUtxoDetected: Boolean(body.staleUtxoDetected),
          networkMismatchDetected: Boolean(body.networkMismatchDetected),
          providerInconsistent: Boolean(body.providerInconsistent),
          history: [],
          rejectedAttempts: [],
          untrustedMemo: typeof body.untrustedMemo === "string" ? body.untrustedMemo : undefined,
        },
        { skipAi: Boolean(body.skipAi) },
      );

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
  const { app } = createApp();
  app.listen(PORT, "127.0.0.1", () => {
    const net = (process.env.CARDANO_NETWORK ?? "preprod").trim().toLowerCase();
    const prov = (process.env.CARDANO_PROVIDER ?? "koios").trim().toLowerCase();
    console.log(
      `[AI Financial Firewall BFF] listening on http://127.0.0.1:${PORT} (network=${net}, provider=${prov})`,
    );
  });
}
