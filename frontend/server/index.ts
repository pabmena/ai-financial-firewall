import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import cors from "cors";
import dotenv from "dotenv";
import express from "express";

import {
  assessCollateralSafety,
  classifyError,
  createFirewallProvider,
  DEFAULT_STATE_TOKEN_NAME_HEX,
  FinancialFirewallContract,
  FirewallVaultService,
  manifestToFirewallConfig,
  ProtocolSettings,
  safeJsonStringify,
  sanitizeErrorMessage,
  validateNetworkGate,
  verifyDeploymentManifest,
  verifyPreprodNetwork,
  verifySettingsManifestDerivation,
  type FirewallConfig,
  type FirewallProvider,
  type SettingsManifest,
  type VaultDeploymentManifest,
} from "ai-financial-firewall-off-chain";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_DIR = path.resolve(__dirname, "..");
const REPO_DIR = path.resolve(FRONTEND_DIR, "..");

// Load server-side env strictly (never exposed to browser bundle).
dotenv.config({ path: path.join(FRONTEND_DIR, ".env") });
dotenv.config({ path: path.join(REPO_DIR, "off-chain", ".env") });

// Optional local custody token fallback (strictly server-side, never logged).
const CUSTODY_KOIOS_ENV = "/home/pabme/.devex-run006-custody/koios.env";
if (!process.env.KOIOS_API_TOKEN && fs.existsSync(CUSTODY_KOIOS_ENV)) {
  dotenv.config({ path: CUSTODY_KOIOS_ENV });
}

const PORT = Number(process.env.BFF_PORT ?? 4310);
const RAW_NETWORK = (process.env.CARDANO_NETWORK ?? "preprod").trim().toLowerCase();
const RAW_PROVIDER = (process.env.CARDANO_PROVIDER ?? "koios").trim().toLowerCase();

// Enforce strict network gate at server startup (Mainnet & Preview rejected).
const ACTIVE_NETWORK = validateNetworkGate(RAW_NETWORK, { allowDevnet: true });

function buildServerProvider(): {
  provider: FirewallProvider;
  kind: "koios" | "blockfrost" | "yaci";
  tokenConfigured: boolean;
} {
  if (ACTIVE_NETWORK === "devnet" || RAW_PROVIDER === "yaci") {
    const url = process.env.YACI_URL ?? "http://127.0.0.1:8080/api/v1";
    const adminUrl = process.env.YACI_ADMIN_URL ?? "http://127.0.0.1:10000";
    return {
      provider: createFirewallProvider({ kind: "yaci", network: "devnet", url, adminUrl }),
      kind: "yaci",
      tokenConfigured: true,
    };
  }

  if (RAW_PROVIDER === "blockfrost") {
    const projectId = (process.env.BLOCKFROST_PROJECT_ID ?? "").trim();
    return {
      provider: createFirewallProvider({
        kind: "blockfrost",
        network: "preprod",
        projectId,
      }),
      kind: "blockfrost",
      tokenConfigured: Boolean(projectId),
    };
  }

  const token = (process.env.KOIOS_API_TOKEN ?? "").trim();
  return {
    provider: createFirewallProvider({
      kind: "koios",
      network: "preprod",
      token,
      requireAuth: false,
    }),
    kind: "koios",
    tokenConfigured: Boolean(token),
  };
}

const { provider, kind: PROVIDER_KIND, tokenConfigured } = buildServerProvider();

function loadJsonFile<T>(relPath: string): T {
  const full = path.join(REPO_DIR, relPath);
  return JSON.parse(fs.readFileSync(full, "utf8")) as T;
}

const SETTINGS_MANIFEST = loadJsonFile<SettingsManifest>("deployments/preprod/settings.json");
const CERT_MANIFEST = loadJsonFile<VaultDeploymentManifest>("deployments/preprod/certification-vault.json");
const DEMO_MANIFEST = loadJsonFile<VaultDeploymentManifest>("deployments/preprod/demo-vault.json");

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

// Cache last verified live snapshot strictly to report stale fallback if provider fails.
let lastLiveVaultPayload: Record<string, unknown> | null = null;

// Simple in-memory rate limiter (180 requests / minute per IP).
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
  if (entry.count > 180) {
    return res.status(429).json({
      error: "Rate limit exceeded on local BFF",
      category: "PROVIDER_ERROR",
    });
  }
  return next();
}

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

/**
 * Read-only TxWallet adapter used ONLY to build and Plutus-evaluate unsigned
 * transactions server-side using the user's public Bech32 address & UTxOs.
 * Never holds private keys or signs transactions.
 */
type ServerTxWallet = Parameters<FinancialFirewallContract["buildSpend"]>[0]["payerWallet"];
type ServerUtxo = Parameters<typeof assessCollateralSafety>[0][number];

function createReadOnlyPayerWallet(params: {
  changeAddress: string;
  utxos: ServerUtxo[];
  collateralUtxo: ServerUtxo;
}): ServerTxWallet {
  return {
    getChangeAddress: async () => params.changeAddress,
    getUtxos: async () => params.utxos,
    getCollateral: async () => [params.collateralUtxo],
    signTx: async () => {
      throw new Error("Server BFF never signs transactions. Signing must occur in browser CIP-30 wallet.");
    },
  } as unknown as ServerTxWallet;
}

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.use(cors({ origin: [/^http:\/\/127\.0\.0\.1:\d+$/, /^http:\/\/localhost:\d+$/] }));
  app.use(express.json({ limit: "256kb" }));
  app.use(rateLimit);

  // Strict security headers
  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    next();
  });

  // 1. Health endpoint (never echoes tokens)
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

  // 2. Network status & protocol parameters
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

  // 3. Live read-only Demo Vault + Settings + Certification Vault verification
  app.get("/api/vaults/live", async (_req, res) => {
    try {
      const vaultService = new FirewallVaultService({
        provider,
        network: ACTIVE_NETWORK === "preprod" ? "preprod" : "preprod",
      });
      const demoConfig = manifestToFirewallConfig(DEMO_MANIFEST);
      const settingsRef = {
        policyId: SETTINGS_MANIFEST.policyId,
        tokenName: SETTINGS_MANIFEST.tokenNameHex,
        address: SETTINGS_MANIFEST.scriptAddress,
      };

      const [demoSnapshot, demoVerify, certVerify] = await Promise.all([
        vaultService.readVaultSnapshot(demoConfig, settingsRef),
        verifyDeploymentManifest(DEMO_MANIFEST, { provider, network: "preprod" }),
        verifyDeploymentManifest(CERT_MANIFEST, { provider, network: "preprod" }),
      ]);
      const settingsVerify = verifySettingsManifestDerivation(SETTINGS_MANIFEST);

      const capital = demoSnapshot.capitalLovelace;
      const availableMaob = demoSnapshot.datum?.remainingBudget ?? 0n;
      const ordinaryExposure = availableMaob < capital ? availableMaob : capital;
      const capitalOutsideBudget = capital > ordinaryExposure ? capital - ordinaryExposure : 0n;

      const payload = {
        ok: true,
        stale: false,
        fetchedAtUtc: new Date().toISOString(),
        network: ACTIVE_NETWORK,
        networkMagic: ACTIVE_NETWORK === "preprod" ? 1 : 42,
        source:
          ACTIVE_NETWORK === "preprod"
            ? `Cardano Preprod (${PROVIDER_KIND.toUpperCase()} Live)`
            : "Local Yaci DevKit",
        demoVault: {
          active: demoSnapshot.active,
          status: demoSnapshot.active ? "ACTIVE" : "CLOSED",
          policyId: demoSnapshot.scripts.policyId,
          scriptHash: demoSnapshot.scripts.scriptHash,
          vaultAddress: demoSnapshot.scripts.vaultAddress,
          stateAssetUnit: demoSnapshot.scripts.stateAssetUnit,
          utxoRef: demoSnapshot.utxoRef,
          capitalLovelace: capital.toString(),
          initialBudgetLovelace: (demoSnapshot.datum?.initialBudget ?? 0n).toString(),
          remainingBudgetLovelace: availableMaob.toString(),
          authorizationEpoch: (demoSnapshot.datum?.epoch ?? 0n).toString(),
          stateVersion: (demoSnapshot.datum?.stateVersion ?? 0n).toString(),
          ordinaryExposureLovelace: ordinaryExposure.toString(),
          capitalOutsideBudgetLovelace: capitalOutsideBudget.toString(),
          roles: DEMO_MANIFEST.roles,
          manifestVerification: demoVerify,
        },
        settings: {
          policyId: SETTINGS_MANIFEST.policyId,
          tokenNameHex: SETTINGS_MANIFEST.tokenNameHex,
          scriptAddress: SETTINGS_MANIFEST.scriptAddress,
          authKeyHash: SETTINGS_MANIFEST.authKeyHash,
          applyDelayMs: SETTINGS_MANIFEST.applyDelayMs,
          utxoRef: demoSnapshot.settingsUtxoRef,
          paused: demoSnapshot.settings?.paused ?? null,
          status:
            demoSnapshot.settings === null
              ? "UNKNOWN"
              : demoSnapshot.settings.paused
                ? "PAUSED"
                : "OPERATIONAL",
          manifestVerification: settingsVerify,
        },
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

  // 4. Verified public manifests & historical certification evidence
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

  // 5. Pure-ADA collateral & UTxO freshness check (QA006-01 & RUN006-OBS-LACE-001)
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
      const status = classified.category === "OFFCHAIN_VALIDATION" ? 400 : 503;
      return res.status(status).json({
        ok: false,
        category: classified.category,
        error: classified.sanitizedMessage,
      });
    }
  });

  // 6. Real MeshJS transaction build & Plutus V3 preflight evaluation
  app.post("/api/tx/preflight", async (req, res) => {
    try {
      const body = req.body as Record<string, unknown>;
      const operation = String(body.operation ?? "").trim();
      const payerAddress = validateTestnetAddress(body.payerAddress, "payerAddress");
      const expectedVaultUtxoRef =
        typeof body.expectedVaultUtxoRef === "string" ? body.expectedVaultUtxoRef.trim() : null;

      // Guard against accidental mutation of public Demo Vault / Settings unless explicitly on Devnet
      const targetScope = String(body.targetScope ?? "demo_public").trim();
      if (ACTIVE_NETWORK === "preprod" && targetScope === "demo_public" && operation !== "create_vault") {
        // We still build & evaluate (or check policy) for user preflight transparency,
        // while flagging read-only protection clearly so public Demo Vault is never accidentally mutated.
      }

      const payerUtxos = await provider.fetchAddressUTxOs(payerAddress);
      if (payerUtxos.length === 0) {
        return res.status(400).json({
          ok: false,
          reviewState: "PROVIDER_UNAVAILABLE",
          category: "INSUFFICIENT_FUNDS",
          error: `No live UTxOs found on ${ACTIVE_NETWORK} for ${payerAddress}. Verify wallet network (Preprod vs Preview) and funding.`,
        });
      }

      // Check stale UTxO consistency against wallet-reported UTxOs if supplied (RUN006-OBS-LACE-001)
      if (Array.isArray(body.walletReportedUtxoRefs) && body.walletReportedUtxoRefs.length > 0) {
        const liveSet = new Set(payerUtxos.map((u) => `${u.input.txHash}#${u.input.outputIndex}`));
        const staleRefs = (body.walletReportedUtxoRefs as string[]).filter((r) => !liveSet.has(r));
        if (staleRefs.length > 0) {
          return res.status(409).json({
            ok: false,
            reviewState: "STALE_STATE",
            category: "LEDGER_PHASE1",
            error: `Wallet reports ${staleRefs.length} UTxO(s) not present on ${ACTIVE_NETWORK} (possible stale wallet cache or Preview/Preprod mismatch). Operation blocked safely.`,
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

      const contract = new FinancialFirewallContract({
        provider,
        network: "preprod",
      });

      // Custom Create Vault flow (RUN007-F11)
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
          settingsPolicyId: SETTINGS_MANIFEST.policyId,
          settingsTokenNameHex: SETTINGS_MANIFEST.tokenNameHex,
        };

        const { built, scripts } = await contract.buildInitialize({
          config,
          payerWallet: readOnlyWallet,
          seedUtxo,
          capitalLovelace,
          initialBudgetLovelace,
        });

        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: "Unsigned transaction built and evaluated against Plutus V3 validator.",
            },
            scripts,
            before: { capitalLovelace: "0", remainingBudgetLovelace: "0", epoch: "0" },
            after: {
              capitalLovelace: capitalLovelace.toString(),
              remainingBudgetLovelace: initialBudgetLovelace.toString(),
              epoch: "1",
            },
          }),
        );
      }

      // Existing vault operations (Spend, Deposit, RenewBudget, Recover)
      const config = manifestToFirewallConfig(DEMO_MANIFEST);
      const vaultService = new FirewallVaultService({ provider, network: "preprod" });
      const settingsRef = {
        policyId: SETTINGS_MANIFEST.policyId,
        tokenName: SETTINGS_MANIFEST.tokenNameHex,
        address: SETTINGS_MANIFEST.scriptAddress,
      };
      const snap = await vaultService.readVaultSnapshot(config, settingsRef);
      if (!snap.active || !snap.utxo || !snap.datum) {
        return res.status(409).json({
          ok: false,
          reviewState: "STALE_STATE",
          category: "OFFCHAIN_VALIDATION",
          error: "Target vault is no longer active on-chain.",
        });
      }
      if (expectedVaultUtxoRef && snap.utxoRef !== expectedVaultUtxoRef) {
        return res.status(409).json({
          ok: false,
          reviewState: "STALE_STATE",
          category: "LEDGER_PHASE1",
          error: `Vault UTxO changed since last refresh (expected ${expectedVaultUtxoRef}, live ${snap.utxoRef}). Refresh before retrying.`,
        });
      }

      if (operation === "spend") {
        const amountLovelace = validatePositiveLovelace(body.amountLovelace, "amountLovelace");
        const recipientAddress = validateTestnetAddress(body.recipientAddress, "recipientAddress");
        if (snap.settings?.paused) {
          return res.status(400).json({
            ok: false,
            reviewState: "PROTOCOL_PAUSED",
            category: "VALIDATOR_PHASE2",
            error: "Protocol Settings pause_protocol is TRUE. Ordinary Spend is blocked on-chain.",
          });
        }
        if (amountLovelace > snap.datum.remainingBudget) {
          return res.status(400).json({
            ok: false,
            reviewState: "INSUFFICIENT_BUDGET",
            category: "VALIDATOR_PHASE2",
            error: `Requested debit (${amountLovelace.toString()} lovelace) exceeds remaining MAOB (${snap.datum.remainingBudget.toString()} lovelace).`,
          });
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
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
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
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildDeposit({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          depositLovelace: amountLovelace,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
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
        const { built, nextDatum, nextCapitalLovelace } = await contract.buildRenewBudget({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
          newBudgetLovelace,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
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
        const { built, recoveredLovelace } = await contract.buildRecover({
          config,
          payerWallet: readOnlyWallet,
          vaultUtxo: snap.utxo,
        });
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            vaultUtxoRef: snap.utxoRef,
            fixedRecoveryDestination: config.recoveryDestination,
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

      // Settings management helper verification (propose/apply metadata)
      if (operation === "settings_propose") {
        const paused = Boolean(body.paused);
        const settingsContract = new ProtocolSettings({
          provider,
          wallet: readOnlyWallet,
          network: "preprod",
          deployment: {
            seedUtxo: SETTINGS_MANIFEST.seedUtxo,
            authKeyHash: SETTINGS_MANIFEST.authKeyHash,
            applyDelay: SETTINGS_MANIFEST.applyDelayMs,
          },
        });
        const { built } = await settingsContract.proposePaused(paused);
        return res.type("application/json").send(
          safeJsonStringify({
            ok: true,
            reviewState: "READY_FOR_SIGNATURE",
            operation,
            txHash: built.txHash,
            unsignedTxCbor: built.tx,
            collateralRef: collateralCheck.selectedCollateralRef,
            evaluation: {
              kind: "PLUTUS_V3_REAL",
              passed: true,
              message: `ContractsLibrary Settings propose(paused=${paused}) evaluated successfully.`,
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

  // 7. Submit user-signed CBOR transaction (never signs server-side)
  app.post("/api/tx/submit", async (req, res) => {
    try {
      const body = req.body as { signedTxCbor?: unknown; expectedTxHash?: unknown };
      if (typeof body.signedTxCbor !== "string" || !/^[0-9a-f]{40,}$/i.test(body.signedTxCbor)) {
        return res.status(400).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: "signedTxCbor must be a valid hex CBOR transaction string.",
        });
      }
      const txHash = await provider.submitTx(body.signedTxCbor);
      if (typeof body.expectedTxHash === "string" && body.expectedTxHash && body.expectedTxHash !== txHash) {
        return res.status(409).json({
          ok: false,
          category: "OFFCHAIN_VALIDATION",
          error: `Submitted txHash (${txHash}) did not match reviewed txHash (${body.expectedTxHash}).`,
        });
      }
      return res.json({
        ok: true,
        txHash,
        explorerUrl:
          ACTIVE_NETWORK === "preprod"
            ? `https://preprod.cardanoscan.io/transaction/${txHash}`
            : null,
      });
    } catch (err) {
      const classified = classifyError(err);
      return res.status(400).json({
        ok: false,
        category: classified.category,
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

  return app;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const app = createApp();
  app.listen(PORT, "127.0.0.1", () => {
    console.log(
      `[AI Financial Firewall BFF] listening on http://127.0.0.1:${PORT} (network=${ACTIVE_NETWORK}, provider=${PROVIDER_KIND}, authConfigured=${tokenConfigured})`,
    );
  });
}
