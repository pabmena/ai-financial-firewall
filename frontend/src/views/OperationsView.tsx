import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowDownCircle,
  ArrowUpRight,
  Clock,
  ExternalLink,
  LifeBuoy,
  PlusCircle,
  RefreshCw,
} from "lucide-react";

import {
  formatLovelaceToAda,
  parseAdaToLovelace,
  preprodExplorerTxUrl,
} from "../domain/serialization";
import type {
  AuthorityRole,
  CustomVaultEntry,
  LifecycleRecord,
  LiveVaultData,
  PublicSettingsManifest,
  TransactionReviewPayload,
  WalletSession,
} from "../domain/types";
import { requestSentinelAssess, requestTxPreflight } from "../services/api";

export type OperationsSubTab = "spend" | "deposit" | "renew" | "recover" | "create";

interface OperationsViewProps {
  activeSubTab: OperationsSubTab;
  onSelectSubTab: (tab: OperationsSubTab) => void;
  liveData: LiveVaultData | null;
  activeInstance: CustomVaultEntry | null;
  availableSettings: PublicSettingsManifest[];
  providerError: string | null;
  wallet: WalletSession;
  lifecycleHistory: LifecycleRecord[];
  onOpenReview: (review: TransactionReviewPayload) => void;
  onReconcileRecord: (record: LifecycleRecord) => void;
}

const DEFAULT_PREPROD_RECIPIENT =
  "addr_test1qq6779ey54gke5s0k9rjdpe64kwquvqkqa3snmu7ryed24j7qknavkgqr2al3fetjev883yrrljmpa4k9ukftfquq33q5u9vcp";

export const OperationsView: React.FC<OperationsViewProps> = ({
  activeSubTab,
  onSelectSubTab,
  liveData,
  activeInstance,
  availableSettings,
  providerError,
  wallet,
  lifecycleHistory,
  onOpenReview,
  onReconcileRecord,
}) => {
  const [spendAda, setSpendAda] = useState("20");
  const [spendRecipient, setSpendRecipient] = useState(DEFAULT_PREPROD_RECIPIENT);
  const [depositAda, setDepositAda] = useState("50");
  const [renewAda, setRenewAda] = useState("80");
  const [recoverConfirmed, setRecoverConfirmed] = useState(false);

  const [newCapitalAda, setNewCapitalAda] = useState("500");
  const [newMaobAda, setNewMaobAda] = useState("50");
  const [newOperatorPkh, setNewOperatorPkh] = useState(
    liveData?.demoVault.roles.operatorKeyHash ?? "",
  );
  const [newRenewalPkh, setNewRenewalPkh] = useState(
    liveData?.demoVault.roles.renewalAuthorityKeyHash ?? "",
  );
  const [newRecoveryPkh, setNewRecoveryPkh] = useState(
    liveData?.demoVault.roles.recoveryAuthorityKeyHash ?? "",
  );
  const [newRecoveryDest, setNewRecoveryDest] = useState(
    liveData?.demoVault.roles.recoveryDestinationAddress ?? "",
  );
  const [selectedSettingsPolicy, setSelectedSettingsPolicy] = useState(
    activeInstance?.settingsManifest.policyId ?? "",
  );

  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    if (availableSettings.length > 0) {
      // Automatically bind newly launched own Settings when available
      const newest = availableSettings[availableSettings.length - 1];
      if (!selectedSettingsPolicy || availableSettings.length > 1) {
        setSelectedSettingsPolicy(newest.policyId);
      }
    }
  }, [availableSettings]);

  const demo = liveData?.demoVault;
  const settings = liveData?.settings;
  const isStaleOrOffline = Boolean(!liveData || liveData.stale || providerError);
  const isPublicProtected = Boolean(liveData?.isPublicDemoInstance);

  function buildReviewBase(
    operation: TransactionReviewPayload["operation"],
    operationLabel: string,
    requiredAuthority: AuthorityRole,
    amountLovelace: bigint,
  ): TransactionReviewPayload {
    return {
      operation,
      operationLabel,
      reviewState: "BLOCKED_BY_POLICY",
      requiredAuthority,
      connectedAuthority: wallet.authorityRole,
      amountLovelace: amountLovelace.toString(),
      vaultAddress: demo?.vaultAddress ?? "New Vault Instance",
      vaultUtxoRef: demo?.utxoRef ?? null,
      capitalBeforeLovelace: demo?.capitalLovelace ?? "0",
      capitalProjectedLovelace: demo?.capitalLovelace ?? "0",
      maobBeforeLovelace: demo?.remainingBudgetLovelace ?? "0",
      maobProjectedLovelace: demo?.remainingBudgetLovelace ?? "0",
      epochBefore: demo?.authorizationEpoch ?? "1",
      epochProjected: demo?.authorizationEpoch ?? "1",
      estimatedFeeLovelace: "415000",
      collateralRef: wallet.collateralCheck?.collateral.selectedCollateralRef ?? null,
      protocolStatus: settings?.status ?? "UNKNOWN",
      evaluation: {
        kind: "OFFCHAIN_PREFLIGHT",
        passed: false,
        message: "Off-chain preflight check failed.",
      },
      warnings: [],
      isPublicDemoProtected: isPublicProtected && operation !== "create_vault",
    };
  }

  async function attachAdvisoryRisk(review: TransactionReviewPayload) {
    if (!demo) return;
    if (
      review.operation !== "spend" &&
      review.operation !== "deposit" &&
      review.operation !== "renew_budget" &&
      review.operation !== "recover"
    ) {
      return;
    }
    try {
      const { assessment } = await requestSentinelAssess({
        vaultPolicyId: demo.policyId,
        authorizationEpoch: demo.authorizationEpoch,
        operation: review.operation,
        requestedAmountLovelace: review.amountLovelace,
        remainingMaobLovelace: demo.remainingBudgetLovelace,
        initialMaobLovelace: demo.initialBudgetLovelace,
        vaultCapitalLovelace: demo.capitalLovelace,
        recipientAddress: review.recipientAddress,
        initiatorKeyHash: wallet.paymentKeyHash ?? undefined,
        connectedAuthority: wallet.authorityRole,
        requiredAuthority: review.requiredAuthority,
        settingsPaused: settings?.paused ?? false,
        vaultUtxoRef: demo.utxoRef,
        txBodyHash: review.txHash ?? null,
        preflightId: review.preflightId ?? null,
        reviewState: review.reviewState,
        evaluationPassed: review.evaluation.passed,
        evaluationMessage: review.rejectionReason ?? review.evaluation.message,
        staleUtxoDetected: wallet.staleUtxoRefs.length > 0,
        networkMismatchDetected: Boolean(wallet.mainnetBlocked || wallet.networkMismatchReason),
        providerInconsistent: !demo.manifestVerification.ok,
        asyncAi: true,
      });
      review.riskAssessment = assessment;
    } catch {
      // Never block pre-signature review if advisory sentinel endpoint is temporarily unreachable
    }
  }

  async function runPreflight(op: OperationsSubTab) {
    setFormError(null);
    if (wallet.mainnetBlocked) {
      setFormError("Mainnet wallet is strictly blocked. Switch wallet to Preprod Testnet.");
      return;
    }
    if (wallet.networkMismatchReason) {
      setFormError(`Wallet reconciliation blocked: ${wallet.networkMismatchReason}`);
      return;
    }
    if (isStaleOrOffline && op !== "create") {
      const review = buildReviewBase("spend", "Blocked Operation", "OPERATOR", 0n);
      review.reviewState = liveData?.stale ? "STALE_STATE" : "PROVIDER_UNAVAILABLE";
      review.rejectionReason =
        "Live blockchain state is stale or unavailable. Refresh state before constructing transactions.";
      onOpenReview(review);
      return;
    }

    setBusy(true);
    try {
      const targetVaultManifest = activeInstance?.vaultManifest;
      const targetSettingsManifest = activeInstance?.settingsManifest;

      if (op === "spend") {
        let amt: bigint;
        try {
          amt = parseAdaToLovelace(spendAda);
        } catch (err) {
          setFormError(err instanceof Error ? err.message : "Invalid spend amount.");
          return;
        }
        if (amt <= 0n) {
          setFormError("Spend amount must be greater than 0 tADA.");
          return;
        }
        if (!/^addr_test1[0-9a-z]{20,120}$/.test(spendRecipient.trim())) {
          setFormError("Recipient must be a valid Cardano Preprod/Testnet Bech32 address.");
          return;
        }

        const review = buildReviewBase("spend", "Ordinary Spend (MAOB)", "OPERATOR", amt);
        review.recipientAddress = spendRecipient.trim();
        const capBefore = BigInt(demo!.capitalLovelace);
        const maobBefore = BigInt(demo!.remainingBudgetLovelace);
        review.capitalProjectedLovelace = (capBefore > amt ? capBefore - amt : 0n).toString();
        review.maobProjectedLovelace = (maobBefore > amt ? maobBefore - amt : 0n).toString();

        if (settings?.paused) {
          review.reviewState = "PROTOCOL_PAUSED";
          review.rejectionReason =
            "ContractsLibrary Settings pause_protocol is TRUE. Ordinary Spend is blocked on-chain.";
          review.evaluation = {
            kind: "OFFCHAIN_PREFLIGHT",
            passed: false,
            category: "OFFCHAIN_VALIDATION",
            message: "Protocol is paused — blocked preventively in UI/preflight (Plutus V3 Spend validator also enforces INV09).",
          };
          await attachAdvisoryRisk(review);
          onOpenReview(review);
          return;
        }

        if (amt > maobBefore) {
          review.reviewState = "INSUFFICIENT_BUDGET";
          review.rejectionReason = `Requested debit (${formatLovelaceToAda(
            amt,
            2,
          )} tADA) exceeds remaining MAOB (${formatLovelaceToAda(maobBefore, 2)} tADA).`;
          review.evaluation = {
            kind: "OFFCHAIN_PREFLIGHT",
            passed: false,
            category: "OFFCHAIN_VALIDATION",
            message: "INV02/INV03 boundary check: ordinary debit exceeds remaining MAOB (blocked preventively before Plutus evaluator).",
          };
          await attachAdvisoryRisk(review);
          onOpenReview(review);
          return;
        }

        if (!wallet.connected || !wallet.address || wallet.authorityRole !== "OPERATOR") {
          review.reviewState = "INVALID_AUTHORITY";
          review.rejectionReason =
            "Connected wallet does not match the vault's immutable Operator key hash.";
          review.evaluation = {
            kind: "OFFCHAIN_PREFLIGHT",
            passed: false,
            category: "OFFCHAIN_VALIDATION",
            message: "Operator signature required by financial_firewall.ak spend validator (blocked preventively in preflight).",
          };
          await attachAdvisoryRisk(review);
          onOpenReview(review);
          return;
        }

        const resp = await requestTxPreflight({
          operation: "spend",
          payerAddress: wallet.address,
          payerAddresses: wallet.addresses,
          expectedVaultUtxoRef: demo?.utxoRef,
          walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
          vaultManifest: targetVaultManifest,
          settingsManifest: targetSettingsManifest,
          amountLovelace: amt.toString(),
          recipientAddress: spendRecipient.trim(),
          connectedAuthority: wallet.authorityRole,
          initiatorKeyHash: wallet.paymentKeyHash ?? undefined,
        });
        applyServerPreflight(review, resp);
        onOpenReview(review);
        return;
      }

      if (op === "deposit") {
        let amt: bigint;
        try {
          amt = parseAdaToLovelace(depositAda);
        } catch (err) {
          setFormError(err instanceof Error ? err.message : "Invalid deposit amount.");
          return;
        }
        if (amt <= 0n) {
          setFormError("Deposit amount must be greater than 0 tADA.");
          return;
        }
        const review = buildReviewBase("deposit", "Vault Capital Deposit", "OPERATOR", amt);
        review.capitalProjectedLovelace = (BigInt(demo!.capitalLovelace) + amt).toString();
        review.maobProjectedLovelace = demo!.remainingBudgetLovelace;
        review.warnings.push(
          "INV04 enforced on-chain: Deposits increase capital but NEVER regenerate or expand MAOB.",
        );

        if (!wallet.connected || !wallet.address) {
          review.reviewState = "INVALID_AUTHORITY";
          review.rejectionReason = "Connect an authorized CIP-30 wallet to build and sign a Deposit.";
          onOpenReview(review);
          return;
        }

        const resp = await requestTxPreflight({
          operation: "deposit",
          payerAddress: wallet.address,
          payerAddresses: wallet.addresses,
          expectedVaultUtxoRef: demo?.utxoRef,
          walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
          vaultManifest: targetVaultManifest,
          settingsManifest: targetSettingsManifest,
          amountLovelace: amt.toString(),
        });
        applyServerPreflight(review, resp);
        onOpenReview(review);
        return;
      }

      if (op === "renew") {
        let amt: bigint;
        try {
          amt = parseAdaToLovelace(renewAda);
        } catch (err) {
          setFormError(err instanceof Error ? err.message : "Invalid renewal budget.");
          return;
        }
        if (amt <= 0n) {
          setFormError("New MAOB budget must be strictly greater than 0 tADA.");
          return;
        }
        const review = buildReviewBase(
          "renew_budget",
          "RenewBudget (Advance Epoch)",
          "RENEWAL_AUTHORITY",
          amt,
        );
        review.maobProjectedLovelace = amt.toString();
        review.epochProjected = (BigInt(demo!.authorizationEpoch) + 1n).toString();

        if (!wallet.connected || !wallet.address || wallet.authorityRole !== "RENEWAL_AUTHORITY") {
          review.reviewState = "INVALID_AUTHORITY";
          review.rejectionReason =
            "Only the independent Renewal Authority can authorize RenewBudget. Operator credentials are rejected on-chain (INV05/INV08).";
          onOpenReview(review);
          return;
        }

        const resp = await requestTxPreflight({
          operation: "renew_budget",
          payerAddress: wallet.address,
          payerAddresses: wallet.addresses,
          expectedVaultUtxoRef: demo?.utxoRef,
          walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
          vaultManifest: targetVaultManifest,
          settingsManifest: targetSettingsManifest,
          newBudgetLovelace: amt.toString(),
        });
        applyServerPreflight(review, resp);
        onOpenReview(review);
        return;
      }

      if (op === "recover") {
        if (!recoverConfirmed) {
          setFormError("You must acknowledge terminal irreversibility and NFT burn before proceeding.");
          return;
        }
        const cap = BigInt(demo!.capitalLovelace);
        const review = buildReviewBase(
          "recover",
          "Terminal Emergency Recovery + NFT Burn",
          "RECOVERY_AUTHORITY",
          cap,
        );
        review.recipientAddress = demo!.roles.recoveryDestinationAddress;
        review.capitalProjectedLovelace = "0";
        review.maobProjectedLovelace = "0";
        review.epochProjected = "CLOSED";
        review.warnings.push(
          "IRREVERSIBLE: Burns the unique State NFT (-1) and permanently closes this vault instance.",
        );

        if (!wallet.connected || !wallet.address || wallet.authorityRole !== "RECOVERY_AUTHORITY") {
          review.reviewState = "INVALID_AUTHORITY";
          review.rejectionReason =
            "Only the independent Recovery Authority can execute terminal Recovery.";
          onOpenReview(review);
          return;
        }

        const resp = await requestTxPreflight({
          operation: "recover",
          payerAddress: wallet.address,
          payerAddresses: wallet.addresses,
          expectedVaultUtxoRef: demo?.utxoRef,
          walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
          vaultManifest: targetVaultManifest,
          settingsManifest: targetSettingsManifest,
        });
        applyServerPreflight(review, resp);
        onOpenReview(review);
        return;
      }

      if (op === "create") {
        let cap: bigint;
        let maob: bigint;
        try {
          cap = parseAdaToLovelace(newCapitalAda);
          maob = parseAdaToLovelace(newMaobAda);
        } catch (err) {
          setFormError(err instanceof Error ? err.message : "Invalid Create Vault amounts.");
          return;
        }
        if (cap < 5_000_000n) {
          setFormError("Initial capital must be at least 5 tADA.");
          return;
        }
        if (maob <= 0n || maob > cap) {
          setFormError("Initial MAOB must be > 0 and <= Initial Capital.");
          return;
        }
        const pkhs = [
          newOperatorPkh.trim().toLowerCase(),
          newRenewalPkh.trim().toLowerCase(),
          newRecoveryPkh.trim().toLowerCase(),
        ];
        if (pkhs.some((h) => !/^[0-9a-f]{56}$/.test(h))) {
          setFormError("All three authority key hashes must be valid 56-character hex strings.");
          return;
        }
        if (new Set(pkhs).size !== 3) {
          setFormError(
            "Operator, Renewal Authority, and Recovery Authority MUST be 3 cryptographically distinct credentials (CP004).",
          );
          return;
        }
        if (!/^addr_test1[0-9a-z]{20,120}$/.test(newRecoveryDest.trim())) {
          setFormError("Recovery Destination must be a valid Cardano Preprod/Testnet Bech32 address.");
          return;
        }

        const chosenSettings =
          availableSettings.find((s) => s.policyId === selectedSettingsPolicy) ??
          targetSettingsManifest;

        const review = buildReviewBase(
          "create_vault",
          "Create New Vault Instance",
          "RENEWAL_AUTHORITY",
          cap,
        );
        review.capitalBeforeLovelace = "0";
        review.capitalProjectedLovelace = cap.toString();
        review.maobBeforeLovelace = "0";
        review.maobProjectedLovelace = maob.toString();
        review.epochBefore = "0";
        review.epochProjected = "1";
        review.recipientAddress = newRecoveryDest.trim();
        review.isPublicDemoProtected = false;

        if (!wallet.connected || !wallet.address) {
          review.reviewState = "INVALID_AUTHORITY";
          review.rejectionReason =
            "Connect your own Preprod/Devnet CIP-30 wallet (with pure-ADA collateral and tADA) to initialize your own vault instance.";
          onOpenReview(review);
          return;
        }

        const resp = await requestTxPreflight({
          operation: "create_vault",
          payerAddress: wallet.address,
          payerAddresses: wallet.addresses,
          walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
          settingsManifest: chosenSettings,
          capitalLovelace: cap.toString(),
          initialBudgetLovelace: maob.toString(),
          operatorKeyHash: pkhs[0],
          renewalAuthorityKeyHash: pkhs[1],
          recoveryAuthorityKeyHash: pkhs[2],
          recoveryDestination: newRecoveryDest.trim(),
        });
        applyServerPreflight(review, resp);
        if (resp.settingsOwnershipModel === "SHARED_SETTINGS") {
          review.warnings.push(
            "Shared Settings Notice: This vault links to shared ContractsLibrary Settings. Ordinary Spend can be paused by that Settings Authority; launch your own Settings in Policies for full operational independence.",
          );
        }
        onOpenReview(review);
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function applyServerPreflight(
    review: TransactionReviewPayload,
    resp: Awaited<ReturnType<typeof requestTxPreflight>>,
  ) {
    if (resp.ok) {
      review.preflightId = resp.preflightId;
      review.reviewState = "READY_FOR_SIGNATURE";
      review.txHash = resp.txHash;
      review.unsignedTxCbor = resp.unsignedTxCbor;
      review.estimatedFeeLovelace = resp.estimatedFeeLovelace ?? review.estimatedFeeLovelace;
      review.requiredSigners = resp.requiredSigners;
      review.collateralRef = resp.collateralRef ?? review.collateralRef;
      review.pendingVaultManifest = resp.pendingVaultManifest;
      review.pendingSettingsManifest = resp.pendingSettingsManifest;
      review.riskAssessment = resp.riskAssessment ?? review.riskAssessment;
      review.evaluation = resp.evaluation ?? {
        kind: "PLUTUS_V3_REAL",
        passed: true,
        message: "Plutus V3 transaction built and evaluated.",
      };
    } else {
      review.reviewState =
        (resp.reviewState as TransactionReviewPayload["reviewState"]) || "EVALUATION_FAILED";
      review.rejectionReason = resp.error ?? "Preflight evaluation failed.";
      review.riskAssessment = resp.riskAssessment ?? review.riskAssessment;
      review.evaluation = {
        kind: resp.category === "VALIDATOR_PHASE2" ? "PLUTUS_V3_REAL" : "OFFCHAIN_PREFLIGHT",
        passed: false,
        category: resp.category,
        message: resp.error ?? "Rejected",
      };
    }
  }

  return (
    <div className="stack-md" data-testid="operations-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">Treasury Operations &amp; Vault Lifecycle</h2>
          <p className="section-desc">
            Construct, Plutus-evaluate, review, sign CIP-30 witness sets, and track transactions on
            the active vault instance.
          </p>
        </div>
        {isPublicProtected && (
          <span className="badge badge-info">
            Public Preprod Demo Vault Protected Server-Side · Create or Select Custom Vault
          </span>
        )}
      </div>

      <div className="subtabs" role="tablist" aria-label="Treasury operation types">
        {(
          [
            { id: "spend", label: "Spend (MAOB)", icon: <ArrowUpRight size={15} aria-hidden="true" /> },
            { id: "deposit", label: "Deposit", icon: <ArrowDownCircle size={15} aria-hidden="true" /> },
            { id: "renew", label: "RenewBudget", icon: <RefreshCw size={15} aria-hidden="true" /> },
            { id: "recover", label: "Recovery Center", icon: <LifeBuoy size={15} aria-hidden="true" /> },
            { id: "create", label: "Create Vault", icon: <PlusCircle size={15} aria-hidden="true" /> },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeSubTab === tab.id}
            className={`subtab ${activeSubTab === tab.id ? "active" : ""}`}
            onClick={() => {
              onSelectSubTab(tab.id);
              setFormError(null);
            }}
            data-testid={`ops-tab-${tab.id}`}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              {tab.icon}
              {tab.label}
            </span>
          </button>
        ))}
      </div>

      {formError && (
        <div className="banner banner-danger" role="alert" data-testid="ops-form-error">
          <div>
            <strong>Validation Error:</strong> {formError}
          </div>
        </div>
      )}

      {activeSubTab === "spend" && (
        <section className="card" data-testid="spend-panel">
          <h3 className="card-title">Ordinary Treasury Spend</h3>
          <p className="section-desc" style={{ marginBottom: 16 }}>
            Requires <strong>Operator</strong> signature, <code>Settings.paused == false</code>, and
            debit <code>&lt;= Remaining MAOB</code> (
            {demo ? `${formatLovelaceToAda(demo.remainingBudgetLovelace, 2)} tADA` : "—"}).
          </p>
          <div className="grid-2">
            <div className="form-group">
              <label htmlFor="spend-amount" className="form-label">
                Spend Amount (tADA, exact integer lovelace)
              </label>
              <input
                id="spend-amount"
                type="text"
                inputMode="decimal"
                className="form-input mono"
                value={spendAda}
                onChange={(e) => setSpendAda(e.target.value)}
                data-testid="spend-amount-input"
              />
            </div>
            <div className="form-group">
              <label htmlFor="spend-recipient" className="form-label">
                Preprod/Devnet Recipient Address (addr_test1...)
              </label>
              <input
                id="spend-recipient"
                type="text"
                className="form-input mono"
                value={spendRecipient}
                onChange={(e) => setSpendRecipient(e.target.value)}
                data-testid="spend-recipient-input"
              />
            </div>
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || isStaleOrOffline}
            onClick={() => void runPreflight("spend")}
            data-testid="spend-preflight-btn"
          >
            {busy ? "Building & Evaluating..." : "Run Preflight & Review Spend"}
          </button>
        </section>
      )}

      {activeSubTab === "deposit" && (
        <section className="card" data-testid="deposit-panel">
          <h3 className="card-title">Vault Capital Deposit</h3>
          <p className="section-desc" style={{ marginBottom: 16 }}>
            Increases vault capital without altering Authorization Epoch or regenerating MAOB (
            <strong>INV04</strong>).
          </p>
          <div className="form-group" style={{ maxWidth: 420 }}>
            <label htmlFor="deposit-amount" className="form-label">
              Deposit Amount (tADA)
            </label>
            <input
              id="deposit-amount"
              type="text"
              inputMode="decimal"
              className="form-input mono"
              value={depositAda}
              onChange={(e) => setDepositAda(e.target.value)}
              data-testid="deposit-amount-input"
            />
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || isStaleOrOffline}
            onClick={() => void runPreflight("deposit")}
            data-testid="deposit-preflight-btn"
          >
            {busy ? "Building & Evaluating..." : "Run Preflight & Review Deposit"}
          </button>
        </section>
      )}

      {activeSubTab === "renew" && (
        <section className="card" data-testid="renew-panel">
          <h3 className="card-title">Independent Budget Renewal (RenewBudget)</h3>
          <p className="section-desc" style={{ marginBottom: 16 }}>
            Requires independent <strong>Renewal Authority</strong> signature. Advances Epoch{" "}
            {demo?.authorizationEpoch ?? "1"} →{" "}
            {demo ? (BigInt(demo.authorizationEpoch) + 1n).toString() : "2"} without withdrawing
            capital.
          </p>
          <div className="form-group" style={{ maxWidth: 420 }}>
            <label htmlFor="renew-amount" className="form-label">
              New Epoch MAOB Budget (tADA)
            </label>
            <input
              id="renew-amount"
              type="text"
              inputMode="decimal"
              className="form-input mono"
              value={renewAda}
              onChange={(e) => setRenewAda(e.target.value)}
              data-testid="renew-amount-input"
            />
          </div>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || isStaleOrOffline}
            onClick={() => void runPreflight("renew")}
            data-testid="renew-preflight-btn"
          >
            {busy ? "Building & Evaluating..." : "Run Preflight & Review Renewal"}
          </button>
        </section>
      )}

      {activeSubTab === "recover" && (
        <section className="card" data-testid="recovery-center">
          <div className="section-header" style={{ marginBottom: 12 }}>
            <div>
              <h3 className="card-title" style={{ margin: 0, color: "#fca5a5" }}>
                <LifeBuoy size={18} aria-hidden="true" />
                Emergency Recovery Center (Terminal Transition)
              </h3>
              <p className="section-desc">
                Operates even when MAOB is exhausted (0) and ContractsLibrary Settings is paused.
              </p>
            </div>
            <span className="badge badge-danger">Terminal · Burns State NFT</span>
          </div>

          <div className="banner banner-danger">
            <div>
              <strong>
                <AlertTriangle size={15} aria-hidden="true" /> Irreversible Terminal Impact:
              </strong>{" "}
              Executing <code>Recover</code> delivers vault capital to the immutable fixed recovery
              destination and permanently burns the State NFT (quantity <code>-1</code>).
            </div>
          </div>

          <div className="card-elevated" style={{ marginBottom: 16 }}>
            <div className="kv-list">
              <div className="kv-key">Recoverable Capital</div>
              <div className="kv-val mono">
                {demo ? `${formatLovelaceToAda(demo.capitalLovelace, 6)} tADA` : "—"}
              </div>
              <div className="kv-key">Required Authority</div>
              <div className="kv-val mono">
                RECOVERY_AUTHORITY ({demo?.roles.recoveryAuthorityKeyHash ?? "—"})
              </div>
              <div className="kv-key">Fixed Recovery Destination (Immutable)</div>
              <div className="kv-val mono" data-testid="fixed-recovery-dest">
                {demo?.roles.recoveryDestinationAddress ?? "—"}
              </div>
            </div>
          </div>

          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: 10,
              marginBottom: 14,
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={recoverConfirmed}
              onChange={(e) => setRecoverConfirmed(e.target.checked)}
              data-testid="recover-ack-checkbox"
            />
            <span>
              I understand that Recovery permanently closes this vault, burns its State NFT, and can
              only send funds to the fixed on-chain destination above.
            </span>
          </label>

          <button
            type="button"
            className="btn btn-danger"
            disabled={busy || isStaleOrOffline}
            onClick={() => void runPreflight("recover")}
            data-testid="recover-preflight-btn"
          >
            {busy ? "Evaluating Terminal Recovery..." : "Review Terminal Recovery"}
          </button>
        </section>
      )}

      {activeSubTab === "create" && (
        <section className="card" data-testid="create-vault-panel">
          <div className="section-header" style={{ marginBottom: 12 }}>
            <div>
              <h3 className="card-title" style={{ margin: 0 }}>
                <PlusCircle size={18} aria-hidden="true" />
                Create New Protected Vault Instance
              </h3>
              <p className="section-desc">
                Deploy your own independent AI Financial Firewall vault; once confirmed, its public
                manifest is added to the Instance Selector for full lifecycle management.
              </p>
            </div>
            <span className="badge badge-info">One-Shot State NFT Policy</span>
          </div>

          <div className="grid-2">
            <div className="form-group">
              <label htmlFor="cv-capital" className="form-label">
                Initial Treasury Capital (tADA)
              </label>
              <input
                id="cv-capital"
                type="text"
                className="form-input mono"
                value={newCapitalAda}
                onChange={(e) => setNewCapitalAda(e.target.value)}
                data-testid="cv-capital-input"
              />
            </div>
            <div className="form-group">
              <label htmlFor="cv-maob" className="form-label">
                Initial Epoch 1 MAOB Budget (tADA)
              </label>
              <input
                id="cv-maob"
                type="text"
                className="form-input mono"
                value={newMaobAda}
                onChange={(e) => setNewMaobAda(e.target.value)}
                data-testid="cv-maob-input"
              />
            </div>
          </div>

          <div className="grid-3">
            <div className="form-group">
              <label htmlFor="cv-op" className="form-label">
                Operator Key Hash (56 hex)
              </label>
              <input
                id="cv-op"
                type="text"
                className="form-input mono"
                value={newOperatorPkh}
                onChange={(e) => setNewOperatorPkh(e.target.value)}
                data-testid="cv-operator-input"
              />
            </div>
            <div className="form-group">
              <label htmlFor="cv-ren" className="form-label">
                Renewal Authority Key Hash (56 hex)
              </label>
              <input
                id="cv-ren"
                type="text"
                className="form-input mono"
                value={newRenewalPkh}
                onChange={(e) => setNewRenewalPkh(e.target.value)}
                data-testid="cv-renewal-input"
              />
            </div>
            <div className="form-group">
              <label htmlFor="cv-rec" className="form-label">
                Recovery Authority Key Hash (56 hex)
              </label>
              <input
                id="cv-rec"
                type="text"
                className="form-input mono"
                value={newRecoveryPkh}
                onChange={(e) => setNewRecoveryPkh(e.target.value)}
                data-testid="cv-recovery-input"
              />
            </div>
          </div>

          <div className="grid-2">
            <div className="form-group">
              <label htmlFor="cv-dest" className="form-label">
                Immutable Fixed Recovery Destination (addr_test1...)
              </label>
              <input
                id="cv-dest"
                type="text"
                className="form-input mono"
                value={newRecoveryDest}
                onChange={(e) => setNewRecoveryDest(e.target.value)}
                data-testid="cv-dest-input"
              />
            </div>
            <div className="form-group">
              <label htmlFor="cv-settings" className="form-label">
                ContractsLibrary Settings Binding
              </label>
              <select
                id="cv-settings"
                className="form-select mono"
                value={selectedSettingsPolicy}
                onChange={(e) => setSelectedSettingsPolicy(e.target.value)}
                data-testid="cv-settings-select"
              >
                {availableSettings.map((s) => (
                  <option key={s.policyId} value={s.policyId}>
                    {s.policyId.slice(0, 14)}... (auth {s.authKeyHash.slice(0, 10)}...)
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="banner banner-info">
            <div style={{ fontSize: "0.84rem" }}>
              <strong>Settings Ownership Notice:</strong> For full operational independence, launch
              your own Settings instance under <strong>Policies → Launch Own Settings</strong> first
              and bind it here. Linking to shared/third-party Settings means that Settings Authority
              can pause ordinary <code>Spend</code> (while your independent <code>Recovery</code>{" "}
              remains unaffected).
            </div>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void runPreflight("create")}
            data-testid="cv-preflight-btn"
          >
            {busy ? "Building & Evaluating Create Vault..." : "Build & Review Create Vault"}
          </button>
        </section>
      )}

      {/* RUN007-F07 / QA007-06 — Differentiated Transaction Lifecycle Monitor */}
      <section className="card" data-testid="lifecycle-tracker">
        <div className="section-header" style={{ marginBottom: 12 }}>
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>
              <Clock size={18} aria-hidden="true" />
              Transaction Lifecycle Monitor
            </h3>
            <p className="section-desc">
              Distinguishes Signing Rejected, Signing Failed, Submission Rejected, Submission
              Unknown (retry locked), Submitted, and Confirmed.
            </p>
          </div>
          <span className="badge badge-neutral">{lifecycleHistory.length} session event(s)</span>
        </div>

        {lifecycleHistory.length === 0 ? (
          <p style={{ color: "var(--text-muted)", margin: 0 }} data-testid="lifecycle-empty">
            No transactions initiated in this session yet. Run a preflight review above to track
            its lifecycle here.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Operation</th>
                  <th>Current Stage</th>
                  <th>TXID</th>
                  <th>Detail</th>
                  <th>Updated</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {lifecycleHistory.map((rec) => (
                  <tr key={rec.id}>
                    <td>
                      <strong>{rec.operationLabel}</strong>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          rec.stage === "Confirmed"
                            ? "badge-safe"
                            : rec.stage.includes("Rejected") ||
                                rec.stage === "Signing Failed" ||
                                rec.stage === "Expired"
                              ? "badge-danger"
                              : rec.stage.includes("Unknown")
                                ? "badge-warn"
                                : "badge-info"
                        }`}
                      >
                        {rec.stage}
                      </span>
                    </td>
                    <td className="mono">
                      {rec.txHash ? (
                        <a
                          href={rec.explorerUrl || preprodExplorerTxUrl(rec.txHash)}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          {rec.txHash.slice(0, 14)}... <ExternalLink size={12} aria-hidden="true" />
                        </a>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{rec.detail}</td>
                    <td className="mono">{rec.updatedAtUtc.slice(11, 19)}Z</td>
                    <td>
                      {rec.stage.includes("Unknown") && rec.txHash ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onReconcileRecord(rec)}
                          data-testid="reconcile-tx-btn"
                        >
                          Reconcile TXID
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
