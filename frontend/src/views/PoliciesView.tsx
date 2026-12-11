import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Lock,
  PauseCircle,
  PlayCircle,
  PlusCircle,
  Shield,
} from "lucide-react";

import { preprodExplorerAddressUrl, preprodExplorerPolicyUrl } from "../domain/serialization";
import type {
  AuthorityRole,
  CustomVaultEntry,
  LiveVaultData,
  TransactionReviewPayload,
  WalletSession,
} from "../domain/types";
import { requestTxPreflight } from "../services/api";

interface PoliciesViewProps {
  liveData: LiveVaultData | null;
  activeInstance: CustomVaultEntry | null;
  wallet: WalletSession;
  onOpenReview: (review: TransactionReviewPayload) => void;
}

export const PoliciesView: React.FC<PoliciesViewProps> = ({
  liveData,
  activeInstance,
  wallet,
  onOpenReview,
}) => {
  const [busy, setBusy] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  const demo = liveData?.demoVault;
  const settings = liveData?.settings;
  const isPublicProtected = Boolean(liveData?.isPublicSettingsInstance);

  const authorities: Array<{
    role: AuthorityRole;
    title: string;
    keyHash: string;
    allowed: string[];
    blocked: string[];
    enforcement: string;
  }> = [
    {
      role: "OPERATOR",
      title: "Operator",
      keyHash: demo?.roles.operatorKeyHash ?? "—",
      allowed: [
        "Ordinary Spend within Remaining MAOB (when Settings.paused == false)",
        "Vault Capital Deposit (capital increases; MAOB stays unchanged)",
      ],
      blocked: [
        "Cannot renew or increase MAOB (INV05/INV08)",
        "Cannot advance Authorization Epoch",
        "Cannot modify authorities or fixed recovery destination",
        "Cannot execute terminal Recovery or burn State NFT",
        "Cannot pause or unpause ContractsLibrary Settings",
      ],
      enforcement: "Verified via extra_signatories + strict datum continuation in financial_firewall.ak",
    },
    {
      role: "RENEWAL_AUTHORITY",
      title: "Renewal Authority",
      keyHash: demo?.roles.renewalAuthorityKeyHash ?? "—",
      allowed: [
        "Initialize new authenticated Vault instance (one-shot State NFT)",
        "RenewBudget: set explicit new MAOB and increment Authorization Epoch",
      ],
      blocked: [
        "Cannot execute ordinary Spend on behalf of Operator",
        "Cannot withdraw capital implicitly during RenewBudget (INV05)",
        "Cannot alter fixed recovery destination or authority parameters",
        "Cannot execute terminal Recovery",
      ],
      enforcement: "Immutable parameterized credential checked on InitVault and RenewBudget",
    },
    {
      role: "RECOVERY_AUTHORITY",
      title: "Recovery Authority",
      keyHash: demo?.roles.recoveryAuthorityKeyHash ?? "—",
      allowed: [
        "Terminal Recover: transfer vault capital to immutable fixed Recovery Destination & burn State NFT (-1)",
        "Operates independently even when MAOB = 0 AND Settings.paused = true (OBS04)",
      ],
      blocked: [
        "Cannot redirect funds to arbitrary destination addresses (INV09)",
        "Cannot execute ordinary Spend or RenewBudget",
        "Cannot alter ContractsLibrary Settings",
      ],
      enforcement: "Enforces recovery_destination output conservation + atomic -1 NFT burn",
    },
    {
      role: "SETTINGS_AUTHORITY",
      title: "Settings Authority (ContractsLibrary)",
      keyHash: settings?.authKeyHash ?? "—",
      allowed: [
        "Launch own ContractsLibrary Settings instance",
        "Propose and Apply Pause / Unpause respecting real chain-time applyDelay",
      ],
      blocked: [
        "Cannot modify MAOB, Epoch, or vault capital",
        "Cannot block or delay independent Recovery Authority",
        "Cannot spend vault funds or burn vault State NFT",
      ],
      enforcement: "ContractsLibrary Settings one-shot NFT referenced as read-only reference_input",
    },
  ];

  async function runSettingsAction(action: "launch" | "pause" | "unpause" | "apply") {
    setSettingsError(null);
    if (!wallet.connected || !wallet.address) {
      setSettingsError("Connect your CIP-30 wallet first.");
      return;
    }

    const opLabel =
      action === "launch"
        ? "Launch Own ContractsLibrary Settings"
        : action === "pause"
          ? "ContractsLibrary Settings — Propose Pause"
          : action === "unpause"
            ? "ContractsLibrary Settings — Propose Unpause"
            : "ContractsLibrary Settings — Apply Pending Proposal";

    const review: TransactionReviewPayload = {
      operation:
        action === "launch"
          ? "settings_launch"
          : action === "pause"
            ? "settings_pause"
            : action === "unpause"
              ? "settings_unpause"
              : "settings_apply",
      operationLabel: opLabel,
      reviewState: "BLOCKED_BY_POLICY",
      requiredAuthority: "SETTINGS_AUTHORITY",
      connectedAuthority: wallet.authorityRole,
      amountLovelace: "0",
      vaultAddress: settings?.scriptAddress ?? "New Settings Script",
      vaultUtxoRef: settings?.utxoRef ?? null,
      capitalBeforeLovelace: demo?.capitalLovelace ?? "0",
      capitalProjectedLovelace: demo?.capitalLovelace ?? "0",
      maobBeforeLovelace: demo?.remainingBudgetLovelace ?? "0",
      maobProjectedLovelace: demo?.remainingBudgetLovelace ?? "0",
      epochBefore: demo?.authorizationEpoch ?? "1",
      epochProjected: demo?.authorizationEpoch ?? "1",
      estimatedFeeLovelace: "312000",
      collateralRef: wallet.collateralCheck?.collateral.selectedCollateralRef ?? null,
      protocolStatus: settings?.status ?? "UNKNOWN",
      evaluation: {
        kind: "OFFCHAIN_PREFLIGHT",
        passed: false,
        message: "Evaluating ContractsLibrary Settings transaction...",
      },
      warnings: [
        `ContractsLibrary enforces two-step Propose → Chain-Time Wait (applyDelay=${settings?.applyDelayMs ?? 0}ms) → Apply without clock bypass.`,
      ],
      isPublicDemoProtected: action !== "launch" && isPublicProtected,
    };

    if (action !== "launch" && wallet.authorityRole !== "SETTINGS_AUTHORITY") {
      review.reviewState = "INVALID_AUTHORITY";
      review.rejectionReason = "Connected wallet is not Settings Authority for the active Settings instance.";
      onOpenReview(review);
      return;
    }

    setBusy(true);
    try {
      const resp = await requestTxPreflight({
        operation:
          action === "launch"
            ? "settings_launch"
            : action === "apply"
              ? "settings_apply"
              : "settings_propose",
        payerAddress: wallet.address,
        payerAddresses: wallet.addresses,
        walletUtxoCborHexes: wallet.walletReportedUtxoCborHexes,
        settingsManifest: activeInstance?.settingsManifest,
        paused: action === "pause",
        applyDelayMs: 0,
      });

      if (resp.ok) {
        review.preflightId = resp.preflightId;
        review.reviewState = "READY_FOR_SIGNATURE";
        review.txHash = resp.txHash;
        review.unsignedTxCbor = resp.unsignedTxCbor;
        review.estimatedFeeLovelace = resp.estimatedFeeLovelace ?? "312000";
        review.requiredSigners = resp.requiredSigners;
        review.collateralRef = resp.collateralRef ?? review.collateralRef;
        review.pendingSettingsManifest = resp.pendingSettingsManifest;
        review.applyAfter = resp.applyAfter;
        review.evaluation = resp.evaluation ?? {
          kind: "PLUTUS_V3_REAL",
          passed: true,
          message: "ContractsLibrary Settings transaction evaluated.",
        };
      } else {
        review.reviewState =
          (resp.reviewState as TransactionReviewPayload["reviewState"]) || "BLOCKED_BY_POLICY";
        review.rejectionReason = resp.error ?? "Settings preflight rejected.";
        review.evaluation = {
          kind: resp.category === "VALIDATOR_PHASE2" ? "PLUTUS_V3_REAL" : "OFFCHAIN_PREFLIGHT",
          passed: false,
          category: resp.category,
          message: resp.error ?? "Rejected",
        };
      }
      onOpenReview(review);
    } catch (err) {
      setSettingsError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-md" data-testid="policies-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">Authority &amp; Policy Center</h2>
          <p className="section-desc">
            Four cryptographically independent roles and ContractsLibrary Settings governance.
          </p>
        </div>
        <span className="badge badge-info">
          Connected Role: <strong>{wallet.authorityRole}</strong>
        </span>
      </div>

      <div className="banner banner-info">
        <div>
          <strong>
            <Lock size={15} aria-hidden="true" /> On-Chain Security Boundary:
          </strong>{" "}
          Frontend role badges provide operational UX guidance only. Every spending limit, authority
          witness, and recovery destination is enforced deterministically on-chain by Cardano Plutus
          V3 validators.
        </div>
      </div>

      <div className="grid-2" data-testid="authorities-grid">
        {authorities.map((auth) => {
          const isCurrent = wallet.authorityRole === auth.role;
          return (
            <article key={auth.role} className="card" data-testid={`authority-card-${auth.role}`}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 8,
                  marginBottom: 10,
                }}
              >
                <h3 className="card-title" style={{ margin: 0 }}>
                  <Shield size={17} aria-hidden="true" />
                  {auth.title}
                </h3>
                {isCurrent ? (
                  <span className="badge badge-safe">Connected Authority</span>
                ) : (
                  <span className="badge badge-neutral">Independent Role</span>
                )}
              </div>

              <div style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginBottom: 12 }}>
                Key Hash: <span className="mono">{auth.keyHash}</span>
              </div>

              <div style={{ marginBottom: 10 }}>
                <div
                  style={{
                    fontSize: "0.78rem",
                    fontWeight: 700,
                    color: "#6ee7b7",
                    textTransform: "uppercase",
                    marginBottom: 4,
                  }}
                >
                  Permitted Operations
                </div>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: "0.86rem" }}>
                  {auth.allowed.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div style={{ marginBottom: 10 }}>
                <div
                  style={{
                    fontSize: "0.78rem",
                    fontWeight: 700,
                    color: "#fca5a5",
                    textTransform: "uppercase",
                    marginBottom: 4,
                  }}
                >
                  Blocked / Restricted On-Chain
                </div>
                <ul
                  style={{
                    margin: 0,
                    paddingLeft: 18,
                    fontSize: "0.86rem",
                    color: "var(--text-secondary)",
                  }}
                >
                  {auth.blocked.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                <strong>Enforcement:</strong> {auth.enforcement}
              </div>
            </article>
          );
        })}
      </div>

      {/* RUN007-F09 / QA007-04 — Real Settings Launch, Propose & Apply Management */}
      <section className="card" data-testid="settings-management">
        <div className="section-header" style={{ marginBottom: 14 }}>
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>
              ContractsLibrary Settings Management
            </h3>
            <p className="section-desc">
              Global operational pause circuit-breaker authenticated via one-shot Settings NFT.
              {isPublicProtected &&
                " Public Preprod Settings is read-only server-side; launch your own Settings instance for independent governance."}
            </p>
          </div>
          {settings?.status === "OPERATIONAL" ? (
            <span className="badge badge-safe">
              <CheckCircle2 size={14} aria-hidden="true" />
              Operational (pause_protocol = false)
            </span>
          ) : (
            <span className="badge badge-warn">
              <AlertTriangle size={14} aria-hidden="true" />
              {settings?.status ?? "Unknown"}
            </span>
          )}
        </div>

        {settingsError && (
          <div className="banner banner-danger" role="alert">
            {settingsError}
          </div>
        )}

        {settings?.pending && (
          <div className="banner banner-warn" data-testid="settings-pending-banner">
            <div>
              <strong>Pending Settings Proposal On-Chain:</strong>{" "}
              <code>pause_protocol = {String(settings.pending.paused)}</code> · Eligible to Apply
              after POSIX <code>{settings.pending.applyAfter}</code> (
              {new Date(settings.pending.applyAfter).toISOString()}).
            </div>
          </div>
        )}

        <div className="kv-list" style={{ marginBottom: 16 }}>
          <div className="kv-key">Settings Policy ID</div>
          <div className="kv-val mono">
            {settings?.policyId ?? "—"}{" "}
            {settings?.policyId && liveData?.network === "preprod" && (
              <a
                href={preprodExplorerPolicyUrl(settings.policyId)}
                target="_blank"
                rel="noopener noreferrer"
              >
                Explorer <ExternalLink size={12} aria-hidden="true" />
              </a>
            )}
          </div>

          <div className="kv-key">Settings Script Address</div>
          <div className="kv-val mono">
            {settings?.scriptAddress ?? "—"}{" "}
            {settings?.scriptAddress && liveData?.network === "preprod" && (
              <a
                href={preprodExplorerAddressUrl(settings.scriptAddress)}
                target="_blank"
                rel="noopener noreferrer"
              >
                Explorer <ExternalLink size={12} aria-hidden="true" />
              </a>
            )}
          </div>

          <div className="kv-key">Active Settings UTxO</div>
          <div className="kv-val mono">{settings?.utxoRef ?? "—"}</div>

          <div className="kv-key">Required Authority</div>
          <div className="kv-val mono">SETTINGS_AUTHORITY ({settings?.authKeyHash ?? "—"})</div>

          <div className="kv-key">Temporal Apply Delay</div>
          <div className="kv-val">
            {settings?.applyDelayMs ?? 0} ms (ContractsLibrary real chain-time validity window
            enforced on-chain)
          </div>
        </div>

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={() => void runSettingsAction("launch")}
            data-testid="settings-launch-btn"
          >
            <PlusCircle size={15} aria-hidden="true" />
            Launch Own Settings
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => void runSettingsAction("pause")}
            data-testid="settings-pause-btn"
          >
            <PauseCircle size={15} aria-hidden="true" />
            Propose Pause
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => void runSettingsAction("unpause")}
            data-testid="settings-unpause-btn"
          >
            <PlayCircle size={15} aria-hidden="true" />
            Propose Unpause
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => void runSettingsAction("apply")}
            data-testid="settings-apply-btn"
          >
            <CheckCircle2 size={15} aria-hidden="true" />
            Apply Pending Proposal
          </button>
        </div>
      </section>
    </div>
  );
};
