import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Lock,
  PauseCircle,
  PlayCircle,
  Shield,
} from "lucide-react";

import { preprodExplorerAddressUrl, preprodExplorerPolicyUrl } from "../domain/serialization";
import type {
  AuthorityRole,
  LiveVaultData,
  TransactionReviewPayload,
  WalletSession,
} from "../domain/types";

interface PoliciesViewProps {
  liveData: LiveVaultData | null;
  wallet: WalletSession;
  onOpenReview: (review: TransactionReviewPayload) => void;
}

export const PoliciesView: React.FC<PoliciesViewProps> = ({
  liveData,
  wallet,
  onOpenReview,
}) => {
  const demo = liveData?.demoVault;
  const settings = liveData?.settings;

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
        "Propose and Apply Pause / Unpause on ContractsLibrary Settings",
        "Halts ordinary Spend globally during incident response",
      ],
      blocked: [
        "Cannot modify MAOB, Epoch, or vault capital",
        "Cannot block or delay independent Recovery Authority",
        "Cannot spend vault funds or burn vault State NFT",
      ],
      enforcement: "ContractsLibrary Settings one-shot NFT referenced as read-only reference_input",
    },
  ];

  function triggerSettingsReview(action: "pause" | "unpause") {
    const isAuth = wallet.connected && wallet.authorityRole === "SETTINGS_AUTHORITY";
    const review: TransactionReviewPayload = {
      operation: action === "pause" ? "settings_pause" : "settings_unpause",
      operationLabel:
        action === "pause"
          ? "ContractsLibrary Settings — Propose & Apply Pause"
          : "ContractsLibrary Settings — Propose & Apply Unpause",
      reviewState: isAuth ? "BLOCKED_BY_POLICY" : "INVALID_AUTHORITY",
      requiredAuthority: "SETTINGS_AUTHORITY",
      connectedAuthority: wallet.authorityRole,
      amountLovelace: "0",
      vaultAddress: settings?.scriptAddress ?? "—",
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
        category: isAuth ? "OFFCHAIN_VALIDATION" : "VALIDATOR_PHASE2",
        message: isAuth
          ? "Public Preprod Settings is shared with the active Demo Vault and protected during RUN007. Test Pause/Unpause on local Yaci Devnet."
          : "Only the independent Settings Authority can propose or apply protocol pause transitions.",
      },
      warnings: [
        `ContractsLibrary enforces two-step Propose → Chain-Time Wait (applyDelay=${settings?.applyDelayMs ?? 0}ms) → Apply transitions without artificial clock bypass.`,
      ],
      rejectionReason: isAuth
        ? "Public Preprod Settings is protected to keep the Demo Vault operational (`paused=false`)."
        : "Connected wallet is not Settings Authority.",
      isPublicDemoProtected: true,
    };
    onOpenReview(review);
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
          Frontend role badges and button states provide operational UX guidance only. Every
          spending limit, authority witness, and recovery destination is enforced deterministically
          on-chain by Cardano Plutus V3 validators regardless of frontend or backend integrity.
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

      {/* RUN007-F09 — Settings Management */}
      <section className="card" data-testid="settings-management">
        <div className="section-header" style={{ marginBottom: 14 }}>
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>
              ContractsLibrary Settings Management
            </h3>
            <p className="section-desc">
              Global operational pause circuit-breaker authenticated via one-shot Settings NFT.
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

        <div className="kv-list" style={{ marginBottom: 16 }}>
          <div className="kv-key">Settings Policy ID</div>
          <div className="kv-val mono">
            {settings?.policyId ?? "—"}{" "}
            {settings?.policyId && (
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
            {settings?.scriptAddress && (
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

          <div className="kv-key">Financial Impact</div>
          <div className="kv-val">
            When <code>paused = true</code>, all ordinary <code>Spend</code> transactions are
            rejected on-chain (<code>VALIDATOR_PHASE2</code>), while independent{" "}
            <code>Recover</code> remains available.
          </div>
        </div>

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn"
            onClick={() => triggerSettingsReview("pause")}
            data-testid="settings-pause-btn"
          >
            <PauseCircle size={15} aria-hidden="true" />
            Propose &amp; Apply Pause
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => triggerSettingsReview("unpause")}
            data-testid="settings-unpause-btn"
          >
            <PlayCircle size={15} aria-hidden="true" />
            Propose &amp; Apply Unpause
          </button>
        </div>
      </section>
    </div>
  );
};
