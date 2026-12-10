import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  Calculator,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Shield,
  ShieldCheck,
} from "lucide-react";

import {
  formatLovelaceToAda,
  preprodExplorerAddressUrl,
  preprodExplorerPolicyUrl,
} from "../domain/serialization";
import { simulateFinancialExposure } from "../domain/simulator";
import type { LiveVaultData, NetworkStatusData, WalletSession } from "../domain/types";

interface OverviewViewProps {
  liveData: LiveVaultData | null;
  networkStatus: NetworkStatusData | null;
  loading: boolean;
  providerError: string | null;
  wallet: WalletSession;
  onRefresh: () => void;
  onGoToOperations: () => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  liveData,
  networkStatus,
  loading,
  providerError,
  wallet,
  onRefresh,
  onGoToOperations,
}) => {
  const [simCapital, setSimCapital] = useState("1000");
  const [simMaob, setSimMaob] = useState("100");

  const simulation = useMemo(
    () => simulateFinancialExposure(simCapital, simMaob),
    [simCapital, simMaob],
  );

  const demo = liveData?.demoVault;
  const settings = liveData?.settings;

  const maobPct = useMemo(() => {
    if (!demo) return 0;
    const init = BigInt(demo.initialBudgetLovelace || "0");
    const rem = BigInt(demo.remainingBudgetLovelace || "0");
    if (init <= 0n) return 0;
    return Number((rem * 100n) / init);
  }, [demo]);

  return (
    <div className="stack-md" data-testid="overview-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">Treasury Overview</h2>
          <p className="section-desc">
            Real-time on-chain state of the active Cardano Preprod Demo Vault and ContractsLibrary
            Settings.
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <span className="badge badge-safe">Live Blockchain State</span>
          {networkStatus && (
            <span className="badge badge-info">
              Epoch {networkStatus.tip.epoch} · Block #{networkStatus.tip.height.toLocaleString()}
            </span>
          )}
        </div>
      </div>

      {providerError && (
        <div className="banner banner-danger" role="alert" data-testid="provider-error-banner">
          <div>
            <strong>
              <AlertTriangle size={15} aria-hidden="true" /> Blockchain Provider Unavailable
            </strong>
            <div>
              {providerError}. State-dependent operations are disabled (fail-closed) until live
              chain connectivity is restored.
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={14} aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      {liveData?.stale && (
        <div className="banner banner-warn" role="alert" data-testid="stale-state-banner">
          <div>
            <strong>
              <AlertTriangle size={15} aria-hidden="true" /> Stale Snapshot Detected
            </strong>
            <div>
              Showing last known state from {liveData.fetchedAtUtc}. Never treat stale data as live
              blockchain truth; transactional actions remain disabled until live sync succeeds.
            </div>
          </div>
        </div>
      )}

      {loading && !liveData ? (
        <div className="card" role="status" aria-live="polite" data-testid="overview-loader">
          <p style={{ margin: 0 }}>Querying live Cardano Preprod UTxO, State NFT, and inline datum...</p>
        </div>
      ) : demo ? (
        <>
          <div className="kpi-grid">
            <div className="kpi-card" data-testid="kpi-capital">
              <div className="kpi-label">Protected Treasury Capital</div>
              <div className="kpi-value">{formatLovelaceToAda(demo.capitalLovelace, 2)} tADA</div>
              <div className="kpi-sub">
                Vault Status:{" "}
                <strong style={{ color: "var(--status-safe)" }}>{demo.status}</strong> · State v
                {demo.stateVersion}
              </div>
            </div>

            <div className="kpi-card" data-testid="kpi-maob">
              <div className="kpi-label">Available MAOB</div>
              <div className="kpi-value">
                {formatLovelaceToAda(demo.remainingBudgetLovelace, 2)} tADA
              </div>
              <div
                className="bar-track"
                role="progressbar"
                aria-label="Available MAOB percentage"
                aria-valuenow={maobPct}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <div className="bar-fill-brand" style={{ width: `${maobPct}%` }} />
              </div>
              <div className="kpi-sub">
                Epoch {demo.authorizationEpoch} cap:{" "}
                {formatLovelaceToAda(demo.initialBudgetLovelace, 2)} tADA
              </div>
            </div>

            <div className="kpi-card" data-testid="kpi-outside-budget">
              <div className="kpi-label">Capital Outside Ordinary Budget</div>
              <div className="kpi-value" style={{ color: "#6ee7b7" }}>
                {formatLovelaceToAda(demo.capitalOutsideBudgetLovelace, 2)} tADA
              </div>
              <div className="kpi-sub">
                Ordinary Spending Exposure:{" "}
                {formatLovelaceToAda(demo.ordinaryExposureLovelace, 2)} tADA
              </div>
            </div>

            <div className="kpi-card" data-testid="kpi-settings">
              <div className="kpi-label">Protocol Settings Status</div>
              <div className="kpi-value" style={{ fontSize: "1.15rem" }}>
                {settings?.status === "OPERATIONAL" ? (
                  <span className="badge badge-safe">
                    <CheckCircle2 size={14} aria-hidden="true" />
                    Operational (paused=false)
                  </span>
                ) : settings?.status === "PAUSED" ? (
                  <span className="badge badge-warn">
                    <AlertTriangle size={14} aria-hidden="true" />
                    Paused (Spend Blocked)
                  </span>
                ) : (
                  <span className="badge badge-neutral">Unknown</span>
                )}
              </div>
              <div className="kpi-sub">
                Connected Authority: <strong>{wallet.authorityRole}</strong>
              </div>
            </div>
          </div>

          <div className="card" data-testid="onchain-metadata-card">
            <div className="section-header" style={{ marginBottom: 12 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                <ShieldCheck size={18} aria-hidden="true" />
                Authenticated On-Chain Vault Verification
              </h3>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <span
                  className={`badge ${
                    demo.manifestVerification.ok ? "badge-safe" : "badge-danger"
                  }`}
                >
                  {demo.manifestVerification.ok
                    ? "Policy / NFT / Datum Reconciled"
                    : "Verification Mismatch"}
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={onGoToOperations}
                  disabled={Boolean(liveData?.stale || providerError)}
                >
                  Open Operations
                </button>
              </div>
            </div>

            <div className="kv-list">
              <div className="kv-key">Blockchain Source</div>
              <div className="kv-val">{liveData?.source}</div>

              <div className="kv-key">Last Updated (UTC)</div>
              <div className="kv-val mono">{liveData?.fetchedAtUtc}</div>

              <div className="kv-key">Policy ID (= Script Hash)</div>
              <div className="kv-val mono">
                {demo.policyId}{" "}
                <a
                  href={preprodExplorerPolicyUrl(demo.policyId)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Explorer <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>

              <div className="kv-key">Vault Script Address</div>
              <div className="kv-val mono">
                {demo.vaultAddress}{" "}
                <a
                  href={preprodExplorerAddressUrl(demo.vaultAddress)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Explorer <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>

              <div className="kv-key">Active Authenticated UTxO</div>
              <div className="kv-val mono">{demo.utxoRef ?? "Closed / None"}</div>

              <div className="kv-key">State NFT Asset Unit</div>
              <div className="kv-val mono">{demo.stateAssetUnit}</div>

              <div className="kv-key">Settings Policy / UTxO</div>
              <div className="kv-val mono">
                {settings?.policyId} · {settings?.utxoRef ?? "—"}
              </div>
            </div>
          </div>
        </>
      ) : (
        <div className="card" data-testid="overview-empty">
          <p style={{ margin: 0 }}>
            No live vault snapshot available. Check local BFF connectivity or Koios configuration
            and retry.
          </p>
        </div>
      )}

      {/* RUN007-F02 — Financial Exposure Simulator */}
      <section className="card" aria-labelledby="sim-heading" data-testid="exposure-simulator">
        <div className="section-header" style={{ marginBottom: 14 }}>
          <div>
            <h3 id="sim-heading" className="card-title" style={{ margin: 0 }}>
              <Calculator size={18} aria-hidden="true" />
              Financial Exposure Simulator (Illustrative Local Math)
            </h3>
            <p className="section-desc">
              Compare worst-case ordinary operational exposure under compromised credentials without
              performing any blockchain transaction.
            </p>
          </div>
          <span className="badge badge-neutral">Local Simulation · 0 On-Chain Txs</span>
        </div>

        <div className="grid-2">
          <div>
            <div className="form-group">
              <label htmlFor="sim-capital" className="form-label">
                Treasury Capital (tADA)
              </label>
              <input
                id="sim-capital"
                type="text"
                inputMode="decimal"
                className="form-input mono"
                value={simCapital}
                onChange={(e) => setSimCapital(e.target.value)}
                data-testid="sim-capital-input"
              />
            </div>

            <div className="form-group">
              <label htmlFor="sim-maob" className="form-label">
                Authorized Ordinary Budget — MAOB (tADA)
              </label>
              <input
                id="sim-maob"
                type="text"
                inputMode="decimal"
                className="form-input mono"
                value={simMaob}
                onChange={(e) => setSimMaob(e.target.value)}
                data-testid="sim-maob-input"
              />
            </div>

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setSimCapital("1000");
                  setSimMaob("100");
                }}
              >
                Demo 1,000 / 100
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setSimCapital("100000");
                  setSimMaob("5000");
                }}
              >
                Treasury 100k / 5k
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setSimCapital("1000");
                  setSimMaob("0");
                }}
              >
                MAOB = 0
              </button>
            </div>

            {simulation.error && (
              <div className="banner banner-danger" role="alert" data-testid="sim-error">
                {simulation.error}
              </div>
            )}
            {simulation.warning && (
              <div className="banner banner-warn" role="status" data-testid="sim-warning">
                {simulation.warning}
              </div>
            )}
          </div>

          <div className="stack-md">
            <div className="card-elevated">
              <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 6, fontSize: "0.86rem" }}>
                <strong>A. Hypothetical Unbounded Operational Access</strong>
                <span className="mono" style={{ color: "#fca5a5" }}>
                  {formatLovelaceToAda(simulation.unboundedExposureLovelace, 2)} tADA exposed (100%)
                </span>
              </div>
              <div className="bar-track">
                <div
                  className="bar-fill-danger"
                  style={{ width: simulation.capitalLovelace > 0n ? "100%" : "0%" }}
                />
              </div>

              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  justifyContent: "space-between",
                  gap: 6,
                  fontSize: "0.86rem",
                  marginTop: 14,
                }}
              >
                <strong>
                  <Shield size={14} aria-hidden="true" /> B. AI Financial Firewall (On-Chain MAOB)
                </strong>
                <span className="mono" style={{ color: "#6ee7b7" }} data-testid="sim-outside-pct">
                  {simulation.percentageOutsideBudget}% outside ordinary budget
                </span>
              </div>
              <div className="bar-track">
                <div
                  className="bar-fill-safe"
                  style={{ width: `${simulation.outsideBasisPoints / 100}%` }}
                />
              </div>

              <div className="kv-list" style={{ marginTop: 14 }}>
                <div className="kv-key">Max Ordinary Exposure</div>
                <div className="kv-val mono" data-testid="sim-ordinary-exposure">
                  {formatLovelaceToAda(simulation.ordinaryExposureLovelace, 2)} tADA (
                  {simulation.percentageOrdinaryExposure}%)
                </div>

                <div className="kv-key">Capital Outside Budget</div>
                <div className="kv-val mono" data-testid="sim-capital-outside">
                  {formatLovelaceToAda(simulation.capitalOutsideBudgetLovelace, 2)} tADA (
                  {simulation.percentageOutsideBudget}%)
                </div>
              </div>
            </div>

            <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
              <strong>Illustrative Hypotheses:</strong> Assumes compromised Operator credentials,
              uncompromised independent Renewal &amp; Recovery Authorities, no additional budget
              renewal, and no exceptional recovery. This percentage is illustrative under these
              assumptions and is <strong>not</strong> a universal loss-reduction guarantee across
              all failure modes.
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
