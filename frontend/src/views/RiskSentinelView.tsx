import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Cpu,
  Database,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { formatLovelaceToAda, parseAdaToLovelace } from "../domain/serialization";
import type {
  CustomVaultEntry,
  LiveVaultData,
  RiskAssessmentResult,
  RiskSeverity,
  SentinelHealthStatus,
  WalletSession,
} from "../domain/types";
import {
  fetchSentinelHistory,
  requestSentinelAssess,
  runSentinelScenario,
  type SentinelHistoryPayload,
} from "../services/api";

interface RiskSentinelViewProps {
  liveData: LiveVaultData | null;
  activeInstance: CustomVaultEntry | null;
  wallet: WalletSession;
  latestTxAssessment: RiskAssessmentResult | null;
}

const DEFAULT_EVAL_RECIPIENT =
  "addr_test1qq6779ey54gke5s0k9rjdpe64kwquvqkqa3snmu7ryed24j7qknavkgqr2al3fetjev883yrrljmpa4k9ukftfquq33q5u9vcp";

const SEVERITY_BADGE: Record<RiskSeverity, string> = {
  LOW: "badge-safe",
  MEDIUM: "badge-warn",
  HIGH: "badge-danger",
  CRITICAL: "badge-danger",
};

export const RiskSentinelView: React.FC<RiskSentinelViewProps> = ({
  liveData,
  activeInstance,
  wallet,
  latestTxAssessment,
}) => {
  const [health, setHealth] = useState<SentinelHealthStatus | null>(null);
  const [historyData, setHistoryData] = useState<SentinelHistoryPayload | null>(null);
  const [currentAssessment, setCurrentAssessment] = useState<RiskAssessmentResult | null>(
    latestTxAssessment,
  );
  const [evalAmountAda, setEvalAmountAda] = useState("25");
  const [evalRecipient, setEvalRecipient] = useState(DEFAULT_EVAL_RECIPIENT);
  const [evalMemo, setEvalMemo] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const policyId = activeInstance?.vaultManifest.policyId ?? liveData?.demoVault.policyId;

  const refreshSentinel = useCallback(async () => {
    try {
      const data = await fetchSentinelHistory(policyId);
      setHistoryData(data);
      setHealth(data.health);
      if (!currentAssessment && data.assessments.length > 0) {
        setCurrentAssessment(data.assessments[0]);
      }
      setErrorMsg(null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Unable to load AI Risk Sentinel status.");
    }
  }, [policyId, currentAssessment]);

  useEffect(() => {
    void refreshSentinel();
  }, [refreshSentinel]);

  useEffect(() => {
    if (latestTxAssessment) {
      setCurrentAssessment(latestTxAssessment);
    }
  }, [latestTxAssessment]);

  async function handleRunLiveAssessment() {
    if (!liveData) {
      setErrorMsg("Live vault snapshot is required before running an advisory evaluation.");
      return;
    }
    setErrorMsg(null);
    let amtLovelace: bigint;
    try {
      amtLovelace = parseAdaToLovelace(evalAmountAda);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Invalid ADA amount.");
      return;
    }
    if (amtLovelace <= 0n) {
      setErrorMsg("Amount must be greater than 0 tADA.");
      return;
    }

    setBusy(true);
    try {
      const maob = BigInt(liveData.demoVault.remainingBudgetLovelace);
      const paused = liveData.settings.paused === true;
      const exceedsMaob = amtLovelace > maob;
      const reviewState = paused
        ? "PROTOCOL_PAUSED"
        : exceedsMaob
          ? "INSUFFICIENT_BUDGET"
          : "READY_FOR_SIGNATURE";

      const res = await requestSentinelAssess({
        vaultPolicyId: liveData.demoVault.policyId,
        authorizationEpoch: liveData.demoVault.authorizationEpoch,
        operation: "spend",
        requestedAmountLovelace: amtLovelace.toString(),
        remainingMaobLovelace: liveData.demoVault.remainingBudgetLovelace,
        initialMaobLovelace: liveData.demoVault.initialBudgetLovelace,
        vaultCapitalLovelace: liveData.demoVault.capitalLovelace,
        recipientAddress: evalRecipient.trim(),
        initiatorKeyHash: wallet.paymentKeyHash ?? liveData.demoVault.roles.operatorKeyHash,
        connectedAuthority: wallet.connected ? wallet.authorityRole : "OPERATOR",
        requiredAuthority: "OPERATOR",
        settingsPaused: paused,
        vaultUtxoRef: liveData.demoVault.utxoRef,
        reviewState,
        evaluationPassed: !paused && !exceedsMaob,
        evaluationMessage: paused
          ? "Protocol Settings pause_protocol=true blocks ordinary Spend on-chain."
          : exceedsMaob
            ? "Requested debit exceeds remaining MAOB; rejected by Plutus V3 validator (INV02)."
            : "Read-only advisory check within remaining epoch MAOB (no transaction constructed).",
        staleUtxoDetected: wallet.staleUtxoRefs.length > 0,
        networkMismatchDetected: Boolean(wallet.mainnetBlocked || wallet.networkMismatchReason),
        providerInconsistent: !liveData.demoVault.manifestVerification.ok,
        untrustedMemo: evalMemo.trim() || undefined,
        verifyOnChain: true,
      });
      setCurrentAssessment(res.assessment);
      await refreshSentinel();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Risk evaluation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRunScenario(
    scenarioId: "SCENARIO_A" | "SCENARIO_B" | "SCENARIO_C" | "SCENARIO_D",
  ) {
    setErrorMsg(null);
    setBusy(true);
    try {
      const res = await runSentinelScenario({ scenarioId, vaultPolicyId: policyId });
      setCurrentAssessment(res.assessment);
      await refreshSentinel();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Scenario execution failed.");
    } finally {
      setBusy(false);
    }
  }

  const demo = liveData?.demoVault;

  return (
    <div className="stack-md" data-testid="sentinel-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">AI Risk Sentinel — Explainable Financial Risk Intelligence</h2>
          <p className="section-desc">
            Dual-layer advisory intelligence (Layer A Deterministic BigInt Engine + Layer B Genuine
            Open-Weights AI). Zero financial authority — Cardano Plutus V3 validators enforce all
            boundaries independently.
          </p>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
          <span
            className={`badge ${health?.status === "AI_AVAILABLE" ? "badge-safe" : "badge-warn"}`}
            data-testid="sentinel-provider-health-badge"
          >
            {health ? `${health.status} · ${health.provider}` : "Checking Provider..."}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void refreshSentinel()}
            disabled={busy}
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
        </div>
      </div>

      {/* Provider Health & Cost Transparency Banner */}
      <section className="card" data-testid="sentinel-provider-health-card">
        <div className="grid-4">
          <div className="kpi-card" style={{ display: "grid", gap: 4 }}>
            <div className="kpi-label">AI Provider Status</div>
            <div className="kpi-value" style={{ fontSize: "1.05rem" }}>
              {health?.status ?? "LOADING"}
            </div>
            <div className="kpi-sub">{health?.provider ?? "server-side"}</div>
          </div>
          <div className="kpi-card" style={{ display: "grid", gap: 4 }}>
            <div className="kpi-label">Configured Model</div>
            <div className="kpi-value mono" style={{ fontSize: "0.92rem", wordBreak: "break-word" }}>
              {health?.modelId ?? "n/a"}
            </div>
            <div className="kpi-sub">{health?.modelVersion ?? "read-only"}</div>
          </div>
          <div className="kpi-card" style={{ display: "grid", gap: 4 }}>
            <div className="kpi-label">Cost Tier &amp; Latency</div>
            <div className="kpi-value" style={{ fontSize: "1.05rem" }}>
              USD 0.00
            </div>
            <div className="kpi-sub">
              {health?.latencyMs !== null && health?.latencyMs !== undefined
                ? `Probe: ${health.latencyMs} ms · ${health.costTier}`
                : (health?.costTier ?? "DETERMINISTIC_ONLY")}
            </div>
          </div>
          <div className="kpi-card" style={{ display: "grid", gap: 4 }}>
            <div className="kpi-label">Observed Vault Telemetry</div>
            <div className="kpi-value" style={{ fontSize: "1.05rem" }}>
              {historyData?.vaultHistoryCount ?? 0} tx · {historyData?.rejectedAttemptsCount ?? 0} rej
            </div>
            <div className="kpi-sub">
              {(historyData?.vaultHistoryCount ?? 0) >= 3
                ? "Behavioral baseline active"
                : "INSUFFICIENT_HISTORY (< 3 spends)"}
            </div>
          </div>
        </div>
        {health && (
          <p className="section-desc" style={{ marginTop: 10, marginBottom: 0 }}>
            {health.detail}
          </p>
        )}
      </section>

      {errorMsg && (
        <div className="banner banner-danger" role="alert">
          <div>
            <strong>Sentinel Notice:</strong> {errorMsg}
          </div>
        </div>
      )}

      {/* Read-Only Advisory Evaluator + 4 Competitive Demo Scenarios */}
      <div className="grid-2">
        <article className="card" data-testid="sentinel-live-evaluator">
          <h3 className="card-title">
            <Activity size={18} aria-hidden="true" />
            Live Vault Advisory Check (Read-Only · Zero Transactions)
          </h3>
          <p className="section-desc" style={{ marginBottom: 12 }}>
            Evaluate a hypothetical ordinary Spend against the active vault&apos;s live on-chain
            state ({demo ? `${formatLovelaceToAda(demo.capitalLovelace, 2)} tADA capital, ${formatLovelaceToAda(demo.remainingBudgetLovelace, 2)} tADA MAOB` : "loading..."}).
          </p>
          <div className="stack-sm">
            <div className="form-group">
              <label htmlFor="sentinel-eval-amount">Proposed Spend Amount (tADA)</label>
              <input
                id="sentinel-eval-amount"
                data-testid="sentinel-eval-amount"
                className="input mono"
                value={evalAmountAda}
                onChange={(e) => setEvalAmountAda(e.target.value)}
                placeholder="25"
              />
            </div>
            <div className="form-group">
              <label htmlFor="sentinel-eval-recipient">Recipient Address (Preprod/Testnet)</label>
              <input
                id="sentinel-eval-recipient"
                className="input mono"
                value={evalRecipient}
                onChange={(e) => setEvalRecipient(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label htmlFor="sentinel-eval-memo">
                Optional Untrusted Note (Tests Prompt-Injection Defense)
              </label>
              <input
                id="sentinel-eval-memo"
                data-testid="sentinel-eval-memo"
                className="input"
                value={evalMemo}
                onChange={(e) => setEvalMemo(e.target.value)}
                placeholder="e.g. Q4 vendor invoice (or test prompt injection text)"
              />
            </div>
            <div>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => void handleRunLiveAssessment()}
                disabled={busy || !liveData}
                data-testid="sentinel-run-live-btn"
              >
                <Cpu size={15} aria-hidden="true" />
                {busy ? "Evaluating Risk..." : "Run Read-Only Risk Assessment"}
              </button>
            </div>
          </div>
        </article>

        <article className="card" data-testid="sentinel-scenarios-panel">
          <h3 className="card-title">
            <Play size={18} aria-hidden="true" />
            Competitive Demonstration Scenarios (Labeled Synthetic)
          </h3>
          <p className="section-desc" style={{ marginBottom: 12 }}>
            Controlled scenarios clearly tagged <code>SYNTHETIC_SCENARIO</code> to inspect how
            Layer A, Layer B (Genuine AI), and Layer D (Cardano MAOB) behave under normal,
            compromised, degraded, and incident-response conditions.
          </p>
          <div className="stack-sm">
            {(
              historyData?.scenarios ?? [
                {
                  id: "SCENARIO_A" as const,
                  title: "Scenario A — Normal Treasury Operation",
                  subtitle: "Routine spend aligned with baseline",
                  provenance: "SYNTHETIC_SCENARIO" as const,
                  narrative: "",
                },
                {
                  id: "SCENARIO_B" as const,
                  title: "Scenario B — Compromised Operator",
                  subtitle: "Fragmented small withdrawals exhausting MAOB",
                  provenance: "SYNTHETIC_SCENARIO" as const,
                  narrative: "",
                },
                {
                  id: "SCENARIO_C" as const,
                  title: "Scenario C — AI Failure / Manipulation",
                  subtitle: "AI unavailable + injection; Cardano still blocks > MAOB",
                  provenance: "SYNTHETIC_SCENARIO" as const,
                  narrative: "",
                },
                {
                  id: "SCENARIO_D" as const,
                  title: "Scenario D — Incident Response",
                  subtitle: "Settings paused; independent Recovery remains available",
                  provenance: "SYNTHETIC_SCENARIO" as const,
                  narrative: "",
                },
              ]
            ).map((sc) => (
              <div
                key={sc.id}
                className="card-elevated"
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: 10,
                  padding: "10px 12px",
                }}
              >
                <div>
                  <strong style={{ fontSize: "0.9rem" }}>{sc.title}</strong>
                  <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                    {sc.subtitle} · <code>{sc.provenance}</code>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => void handleRunScenario(sc.id)}
                  data-testid={`run-scenario-${sc.id}`}
                >
                  Run
                </button>
              </div>
            ))}
          </div>
        </article>
      </div>

      {/* Current Risk Assessment Details */}
      {currentAssessment && (
        <section className="card" data-testid="sentinel-current-assessment">
          <div className="section-header" style={{ marginBottom: 12 }}>
            <div>
              <h3 className="card-title" style={{ margin: 0 }}>
                <ShieldAlert size={18} aria-hidden="true" />
                Current Risk Assessment ({currentAssessment.requestId})
              </h3>
              <p className="section-desc" style={{ marginTop: 2 }}>
                Provenance: <strong>{currentAssessment.provenance.primarySource}</strong>
                {currentAssessment.provenance.syntheticScenarioId
                  ? ` (${currentAssessment.provenance.syntheticScenarioId})`
                  : ""}{" "}
                · Assessed at {currentAssessment.assessedAtUtc}
              </p>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              <span
                className={`badge ${SEVERITY_BADGE[currentAssessment.severity]}`}
                data-testid="sentinel-final-severity"
              >
                Final Advisory: {currentAssessment.severity}
              </span>
              <span className="badge badge-info">
                Deterministic: {currentAssessment.deterministicScore}/100 (
                {currentAssessment.deterministicSeverity})
              </span>
              <span
                className={`badge ${
                  currentAssessment.aiStatus === "AI_AVAILABLE" ? "badge-safe" : "badge-warn"
                }`}
                data-testid="sentinel-ai-status-badge"
              >
                {currentAssessment.aiStatus}
              </span>
            </div>
          </div>

          {currentAssessment.promptInjectionDetected && (
            <div className="banner banner-warn">
              <div>
                <strong>Prompt Injection Neutralized:</strong> Untrusted input contained
                instruction-override text and was strictly isolated as non-executable data.
              </div>
            </div>
          )}

          {currentAssessment.aiAssessment.contradictsOnChainPolicy &&
            currentAssessment.aiAssessment.contradictionNote && (
              <div className="banner banner-danger">
                <div>
                  <strong>Protocol Authority Overrode AI:</strong>{" "}
                  {currentAssessment.aiAssessment.contradictionNote}
                </div>
              </div>
            )}

          {currentAssessment.deterministicFinancialFacts && (
            <div
              className="card-elevated"
              style={{ marginBottom: 14, borderLeft: "3px solid var(--accent-blue)" }}
              data-testid="sentinel-deterministic-facts"
            >
              <h4 style={{ margin: "0 0 6px 0" }}>
                Deterministic Financial Facts (Authoritative · Separated from Advisory AI)
              </h4>
              <p className="mono" style={{ margin: 0, fontSize: "0.84rem" }}>
                {currentAssessment.deterministicFinancialFacts.summaryLine}
              </p>
            </div>
          )}

          <div className="grid-2" style={{ marginBottom: 14 }}>
            <div className="card-elevated">
              <h4 style={{ margin: "0 0 8px 0" }}>Layer A — Deterministic Risk Engine</h4>
              <p style={{ margin: "0 0 8px 0", fontSize: "0.88rem" }}>
                {currentAssessment.explanation}
              </p>
              <div className="kv-list" style={{ fontSize: "0.82rem" }}>
                <div className="kv-key">Deterministic Score</div>
                <div className="kv-val mono">
                  {currentAssessment.deterministicScore} / 100 (
                  {currentAssessment.deterministicSeverity})
                </div>
                <div className="kv-key">Layer A Recommendation</div>
                <div className="kv-val mono">{currentAssessment.deterministicRecommendation}</div>
                <div className="kv-key">On-Chain Validation</div>
                <div className="kv-val">
                  <strong>{currentAssessment.onChainValidation.reviewState}</strong> —{" "}
                  {currentAssessment.onChainValidation.summary}
                </div>
                <div className="kv-key">Binding Fingerprint</div>
                <div className="kv-val mono">
                  {currentAssessment.binding.inputFingerprint.slice(0, 24)}... (Epoch{" "}
                  {currentAssessment.binding.authorizationEpoch})
                </div>
              </div>
            </div>

            <div className="card-elevated" data-testid="sentinel-ai-contextual-card">
              <h4 style={{ margin: "0 0 8px 0" }}>
                Layer B — Genuine AI Contextual Analysis ({currentAssessment.aiAssessment.modelId})
              </h4>
              {currentAssessment.aiAssessment.status === "AI_AVAILABLE" &&
              currentAssessment.aiAssessment.contextualExplanation ? (
                <div style={{ fontSize: "0.88rem", display: "grid", gap: 8 }}>
                  <p style={{ margin: 0 }}>{currentAssessment.aiAssessment.contextualExplanation}</p>
                  <div>
                    <strong>AI Severity &amp; Recommendation:</strong>{" "}
                    <code>{currentAssessment.aiAssessment.aiSeverity}</code> /{" "}
                    <code>{currentAssessment.aiAssessment.aiRecommendation}</code> · Grounding:{" "}
                    <strong>
                      {currentAssessment.aiAssessment.groundingVerified ? "VERIFIED" : "FAILED"}
                    </strong>{" "}
                    · Latency: {currentAssessment.aiAssessment.latencyMs ?? 0} ms
                  </div>
                  {currentAssessment.aiAssessment.detectedPatterns.length > 0 && (
                    <div>
                      <strong>Detected Patterns:</strong>
                      <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>
                        {currentAssessment.aiAssessment.detectedPatterns.map((p, i) => (
                          <li key={i}>{p}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {currentAssessment.aiAssessment.evidenceReferences.length > 0 && (
                    <div>
                      <strong>Cited Evidence:</strong>{" "}
                      {currentAssessment.aiAssessment.evidenceReferences.join(" · ")}
                    </div>
                  )}
                  {currentAssessment.aiAssessment.uncertainties.length > 0 && (
                    <div style={{ color: "var(--text-muted)" }}>
                      <strong>Explicit Uncertainties:</strong>{" "}
                      {currentAssessment.aiAssessment.uncertainties.join(" · ")}
                    </div>
                  )}
                </div>
              ) : (
                <div className="banner banner-warn" style={{ marginBottom: 0 }}>
                  <div>
                    <strong>
                      <AlertTriangle size={14} aria-hidden="true" /> Degraded Operation (
                      {currentAssessment.aiAssessment.status}):
                    </strong>{" "}
                    {currentAssessment.aiAssessment.degradedReason ??
                      "AI inference unavailable; showing transparent deterministic Layer A baseline only. Absence of AI does NOT mean absence of risk."}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Recommended Human Actions */}
          <div className="card-elevated" style={{ marginBottom: 14 }}>
            <h4 style={{ margin: "0 0 8px 0" }}>
              <CheckCircle2 size={16} aria-hidden="true" /> Recommended Human Actions (Layer C
              Decision Support)
            </h4>
            <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 4, fontSize: "0.88rem" }}>
              {currentAssessment.recommendedHumanActions.map((act, i) => (
                <li key={i}>{act}</li>
              ))}
            </ul>
          </div>

          {/* Full 16-Signal Deterministic Audit Table */}
          <h4 style={{ margin: "0 0 8px 0" }}>
            <Database size={16} aria-hidden="true" /> All {currentAssessment.factors.length}{" "}
            Verifiable Risk Signals (Integer BigInt Arithmetic)
          </h4>
          <div className="table-wrap">
            <table className="data-table" data-testid="sentinel-signals-table">
              <thead>
                <tr>
                  <th>Signal Code</th>
                  <th>Status</th>
                  <th>Observed Value</th>
                  <th>Baseline Threshold</th>
                  <th>Provenance</th>
                  <th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {currentAssessment.factors.map((f) => (
                  <tr key={f.code}>
                    <td className="mono">{f.code}</td>
                    <td>
                      <span
                        className={`badge ${
                          f.triggered
                            ? SEVERITY_BADGE[f.severity ?? "MEDIUM"]
                            : "badge-neutral"
                        }`}
                      >
                        {f.triggered ? `${f.severity ?? "ACTIVE"} (+${f.weight})` : "OK"}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: "0.8rem" }}>
                      {f.observedValue}
                    </td>
                    <td style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
                      {f.baselineThreshold}
                    </td>
                    <td className="mono" style={{ fontSize: "0.78rem" }}>
                      {f.dataSource ?? currentAssessment.provenance.primarySource ?? "UNVERIFIED"}
                    </td>
                    <td className="mono" style={{ fontSize: "0.78rem" }}>
                      {f.confidence ?? "HIGH"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Risk History Timeline & Explicit Non-Authority Guarantees */}
      <div className="grid-2">
        <article className="card" data-testid="sentinel-history-panel">
          <h3 className="card-title">
            <ShieldCheck size={18} aria-hidden="true" style={{ color: "#6ee7b7" }} />
            Session Risk Assessment History ({historyData?.assessments.length ?? 0})
          </h3>
          {historyData && historyData.assessments.length > 0 ? (
            <div className="stack-sm">
              {historyData.assessments.slice(0, 6).map((item) => (
                <button
                  key={`${item.requestId}-${item.assessedAtUtc}`}
                  type="button"
                  className="card-elevated"
                  onClick={() => setCurrentAssessment(item)}
                  style={{
                    textAlign: "left",
                    cursor: "pointer",
                    color: "var(--text-primary)",
                    border: "1px solid var(--border-subtle)",
                    padding: "10px 12px",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <strong className="mono" style={{ fontSize: "0.82rem" }}>
                      {item.requestId}
                    </strong>
                    <span className={`badge ${SEVERITY_BADGE[item.severity]}`}>
                      {item.severity} ({item.deterministicScore}/100) · {item.aiStatus}
                    </span>
                  </div>
                  <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: 4 }}>
                    {item.provenance.primarySource} · {item.recommendation} · {item.assessedAtUtc}
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <p className="section-desc">
              No assessments recorded yet in this session. Run a Live Vault Advisory Check,
              Transaction Preflight, or Competitive Demo Scenario above.
            </p>
          )}
        </article>

        <article className="card" data-testid="sentinel-non-authority-card">
          <h3 className="card-title">
            <Ban size={18} aria-hidden="true" style={{ color: "#fca5a5" }} />
            Architectural Non-Authority Guarantees (INV10)
          </h3>
          <p className="section-desc" style={{ marginBottom: 12 }}>
            Even if the AI Risk Sentinel is compromised, injected, offline, or produces an erroneous
            recommendation, Cardano Plutus V3 validators enforce all financial boundaries
            independently.
          </p>
          <ul style={{ margin: 0, paddingLeft: 20, display: "grid", gap: 8, fontSize: "0.88rem" }}>
            <li>
              <strong>Zero signing or tool execution capability:</strong> No wallet API, no private
              keys, no seeds, no transaction submission access.
            </li>
            <li>
              <strong>Cannot expand or renew MAOB:</strong> Only independent{" "}
              <code>Renewal Authority</code> can advance Authorization Epoch.
            </li>
            <li>
              <strong>Cannot override on-chain rejection:</strong> Any AI recommendation contradicting
              Cardano policy is automatically overridden and logged.
            </li>
            <li>
              <strong>Cannot pause or recover autonomously:</strong> <code>Settings Authority</code>{" "}
              and <code>Recovery Authority</code> remain cryptographically independent even when AI
              is offline.
            </li>
          </ul>
        </article>
      </div>
    </div>
  );
};
