import React from "react";
import { CheckCircle2, ExternalLink, FileCheck2, ShieldAlert } from "lucide-react";

import {
  formatLovelaceToAda,
  preprodExplorerAddressUrl,
  preprodExplorerPolicyUrl,
  preprodExplorerTxUrl,
} from "../domain/serialization";
import type { LiveVaultData, ManifestsAuditPayload } from "../domain/types";

interface AuditViewProps {
  liveData: LiveVaultData | null;
  manifests: ManifestsAuditPayload | null;
}

export const AuditView: React.FC<AuditViewProps> = ({ liveData, manifests }) => {
  return (
    <div className="stack-md" data-testid="audit-view">
      <div className="section-header">
        <div>
          <h2 className="section-title">On-Chain Audit Center</h2>
          <p className="section-desc">
            Verifiable public manifests, Cardano Preprod TXIDs, Certification Vault financial
            reconciliation, and historical QA evidence.
          </p>
        </div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }} data-testid="audit-source-badges">
          <span className="badge badge-safe">Live Blockchain State</span>
          <span className="badge badge-info">Historical Certification Evidence</span>
          <span className="badge badge-neutral">Automated Test Results</span>
        </div>
      </div>

      {/* Live vs Historical Public Manifests */}
      {manifests && (
        <div className="grid-3">
          <article className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                Demo Vault
              </h3>
              <span className="badge badge-safe">Live · ACTIVE</span>
            </div>
            <div className="kv-list" style={{ gridTemplateColumns: "1fr", gap: 6 }}>
              <div className="kv-key">Policy ID (= Script Hash)</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerPolicyUrl(manifests.demoVault.policyId)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.demoVault.policyId} <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Script Address</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerAddressUrl(manifests.demoVault.vaultAddress)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.demoVault.vaultAddress} <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Live On-Chain Capital / MAOB</div>
              <div className="kv-val mono">
                {liveData
                  ? `${formatLovelaceToAda(liveData.demoVault.capitalLovelace, 2)} / ${formatLovelaceToAda(
                      liveData.demoVault.remainingBudgetLovelace,
                      2,
                    )} tADA`
                  : "Syncing..."}
              </div>
            </div>
          </article>

          <article className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                Certification Vault
              </h3>
              <span className="badge badge-info">Historical · CLOSED</span>
            </div>
            <div className="kv-list" style={{ gridTemplateColumns: "1fr", gap: 6 }}>
              <div className="kv-key">Policy ID (= Script Hash)</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerPolicyUrl(manifests.certificationVault.policyId)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.certificationVault.policyId}{" "}
                  <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Script Address</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerAddressUrl(manifests.certificationVault.vaultAddress)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.certificationVault.vaultAddress}{" "}
                  <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Terminal Outcome</div>
              <div className="kv-val">
                870 tADA recovered to fixed destination · State NFT burned · Discrepancy: 0 lovelace
              </div>
            </div>
          </article>

          <article className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                ContractsLibrary Settings
              </h3>
              <span className="badge badge-safe">Live · ACTIVE</span>
            </div>
            <div className="kv-list" style={{ gridTemplateColumns: "1fr", gap: 6 }}>
              <div className="kv-key">Policy ID</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerPolicyUrl(manifests.settings.policyId)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.settings.policyId} <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Script Address</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerAddressUrl(manifests.settings.scriptAddress)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.settings.scriptAddress} <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
              <div className="kv-key">Launch TX</div>
              <div className="kv-val mono">
                <a
                  href={preprodExplorerTxUrl(manifests.settings.launchTxHash)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {manifests.settings.launchTxHash} <ExternalLink size={12} aria-hidden="true" />
                </a>
              </div>
            </div>
          </article>
        </div>
      )}

      {/* Certification Vault Full Historical Ledger + Exact Reconciliation */}
      {manifests && (
        <section className="card" data-testid="certification-ledger">
          <div className="section-header" style={{ marginBottom: 14 }}>
            <div>
              <h3 className="card-title" style={{ margin: 0 }}>
                <FileCheck2 size={18} aria-hidden="true" />
                Certification Vault Historical Ledger (RUN006 Preprod Proof)
              </h3>
              <p className="section-desc">
                Confirmed on-chain transactions vs Phase-2 negative script evaluations (explicitly
                separated — negative evaluations were NOT submitted to blocks).
              </p>
            </div>
            <span className="badge badge-safe" data-testid="reconciliation-formula">
              <CheckCircle2 size={14} aria-hidden="true" />
              {manifests.reconciliationEquation.formula} (Discrepancy: 0 lovelace)
            </span>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Operation</th>
                  <th>Epoch</th>
                  <th>Vault Delta</th>
                  <th>Capital After</th>
                  <th>MAOB After</th>
                  <th>Classification</th>
                  <th>Preprod TXID / Evidence</th>
                </tr>
              </thead>
              <tbody>
                {manifests.certificationJourney.map((row) => (
                  <tr key={row.step}>
                    <td className="mono">{row.step}</td>
                    <td>
                      <strong>{row.operation}</strong>
                    </td>
                    <td className="mono">{row.epoch}</td>
                    <td className="mono">{row.deltaAda} tADA</td>
                    <td className="mono">{row.capitalAfterAda} tADA</td>
                    <td className="mono">{row.maobAfterAda}</td>
                    <td>
                      {row.status === "CONFIRMED" ? (
                        <span className="badge badge-safe">Confirmed On-Chain</span>
                      ) : (
                        <span className="badge badge-danger">
                          <ShieldAlert size={12} aria-hidden="true" />
                          Phase-2 Rejected (Not Submitted)
                        </span>
                      )}
                    </td>
                    <td className="mono">
                      {row.txHash ? (
                        <a
                          href={preprodExplorerTxUrl(row.txHash)}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          {row.txHash} <ExternalLink size={12} aria-hidden="true" />
                        </a>
                      ) : (
                        "Evaluated via Plutus V3 — 0 block submission"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Historical QA Runs */}
      {manifests && (
        <div className="grid-2">
          <article className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                RUN005 — Core Financial Protocol QA
              </h3>
              <span className="badge badge-neutral">Automated Test Results</span>
            </div>
            <div className="kv-list">
              <div className="kv-key">QA Verdict</div>
              <div className="kv-val">{manifests.historicalRuns.run005.verdict}</div>
              <div className="kv-key">Acceptance Cases</div>
              <div className="kv-val">{manifests.historicalRuns.run005.casesPassed}</div>
              <div className="kv-key">Aiken Suite</div>
              <div className="kv-val">{manifests.historicalRuns.run005.aikenTests}</div>
              <div className="kv-key">Devnet E2E</div>
              <div className="kv-val">{manifests.historicalRuns.run005.devnetE2e}</div>
            </div>
          </article>

          <article className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                RUN006 — Preprod Deployment Certification
              </h3>
              <span className="badge badge-info">Historical Certification Evidence</span>
            </div>
            <div className="kv-list">
              <div className="kv-key">QA Verdict</div>
              <div className="kv-val">{manifests.historicalRuns.run006.verdict}</div>
              <div className="kv-key">Acceptance Cases</div>
              <div className="kv-val">{manifests.historicalRuns.run006.casesPassed}</div>
              <div className="kv-key">Preprod Txs Audited</div>
              <div className="kv-val">{manifests.historicalRuns.run006.preprodTxsAudited}</div>
              <div className="kv-key">Financial Discrepancy</div>
              <div className="kv-val mono">
                {manifests.historicalRuns.run006.discrepancyLovelace} lovelace
              </div>
              <div className="kv-key">External Wallet Note</div>
              <div className="kv-val">{manifests.historicalRuns.run006.laceIncident}</div>
            </div>
          </article>
        </div>
      )}
    </div>
  );
};
