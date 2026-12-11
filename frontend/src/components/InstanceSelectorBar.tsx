import React, { useState } from "react";
import { Download, Layers, Upload } from "lucide-react";

import type { CustomVaultEntry } from "../domain/types";
import { parseImportedManifestJson } from "../services/vault-store";

interface InstanceSelectorBarProps {
  instances: CustomVaultEntry[];
  activeInstanceId: string;
  onSelectInstance: (id: string) => void;
  onImportInstance: (
    vaultManifest: CustomVaultEntry["vaultManifest"],
    settingsManifest?: CustomVaultEntry["settingsManifest"],
    label?: string,
  ) => Promise<void>;
}

export const InstanceSelectorBar: React.FC<InstanceSelectorBarProps> = ({
  instances,
  activeInstanceId,
  onSelectInstance,
  onImportInstance,
}) => {
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const active = instances.find((i) => i.id === activeInstanceId) ?? instances[0];

  function handleExport() {
    if (!active) return;
    const payload = JSON.stringify(
      {
        label: active.label,
        ownershipModel: active.ownershipModel,
        vaultManifest: active.vaultManifest,
        settingsManifest: active.settingsManifest,
      },
      null,
      2,
    );
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vault-manifest-${active.vaultManifest.policyId.slice(0, 12)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleImportSubmit() {
    setImportError(null);
    setBusy(true);
    try {
      const parsed = parseImportedManifestJson(importText);
      await onImportInstance(parsed.vaultManifest, parsed.settingsManifest, parsed.label);
      setImportText("");
      setImportOpen(false);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ padding: "12px 16px", marginBottom: 16 }} data-testid="instance-selector-bar">
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 700, fontSize: "0.86rem" }}>
            <Layers size={15} aria-hidden="true" />
            Active Vault Instance:
          </span>
          <select
            aria-label="Select active vault instance"
            className="form-select"
            style={{ width: "auto", minWidth: 260, padding: "6px 10px", fontSize: "0.85rem" }}
            value={activeInstanceId}
            onChange={(e) => onSelectInstance(e.target.value)}
            data-testid="instance-selector"
          >
            {instances.map((inst) => (
              <option key={inst.id} value={inst.id}>
                {inst.label} ({inst.vaultManifest.policyId.slice(0, 10)}...)
              </option>
            ))}
          </select>

          {active?.ownershipModel === "PUBLIC_DEMO" && (
            <span className="badge badge-info">Public Demo (Server-Protected Read-Only)</span>
          )}
          {active?.ownershipModel === "OWN_SETTINGS" && (
            <span className="badge badge-safe">Custom Vault · Own Independent Settings</span>
          )}
          {active?.ownershipModel === "SHARED_SETTINGS" && (
            <span className="badge badge-warn">
              Custom Vault · Shared Settings (Third-Party Pause Dependency)
            </span>
          )}
        </div>

        <div style={{ display: "flex", gap: 8 }}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={handleExport}
            disabled={!active}
            data-testid="export-manifest-btn"
          >
            <Download size={14} aria-hidden="true" />
            Export Manifest
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setImportOpen((v) => !v)}
            data-testid="toggle-import-manifest-btn"
          >
            <Upload size={14} aria-hidden="true" />
            Import Manifest
          </button>
        </div>
      </div>

      {importOpen && (
        <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid var(--border-subtle)" }}>
          <label htmlFor="import-manifest-json" className="form-label" style={{ display: "block", marginBottom: 6 }}>
            Paste Public Vault Manifest JSON (verified cryptographically on-chain; secrets rejected):
          </label>
          <textarea
            id="import-manifest-json"
            rows={4}
            className="form-input mono"
            style={{ fontSize: "0.8rem", marginBottom: 8 }}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder='{"vaultManifest": { ... }, "settingsManifest": { ... }}'
            data-testid="import-manifest-textarea"
          />
          {importError && (
            <div className="banner banner-danger" role="alert" style={{ marginBottom: 8 }}>
              {importError}
            </div>
          )}
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={busy || !importText.trim()}
              onClick={() => void handleImportSubmit()}
              data-testid="confirm-import-manifest-btn"
            >
              {busy ? "Verifying On-Chain..." : "Verify & Import Instance"}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => setImportOpen(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
