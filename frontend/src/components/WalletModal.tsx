import React, { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, LogOut, ShieldAlert, Wallet, X } from "lucide-react";

import {
  connectCip30Wallet,
  disconnectCip30Session,
  discoverCip30Wallets,
  type DiscoveredWallet,
} from "../adapters/cip30";
import { formatLovelaceToAda } from "../domain/serialization";
import type { LiveVaultData, WalletSession } from "../domain/types";

interface WalletModalProps {
  open: boolean;
  onClose: () => void;
  wallet: WalletSession;
  liveData: LiveVaultData | null;
  onWalletChange: (session: WalletSession) => void;
}

export const WalletModal: React.FC<WalletModalProps> = ({
  open,
  onClose,
  wallet,
  liveData,
  onWalletChange,
}) => {
  const [discovered, setDiscovered] = useState<DiscoveredWallet[]>([]);
  const [connectingKey, setConnectingKey] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setDiscovered(discoverCip30Wallets());
      setErrorMsg(null);
    }
  }, [open]);

  if (!open) return null;

  async function handleConnect(walletKey: string) {
    setConnectingKey(walletKey);
    setErrorMsg(null);
    try {
      const session = await connectCip30Wallet(
        walletKey,
        liveData?.demoVault.roles,
        liveData?.settings.authKeyHash,
      );
      onWalletChange(session);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setConnectingKey(null);
    }
  }

  function handleDisconnect() {
    onWalletChange(disconnectCip30Session());
    setErrorMsg(null);
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="wallet-modal-title"
      data-testid="wallet-modal"
    >
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <h2 id="wallet-modal-title" className="card-title" style={{ margin: 0 }}>
              <Wallet size={18} aria-hidden="true" />
              CIP-30 Cardano Wallet Connection
            </h2>
            <p className="section-desc" style={{ marginTop: 2 }}>
              Lace is prioritized. Preprod Testnet (Magic 1) only — Mainnet is strictly blocked.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onClose}
            aria-label="Close wallet dialog"
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        {errorMsg && (
          <div className="banner banner-danger" role="alert" data-testid="wallet-error-banner">
            <div>
              <strong>Connection Error:</strong> {errorMsg}
            </div>
          </div>
        )}

        {wallet.mainnetBlocked && (
          <div className="banner banner-danger" role="alert" data-testid="mainnet-blocked-banner">
            <div>
              <strong>
                <ShieldAlert size={15} aria-hidden="true" /> Mainnet Strictly Blocked
              </strong>
              <div>{wallet.networkMismatchReason}</div>
            </div>
          </div>
        )}

        {!wallet.mainnetBlocked && wallet.networkMismatchReason && (
          <div className="banner banner-warn" role="alert" data-testid="network-mismatch-banner">
            <div>
              <strong>
                <AlertTriangle size={15} aria-hidden="true" /> Network / UTxO Consistency Warning
              </strong>
              <div>{wallet.networkMismatchReason}</div>
            </div>
          </div>
        )}

        {wallet.connected ? (
          <div className="stack-md">
            <div className="card-elevated">
              <div className="kv-list">
                <div className="kv-key">Connected Wallet</div>
                <div className="kv-val">
                  <strong>{wallet.walletName}</strong>{" "}
                  <span className="badge badge-info">CIP-30</span>
                </div>

                <div className="kv-key">Address</div>
                <div className="kv-val mono" data-testid="wallet-address">
                  {wallet.address}
                </div>

                <div className="kv-key">Payment Key Hash</div>
                <div className="kv-val mono">{wallet.paymentKeyHash ?? "—"}</div>

                <div className="kv-key">Resolved Authority</div>
                <div className="kv-val">
                  <span
                    className={`badge ${
                      wallet.authorityRole === "READ_ONLY" || wallet.authorityRole === "UNPRIVILEGED"
                        ? "badge-neutral"
                        : "badge-safe"
                    }`}
                    data-testid="wallet-modal-role"
                  >
                    {wallet.authorityRole}
                  </span>
                </div>

                <div className="kv-key">CIP-30 Network ID</div>
                <div className="kv-val">
                  {wallet.networkId === 0
                    ? "0 (Testnet — reconciled against Preprod Magic 1)"
                    : "1 (MAINNET — BLOCKED)"}
                </div>

                <div className="kv-key">Live Preprod UTxOs</div>
                <div className="kv-val">
                  {wallet.collateralCheck
                    ? `${wallet.collateralCheck.collateral.totalUtxoCount} UTxO(s) · ${formatLovelaceToAda(
                        wallet.collateralCheck.totalBalanceLovelace,
                        6,
                      )} tADA`
                    : `${wallet.utxoCount} UTxO(s) reported`}
                </div>

                <div className="kv-key">Collateral Guard (QA006-01)</div>
                <div className="kv-val">
                  {wallet.collateralCheck ? (
                    wallet.collateralCheck.collateral.ok ? (
                      <span className="badge badge-safe">
                        <CheckCircle2 size={13} aria-hidden="true" />
                        Pure-ADA collateral isolated (
                        {formatLovelaceToAda(
                          wallet.collateralCheck.collateral.selectedCollateralLovelace,
                          2,
                        )}{" "}
                        tADA)
                      </span>
                    ) : (
                      <span className="badge badge-warn">
                        <AlertTriangle size={13} aria-hidden="true" />
                        {wallet.collateralCheck.collateral.reason}
                      </span>
                    )
                  ) : (
                    "Unavailable"
                  )}
                </div>
              </div>
            </div>

            <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
              <button
                type="button"
                className="btn btn-danger"
                onClick={handleDisconnect}
                data-testid="wallet-disconnect-btn"
              >
                <LogOut size={15} aria-hidden="true" />
                Disconnect Session
              </button>
              <button type="button" className="btn" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        ) : (
          <div className="stack-md">
            {discovered.length === 0 ? (
              <div className="card-elevated" data-testid="no-wallet-detected">
                <p style={{ marginTop: 0 }}>
                  <strong>No CIP-30 Cardano wallet extension detected in this browser.</strong>
                </p>
                <p style={{ color: "var(--text-secondary)", fontSize: "0.88rem" }}>
                  To sign Preprod transactions, install <strong>Lace Wallet</strong> (or Eternl /
                  Vespr), switch it to <strong>Cardano Preprod Testnet</strong>, and refresh this
                  page. You can continue inspecting the live Preprod Demo Vault, simulator, and
                  audit evidence in <strong>Read-only mode</strong> without connecting a wallet.
                </p>
              </div>
            ) : (
              <div className="stack-md" data-testid="wallet-list">
                {discovered.map((w) => (
                  <div
                    key={w.key}
                    className="card-elevated"
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 12,
                    }}
                  >
                    <div>
                      <strong>{w.name}</strong>{" "}
                      {w.isPreferred && <span className="badge badge-safe">Preferred (Lace)</span>}
                      <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>
                        CIP-30 provider key: <span className="mono">{w.key}</span>
                        {w.apiVersion ? ` · API v${w.apiVersion}` : ""}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={connectingKey !== null}
                      onClick={() => handleConnect(w.key)}
                      data-testid={`connect-wallet-${w.key}`}
                    >
                      {connectingKey === w.key ? "Connecting..." : "Connect"}
                    </button>
                  </div>
                ))}
              </div>
            )}

            <div className="banner banner-info" style={{ marginBottom: 0 }}>
              <div style={{ fontSize: "0.82rem" }}>
                <strong>Zero-Custody Guarantee:</strong> This console never requests, imports,
                reads, or stores seed phrases or private keys. Every transaction requires explicit
                user review and human signature inside your CIP-30 wallet.
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
