import React, { useCallback, useEffect, useRef, useState } from "react";

import {
  EMPTY_WALLET_SESSION,
  getActiveCip30Api,
  resolveAuthorityRole,
} from "./adapters/cip30";
import { Header } from "./components/Header";
import { TransactionReviewModal } from "./components/TransactionReviewModal";
import { WalletModal } from "./components/WalletModal";
import type {
  LifecycleRecord,
  LiveVaultData,
  ManifestsAuditPayload,
  NavSection,
  NetworkStatusData,
  TransactionReviewPayload,
  WalletSession,
} from "./domain/types";
import {
  fetchLiveVaults,
  fetchManifestsAndAudit,
  fetchNetworkStatus,
  queryTxStatus,
  submitSignedTx,
} from "./services/api";
import {
  appendLifecycleStage,
  createLifecycleRecord,
  TransactionLifecycleGuard,
} from "./services/lifecycle";
import { AboutView } from "./views/AboutView";
import { AuditView } from "./views/AuditView";
import { OperationsView, type OperationsSubTab } from "./views/OperationsView";
import { OverviewView } from "./views/OverviewView";
import { PoliciesView } from "./views/PoliciesView";
import { RiskSentinelView } from "./views/RiskSentinelView";

export const App: React.FC = () => {
  const [activeSection, setActiveSection] = useState<NavSection>("overview");
  const [opsSubTab, setOpsSubTab] = useState<OperationsSubTab>("spend");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [liveData, setLiveData] = useState<LiveVaultData | null>(null);
  const [networkStatus, setNetworkStatus] = useState<NetworkStatusData | null>(null);
  const [manifests, setManifests] = useState<ManifestsAuditPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [providerError, setProviderError] = useState<string | null>(null);

  const [wallet, setWallet] = useState<WalletSession>(EMPTY_WALLET_SESSION);
  const [walletModalOpen, setWalletModalOpen] = useState(false);

  const [reviewPayload, setReviewPayload] = useState<TransactionReviewPayload | null>(null);
  const [isSigning, setIsSigning] = useState(false);
  const [lifecycleHistory, setLifecycleHistory] = useState<LifecycleRecord[]>([]);

  const lifecycleGuard = useRef(new TransactionLifecycleGuard());

  const loadBlockchainState = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const [vaultResp, netResp, manResp] = await Promise.all([
        fetchLiveVaults(),
        fetchNetworkStatus(),
        fetchManifestsAndAudit(),
      ]);
      setLiveData(vaultResp);
      setNetworkStatus(netResp);
      setManifests(manResp);
      setProviderError(null);
      setWallet((prev) =>
        prev.connected && prev.paymentKeyHash
          ? {
              ...prev,
              authorityRole: resolveAuthorityRole(
                prev.paymentKeyHash,
                vaultResp.demoVault.roles,
                vaultResp.settings.authKeyHash,
              ),
            }
          : prev,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setProviderError(msg);
      // Mark any existing cached snapshot explicitly as STALE
      setLiveData((prev) => (prev ? { ...prev, stale: true } : null));
      // Still load static repository manifests if available
      fetchManifestsAndAudit()
        .then(setManifests)
        .catch(() => {});
    } finally {
      setLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadBlockchainState();
  }, [loadBlockchainState]);

  function handleOpenReview(review: TransactionReviewPayload) {
    setReviewPayload(review);
    const stage = review.reviewState === "READY_FOR_SIGNATURE" ? "Preflight" : "Rejected";
    const detail =
      review.reviewState === "READY_FOR_SIGNATURE"
        ? "Preflight passed — awaiting explicit user review and signature."
        : review.rejectionReason ?? review.evaluation.message;
    setLifecycleHistory((prev) => [
      createLifecycleRecord(review.operationLabel, stage, detail, review.txHash),
      ...prev.slice(0, 19),
    ]);
  }

  async function handleConfirmSign() {
    if (!reviewPayload || !reviewPayload.unsignedTxCbor || !reviewPayload.txHash) return;
    if (reviewPayload.isPublicDemoProtected) return;

    const api = getActiveCip30Api();
    if (!api) {
      setLifecycleHistory((prev) => [
        createLifecycleRecord(
          reviewPayload.operationLabel,
          "Rejected",
          "CIP-30 wallet disconnected or blocked before signing.",
          reviewPayload.txHash,
        ),
        ...prev,
      ]);
      setReviewPayload(null);
      return;
    }

    const lock = lifecycleGuard.current.acquireLock(
      reviewPayload.txHash,
      reviewPayload.vaultUtxoRef,
    );
    if (!lock.ok) {
      setLifecycleHistory((prev) => [
        createLifecycleRecord(
          reviewPayload.operationLabel,
          "Rejected",
          lock.reason ?? "Duplicate submission blocked.",
          reviewPayload.txHash,
        ),
        ...prev,
      ]);
      return;
    }

    const integrity = lifecycleGuard.current.verifyReviewIntegrity(reviewPayload, {
      operation: reviewPayload.operation,
      amountLovelace: reviewPayload.amountLovelace,
      recipientAddress: reviewPayload.recipientAddress,
      vaultUtxoRef: reviewPayload.vaultUtxoRef,
      txHash: reviewPayload.txHash,
    });
    if (!integrity.ok) {
      lifecycleGuard.current.releaseLock(reviewPayload.txHash, reviewPayload.vaultUtxoRef);
      setLifecycleHistory((prev) => [
        createLifecycleRecord(
          reviewPayload.operationLabel,
          "Rejected",
          integrity.reason ?? "Review integrity mismatch.",
          reviewPayload.txHash,
        ),
        ...prev,
      ]);
      return;
    }

    setIsSigning(true);
    let rec = createLifecycleRecord(
      reviewPayload.operationLabel,
      "Awaiting Signature",
      "Waiting for explicit user consent in CIP-30 wallet...",
      reviewPayload.txHash,
    );
    setLifecycleHistory((prev) => [rec, ...prev]);

    try {
      const signedCbor = await api.signTx(reviewPayload.unsignedTxCbor, true);
      rec = appendLifecycleStage(rec, "Signed", "User signed transaction via CIP-30.");
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);

      const sub = await submitSignedTx(signedCbor, reviewPayload.txHash);
      if (!sub.ok || !sub.txHash) {
        rec = appendLifecycleStage(
          rec,
          "Rejected",
          sub.error ?? "Submission rejected by provider.",
        );
        setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
        return;
      }

      rec = appendLifecycleStage(
        rec,
        "Submitted",
        "Transaction submitted to Cardano network. Polling for block confirmation...",
        sub.txHash,
        sub.explorerUrl,
      );
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
      setReviewPayload(null);

      // Bounded polling for confirmation (never declares confirmed solely on submit)
      let confirmed = false;
      for (let i = 0; i < 12; i++) {
        await new Promise((r) => setTimeout(r, 3000));
        const st = await queryTxStatus(sub.txHash);
        if (st.state === "CONFIRMED") {
          rec = appendLifecycleStage(
            rec,
            "Confirmed",
            `Confirmed on-chain in block #${st.blockHeight ?? "n/a"}.`,
            sub.txHash,
            sub.explorerUrl,
          );
          setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
          confirmed = true;
          await loadBlockchainState();
          break;
        }
      }
      if (!confirmed) {
        rec = appendLifecycleStage(
          rec,
          "Confirmation Unknown",
          "Polling window elapsed. Reconcile TXID before attempting any retry.",
          sub.txHash,
          sub.explorerUrl,
        );
        setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      rec = appendLifecycleStage(rec, "Rejected", `User declined or signing failed: ${msg}`);
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
    } finally {
      lifecycleGuard.current.releaseLock(reviewPayload.txHash, reviewPayload.vaultUtxoRef);
      setIsSigning(false);
    }
  }

  async function handleReconcileRecord(record: LifecycleRecord) {
    if (!record.txHash) return;
    const outcome = await lifecycleGuard.current.reconcileUnknownTx(record.txHash);
    setLifecycleHistory((prev) =>
      prev.map((r) =>
        r.id === record.id ? appendLifecycleStage(r, outcome.stage, outcome.detail) : r,
      ),
    );
    if (outcome.stage === "Confirmed") {
      await loadBlockchainState();
    }
  }

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <Header
        activeSection={activeSection}
        onSelectSection={(sec) => {
          setActiveSection(sec);
          setMobileMenuOpen(false);
        }}
        onOpenCreateVault={() => {
          setActiveSection("operations");
          setOpsSubTab("create");
          setMobileMenuOpen(false);
        }}
        onOpenWalletModal={() => setWalletModalOpen(true)}
        onRefresh={() => void loadBlockchainState()}
        isRefreshing={isRefreshing}
        liveData={liveData}
        providerError={providerError}
        wallet={wallet}
        mobileMenuOpen={mobileMenuOpen}
        onToggleMobileMenu={() => setMobileMenuOpen((v) => !v)}
      />

      <main id="main-content" className="main-content" tabIndex={-1}>
        {wallet.mainnetBlocked && (
          <div className="banner banner-danger" role="alert" data-testid="global-mainnet-banner">
            <div>
              <strong>MAINNET BLOCKED:</strong> {wallet.networkMismatchReason}
            </div>
          </div>
        )}

        {activeSection === "overview" && (
          <OverviewView
            liveData={liveData}
            networkStatus={networkStatus}
            loading={loading}
            providerError={providerError}
            wallet={wallet}
            onRefresh={() => void loadBlockchainState()}
            onGoToOperations={() => {
              setActiveSection("operations");
              setOpsSubTab("spend");
            }}
          />
        )}

        {activeSection === "operations" && (
          <OperationsView
            activeSubTab={opsSubTab}
            onSelectSubTab={setOpsSubTab}
            liveData={liveData}
            providerError={providerError}
            wallet={wallet}
            lifecycleHistory={lifecycleHistory}
            onOpenReview={handleOpenReview}
            onReconcileRecord={(r) => void handleReconcileRecord(r)}
          />
        )}

        {activeSection === "policies" && (
          <PoliciesView
            liveData={liveData}
            wallet={wallet}
            onOpenReview={handleOpenReview}
          />
        )}

        {activeSection === "sentinel" && <RiskSentinelView />}

        {activeSection === "audit" && (
          <AuditView liveData={liveData} manifests={manifests} />
        )}

        {activeSection === "about" && <AboutView />}
      </main>

      <footer className="app-footer">
        <div className="footer-inner">
          <span>
            <strong>AI Financial Firewall (C11 V4)</strong> — Cardano DevX Hackathon 2026 Testnet
            MVP · Participant: Pablo Ariel Menardi
          </span>
          <span>
            AI detects risk. Cardano enforces financial boundaries. Quality Engineering verifies
            both.
          </span>
        </div>
      </footer>

      <WalletModal
        open={walletModalOpen}
        onClose={() => setWalletModalOpen(false)}
        wallet={wallet}
        liveData={liveData}
        onWalletChange={setWallet}
      />

      <TransactionReviewModal
        review={reviewPayload}
        onClose={() => setReviewPayload(null)}
        onConfirmSign={() => void handleConfirmSign()}
        isSigning={isSigning}
      />
    </div>
  );
};
