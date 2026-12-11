import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";

import {
  decodeCip30UtxoInputRef,
  EMPTY_WALLET_SESSION,
  getActiveCip30Api,
  resolveAuthorityRole,
  verifyWalletUnchangedBeforeSign,
} from "./adapters/cip30";
import { Header } from "./components/Header";
import { InstanceSelectorBar } from "./components/InstanceSelectorBar";
import { TransactionReviewModal } from "./components/TransactionReviewModal";
import { WalletModal } from "./components/WalletModal";
import type {
  CustomVaultEntry,
  LifecycleRecord,
  LiveVaultData,
  ManifestsAuditPayload,
  NavSection,
  NetworkStatusData,
  PublicSettingsManifest,
  PublicVaultManifest,
  RiskAssessmentResult,
  TransactionReviewPayload,
  WalletSession,
} from "./domain/types";
import {
  cancelSentinelAssessment,
  fetchLiveVaults,
  fetchManifestsAndAudit,
  fetchNetworkStatus,
  inspectCustomVault,
  pollSentinelAssessment,
  queryTxStatus,
  reconcileTxSession,
  reconcileWalletUtxos,
  submitWitnessSet,
} from "./services/api";
import {
  appendLifecycleStage,
  createLifecycleRecord,
  TransactionLifecycleGuard,
} from "./services/lifecycle";
import { loadStoredCustomVaults, saveStoredCustomVaults } from "./services/vault-store";
import { AboutView } from "./views/AboutView";
import { AuditView } from "./views/AuditView";
import { OperationsView, type OperationsSubTab } from "./views/OperationsView";
import { OverviewView } from "./views/OverviewView";
import { PoliciesView } from "./views/PoliciesView";
import { RiskSentinelView } from "./views/RiskSentinelView";

const PUBLIC_DEMO_ID = "public_preprod_demo";

export const App: React.FC = () => {
  const [activeSection, setActiveSection] = useState<NavSection>("overview");
  const [opsSubTab, setOpsSubTab] = useState<OperationsSubTab>("spend");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [liveData, setLiveData] = useState<LiveVaultData | null>(null);
  const [networkStatus, setNetworkStatus] = useState<NetworkStatusData | null>(null);
  const [manifests, setManifests] = useState<ManifestsAuditPayload | null>(null);
  const [customInstances, setCustomInstances] = useState<CustomVaultEntry[]>(() =>
    loadStoredCustomVaults(),
  );
  const [ownSettingsList, setOwnSettingsList] = useState<PublicSettingsManifest[]>([]);
  const [activeInstanceId, setActiveInstanceId] = useState<string>(PUBLIC_DEMO_ID);

  const [loading, setLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [providerError, setProviderError] = useState<string | null>(null);

  const [wallet, setWallet] = useState<WalletSession>(EMPTY_WALLET_SESSION);
  const [walletModalOpen, setWalletModalOpen] = useState(false);

  const [reviewPayload, setReviewPayload] = useState<TransactionReviewPayload | null>(null);
  const [latestRiskAssessment, setLatestRiskAssessment] = useState<RiskAssessmentResult | null>(null);
  const [isSigning, setIsSigning] = useState(false);
  const [lifecycleHistory, setLifecycleHistory] = useState<LifecycleRecord[]>([]);

  const lifecycleGuard = useRef(new TransactionLifecycleGuard());

  const allInstances = useMemo<CustomVaultEntry[]>(() => {
    const list: CustomVaultEntry[] = [];
    if (manifests) {
      list.push({
        id: PUBLIC_DEMO_ID,
        label: "Public Preprod Demo Vault",
        ownershipModel: "PUBLIC_DEMO",
        vaultManifest: manifests.demoVault,
        settingsManifest: manifests.settings,
        addedAtUtc: manifests.demoVault.deployedAtUtc ?? "",
      });
    }
    return [...list, ...customInstances];
  }, [manifests, customInstances]);

  const activeInstance = useMemo(
    () => allInstances.find((i) => i.id === activeInstanceId) ?? allInstances[0] ?? null,
    [allInstances, activeInstanceId],
  );
  const activeInstanceRef = useRef<CustomVaultEntry | null>(null);
  activeInstanceRef.current = activeInstance;

  const availableSettings = useMemo<PublicSettingsManifest[]>(() => {
    const map = new Map<string, PublicSettingsManifest>();
    if (manifests) map.set(manifests.settings.policyId, manifests.settings);
    for (const s of ownSettingsList) map.set(s.policyId, s);
    for (const c of customInstances) map.set(c.settingsManifest.policyId, c.settingsManifest);
    return Array.from(map.values());
  }, [manifests, ownSettingsList, customInstances]);

  const loadBlockchainState = useCallback(
    async (overrideInstance?: CustomVaultEntry | null) => {
      setIsRefreshing(true);
      try {
        const target = overrideInstance !== undefined ? overrideInstance : activeInstanceRef.current;
        const vaultPromise =
          target && target.ownershipModel !== "PUBLIC_DEMO"
            ? inspectCustomVault(target.vaultManifest, target.settingsManifest)
            : fetchLiveVaults();

        const [netResp, manResp, vaultResp] = await Promise.all([
          fetchNetworkStatus(),
          fetchManifestsAndAudit(),
          vaultPromise,
        ]);
        setNetworkStatus(netResp);
        setManifests(manResp);

        setLiveData(vaultResp);
        setProviderError(null);

        // Re-sync live CIP-30 wallet UTxOs after every refresh / confirmed tx (QA007-05)
        const liveApi = getActiveCip30Api();
        let freshHexes: string[] | null = null;
        let freshRefs: string[] | null = null;
        if (liveApi) {
          try {
            const rawHexes = (await liveApi.getUtxos()) ?? [];
            const validHexes: string[] = [];
            const refs: string[] = [];
            for (const h of rawHexes) {
              const d = decodeCip30UtxoInputRef(h);
              if (d) {
                validHexes.push(h);
                refs.push(d.ref);
              }
            }
            freshHexes = validHexes;
            freshRefs = refs;
          } catch {
            // keep existing session if wallet temporarily unavailable
          }
        }

        setWallet((prev) => {
          if (!prev.connected || !prev.paymentKeyHash) return prev;
          return {
            ...prev,
            utxoRefs: freshRefs ?? prev.utxoRefs,
            walletReportedUtxoCborHexes: freshHexes ?? prev.walletReportedUtxoCborHexes,
            utxoCount: freshRefs ? freshRefs.length : prev.utxoCount,
            authorityRole: resolveAuthorityRole(
              prev.paymentKeyHash,
              vaultResp.demoVault.roles,
              vaultResp.settings.authKeyHash,
            ),
          };
        });
        void reconcileWalletUtxos;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setProviderError(msg);
        setLiveData((prev) => (prev ? { ...prev, stale: true } : null));
        fetchManifestsAndAudit()
          .then(setManifests)
          .catch(() => {});
      } finally {
        setLoading(false);
        setIsRefreshing(false);
      }
    },
    [],
  );

  useEffect(() => {
    void loadBlockchainState();
  }, [loadBlockchainState]);

  async function handleSelectInstance(id: string) {
    setActiveInstanceId(id);
    const chosen = allInstances.find((i) => i.id === id) ?? null;
    await loadBlockchainState(chosen);
  }

  async function handleImportInstance(
    vaultManifest: PublicVaultManifest,
    settingsManifest?: PublicSettingsManifest,
    label?: string,
  ) {
    const resolvedSettings =
      settingsManifest ??
      availableSettings.find((s) => s.policyId === vaultManifest.settings.policyId) ??
      manifests?.settings;
    if (!resolvedSettings) {
      throw new Error("Settings manifest required to verify imported vault instance.");
    }
    // Cryptographically verify policyId/address/NFT on-chain via BFF before adding!
    const verified = await inspectCustomVault(vaultManifest, resolvedSettings);
    const id = `custom_${vaultManifest.policyId.slice(0, 16)}`;
    const entry: CustomVaultEntry = {
      id,
      label: label || `Custom Vault (${vaultManifest.policyId.slice(0, 8)})`,
      ownershipModel:
        manifests && resolvedSettings.policyId === manifests.settings.policyId
          ? "SHARED_SETTINGS"
          : "OWN_SETTINGS",
      vaultManifest,
      settingsManifest: resolvedSettings,
      addedAtUtc: new Date().toISOString(),
    };
    setCustomInstances((prev) => {
      const next = [entry, ...prev.filter((e) => e.id !== id)];
      saveStoredCustomVaults(next);
      return next;
    });
    setActiveInstanceId(id);
    setLiveData(verified);
    setProviderError(null);
  }

  function handleOpenReview(review: TransactionReviewPayload) {
    // Cancel any previous pending async AI assessment if switching reviews (QA009-03)
    if (
      reviewPayload?.riskAssessment?.aiStatus === "AI_PENDING" &&
      reviewPayload.riskAssessment.requestId !== review.riskAssessment?.requestId
    ) {
      void cancelSentinelAssessment(
        reviewPayload.riskAssessment.requestId,
        "Superseded by new Transaction Review session.",
      ).catch(() => {});
    }
    setReviewPayload(review);
    if (review.riskAssessment) {
      setLatestRiskAssessment(review.riskAssessment);
    }
    const stage = review.reviewState === "READY_FOR_SIGNATURE" ? "Preflight" : "Rejected";
    const detail =
      review.reviewState === "READY_FOR_SIGNATURE"
        ? `Preflight ${review.preflightId ?? ""} verified — awaiting explicit CIP-30 signature.`
        : review.rejectionReason ?? review.evaluation.message;
    setLifecycleHistory((prev) => [
      createLifecycleRecord(review.operationLabel, stage, detail, review.txHash, null, review.vaultUtxoRef),
      ...prev.slice(0, 19),
    ]);
  }

  function handleCloseReview() {
    if (reviewPayload?.riskAssessment?.aiStatus === "AI_PENDING") {
      void cancelSentinelAssessment(
        reviewPayload.riskAssessment.requestId,
        "Review modal closed by user before async AI completion.",
      ).catch(() => {});
    }
    setReviewPayload(null);
  }

  // QA009-03: Bounded async polling for Layer B AI contextual analysis bound to reviewPayload
  useEffect(() => {
    const risk = reviewPayload?.riskAssessment;
    if (!reviewPayload || !risk || risk.aiStatus !== "AI_PENDING") return;

    const assessmentId = risk.requestId;
    const expectedFingerprint = risk.binding.inputFingerprint;
    const expectedUtxo = liveData?.demoVault.utxoRef ?? reviewPayload.vaultUtxoRef ?? null;
    let cancelled = false;
    let attempts = 0;

    const tick = async () => {
      if (cancelled || attempts >= 35) return;
      attempts += 1;
      try {
        const res = await pollSentinelAssessment(assessmentId, {
          expectedFingerprint,
          vaultUtxoRef: expectedUtxo,
        });
        if (cancelled) return;

        // Discard obsolete result if modal switched or parameters diverged
        setReviewPayload((prev) => {
          if (!prev || prev.riskAssessment?.requestId !== assessmentId) return prev;
          if (
            !res.valid ||
            res.assessment.binding.inputFingerprint !== prev.riskAssessment.binding.inputFingerprint
          ) {
            const staleAssessment: RiskAssessmentResult = {
              ...res.assessment,
              aiStatus: "STALE_ASSESSMENT",
              binding: { ...res.assessment.binding, stale: true },
              aiAssessment: {
                ...res.assessment.aiAssessment,
                status: "STALE_ASSESSMENT",
                degradedReason:
                  res.invalidationReason ??
                  "STALE_ASSESSMENT: transaction parameters or vault UTxO changed.",
              },
            };
            setLatestRiskAssessment(staleAssessment);
            return { ...prev, riskAssessment: staleAssessment };
          }
          if (res.assessment.aiStatus !== "AI_PENDING") {
            setLatestRiskAssessment(res.assessment);
            return { ...prev, riskAssessment: res.assessment };
          }
          return prev;
        });

        if (!res.valid || res.assessment.aiStatus !== "AI_PENDING") {
          return;
        }
      } catch {
        // Keep modal responsive on transient poll error
      }
      if (!cancelled && attempts < 35) {
        timer = window.setTimeout(() => void tick(), 800);
      }
    };

    let timer = window.setTimeout(() => void tick(), 500);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [
    reviewPayload?.riskAssessment?.requestId,
    reviewPayload?.riskAssessment?.aiStatus,
    reviewPayload?.riskAssessment?.binding.inputFingerprint,
    liveData?.demoVault.utxoRef,
  ]);

  // QA009-03: Invalidate open Transaction Review assessment immediately if live vault UTxO,
  // epoch, MAOB, or Settings pause state changes while modal is open!
  useEffect(() => {
    if (!reviewPayload?.riskAssessment || !liveData?.demoVault) return;
    const risk = reviewPayload.riskAssessment;
    if (risk.aiStatus === "STALE_ASSESSMENT") return;
    const trackedUtxo = risk.binding.vaultUtxoRef ?? reviewPayload.vaultUtxoRef ?? null;
    const utxoChanged =
      Boolean(trackedUtxo) &&
      Boolean(liveData.demoVault.utxoRef) &&
      trackedUtxo !== liveData.demoVault.utxoRef;
    const epochChanged = risk.binding.authorizationEpoch !== liveData.demoVault.authorizationEpoch;
    const maobChanged =
      reviewPayload.operation !== "create_vault" &&
      reviewPayload.maobBeforeLovelace !== liveData.demoVault.remainingBudgetLovelace;
    const pauseChanged =
      (reviewPayload.protocolStatus === "PAUSED" && liveData.settings.paused === false) ||
      (reviewPayload.protocolStatus === "OPERATIONAL" && liveData.settings.paused === true);

    if (utxoChanged || epochChanged || maobChanged || pauseChanged) {
      const reason =
        "STALE_ASSESSMENT: live vault UTxO, epoch, or Settings pause state changed while review was open.";
      void cancelSentinelAssessment(risk.requestId, reason).catch(() => {});
      setReviewPayload((prev) => {
        if (!prev?.riskAssessment || prev.riskAssessment.requestId !== risk.requestId) return prev;
        return {
          ...prev,
          reviewState: "STALE_STATE",
          rejectionReason: reason,
          riskAssessment: {
            ...prev.riskAssessment,
            aiStatus: "STALE_ASSESSMENT",
            binding: { ...prev.riskAssessment.binding, stale: true },
            aiAssessment: {
              ...prev.riskAssessment.aiAssessment,
              status: "STALE_ASSESSMENT",
              degradedReason: reason,
            },
          },
        };
      });
    }
  }, [
    liveData?.demoVault.utxoRef,
    liveData?.demoVault.remainingBudgetLovelace,
    liveData?.demoVault.authorizationEpoch,
    liveData?.settings.paused,
  ]);

  /**
   * Hardened CIP-30 Witness Set Signing & Server-Verified Submission (QA007-01, QA007-02, QA007-05, QA007-06).
   */
  async function handleConfirmSign() {
    if (!reviewPayload || !reviewPayload.preflightId || !reviewPayload.unsignedTxCbor || !reviewPayload.txHash) {
      return;
    }
    if (reviewPayload.isPublicDemoProtected) return;

    const api = getActiveCip30Api();
    if (!api || !wallet.address || wallet.networkId === null) {
      setLifecycleHistory((prev) => [
        createLifecycleRecord(
          reviewPayload.operationLabel,
          "Signing Failed",
          "CIP-30 wallet disconnected or blocked before signing.",
          reviewPayload.txHash,
        ),
        ...prev,
      ]);
      setReviewPayload(null);
      return;
    }

    // FC023: Re-verify wallet network & account did NOT change after preflight!
    const preSignCheck = await verifyWalletUnchangedBeforeSign({
      api,
      expectedNetworkId: wallet.networkId,
      expectedAddress: wallet.address,
    });
    if (!preSignCheck.ok) {
      setLifecycleHistory((prev) => [
        createLifecycleRecord(
          reviewPayload.operationLabel,
          "Signing Failed",
          preSignCheck.reason,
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
          "Submission Rejected",
          lock.reason ?? "Duplicate submission blocked.",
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
      "Awaiting explicit CIP-30 witness signature in wallet...",
      reviewPayload.txHash,
      null,
      reviewPayload.vaultUtxoRef,
    );
    setLifecycleHistory((prev) => [rec, ...prev]);

    // Step 1: Obtain CIP-30 transaction_witness_set CBOR (QA007-01)
    let witnessSetCbor: string;
    try {
      witnessSetCbor = await api.signTx(reviewPayload.unsignedTxCbor, true);
      rec = appendLifecycleStage(
        rec,
        "Signed",
        "CIP-30 witness set returned by wallet. Assembling & verifying full transaction...",
      );
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isDeclined = /reject|cancel|declin|refus/i.test(msg);
      rec = appendLifecycleStage(
        rec,
        isDeclined ? "Signing Rejected" : "Signing Failed",
        isDeclined ? `User declined CIP-30 signature: ${msg}` : `Wallet signing error: ${msg}`,
      );
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
      lifecycleGuard.current.releaseLock(reviewPayload.txHash, reviewPayload.vaultUtxoRef);
      setIsSigning(false);
      return;
    }

    // Step 2: Send { preflightId, witnessSetCbor } to BFF for assembly, pre-submit CBOR verification & submission
    const sub = await submitWitnessSet({
      preflightId: reviewPayload.preflightId,
      witnessSetCbor,
    });

    if (!sub.ok || !sub.txHash) {
      if (sub.ambiguousSubmission) {
        // QA007-06 / FC025-FC026: Retain double-submit lock while Submission Unknown!
        lifecycleGuard.current.markSubmissionUnknown(
          reviewPayload.txHash,
          reviewPayload.vaultUtxoRef,
        );
        rec = appendLifecycleStage(
          rec,
          "Submission Unknown",
          sub.error ?? "Timeout during submission. Retry locked until TXID is reconciled on-chain.",
          reviewPayload.txHash,
        );
        setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
        setReviewPayload(null);
        setIsSigning(false);
        return;
      }

      rec = appendLifecycleStage(
        rec,
        "Submission Rejected",
        sub.error ?? "Submission rejected prior to or by blockchain node.",
      );
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
      lifecycleGuard.current.releaseLock(reviewPayload.txHash, reviewPayload.vaultUtxoRef);
      setIsSigning(false);
      return;
    }

    rec = appendLifecycleStage(
      rec,
      "Submitted",
      `Assembled & verified full signed CBOR submitted (witnesses=${sub.vkeyWitnessCount ?? 1}). Polling for confirmation...`,
      sub.txHash,
      sub.explorerUrl,
    );
    setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
    setReviewPayload(null);

    // Step 3: Bounded polling for confirmation
    let confirmed = false;
    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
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
          lifecycleGuard.current.releaseLock(reviewPayload.txHash, reviewPayload.vaultUtxoRef);

          // Automatically register newly launched own Settings or created Custom Vault!
          if (sub.pendingSettingsManifest) {
            setOwnSettingsList((prev) => [
              sub.pendingSettingsManifest!,
              ...prev.filter((s) => s.policyId !== sub.pendingSettingsManifest!.policyId),
            ]);
          }
          if (sub.pendingVaultManifest) {
            const linkedSettings =
              availableSettings.find(
                (s) => s.policyId === sub.pendingVaultManifest!.settings.policyId,
              ) ?? manifests?.settings;
            if (linkedSettings) {
              await handleImportInstance(
                sub.pendingVaultManifest,
                linkedSettings,
                `Custom Vault (${sub.pendingVaultManifest.policyId.slice(0, 8)})`,
              );
              break;
            }
          }
          await loadBlockchainState();
          break;
        }
      } catch {
        // continue bounded polling
      }
    }

    if (!confirmed) {
      lifecycleGuard.current.markSubmissionUnknown(sub.txHash, reviewPayload.vaultUtxoRef);
      rec = appendLifecycleStage(
        rec,
        "Confirmation Unknown",
        "Polling window elapsed. Lock retained; click Reconcile TXID before attempting any retry.",
        sub.txHash,
        sub.explorerUrl,
      );
      setLifecycleHistory((prev) => [rec, ...prev.slice(1)]);
    }
    setIsSigning(false);
  }

  async function handleReconcileRecord(record: LifecycleRecord) {
    if (!record.txHash) return;
    // Sync server-side PreflightSessionStore lock lifecycle (QA009-01)
    await reconcileTxSession({ txHash: record.txHash }).catch(() => {});
    const outcome = await lifecycleGuard.current.reconcileUnknownTx(
      record.txHash,
      record.vaultUtxoRef,
    );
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

        {allInstances.length > 0 &&
          (activeSection === "overview" ||
            activeSection === "operations" ||
            activeSection === "policies" ||
            activeSection === "sentinel") && (
            <InstanceSelectorBar
              instances={allInstances}
              activeInstanceId={activeInstanceId}
              onSelectInstance={(id) => void handleSelectInstance(id)}
              onImportInstance={handleImportInstance}
            />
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
            activeInstance={activeInstance}
            availableSettings={availableSettings}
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
            activeInstance={activeInstance}
            wallet={wallet}
            onOpenReview={handleOpenReview}
          />
        )}

        {activeSection === "sentinel" && (
          <RiskSentinelView
            liveData={liveData}
            activeInstance={activeInstance}
            wallet={wallet}
            latestTxAssessment={latestRiskAssessment}
          />
        )}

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
        onClose={handleCloseReview}
        onConfirmSign={() => void handleConfirmSign()}
        isSigning={isSigning}
      />
    </div>
  );
};
