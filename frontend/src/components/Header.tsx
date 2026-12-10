import React from "react";
import {
  Activity,
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  FileSearch,
  Menu,
  PlusCircle,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sliders,
  Wallet,
  X,
} from "lucide-react";

import type { LiveVaultData, NavSection, WalletSession } from "../domain/types";
import { formatShortHash } from "../domain/serialization";

interface HeaderProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  onOpenCreateVault: () => void;
  onOpenWalletModal: () => void;
  onRefresh: () => void;
  isRefreshing: boolean;
  liveData: LiveVaultData | null;
  providerError: string | null;
  wallet: WalletSession;
  mobileMenuOpen: boolean;
  onToggleMobileMenu: () => void;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ReactNode }> = [
  { id: "overview", label: "Overview", icon: <Activity size={16} aria-hidden="true" /> },
  { id: "operations", label: "Operations", icon: <Sliders size={16} aria-hidden="true" /> },
  { id: "policies", label: "Policies", icon: <Shield size={16} aria-hidden="true" /> },
  { id: "sentinel", label: "Risk Sentinel", icon: <ShieldAlert size={16} aria-hidden="true" /> },
  { id: "audit", label: "Audit", icon: <FileSearch size={16} aria-hidden="true" /> },
  { id: "about", label: "About", icon: <BookOpen size={16} aria-hidden="true" /> },
];

export const Header: React.FC<HeaderProps> = ({
  activeSection,
  onSelectSection,
  onOpenCreateVault,
  onOpenWalletModal,
  onRefresh,
  isRefreshing,
  liveData,
  providerError,
  wallet,
  mobileMenuOpen,
  onToggleMobileMenu,
}) => {
  const isStale = Boolean(liveData?.stale || providerError);
  const networkLabel =
    liveData?.network === "devnet"
      ? "Local Yaci Devnet"
      : "Cardano Preprod (Magic 1)";

  const updatedLabel = liveData?.fetchedAtUtc
    ? new Date(liveData.fetchedAtUtc).toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : "—";

  return (
    <header className="top-header">
      <div className="header-inner">
        <div className="brand-group">
          <div className="brand-mark" aria-hidden="true">
            <Shield size={20} />
          </div>
          <div>
            <h1 className="brand-title">AI Financial Firewall</h1>
            <p className="brand-subtitle">Enterprise Treasury Protection</p>
          </div>
        </div>

        <div className="header-status-strip" aria-live="polite">
          <span className="badge badge-info" data-testid="header-network-badge">
            {networkLabel}
          </span>

          {wallet.mainnetBlocked ? (
            <span className="badge badge-danger" data-testid="header-connectivity-badge">
              <AlertTriangle size={13} aria-hidden="true" />
              Mainnet Blocked
            </span>
          ) : isStale ? (
            <span className="badge badge-warn" data-testid="header-connectivity-badge">
              <AlertTriangle size={13} aria-hidden="true" />
              {liveData ? "Stale State" : "Provider Unavailable"}
            </span>
          ) : (
            <span className="badge badge-safe" data-testid="header-connectivity-badge">
              <CheckCircle2 size={13} aria-hidden="true" />
              Live On-Chain
            </span>
          )}

          <span className="badge badge-neutral" data-testid="header-wallet-badge">
            <Wallet size={13} aria-hidden="true" />
            {wallet.connected
              ? `${wallet.walletName} (${formatShortHash(wallet.address, 8, 6)})`
              : "Read-only"}
          </span>

          <span
            className={`badge ${
              wallet.authorityRole === "READ_ONLY" || wallet.authorityRole === "UNPRIVILEGED"
                ? "badge-neutral"
                : "badge-safe"
            }`}
            data-testid="header-authority-badge"
          >
            Role: {wallet.authorityRole}
          </span>

          <span className="badge badge-neutral" title="Last on-chain refresh">
            Synced: {updatedLabel}
          </span>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={onRefresh}
            disabled={isRefreshing}
            aria-label="Refresh on-chain state"
          >
            <RefreshCw size={14} aria-hidden="true" />
            {isRefreshing ? "Syncing..." : "Refresh"}
          </button>

          <button
            type="button"
            className="btn btn-sm"
            onClick={onOpenCreateVault}
            data-testid="header-create-vault-btn"
          >
            <PlusCircle size={14} aria-hidden="true" />
            Create Vault
          </button>

          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={onOpenWalletModal}
            data-testid="header-connect-wallet-btn"
          >
            <Wallet size={14} aria-hidden="true" />
            {wallet.connected ? "Wallet" : "Connect Wallet"}
          </button>

          <button
            type="button"
            className="btn btn-sm mobile-menu-toggle"
            onClick={onToggleMobileMenu}
            aria-expanded={mobileMenuOpen}
            aria-label={mobileMenuOpen ? "Close navigation menu" : "Open navigation menu"}
            data-testid="mobile-menu-btn"
          >
            {mobileMenuOpen ? <X size={16} aria-hidden="true" /> : <Menu size={16} aria-hidden="true" />}
          </button>
        </div>
      </div>

      <nav className="primary-nav" aria-label="Primary navigation">
        <div className="nav-inner">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeSection === item.id ? "active" : ""}`}
              aria-current={activeSection === item.id ? "page" : undefined}
              onClick={() => onSelectSection(item.id)}
              data-testid={`nav-${item.id}`}
            >
              {item.icon}
              {item.label}
            </button>
          ))}
        </div>
      </nav>

      <nav
        className={`mobile-drawer ${mobileMenuOpen ? "open" : ""}`}
        aria-label="Mobile navigation"
        data-testid="mobile-nav-drawer"
      >
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`btn ${activeSection === item.id ? "btn-primary" : ""}`}
            onClick={() => {
              onSelectSection(item.id);
              onToggleMobileMenu();
            }}
          >
            {item.icon}
            {item.label}
          </button>
        ))}
      </nav>
    </header>
  );
};
