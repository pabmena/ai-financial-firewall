import type { CustomVaultEntry, PublicSettingsManifest, PublicVaultManifest } from "../domain/types";

const STORAGE_KEY = "aff_public_vault_instances_v1";

/**
 * Local persistence strictly for PUBLIC verifiable vault & settings manifests
 * (QA007-03). NEVER stores private keys, mnemonics, seeds, or API tokens.
 */
export function loadStoredCustomVaults(): CustomVaultEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isValidCustomVaultEntry);
  } catch {
    return [];
  }
}

export function saveStoredCustomVaults(entries: CustomVaultEntry[]): void {
  if (typeof window === "undefined") return;
  try {
    // Only persist non-public custom entries (public Demo Vault always comes from server manifests)
    const customOnly = entries.filter((e) => e.ownershipModel !== "PUBLIC_DEMO");
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(customOnly));
  } catch {
    // ignore quota errors
  }
}

export function isValidCustomVaultEntry(val: unknown): val is CustomVaultEntry {
  if (!val || typeof val !== "object") return false;
  const e = val as Partial<CustomVaultEntry>;
  return (
    typeof e.id === "string" &&
    typeof e.label === "string" &&
    typeof e.vaultManifest?.policyId === "string" &&
    typeof e.vaultManifest?.vaultAddress === "string" &&
    typeof e.vaultManifest?.seedUtxo?.txHash === "string" &&
    typeof e.settingsManifest?.policyId === "string"
  );
}

export function parseImportedManifestJson(jsonText: string): {
  vaultManifest: PublicVaultManifest;
  settingsManifest?: PublicSettingsManifest;
  label?: string;
} {
  const parsed = JSON.parse(jsonText) as Record<string, unknown>;
  // Reject any accidental secret fields inside imported JSON
  const lowerKeys = JSON.stringify(parsed).toLowerCase();
  if (
    lowerKeys.includes("mnemonic") ||
    lowerKeys.includes("privatekey") ||
    lowerKeys.includes("ed25519_sk") ||
    lowerKeys.includes("koios_api_token")
  ) {
    throw new Error("Rejected import: manifest must contain ONLY public identifiers (no secrets).");
  }

  if (parsed.vaultManifest && typeof parsed.vaultManifest === "object") {
    return {
      vaultManifest: parsed.vaultManifest as PublicVaultManifest,
      settingsManifest: parsed.settingsManifest as PublicSettingsManifest | undefined,
      label: typeof parsed.label === "string" ? parsed.label : undefined,
    };
  }
  if (typeof parsed.policyId === "string" && typeof parsed.vaultAddress === "string" && parsed.roles) {
    return { vaultManifest: parsed as unknown as PublicVaultManifest };
  }
  throw new Error("Invalid public vault manifest JSON structure.");
}
