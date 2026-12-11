import type { AuthorityRole, VaultRolesPublic, WalletSession } from "../domain/types";
import { reconcileWalletUtxos } from "../services/api";

export interface Cip30Api {
  getNetworkId(): Promise<number>;
  getUsedAddresses(): Promise<string[]>;
  getUnusedAddresses?(): Promise<string[]>;
  getChangeAddress(): Promise<string>;
  getUtxos(): Promise<string[] | undefined>;
  getCollateral?(): Promise<string[] | undefined>;
  /**
   * Per official CIP-30, `signTx` returns a CBOR hex `transaction_witness_set`
   * (NOT a complete signed transaction).
   */
  signTx(txCborHex: string, partialSign?: boolean): Promise<string>;
  submitTx?(txCborHex: string): Promise<string>;
}

export interface Cip30ProviderDescriptor {
  key: string;
  name: string;
  icon?: string;
  apiVersion?: string;
  enable(): Promise<Cip30Api>;
  isEnabled?(): Promise<boolean>;
}

function getWindowCardano(): Record<string, Cip30ProviderDescriptor | undefined> | undefined {
  if (typeof window === "undefined") return undefined;
  return (window as unknown as { cardano?: Record<string, Cip30ProviderDescriptor | undefined> })
    .cardano;
}

const PRIORITY_WALLET_ORDER = ["lace", "eternl", "vespr", "nami", "yoroi", "flint", "typhoncip30"];

export interface DiscoveredWallet {
  key: string;
  name: string;
  icon?: string;
  apiVersion?: string;
  isPreferred: boolean;
}

export function discoverCip30Wallets(): DiscoveredWallet[] {
  const cardano = getWindowCardano();
  if (!cardano) return [];
  const found: DiscoveredWallet[] = [];

  for (const [key, entry] of Object.entries(cardano)) {
    if (!entry || typeof entry !== "object" || typeof entry.enable !== "function") continue;
    found.push({
      key,
      name: entry.name || key,
      icon: entry.icon,
      apiVersion: entry.apiVersion,
      isPreferred: key.toLowerCase() === "lace",
    });
  }

  return found.sort((a, b) => {
    const ia = PRIORITY_WALLET_ORDER.indexOf(a.key.toLowerCase());
    const ib = PRIORITY_WALLET_ORDER.indexOf(b.key.toLowerCase());
    const ra = ia === -1 ? 999 : ia;
    const rb = ib === -1 ? 999 : ib;
    if (ra !== rb) return ra - rb;
    return a.name.localeCompare(b.name);
  });
}

// ============================================================
// Pure browser Bech32 & CIP-30 CBOR TransactionUnspentOutput decoder
// ============================================================
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Pure-browser CBOR decoder extracting `txHash#outputIndex` from a standard
 * CIP-30 `TransactionUnspentOutput` CBOR hex string:
 *   array(2)[ array(2)[ bytes(32) txHash, uint outputIndex ], output ]
 * (QA007-05: decodes the wallet's ACTUAL reported UTxOs without replacing them.)
 */
export function decodeCip30UtxoInputRef(utxoCborHex: string): {
  txHash: string;
  outputIndex: number;
  ref: string;
} | null {
  const clean = utxoCborHex.trim().toLowerCase();
  if (!/^[0-9a-f]{72,}$/.test(clean) || clean.length % 2 !== 0) return null;
  const bytes = hexToBytes(clean);

  // Expect outer array(2) = 0x82, inner input array(2) = 0x82, byte string len 32 = 0x58 0x20
  if (bytes[0] !== 0x82 || bytes[1] !== 0x82 || bytes[2] !== 0x58 || bytes[3] !== 0x20) {
    return null;
  }
  const txHash = bytesToHex(bytes.slice(4, 36));
  const idxHead = bytes[36];
  let outputIndex: number;
  if (idxHead < 24) {
    outputIndex = idxHead;
  } else if (idxHead === 0x18 && bytes.length > 37) {
    outputIndex = bytes[37];
  } else if (idxHead === 0x19 && bytes.length > 38) {
    outputIndex = (bytes[37] << 8) | bytes[38];
  } else {
    return null;
  }
  return { txHash, outputIndex, ref: `${txHash}#${outputIndex}` };
}

function convertBits(data: number[], fromBits: number, toBits: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad && bits > 0) {
    ret.push((acc << (toBits - bits)) & maxv);
  }
  return ret;
}

function polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) chk ^= GEN[i];
    }
  }
  return chk;
}

function hrpExpand(hrp: string): number[] {
  const ret: number[] = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

export function encodeBech32(hrp: string, bytes: Uint8Array): string {
  const data = convertBits(Array.from(bytes), 8, 5, true);
  const values = [...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const mod = polymod(values) ^ 1;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((c) => BECH32_CHARSET[c]).join("")}`;
}

export function decodeBech32Payload(bech32: string): { hrp: string; bytes: Uint8Array } | null {
  const lower = bech32.trim().toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || sep + 7 > lower.length) return null;
  const hrp = lower.slice(0, sep);
  const dataPart = lower.slice(sep + 1);
  const data: number[] = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx === -1) return null;
    data.push(idx);
  }
  const payload5 = data.slice(0, -6);
  const bytes = new Uint8Array(convertBits(payload5, 5, 8, false));
  return { hrp, bytes };
}

export function parseCardanoAddress(rawAddress: string): {
  bech32: string;
  paymentKeyHash: string | null;
  networkTag: number;
} {
  const trimmed = rawAddress.trim();
  if (trimmed.startsWith("addr_test1") || trimmed.startsWith("addr1")) {
    const decoded = decodeBech32Payload(trimmed);
    if (!decoded || decoded.bytes.length < 29) {
      return {
        bech32: trimmed,
        paymentKeyHash: null,
        networkTag: trimmed.startsWith("addr1") ? 1 : 0,
      };
    }
    const header = decoded.bytes[0];
    return {
      bech32: trimmed,
      paymentKeyHash: bytesToHex(decoded.bytes.slice(1, 29)),
      networkTag: header & 0x0f,
    };
  }

  if (/^[0-9a-f]{58,}$/i.test(trimmed)) {
    const bytes = hexToBytes(trimmed);
    const header = bytes[0];
    const networkTag = header & 0x0f;
    const hrp = networkTag === 1 ? "addr" : "addr_test";
    return {
      bech32: encodeBech32(hrp, bytes),
      paymentKeyHash: bytesToHex(bytes.slice(1, 29)),
      networkTag,
    };
  }

  return { bech32: trimmed, paymentKeyHash: null, networkTag: -1 };
}

export function resolveAuthorityRole(
  paymentKeyHash: string | null,
  roles?: VaultRolesPublic,
  settingsAuthKeyHash?: string,
): AuthorityRole {
  if (!paymentKeyHash) return "READ_ONLY";
  const pkh = paymentKeyHash.toLowerCase();
  if (roles?.operatorKeyHash.toLowerCase() === pkh) return "OPERATOR";
  if (roles?.renewalAuthorityKeyHash.toLowerCase() === pkh) return "RENEWAL_AUTHORITY";
  if (roles?.recoveryAuthorityKeyHash.toLowerCase() === pkh) return "RECOVERY_AUTHORITY";
  if (settingsAuthKeyHash?.toLowerCase() === pkh) return "SETTINGS_AUTHORITY";
  return "UNPRIVILEGED";
}

export const EMPTY_WALLET_SESSION: WalletSession = {
  connected: false,
  walletKey: null,
  walletName: "Read-only",
  networkId: null,
  mainnetBlocked: false,
  networkMismatchReason: null,
  address: null,
  addresses: [],
  paymentKeyHash: null,
  utxoCount: 0,
  utxoRefs: [],
  walletReportedUtxoCborHexes: [],
  staleUtxoRefs: [],
  collateralCount: 0,
  collateralCheck: null,
  reconciliation: null,
  authorityRole: "READ_ONLY",
};

let activeCip30Api: Cip30Api | null = null;

export function getActiveCip30Api(): Cip30Api | null {
  return activeCip30Api;
}

export function disconnectCip30Session(): WalletSession {
  activeCip30Api = null;
  return { ...EMPTY_WALLET_SESSION };
}

/**
 * Re-verify wallet network & active account right before signing (FC023).
 * Detects silent network switch (Testnet -> Mainnet) or account switch after preflight.
 */
export async function verifyWalletUnchangedBeforeSign(params: {
  api: Cip30Api;
  expectedNetworkId: number;
  expectedAddress: string;
}): Promise<{ ok: true } | { ok: false; reason: string }> {
  const liveNetId = await params.api.getNetworkId();
  if (liveNetId === 1) {
    return {
      ok: false,
      reason: "MAINNET BLOCKED: Wallet switched to Mainnet after preflight review. Signing aborted.",
    };
  }
  if (liveNetId !== params.expectedNetworkId) {
    return {
      ok: false,
      reason: `Network changed after preflight (expected networkId=${params.expectedNetworkId}, live=${liveNetId}). Re-run preflight.`,
    };
  }
  const changeRaw = await params.api.getChangeAddress();
  const liveAddr = parseCardanoAddress(changeRaw).bech32;
  if (liveAddr !== params.expectedAddress) {
    return {
      ok: false,
      reason: `Wallet account changed after preflight (expected ${params.expectedAddress.slice(0, 18)}..., live ${liveAddr.slice(0, 18)}...). Reconnect and re-run preflight.`,
    };
  }
  return { ok: true };
}

/**
 * Connect to a CIP-30 wallet, decode its ACTUAL reported CBOR UTxOs across all
 * addresses, and reconcile them against the authorized blockchain provider (QA007-05).
 */
export async function connectCip30Wallet(
  walletKey: string,
  roles?: VaultRolesPublic,
  settingsAuthKeyHash?: string,
): Promise<WalletSession> {
  const cardano = getWindowCardano();
  if (!cardano || !cardano[walletKey]) {
    throw new Error(
      `Wallet "${walletKey}" is not installed or unavailable in this browser. Install Lace (Preprod Testnet) or continue in Read-only mode.`,
    );
  }

  const descriptor = cardano[walletKey]!;
  let api: Cip30Api;
  try {
    api = await descriptor.enable();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (
      msg.toLowerCase().includes("reject") ||
      msg.toLowerCase().includes("cancel") ||
      msg.toLowerCase().includes("decline")
    ) {
      throw new Error("Wallet connection rejected by user. Console remains in Read-only mode.");
    }
    throw new Error(`Unable to unlock or enable ${descriptor.name}: ${msg}`);
  }

  const networkId = await api.getNetworkId();
  const usedRaw = (await api.getUsedAddresses()) ?? [];
  const changeRaw = await api.getChangeAddress();
  const allRaw = Array.from(new Set([...usedRaw, changeRaw].filter(Boolean)));
  const parsedList = allRaw.map(parseCardanoAddress);
  const primary = parsedList[0] ?? parseCardanoAddress(changeRaw);
  const addresses = Array.from(new Set(parsedList.map((p) => p.bech32)));

  const walletUtxoHexes = (await api.getUtxos()) ?? [];
  const walletCollateral = api.getCollateral ? ((await api.getCollateral()) ?? []) : [];

  // Hard Mainnet block across all addresses & networkId
  const mainnetBlocked =
    networkId === 1 || parsedList.some((p) => p.networkTag === 1 || p.bech32.startsWith("addr1"));
  if (mainnetBlocked) {
    activeCip30Api = null;
    return {
      connected: true,
      walletKey,
      walletName: descriptor.name || walletKey,
      networkId,
      mainnetBlocked: true,
      networkMismatchReason:
        "MAINNET BLOCKED: This hackathon console strictly prohibits Cardano Mainnet. Switch your wallet to Cardano Preprod Testnet (network magic 1).",
      address: primary.bech32,
      addresses,
      paymentKeyHash: primary.paymentKeyHash,
      utxoCount: walletUtxoHexes.length,
      utxoRefs: [],
      walletReportedUtxoCborHexes: [],
      staleUtxoRefs: [],
      collateralCount: walletCollateral.length,
      collateralCheck: null,
      reconciliation: null,
      authorityRole: "READ_ONLY",
    };
  }

  // Decode ACTUAL CBOR UTxO references reported by wallet (never replaced by provider UTxOs!)
  const decodedRefs: string[] = [];
  const validCborHexes: string[] = [];
  for (const hex of walletUtxoHexes) {
    const dec = decodeCip30UtxoInputRef(hex);
    if (dec) {
      decodedRefs.push(dec.ref);
      validCborHexes.push(hex);
    }
  }

  // Reconcile actual wallet UTxOs against authoritative provider across ALL wallet addresses
  let reconciliation = null;
  let networkMismatchReason: string | null = null;
  try {
    reconciliation = await reconcileWalletUtxos({
      addresses,
      walletUtxoCborHexes: validCborHexes,
      walletUtxoRefs: decodedRefs,
    });
    if (!reconciliation.reconciled && reconciliation.reason) {
      networkMismatchReason = reconciliation.reason;
    } else if (walletUtxoHexes.length > 0 && reconciliation.providerLiveRefs.length === 0) {
      networkMismatchReason =
        "NETWORK MISMATCH (Preview vs Preprod): Wallet reports Testnet UTxOs (networkId=0) that do not exist on the configured network.";
    }
  } catch (err) {
    networkMismatchReason = `Unable to reconcile wallet UTxOs against provider: ${
      err instanceof Error ? err.message : String(err)
    }`;
  }

  activeCip30Api = networkMismatchReason ? null : api;

  const collateralCheck = reconciliation
    ? {
        ok: true,
        checkedAtUtc: reconciliation.checkedAtUtc,
        network: reconciliation.network,
        address: primary.bech32,
        totalBalanceLovelace: reconciliation.totalProviderBalanceLovelace,
        utxoRefs: reconciliation.providerLiveRefs,
        collateral: reconciliation.collateral,
      }
    : null;

  return {
    connected: true,
    walletKey,
    walletName: descriptor.name || walletKey,
    networkId,
    mainnetBlocked: false,
    networkMismatchReason,
    address: primary.bech32,
    addresses,
    paymentKeyHash: primary.paymentKeyHash,
    utxoCount: reconciliation ? reconciliation.providerLiveRefs.length : walletUtxoHexes.length,
    utxoRefs: decodedRefs,
    walletReportedUtxoCborHexes: validCborHexes,
    staleUtxoRefs: reconciliation?.staleRefs ?? [],
    collateralCount: walletCollateral.length,
    collateralCheck,
    reconciliation,
    authorityRole: resolveAuthorityRole(primary.paymentKeyHash, roles, settingsAuthKeyHash),
  };
}
