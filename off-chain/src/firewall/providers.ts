import {
  BlockfrostProvider,
  KoiosProvider,
  YaciProvider,
  type IFetcher,
  type ISubmitter,
  type Protocol,
} from "@meshsdk/core";

export type FirewallProvider = (KoiosProvider | BlockfrostProvider | YaciProvider) &
  IFetcher &
  ISubmitter;

export type FirewallProviderKind = "koios" | "blockfrost" | "yaci";

export type FirewallProviderConfig =
  | {
      kind: "koios";
      network: "preprod";
      token?: string;
      requireAuth?: boolean;
      baseUrl?: string;
    }
  | {
      kind: "blockfrost";
      network: "preprod";
      projectId: string;
      baseUrl?: string;
    }
  | {
      kind: "yaci";
      network: "devnet";
      url: string;
      adminUrl?: string;
    };

export type PreprodNetworkVerification = {
  network: "preprod";
  networkMagic: 1;
  networkId: 0;
  providerKind: "koios" | "blockfrost";
  tip: {
    hash: string;
    epoch: number;
    height: number;
    slot: number;
    timeSec: number;
    era?: string;
  };
  protocolParameters: Protocol;
};

/**
 * Strict Network Gate (RUN006 Section 9):
 * - Rejects Mainnet unconditionally.
 * - Rejects Preview when targeting Preprod/Devnet.
 * - Permits no silent fallback between networks.
 */
export function validateNetworkGate(
  network: string,
  options: { allowDevnet?: boolean } = {},
): "preprod" | "devnet" {
  const normalized = network.trim().toLowerCase();
  if (normalized === "mainnet") {
    throw new Error(
      "Network gate violation: Mainnet is strictly prohibited in this hackathon protocol build.",
    );
  }
  if (normalized === "preview") {
    throw new Error(
      "Network gate violation: Preview is rejected; target network must be Preprod (magic 1) or local Devnet.",
    );
  }
  if (normalized === "preprod") return "preprod";
  if (normalized === "devnet" && options.allowDevnet) return "devnet";
  throw new Error(
    `Network gate violation: unsupported or ambiguous network "${network}". Expected "preprod"${options.allowDevnet ? ' or "devnet"' : ""}.`,
  );
}

/**
 * Browser-safe provider factory supporting Koios Preprod (primary),
 * Blockfrost Preprod (configurable fallback), and Yaci DevKit (local Devnet).
 */
export function createFirewallProvider(
  config: FirewallProviderConfig,
): FirewallProvider {
  validateNetworkGate(config.network, { allowDevnet: config.kind === "yaci" });

  if (config.kind === "koios") {
    const token = (config.token ?? "").trim();
    if (config.requireAuth && !token) {
      throw new Error(
        "Koios Preprod provider requires a valid KOIOS_API_TOKEN when requireAuth is enabled.",
      );
    }
    if (config.baseUrl) {
      if (!config.baseUrl.includes("preprod")) {
        throw new Error(
          `Network gate violation: Koios baseUrl "${config.baseUrl}" does not target Preprod.`,
        );
      }
      return new KoiosProvider(config.baseUrl) as FirewallProvider;
    }
    return new KoiosProvider("preprod", token) as FirewallProvider;
  }

  if (config.kind === "blockfrost") {
    const projectId = config.projectId.trim();
    if (!projectId) {
      throw new Error(
        "Blockfrost Preprod provider requires a valid BLOCKFROST_PROJECT_ID.",
      );
    }
    if (projectId.startsWith("mainnet") || projectId.startsWith("preview")) {
      throw new Error(
        "Network gate violation: Blockfrost projectId prefix does not target Preprod.",
      );
    }
    if (config.baseUrl) {
      if (!config.baseUrl.includes("preprod")) {
        throw new Error(
          `Network gate violation: Blockfrost baseUrl "${config.baseUrl}" does not target Preprod.`,
        );
      }
      return new BlockfrostProvider(config.baseUrl) as FirewallProvider;
    }
    return new BlockfrostProvider(projectId) as FirewallProvider;
  }

  return (
    config.adminUrl
      ? new YaciProvider(config.url, config.adminUrl)
      : new YaciProvider(config.url)
  ) as FirewallProvider;
}

/**
 * Read current chain time (POSIX ms) across Koios, Blockfrost, and Yaci
 * providers without relying solely on Blockfrost-only `blocks/latest`.
 */
export async function getChainTimeMs(fetcher: IFetcher): Promise<number> {
  if (fetcher instanceof KoiosProvider) {
    const tip = (await fetcher.get("tip")) as Array<{ block_time?: number | string }>;
    const blockTime = Number(tip?.[0]?.block_time);
    if (!Number.isFinite(blockTime) || blockTime <= 0) {
      throw new Error("Koios tip response missing valid block_time");
    }
    return blockTime * 1000;
  }
  const block = (await fetcher.get("blocks/latest")) as { time?: number | string };
  const timeSec = Number(block?.time);
  if (!Number.isFinite(timeSec) || timeSec <= 0) {
    throw new Error("Provider blocks/latest response missing valid time");
  }
  return timeSec * 1000;
}

/**
 * Live Preprod Network Gate verification: confirms network_magic == 1,
 * Testnet networkId == 0, live chain tip, and real epoch protocol parameters.
 */
export async function verifyPreprodNetwork(
  provider: FirewallProvider,
  providerKind: "koios" | "blockfrost",
): Promise<PreprodNetworkVerification> {
  if (providerKind === "koios") {
    const genesisArr = (await provider.get("genesis")) as Array<{
      networkmagic?: string | number;
      networkid?: string;
    }>;
    const genesis = genesisArr?.[0];
    if (!genesis || String(genesis.networkmagic) !== "1" || genesis.networkid !== "Testnet") {
      throw new Error(
        `Network gate violation: expected Preprod magic 1 / Testnet, got magic=${genesis?.networkmagic} id=${genesis?.networkid}`,
      );
    }
    const tipArr = (await provider.get("tip")) as Array<{
      hash: string;
      epoch_no: number;
      block_height: number;
      abs_slot: number;
      block_time: number;
      era?: string;
    }>;
    const tip = tipArr?.[0];
    if (!tip?.hash || !Number.isFinite(tip.block_height)) {
      throw new Error("Koios Preprod tip endpoint returned incomplete tip data");
    }
    const protocolParameters = await provider.fetchProtocolParameters(tip.epoch_no);
    return {
      network: "preprod",
      networkMagic: 1,
      networkId: 0,
      providerKind,
      tip: {
        hash: tip.hash,
        epoch: tip.epoch_no,
        height: tip.block_height,
        slot: tip.abs_slot,
        timeSec: tip.block_time,
        era: tip.era,
      },
      protocolParameters,
    };
  }

  const genesis = (await provider.get("genesis")) as { network_magic?: number };
  if (Number(genesis?.network_magic) !== 1) {
    throw new Error(
      `Network gate violation: Blockfrost endpoint returned network_magic=${genesis?.network_magic}, expected 1 (Preprod)`,
    );
  }
  const latest = (await provider.get("blocks/latest")) as {
    hash: string;
    epoch: number;
    height: number;
    slot: number;
    time: number;
  };
  const protocolParameters = await provider.fetchProtocolParameters();
  return {
    network: "preprod",
    networkMagic: 1,
    networkId: 0,
    providerKind,
    tip: {
      hash: latest.hash,
      epoch: latest.epoch,
      height: latest.height,
      slot: latest.slot,
      timeSec: latest.time,
    },
    protocolParameters,
  };
}
