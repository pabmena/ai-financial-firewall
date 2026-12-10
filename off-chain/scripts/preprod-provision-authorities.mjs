// Provision 6 cryptographically independent Cardano Preprod test authorities
// into a restricted local custody directory OUTSIDE the repository and evidence
// folders. NEVER prints mnemonics or private keys.
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { deserializeAddress, MeshWallet } from "@meshsdk/core";

const CUSTODY_DIR =
  process.env.DEVEX_CUSTODY_DIR ?? join(homedir(), ".devex-run006-custody");
const PRIVATE_FILE = join(CUSTODY_DIR, "authorities.json");
const PUBLIC_FILE = join(CUSTODY_DIR, "authorities-public.json");

const ROLES = [
  "operator",
  "renewal_authority",
  "recovery_authority",
  "settings_authority",
  "recovery_destination",
  "ordinary_recipient",
];

async function generateWallet() {
  const brewed = MeshWallet.brew();
  const words = Array.isArray(brewed) ? brewed : String(brewed).split(" ");
  const wallet = new MeshWallet({
    networkId: 0,
    key: { type: "mnemonic", words },
  });
  await wallet.init();
  const address = await wallet.getChangeAddress();
  const { pubKeyHash, stakeCredentialHash } = deserializeAddress(address);
  return { words, address, pubKeyHash, stakeCredentialHash };
}

async function main() {
  mkdirSync(CUSTODY_DIR, { recursive: true, mode: 0o700 });
  chmodSync(CUSTODY_DIR, 0o700);

  let privateStore;
  if (existsSync(PRIVATE_FILE)) {
    privateStore = JSON.parse(readFileSync(PRIVATE_FILE, "utf-8"));
    console.log(`Loaded existing custody store (permissions preserved): ${CUSTODY_DIR}`);
  } else {
    const entries = {};
    for (const role of ROLES) {
      entries[role] = await generateWallet();
    }
    privateStore = {
      schemaVersion: "1.0.0",
      network: "preprod",
      networkMagic: 1,
      networkId: 0,
      createdAtUtc: new Date().toISOString(),
      roles: entries,
    };
    writeFileSync(PRIVATE_FILE, JSON.stringify(privateStore, null, 2) + "\n", {
      mode: 0o600,
    });
    chmodSync(PRIVATE_FILE, 0o600);
    console.log(`Created new restricted custody store: ${CUSTODY_DIR}`);
  }

  // Verify cryptographic independence across all 6 roles (without revealing mnemonics)
  const keyHashes = new Set();
  const addresses = new Set();
  const publicRoles = {};
  for (const role of ROLES) {
    const r = privateStore.roles[role];
    if (!r?.address || !r?.pubKeyHash || !Array.isArray(r?.words) || r.words.length < 12) {
      throw new Error(`Malformed custody entry for role ${role}`);
    }
    keyHashes.add(r.pubKeyHash);
    addresses.add(r.address);
    publicRoles[role] = {
      roleId: role,
      address: r.address,
      paymentKeyHash: r.pubKeyHash,
      stakeKeyHash: r.stakeCredentialHash || "",
      networkId: 0,
      custodyMode: "local_restricted_chmod_600_outside_repo",
    };
  }

  if (keyHashes.size !== ROLES.length || addresses.size !== ROLES.length) {
    throw new Error("Cryptographic independence check failed: duplicate key hashes or addresses!");
  }

  const publicSummary = {
    schemaVersion: "1.0.0",
    network: "preprod",
    networkMagic: 1,
    createdAtUtc: privateStore.createdAtUtc,
    roleCount: ROLES.length,
    pairwiseIndependenceVerified: true,
    roles: publicRoles,
  };
  writeFileSync(PUBLIC_FILE, JSON.stringify(publicSummary, null, 2) + "\n", {
    mode: 0o600,
  });
  console.log(JSON.stringify(publicSummary, null, 2));
}

main().catch((err) => {
  console.error("Provisioning failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
