import crypto from "node:crypto";

import { cst, resolveTxHash, type BuiltTx, type UTxO } from "@meshsdk/core";

export { cst as cardanoCst };

export type TxOutputSummary = {
  address: string;
  lovelace: string;
  assetUnits: string[];
};

export type TxInspection = {
  txHash: string;
  bodyCborHex: string;
  inputs: string[];
  referenceInputs: string[];
  collateralInputs: string[];
  outputs: TxOutputSummary[];
  feeLovelace: string;
  validityStartSlot: string | null;
  ttlSlot: string | null;
  networkId: number | null;
  requiredSigners: string[];
  verifiedVkeySignerHashes: string[];
  invalidVkeySignaturesCount: number;
  plutusV3ScriptsCount: number;
  plutusV3ScriptsDigest: string;
  plutusV2ScriptsCount: number;
  plutusV2ScriptsDigest: string;
  plutusV1ScriptsDigest: string;
  nativeScriptsDigest: string;
  redeemersCount: number;
  redeemersDigest: string;
  datumsCount: number;
  datumsDigest: string;
  vkeyWitnessCount: number;
  bootstrapWitnessCount: number;
  hasAuxiliaryData: boolean;
  auxiliaryDataDigest: string;
  isValid: boolean;
};

export class TxIntegrityError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "TxIntegrityError";
    this.code = code;
  }
}

const HEX56_RE = /^[0-9a-f]{56}$/;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function sha256Hex(parts: string[]): string {
  const hash = crypto.createHash("sha256");
  for (const part of parts) {
    hash.update(part);
    hash.update("|");
  }
  return hash.digest("hex");
}

function extractKeyHashHex(raw: unknown): string {
  if (typeof raw === "string") {
    const clean = raw.trim().toLowerCase();
    if (HEX56_RE.test(clean)) return clean;
  }
  if (raw && typeof raw === "object") {
    const obj = raw as {
      toCore?: () => unknown;
      value?: () => unknown;
      toHex?: () => unknown;
      hex?: () => unknown;
      toCbor?: () => unknown;
    };
    const candidates = [
      obj.toCore?.(),
      obj.value?.(),
      obj.toHex?.(),
      obj.hex?.(),
    ];
    for (const c of candidates) {
      if (typeof c === "string") {
        const clean = c.trim().toLowerCase();
        if (HEX56_RE.test(clean)) return clean;
      }
    }
    const cbor = obj.toCbor?.();
    if (typeof cbor === "string") {
      const clean = cbor.trim().toLowerCase();
      // CBOR bytestring of length 28 is prefixed with 0x581c
      if (clean.startsWith("581c") && clean.length === 60 && HEX56_RE.test(clean.slice(4))) {
        return clean.slice(4);
      }
      if (HEX56_RE.test(clean)) return clean;
    }
  }
  throw new TxIntegrityError(
    "INVALID_REQUIRED_SIGNER_HASH",
    "Failed to extract 28-byte (56-char hex) Ed25519 key hash from requiredSigners.",
  );
}

function extractSortedCborListDigest(items: ReadonlyArray<{ toCbor?: () => unknown }> | undefined): string {
  if (!items || items.length === 0) return sha256Hex(["EMPTY"]);
  const cbors = items.map((item) => String(item.toCbor?.() ?? "").toLowerCase()).sort();
  return sha256Hex(cbors);
}

function verifyVkeyWitnesses(
  txHashHex: string,
  vkeys: ReadonlyArray<{ vkey: () => unknown; signature: () => unknown }> | undefined,
): { verifiedSignerHashes: string[]; invalidCount: number } {
  if (!vkeys || vkeys.length === 0) {
    return { verifiedSignerHashes: [], invalidCount: 0 };
  }
  const msgBuf = Buffer.from(txHashHex, "hex");
  const verifiedSet = new Set<string>();
  let invalidCount = 0;

  for (const vw of vkeys) {
    try {
      const vkeyHex = String(vw.vkey()).trim().toLowerCase();
      const sigHex = String(vw.signature()).trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(vkeyHex) || !/^[0-9a-f]{128}$/.test(sigHex)) {
        invalidCount += 1;
        continue;
      }
      const rawPub = Buffer.from(vkeyHex, "hex");
      const sigBuf = Buffer.from(sigHex, "hex");
      const pubKey = crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
        format: "der",
        type: "spki",
      });
      const valid = crypto.verify(null, msgBuf, pubKey, sigBuf);
      if (!valid) {
        invalidCount += 1;
        continue;
      }
      const keyHash = String(cst.blake2b.hash(rawPub, 28)).trim().toLowerCase();
      if (!HEX56_RE.test(keyHash)) {
        invalidCount += 1;
        continue;
      }
      verifiedSet.add(keyHash);
    } catch {
      invalidCount += 1;
    }
  }

  return {
    verifiedSignerHashes: Array.from(verifiedSet).sort(),
    invalidCount,
  };
}

/**
 * Deserialize a Cardano transaction CBOR hex string into verifiable structural
 * and cryptographic components (body CBOR bytes, hash, inputs, reference inputs,
 * collateral inputs, outputs, fee, validity interval, 28-byte required signers,
 * exact SHA-256 digests of scripts/redeemers/datums/auxiliary data, and verified
 * Ed25519 witness key hashes).
 */
export function inspectTransactionCbor(txCborHex: string): TxInspection {
  const clean = txCborHex.trim().toLowerCase();
  if (!/^[0-9a-f]{40,}$/.test(clean) || clean.length % 2 !== 0) {
    throw new TxIntegrityError("INVALID_CBOR", "Transaction CBOR must be valid even-length hex.");
  }

  let tx: ReturnType<typeof cst.deserializeTx>;
  try {
    tx = cst.deserializeTx(clean);
  } catch (err) {
    throw new TxIntegrityError(
      "UNDECODABLE_TX",
      `Failed to deserialize transaction CBOR: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const body = tx.body();
  const bodyCore = body.toCore();
  const bodyCborHex = String(body.toCbor()).toLowerCase();
  const txHash = resolveTxHash(clean).toLowerCase();

  const inputs = body
    .inputs()
    .values()
    .map((inp) => `${String(inp.transactionId()).toLowerCase()}#${inp.index()}`);

  const referenceInputs = (body.referenceInputs()?.values() ?? [])
    .map((inp) => `${String(inp.transactionId()).toLowerCase()}#${inp.index()}`)
    .sort();

  const collateralInputs = (body.collateral()?.values() ?? [])
    .map((inp) => `${String(inp.transactionId()).toLowerCase()}#${inp.index()}`)
    .sort();

  const outputs: TxOutputSummary[] = body.outputs().map((out) => {
    const addr = out.address().toBech32();
    const val = out.amount();
    const lovelace = val.coin().toString();
    const multiasset = val.multiasset();
    const assetUnits: string[] = [];
    if (multiasset) {
      for (const [assetId, qty] of multiasset.entries()) {
        assetUnits.push(`${String(assetId).toLowerCase()}:${qty.toString()}`);
      }
      assetUnits.sort();
    }
    return { address: addr, lovelace, assetUnits };
  });

  // QA007.01-03: Always serialize real 28-byte hex hashes (never "[object object]")
  const rawCoreSigners = Array.isArray(bodyCore.requiredExtraSignatures)
    ? bodyCore.requiredExtraSignatures
    : null;
  const requiredSigners = (
    rawCoreSigners && rawCoreSigners.length > 0
      ? rawCoreSigners.map((h) => extractKeyHashHex(h))
      : (body.requiredSigners()?.values() ?? []).map((h) => extractKeyHashHex(h))
  ).sort();

  const ws = tx.witnessSet();
  const plutusV3Values = ws.plutusV3Scripts()?.values() ?? [];
  const plutusV2Values = ws.plutusV2Scripts()?.values() ?? [];
  const plutusV1Values = ws.plutusV1Scripts()?.values() ?? [];
  const nativeValues = ws.nativeScripts()?.values() ?? [];
  const redeemersObj = ws.redeemers();
  const redeemersValues = redeemersObj?.values() ?? [];
  const datumsValues = ws.plutusData()?.values() ?? [];
  const vkeyValues = ws.vkeys()?.values() ?? [];
  const bootstrapWitnessCount = ws.bootstraps()?.values().length ?? 0;

  // QA007.01-01: Exact content SHA-256 digests (never rely on counts alone)
  const plutusV3ScriptsDigest = extractSortedCborListDigest(plutusV3Values);
  const plutusV2ScriptsDigest = extractSortedCborListDigest(plutusV2Values);
  const plutusV1ScriptsDigest = extractSortedCborListDigest(plutusV1Values);
  const nativeScriptsDigest = extractSortedCborListDigest(nativeValues);
  const redeemersDigest = redeemersObj
    ? sha256Hex([String(redeemersObj.toCbor()).toLowerCase()])
    : sha256Hex(["EMPTY"]);
  const datumsDigest = extractSortedCborListDigest(datumsValues);

  const aux = tx.auxiliaryData();
  const hasAuxiliaryData = aux !== undefined;
  const auxiliaryDataDigest = aux
    ? sha256Hex([String(aux.toCbor()).toLowerCase()])
    : sha256Hex(["EMPTY"]);

  const vkeyCheck = verifyVkeyWitnesses(txHash, vkeyValues);

  const validityStart = body.validityStartInterval();
  const ttl = body.ttl();
  const netId = body.networkId();

  return {
    txHash,
    bodyCborHex,
    inputs,
    referenceInputs,
    collateralInputs,
    outputs,
    feeLovelace: body.fee().toString(),
    validityStartSlot: validityStart !== undefined ? String(validityStart) : null,
    ttlSlot: ttl !== undefined ? String(ttl) : null,
    networkId: netId !== undefined ? Number(netId) : null,
    requiredSigners,
    verifiedVkeySignerHashes: vkeyCheck.verifiedSignerHashes,
    invalidVkeySignaturesCount: vkeyCheck.invalidCount,
    plutusV3ScriptsCount: plutusV3Values.length,
    plutusV3ScriptsDigest,
    plutusV2ScriptsCount: plutusV2Values.length,
    plutusV2ScriptsDigest,
    plutusV1ScriptsDigest,
    nativeScriptsDigest,
    redeemersCount: redeemersValues.length,
    redeemersDigest,
    datumsCount: datumsValues.length,
    datumsDigest,
    vkeyWitnessCount: vkeyValues.length,
    bootstrapWitnessCount,
    hasAuxiliaryData,
    auxiliaryDataDigest,
    isValid: tx.isValid(),
  };
}

/**
 * Assemble a complete signed Cardano transaction from a reviewed `BuiltTx`
 * and a CIP-30 `api.signTx(unsignedTxCbor, true)` witness set CBOR (QA007-01 / QA007.01-01).
 *
 * Uses MeshJS `BuiltTx.addWitnesses()` to merge vkey/bootstrap witnesses while
 * cryptographically verifying signatures against the body, verifying every
 * required 28-byte signer key hash, and asserting byte-exact preservation of
 * all Plutus scripts, redeemers, datums, auxiliary data, inputs, outputs, and hash.
 */
export async function assembleSignedTxFromWitnessSet(params: {
  built: BuiltTx;
  witnessSetCbor: string;
}): Promise<{
  signedTxCbor: string;
  txHash: string;
  before: TxInspection;
  after: TxInspection;
}> {
  const before = inspectTransactionCbor(params.built.tx);
  const cleanWitness = params.witnessSetCbor.trim().toLowerCase();
  if (!/^[0-9a-f]{20,}$/.test(cleanWitness) || cleanWitness.length % 2 !== 0) {
    throw new TxIntegrityError(
      "INVALID_WITNESS_CBOR",
      "CIP-30 witness set must be a non-empty valid hex CBOR string.",
    );
  }

  try {
    await params.built.addWitnesses(cleanWitness);
  } catch (err) {
    throw new TxIntegrityError(
      "WITNESS_VERIFICATION_FAILED",
      `CIP-30 witness set rejected for transaction body ${before.txHash}: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (params.built.missing.length > 0 || !params.built.signedTx) {
    const missingHashes = params.built.missing.map((m) => m.keyHash).join(", ");
    throw new TxIntegrityError(
      "MISSING_REQUIRED_SIGNATURES",
      `Transaction still missing required signer witness(es): ${missingHashes || "unknown"}`,
    );
  }

  const signedTxCbor = params.built.signedTx;
  const after = inspectTransactionCbor(signedTxCbor);

  assertPreservedIntegrity(before, after, true);

  return {
    signedTxCbor,
    txHash: after.txHash,
    before,
    after,
  };
}

/**
 * Verify a candidate signed transaction CBOR against an expected preflight
 * inspection BEFORE calling `provider.submitTx()` (QA007-02 / QA007.01-01).
 *
 * Enforces exact cryptographic signature verification (Ed25519), exact required
 * signer identity matching (28-byte BLAKE2b-224 key hashes), exact content
 * digests for scripts/redeemers/datums/auxiliaryData, and Mainnet output blocking.
 */
export function verifySignedTxBeforeSubmission(params: {
  expected: TxInspection;
  signedTxCbor: string;
  authorizedNetwork: "preprod" | "devnet";
}): TxInspection {
  const actual = inspectTransactionCbor(params.signedTxCbor);
  assertPreservedIntegrity(params.expected, actual, true);

  // Enforce authorized Testnet/Devnet addresses on every output (Mainnet prohibited)
  for (const out of actual.outputs) {
    if (out.address.startsWith("addr1")) {
      throw new TxIntegrityError(
        "MAINNET_OUTPUT_PROHIBITED",
        `Transaction output targets Mainnet address (${out.address}), prohibited on ${params.authorizedNetwork}.`,
      );
    }
  }

  if (actual.networkId !== null && actual.networkId !== 0) {
    throw new TxIntegrityError(
      "MAINNET_NETWORK_ID_PROHIBITED",
      `Transaction networkId=${actual.networkId} is not Testnet/Devnet (0).`,
    );
  }

  return actual;
}

function assertPreservedIntegrity(
  expected: TxInspection,
  actual: TxInspection,
  requireWitness: boolean,
): void {
  if (actual.txHash !== expected.txHash) {
    throw new TxIntegrityError(
      "TX_HASH_MISMATCH",
      `Transaction hash mismatch: expected ${expected.txHash}, got ${actual.txHash}.`,
    );
  }
  if (actual.bodyCborHex !== expected.bodyCborHex) {
    throw new TxIntegrityError(
      "TX_BODY_MODIFIED",
      "Submitted transaction body CBOR bytes differ from reviewed/evaluated preflight body.",
    );
  }
  if (JSON.stringify(actual.inputs) !== JSON.stringify(expected.inputs)) {
    throw new TxIntegrityError("TX_INPUTS_MODIFIED", "Transaction inputs modified after review.");
  }
  if (JSON.stringify(actual.referenceInputs) !== JSON.stringify(expected.referenceInputs)) {
    throw new TxIntegrityError(
      "TX_REFERENCE_INPUTS_MODIFIED",
      "Transaction reference inputs modified after review.",
    );
  }
  if (JSON.stringify(actual.collateralInputs) !== JSON.stringify(expected.collateralInputs)) {
    throw new TxIntegrityError(
      "TX_COLLATERAL_INPUTS_MODIFIED",
      "Transaction collateral inputs modified after review.",
    );
  }
  if (JSON.stringify(actual.outputs) !== JSON.stringify(expected.outputs)) {
    throw new TxIntegrityError(
      "TX_OUTPUTS_MODIFIED",
      "Transaction outputs (recipient or amount) modified after review.",
    );
  }
  if (JSON.stringify(actual.requiredSigners) !== JSON.stringify(expected.requiredSigners)) {
    throw new TxIntegrityError(
      "TX_SIGNERS_MODIFIED",
      "Transaction required signers modified after review.",
    );
  }
  if (
    actual.plutusV3ScriptsCount !== expected.plutusV3ScriptsCount ||
    actual.plutusV3ScriptsDigest !== expected.plutusV3ScriptsDigest ||
    actual.plutusV2ScriptsCount !== expected.plutusV2ScriptsCount ||
    actual.plutusV2ScriptsDigest !== expected.plutusV2ScriptsDigest ||
    actual.plutusV1ScriptsDigest !== expected.plutusV1ScriptsDigest ||
    actual.nativeScriptsDigest !== expected.nativeScriptsDigest
  ) {
    throw new TxIntegrityError(
      "PLUTUS_SCRIPTS_MODIFIED",
      "Transaction script bytes were altered or not preserved during assembly.",
    );
  }
  if (
    actual.redeemersCount !== expected.redeemersCount ||
    actual.redeemersDigest !== expected.redeemersDigest
  ) {
    throw new TxIntegrityError(
      "REDEEMERS_MODIFIED",
      "Plutus redeemer bytes were altered or not preserved during assembly.",
    );
  }
  if (
    actual.datumsCount !== expected.datumsCount ||
    actual.datumsDigest !== expected.datumsDigest
  ) {
    throw new TxIntegrityError(
      "DATUMS_MODIFIED",
      "Plutus datum bytes were altered or not preserved during assembly.",
    );
  }
  if (
    actual.hasAuxiliaryData !== expected.hasAuxiliaryData ||
    actual.auxiliaryDataDigest !== expected.auxiliaryDataDigest ||
    actual.isValid !== expected.isValid
  ) {
    throw new TxIntegrityError(
      "AUX_OR_VALIDITY_MODIFIED",
      "Auxiliary data bytes or isValid flag altered during assembly.",
    );
  }
  if (requireWitness) {
    if (actual.invalidVkeySignaturesCount > 0) {
      throw new TxIntegrityError(
        "INVALID_WITNESS_SIGNATURE",
        `Transaction contains ${actual.invalidVkeySignaturesCount} cryptographically invalid Ed25519 vkey signature(s).`,
      );
    }
    if (actual.vkeyWitnessCount + actual.bootstrapWitnessCount === 0) {
      throw new TxIntegrityError(
        "MISSING_WITNESSES",
        "Signed transaction contains zero valid vkey/bootstrap witnesses.",
      );
    }
    // QA007.01-03: Check exact 28-byte signer identity for every requiredSigner
    const verifiedSet = new Set(actual.verifiedVkeySignerHashes);
    const missingSigners = expected.requiredSigners.filter((h) => !verifiedSet.has(h));
    if (missingSigners.length > 0) {
      throw new TxIntegrityError(
        "MISSING_REQUIRED_SIGNATURES",
        `Signed transaction missing verified Ed25519 witness for required signer hash(es): ${missingSigners.join(", ")}`,
      );
    }
  }
}

/**
 * Extract ONLY the vkey/bootstrap witness set CBOR from a signed transaction
 * (matching CIP-30 `api.signTx(tx, true)` semantics for Devnet test adapters).
 */
export function extractVkeyWitnessSetCbor(signedTxCbor: string): string {
  const tx = cst.deserializeTx(signedTxCbor);
  const fullWs = tx.witnessSet();
  const slimWs = new cst.TransactionWitnessSet();
  const vkeys = fullWs.vkeys();
  if (vkeys) slimWs.setVkeys(vkeys);
  const bootstraps = fullWs.bootstraps();
  if (bootstraps) slimWs.setBootstraps(bootstraps);
  return String(slimWs.toCbor());
}

export type DecodedCip30Utxo = {
  txHash: string;
  outputIndex: number;
  ref: string;
  address: string;
  lovelace: string;
  assets: Array<{ unit: string; quantity: string }>;
};

/**
 * Decode a genuine CIP-30 `TransactionUnspentOutput` CBOR hex string into
 * structured UTxO input ref, Bech32 address, lovelace, and native assets (QA007-05).
 */
export function decodeCip30UtxoCbor(utxoCborHex: string): DecodedCip30Utxo {
  const unspent = cst.deserializeTxUnspentOutput(utxoCborHex.trim());
  const meshUtxo = cst.fromTxUnspentOutput(unspent);
  const txHash = meshUtxo.input.txHash.toLowerCase();
  const outputIndex = meshUtxo.input.outputIndex;
  const lovelace =
    meshUtxo.output.amount.find((a) => a.unit === "lovelace")?.quantity ?? "0";
  const assets = meshUtxo.output.amount.filter((a) => a.unit !== "lovelace");
  return {
    txHash,
    outputIndex,
    ref: `${txHash}#${outputIndex}`,
    address: meshUtxo.output.address,
    lovelace,
    assets,
  };
}

/**
 * Encode a MeshJS `UTxO` into standard CIP-30 `TransactionUnspentOutput` CBOR hex.
 */
export function encodeUtxoToCip30Cbor(utxo: UTxO): string {
  return String(cst.toTxUnspentOutput(utxo).toCbor());
}
