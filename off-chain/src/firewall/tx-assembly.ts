import { cst, resolveTxHash, type BuiltTx, type UTxO } from "@meshsdk/core";

export type TxOutputSummary = {
  address: string;
  lovelace: string;
  assetUnits: string[];
};

export type TxInspection = {
  txHash: string;
  bodyCborHex: string;
  inputs: string[];
  outputs: TxOutputSummary[];
  feeLovelace: string;
  requiredSigners: string[];
  plutusV3ScriptsCount: number;
  plutusV2ScriptsCount: number;
  redeemersCount: number;
  datumsCount: number;
  vkeyWitnessCount: number;
  bootstrapWitnessCount: number;
  hasAuxiliaryData: boolean;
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

/**
 * Deserialize a Cardano transaction CBOR hex string into verifiable structural
 * components (body CBOR bytes, hash, inputs, outputs, fee, required signers,
 * scripts, redeemers, datums, auxiliary data, and witness counts).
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
  const bodyCborHex = String(body.toCbor()).toLowerCase();
  const txHash = resolveTxHash(clean).toLowerCase();

  const inputs = body
    .inputs()
    .values()
    .map((inp) => `${String(inp.transactionId()).toLowerCase()}#${inp.index()}`);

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

  const requiredSigners = (body.requiredSigners()?.values() ?? [])
    .map((h) => {
      const raw: unknown = h;
      if (typeof raw === "string") return raw.toLowerCase();
      const obj = raw as { value?: () => string; toHex?: () => string; toCbor?: () => string };
      return String(obj.value?.() ?? obj.toHex?.() ?? obj.toCbor?.() ?? raw).toLowerCase();
    })
    .sort();

  const ws = tx.witnessSet();
  const plutusV3ScriptsCount = ws.plutusV3Scripts()?.values().length ?? 0;
  const plutusV2ScriptsCount = ws.plutusV2Scripts()?.values().length ?? 0;
  const redeemersCount = ws.redeemers()?.values().length ?? 0;
  const datumsCount = ws.plutusData()?.values().length ?? 0;
  const vkeyWitnessCount = ws.vkeys()?.values().length ?? 0;
  const bootstrapWitnessCount = ws.bootstraps()?.values().length ?? 0;

  return {
    txHash,
    bodyCborHex,
    inputs,
    outputs,
    feeLovelace: body.fee().toString(),
    requiredSigners,
    plutusV3ScriptsCount,
    plutusV2ScriptsCount,
    redeemersCount,
    datumsCount,
    vkeyWitnessCount,
    bootstrapWitnessCount,
    hasAuxiliaryData: tx.auxiliaryData() !== undefined,
    isValid: tx.isValid(),
  };
}

/**
 * Assemble a complete signed Cardano transaction from a reviewed `BuiltTx`
 * and a CIP-30 `api.signTx(unsignedTxCbor, true)` witness set CBOR (QA007-01).
 *
 * Uses MeshJS `BuiltTx.addWitnesses()` to merge vkey/bootstrap witnesses while
 * cryptographically verifying signatures against the body and preserving all
 * Plutus scripts, redeemers, datums, auxiliary data, required signers, and hash.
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
 * inspection BEFORE calling `provider.submitTx()` (QA007-02).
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
  if (actual.plutusV3ScriptsCount !== expected.plutusV3ScriptsCount) {
    throw new TxIntegrityError(
      "PLUTUS_SCRIPTS_MODIFIED",
      "Plutus V3 scripts were not preserved during transaction assembly.",
    );
  }
  if (actual.redeemersCount !== expected.redeemersCount) {
    throw new TxIntegrityError(
      "REDEEMERS_MODIFIED",
      "Plutus redeemers were not preserved during transaction assembly.",
    );
  }
  if (actual.datumsCount !== expected.datumsCount) {
    throw new TxIntegrityError(
      "DATUMS_MODIFIED",
      "Plutus datums were not preserved during transaction assembly.",
    );
  }
  if (actual.hasAuxiliaryData !== expected.hasAuxiliaryData || actual.isValid !== expected.isValid) {
    throw new TxIntegrityError(
      "AUX_OR_VALIDITY_MODIFIED",
      "Auxiliary data or isValid flag altered during assembly.",
    );
  }
  if (requireWitness && actual.vkeyWitnessCount + actual.bootstrapWitnessCount === 0) {
    throw new TxIntegrityError(
      "MISSING_WITNESSES",
      "Signed transaction contains zero vkey/bootstrap witnesses.",
    );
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
