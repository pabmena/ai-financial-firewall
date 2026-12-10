import type { BuiltTx, IFetcher } from "@meshsdk/core";

import { classifyError, type ClassifiedError } from "./errors.js";

export type TxLifecycleState =
  | "BUILT"
  | "EVALUATED"
  | "AWAITING_SIGNATURE"
  | "SIGNED"
  | "SUBMITTED"
  | "CONFIRMED"
  | "INDEXED"
  | "REJECTED"
  | "TIMEOUT"
  | "UNKNOWN";

export type TxLifecycleEvent = {
  state: TxLifecycleState;
  timestampUtc: string;
  detail?: string;
};

export type TxLifecycleReport = {
  state: TxLifecycleState;
  txHash: string;
  blockHash?: string;
  blockHeight?: number;
  slot?: string;
  feeLovelace?: string;
  validContract?: boolean;
  error?: ClassifiedError;
  history: TxLifecycleEvent[];
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function pushState(
  history: TxLifecycleEvent[],
  state: TxLifecycleState,
  detail?: string,
): void {
  history.push({ state, timestampUtc: new Date().toISOString(), detail });
}

/**
 * Bounded, backoff-aware transaction submission and confirmation manager.
 *
 * Distinguishes submission from confirmation and indexer propagation, handles
 * transient HTTP 429/5xx responses without blind resubmission, and reconciles
 * by TXID before ever reporting timeout or failure.
 */
export async function executeTxLifecycle(params: {
  built: BuiltTx;
  provider: IFetcher;
  /** Optional address + asset unit to confirm indexer UTxO propagation. */
  expectedIndexedAddress?: string;
  expectedIndexedAssetUnit?: string;
  /** Optional payer address to ensure change UTxO is also indexed before next tx. */
  expectedPayerAddress?: string;
  maxPolls?: number;
  initialDelayMs?: number;
  maxDelayMs?: number;
}): Promise<TxLifecycleReport> {
  const history: TxLifecycleEvent[] = [];
  const txHash = params.built.txHash;
  pushState(history, "BUILT", txHash);
  pushState(history, "EVALUATED");
  pushState(history, "AWAITING_SIGNATURE");

  try {
    await params.built.sign();
    pushState(history, "SIGNED");
  } catch (err) {
    const classified = classifyError(err);
    pushState(history, "REJECTED", classified.sanitizedMessage);
    return { state: "REJECTED", txHash, error: classified, history };
  }

  let submitError: ClassifiedError | undefined;
  try {
    await params.built.submit();
    pushState(history, "SUBMITTED");
  } catch (err) {
    const classified = classifyError(err);
    // On timeout/provider error, reconcile TXID on-chain before assuming rejection
    if (
      classified.category === "NETWORK_TIMEOUT" ||
      classified.category === "PROVIDER_ERROR"
    ) {
      submitError = classified;
      pushState(
        history,
        "UNKNOWN",
        `Submit returned ${classified.category}; checking chain by TXID before concluding.`,
      );
    } else {
      pushState(history, "REJECTED", classified.sanitizedMessage);
      return { state: "REJECTED", txHash, error: classified, history };
    }
  }

  const maxPolls = params.maxPolls ?? 45;
  const initialDelayMs = params.initialDelayMs ?? 4_000;
  const maxDelayMs = params.maxDelayMs ?? 12_000;
  let delayMs = initialDelayMs;

  let blockHash: string | undefined;
  let blockHeight: number | undefined;
  let slot: string | undefined;
  let feeLovelace: string | undefined;
  let validContract: boolean | undefined;

  for (let attempt = 1; attempt <= maxPolls; attempt++) {
    await sleep(delayMs);
    try {
      const txInfo = await params.provider.fetchTxInfo(txHash);
      if (txInfo && txInfo.hash) {
        blockHash = txInfo.block || undefined;
        blockHeight =
          (txInfo as { blockHeight?: number }).blockHeight ?? undefined;
        slot = txInfo.slot || undefined;
        feeLovelace = txInfo.fees || undefined;
        validContract =
          (txInfo as { validContract?: boolean }).validContract ?? undefined;

        if (!history.some((e) => e.state === "CONFIRMED")) {
          pushState(
            history,
            "CONFIRMED",
            `block=${blockHash ?? "n/a"} height=${blockHeight ?? "n/a"}`,
          );
        }

        if (params.expectedIndexedAddress) {
          const utxos = await params.provider.fetchAddressUTxOs(
            params.expectedIndexedAddress,
            params.expectedIndexedAssetUnit,
          );
          const indexed = utxos.some((u) => u.input.txHash === txHash);
          let payerReady = true;
          if (indexed && params.expectedPayerAddress) {
            const payerUtxos = await params.provider.fetchAddressUTxOs(
              params.expectedPayerAddress,
            );
            payerReady = payerUtxos.some((u) => u.input.txHash === txHash);
          }
          if (indexed && payerReady) {
            pushState(history, "INDEXED", params.expectedIndexedAddress);
            return {
              state: "INDEXED",
              txHash,
              blockHash,
              blockHeight,
              slot,
              feeLovelace,
              validContract,
              history,
            };
          }
        } else {
          const outputs = await params.provider.fetchUTxOs(txHash);
          if (outputs.length > 0) {
            pushState(history, "INDEXED", `outputs=${outputs.length}`);
            return {
              state: "INDEXED",
              txHash,
              blockHash,
              blockHeight,
              slot,
              feeLovelace,
              validContract,
              history,
            };
          }
        }
      }
    } catch (pollErr) {
      const c = classifyError(pollErr);
      if (c.category === "PROVIDER_ERROR") {
        // Respect rate-limit / transient 5xx with bounded backoff
        delayMs = Math.min(Math.round(delayMs * 1.5), maxDelayMs);
      }
    }
    delayMs = Math.min(Math.round(delayMs * 1.15), maxDelayMs);
  }

  if (history.some((e) => e.state === "CONFIRMED")) {
    return {
      state: "CONFIRMED",
      txHash,
      blockHash,
      blockHeight,
      slot,
      feeLovelace,
      validContract,
      history,
    };
  }

  pushState(history, "TIMEOUT", submitError?.sanitizedMessage ?? "Confirmation window elapsed");
  return {
    state: "TIMEOUT",
    txHash,
    error: submitError ?? {
      category: "NETWORK_TIMEOUT",
      sanitizedMessage: `Transaction ${txHash} was not confirmed within ${maxPolls} polling cycles`,
    },
    history,
  };
}
