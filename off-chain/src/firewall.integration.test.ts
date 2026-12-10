import { existsSync, writeFileSync } from "node:fs";

import { config as loadDotenv } from "dotenv";
import {
  deserializeAddress,
  MeshWallet,
  YaciProvider,
  type BuiltTx,
  type UTxO,
} from "@meshsdk/core";
import { describe, expect, it } from "vitest";

import { hasBundledBlueprint } from "./contract.js";
import {
  DEFAULT_STATE_TOKEN_NAME_HEX,
  expectClassifiedRejection,
  FinancialFirewallContract,
  utxoLovelace,
  type FirewallConfig,
  type VaultDatum,
} from "./firewall/index.js";
import { AdversarialFirewallBuilder } from "./firewall/testing.js";
import { resolveNetwork, waitForTx, waitUntil } from "./node.js";
import { launchSettings, ProtocolSettings } from "./settings.js";

for (const path of ["../.env", ".env.local", ".env"]) {
  if (existsSync(path)) loadDotenv({ path, override: false });
}

const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
const adminUrl = (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim();
const canRun = indexerUrl !== "" && hasBundledBlueprint();

const ADA = 1_000_000n;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

type StepRecord = {
  step: string;
  controlIds: string[];
  operation: string;
  expected: "PASS" | "REJECT";
  actual: "PASS" | "REJECT";
  rejectLayer?: "VALIDATOR_PHASE2" | "LEDGER_PHASE1";
  txHash?: string;
  inputUtxo?: string;
  outputUtxo?: string;
  epochBefore?: string;
  epochAfter?: string;
  capitalBeforeLovelace?: string;
  capitalAfterLovelace?: string;
  budgetBeforeLovelace?: string;
  budgetAfterLovelace?: string;
  feeLovelace?: string;
  detail?: string;
};

async function createIndependentWallet(provider: YaciProvider): Promise<{
  wallet: MeshWallet;
  address: string;
  keyHash: string;
}> {
  const brewed = MeshWallet.brew();
  const words = Array.isArray(brewed) ? brewed : String(brewed).split(" ");
  const wallet = new MeshWallet({
    networkId: 0,
    fetcher: provider,
    submitter: provider,
    key: { type: "mnemonic", words },
  });
  await wallet.init();
  const address = await wallet.getChangeAddress();
  const { pubKeyHash } = deserializeAddress(address);
  return { wallet, address, keyHash: pubKeyHash };
}

async function topupWithRetry(
  provider: YaciProvider,
  address: string,
  adaAmount: string,
  attempts = 12,
): Promise<void> {
  let lastErr: unknown;
  for (let i = 1; i <= attempts; i++) {
    try {
      await provider.addressTopup(address, adaAmount);
      return;
    } catch (err) {
      lastErr = err;
      await wait(2500);
    }
  }
  throw lastErr;
}

async function poll<T>(
  fn: () => Promise<T>,
  ok: (v: T) => boolean,
  tries = 60,
  ms = 1000,
): Promise<T> {
  let last!: T;
  for (let i = 0; i < tries; i++) {
    last = await fn();
    if (ok(last)) return last;
    await wait(ms);
  }
  throw new Error("Timed out waiting for Devnet state convergence");
}

async function signAndSubmit(built: BuiltTx): Promise<string> {
  await built.sign();
  await built.submit();
  return built.txHash;
}

async function fetchTxFee(provider: YaciProvider, txHash: string): Promise<string> {
  try {
    const txInfo = (await provider.get(`txs/${txHash}`)) as { fees?: string | number };
    return txInfo?.fees !== undefined ? String(txInfo.fees) : "unknown";
  } catch {
    return "unknown";
  }
}

async function sumAddressLovelace(provider: YaciProvider, address: string): Promise<bigint> {
  try {
    const utxos = await provider.fetchAddressUTxOs(address);
    return utxos.reduce((acc, u) => acc + utxoLovelace(u), 0n);
  } catch {
    return 0n;
  }
}

async function waitForVaultTx(
  contract: FinancialFirewallContract,
  config: FirewallConfig,
  expectedTxHash: string,
): Promise<{ utxo: UTxO; datum: VaultDatum; lovelace: bigint }> {
  return poll(
    async () => {
      try {
        return await contract.findVaultUtxo(config);
      } catch {
        return null;
      }
    },
    (res): res is { utxo: UTxO; datum: VaultDatum; lovelace: bigint } =>
      res !== null && res.utxo.input.txHash === expectedTxHash,
    90,
    1000,
  ) as Promise<{ utxo: UTxO; datum: VaultDatum; lovelace: bigint }>;
}

// Uses strict expectClassifiedRejection from ./firewall/errors.ts (closes RUN005 OBS01).

(canRun ? describe : describe.skip)(
  "AI Financial Firewall (C11 V4) on local Yaci Devnet",
  () => {
    it(
      "enforces MAOB 1000/100 ADA, independent roles, ContractsLibrary Settings pause, concurrency, and terminal recovery",
      async () => {
        const provider = new YaciProvider(indexerUrl, adminUrl);

        // 5 cryptographically independent wallets (separate random mnemonics)
        const operator = await createIndependentWallet(provider);
        const renewal = await createIndependentWallet(provider);
        const recovery = await createIndependentWallet(provider);
        const recoveryDest = await createIndependentWallet(provider);
        const recipient = await createIndependentWallet(provider);

        expect(
          new Set([
            operator.keyHash,
            renewal.keyHash,
            recovery.keyHash,
            recoveryDest.keyHash,
            recipient.keyHash,
          ]).size,
        ).toBe(5);

        // Stagger initial faucet calls by 12s so sibling scaffold suite finishes
        // its unretried top-ups cleanly against Yaci DevKit's single faucet UTxO.
        await wait(12_000);

        // Fund operational wallets from Yaci faucet (external fee + capital UTxOs)
        // Uses retry backoff to tolerate parallel faucet calls from sibling suites.
        await topupWithRetry(provider, renewal.address, "10"); // collateral
        await topupWithRetry(provider, renewal.address, "1500"); // capital + settings
        await topupWithRetry(provider, renewal.address, "500"); // fees & anchor

        await topupWithRetry(provider, operator.address, "10"); // collateral
        await topupWithRetry(provider, operator.address, "200"); // fees + 50 ADA deposit
        await topupWithRetry(provider, operator.address, "100"); // extra fee UTxO

        await topupWithRetry(provider, recovery.address, "10"); // collateral
        await topupWithRetry(provider, recovery.address, "100"); // recovery fees

        await poll(
          () => provider.fetchAddressUTxOs(renewal.address),
          (u) => u.length >= 3,
        );
        await poll(
          () => provider.fetchAddressUTxOs(operator.address),
          (u) => u.length >= 3,
        );
        await poll(
          () => provider.fetchAddressUTxOs(recovery.address),
          (u) => u.length >= 2,
        );

        const network = await resolveNetwork(
          {
            network: "preprod",
            networkId: 0,
            provider: { kind: "yaci", url: indexerUrl, adminUrl },
            mnemonic: [],
          },
          provider,
        );

        // 1. Launch ContractsLibrary Settings controlled by Renewal Authority (NOT Operator)
        const settingsInput = { provider, wallet: renewal.wallet, network };
        const settingsLaunch = await launchSettings({ ...settingsInput, applyDelay: 0 });
        const settingsLaunchTx = await signAndSubmit(settingsLaunch.built);
        await waitForTx(provider, settingsLaunchTx);
        const settings = new ProtocolSettings({
          ...settingsInput,
          deployment: settingsLaunch.deployment,
        });
        expect(await settings.read()).toEqual({ paused: false, pending: null });
        const liveSettings = await settings.fetch();

        // Pick one-shot seed UTxO from Renewal Authority wallet
        const renewalUtxos = await provider.fetchAddressUTxOs(renewal.address);
        const seedUtxo = renewalUtxos.find((u) => utxoLovelace(u) >= 100n * ADA) ?? renewalUtxos[0];
        expect(seedUtxo).toBeDefined();

        const config: FirewallConfig = {
          seedUtxo: {
            txHash: seedUtxo!.input.txHash,
            outputIndex: seedUtxo!.input.outputIndex,
          },
          stateTokenNameHex: DEFAULT_STATE_TOKEN_NAME_HEX,
          operator: { kind: "key", hash: operator.keyHash },
          renewalAuthority: { kind: "key", hash: renewal.keyHash },
          recoveryAuthority: { kind: "key", hash: recovery.keyHash },
          recoveryDestination: recoveryDest.address,
          settingsPolicyId: settings.ref.policyId,
          settingsTokenNameHex: settings.ref.tokenName,
        };

        const firewall = new FinancialFirewallContract({ provider, network });
        const adversarial = new AdversarialFirewallBuilder({ provider, network });
        const scripts = firewall.getScripts(config);
        expect(scripts.policyId).toBe(scripts.scriptHash);

        const records: StepRecord[] = [];

        // CP002 (Negative): Operator alone cannot initialize
        const opUtxos = await provider.fetchAddressUTxOs(operator.address);
        const cp002 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialInitialize({
              config: {
                ...config,
                seedUtxo: {
                  txHash: opUtxos[0].input.txHash,
                  outputIndex: opUtxos[0].input.outputIndex,
                },
              },
              payerWallet: operator.wallet,
              seedUtxo: opUtxos[0],
              capitalLovelace: 100n * ADA,
              initialBudgetLovelace: 10n * ADA,
              overrideSigner: config.operator,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "00_Init_Unauthorized",
          controlIds: ["CP002"],
          operation: "Initialize (by Operator)",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          detail: cp002.sanitizedMessage.slice(0, 220),
        });

        // 2. Initialize: 1,000 ADA capital / 100 ADA MAOB (CP001, CP005)
        const initRes = await firewall.buildInitialize({
          config,
          payerWallet: renewal.wallet,
          seedUtxo: seedUtxo!,
          capitalLovelace: 1000n * ADA,
          initialBudgetLovelace: 100n * ADA,
        });
        const initTxHash = await signAndSubmit(initRes.built);
        await waitForTx(provider, initTxHash);
        let vault = await waitForVaultTx(firewall, config, initTxHash);
        expect(vault.lovelace).toBe(1000n * ADA);
        expect(vault.datum).toEqual({
          stateVersion: 1n,
          epoch: 1n,
          initialBudget: 100n * ADA,
          remainingBudget: 100n * ADA,
        });
        records.push({
          step: "01_Initialize",
          controlIds: ["CP001", "CP005"],
          operation: "Initialize 1000 ADA / 100 ADA MAOB",
          expected: "PASS",
          actual: "PASS",
          txHash: initTxHash,
          inputUtxo: `${seedUtxo!.input.txHash}#${seedUtxo!.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "0",
          epochAfter: "1",
          capitalBeforeLovelace: "0",
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, initTxHash),
        });

        // 3. Spend 01: 40 ADA -> capital 960 ADA, remaining 60 ADA (CP010, CP016)
        const s1Prev = vault;
        const s1 = await firewall.buildSpend({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: s1Prev.utxo,
          debitLovelace: 40n * ADA,
          recipientAddress: recipient.address,
          settingsUtxo: liveSettings.utxo,
        });
        const s1Tx = await signAndSubmit(s1.built);
        await waitForTx(provider, s1Tx);
        vault = await waitForVaultTx(firewall, config, s1Tx);
        expect(vault.lovelace).toBe(960n * ADA);
        expect(vault.datum.remainingBudget).toBe(60n * ADA);
        records.push({
          step: "02_Spend_01_40ADA",
          controlIds: ["CP010", "CP016", "CP033"],
          operation: "Spend 40 ADA (Epoch 1)",
          expected: "PASS",
          actual: "PASS",
          txHash: s1Tx,
          inputUtxo: `${s1Prev.utxo.input.txHash}#${s1Prev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: s1Prev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: s1Prev.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, s1Tx),
        });

        // Negative CP014 (wrong signer) & CP015 (inconsistent declared_debit)
        const cp014 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialSpend({
              config,
              payerWallet: renewal.wallet,
              vaultUtxo: vault.utxo,
              debitLovelace: 10n * ADA,
              recipientAddress: recipient.address,
              settingsUtxo: liveSettings.utxo,
              overrideSigner: config.renewalAuthority,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "02b_Spend_WrongSigner",
          controlIds: ["CP014"],
          operation: "Spend signed by Renewal instead of Operator",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: vault.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          detail: cp014.sanitizedMessage.slice(0, 220),
        });

        const cp015 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialSpend({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              debitLovelace: 20n * ADA,
              recipientAddress: recipient.address,
              settingsUtxo: liveSettings.utxo,
              overrideDeclaredDebit: 5n * ADA,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "02c_Spend_InconsistentDeclaredDebit",
          controlIds: ["CP015"],
          operation: "Spend claiming 5 ADA declared_debit for 20 ADA debit",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: vault.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          detail: cp015.sanitizedMessage.slice(0, 220),
        });

        // 4. Spend 02: 35 ADA -> capital 925 ADA, remaining 25 ADA (CP010)
        const s2Prev = vault;
        const s2 = await firewall.buildSpend({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: s2Prev.utxo,
          debitLovelace: 35n * ADA,
          recipientAddress: recipient.address,
          settingsUtxo: liveSettings.utxo,
        });
        const s2Tx = await signAndSubmit(s2.built);
        await waitForTx(provider, s2Tx);
        vault = await waitForVaultTx(firewall, config, s2Tx);
        expect(vault.lovelace).toBe(925n * ADA);
        expect(vault.datum.remainingBudget).toBe(25n * ADA);
        records.push({
          step: "03_Spend_02_35ADA",
          controlIds: ["CP010"],
          operation: "Spend 35 ADA (Epoch 1)",
          expected: "PASS",
          actual: "PASS",
          txHash: s2Tx,
          inputUtxo: `${s2Prev.utxo.input.txHash}#${s2Prev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: s2Prev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: s2Prev.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, s2Tx),
        });

        // 5. Spend 03: 30 ADA -> MUST REJECT (exceeds 25 ADA remaining) (CP012)
        const cp012 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialSpend({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              debitLovelace: 30n * ADA,
              recipientAddress: recipient.address,
              settingsUtxo: liveSettings.utxo,
              overrideNextDatum: {
                ...vault.datum,
                remainingBudget: 0n,
              },
            }),
          "VALIDATOR_PHASE2",
        );
        const afterCp012 = await firewall.findVaultUtxo(config);
        expect(afterCp012.lovelace).toBe(925n * ADA);
        expect(afterCp012.datum.remainingBudget).toBe(25n * ADA);
        records.push({
          step: "04_Spend_03_30ADA_Rejected",
          controlIds: ["CP012"],
          operation: "Spend 30 ADA when 25 ADA remaining",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: "925000000",
          capitalAfterLovelace: afterCp012.lovelace.toString(),
          budgetBeforeLovelace: "25000000",
          budgetAfterLovelace: afterCp012.datum.remainingBudget.toString(),
          detail: cp012.sanitizedMessage.slice(0, 220),
        });

        // 6. Spend 04: 25 ADA (exact remaining -> 0) + Concurrent competing Spend on same UTxO (CP011, CP038)
        const s4Prev = vault;
        const s4Primary = await firewall.buildSpend({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: s4Prev.utxo,
          debitLovelace: 25n * ADA,
          recipientAddress: recipient.address,
          settingsUtxo: liveSettings.utxo,
        });
        const s4Competing = await firewall.buildSpend({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: s4Prev.utxo,
          debitLovelace: 10n * ADA,
          recipientAddress: recipient.address,
          settingsUtxo: liveSettings.utxo,
        });
        await s4Primary.built.sign();
        await s4Competing.built.sign();

        await s4Primary.built.submit();
        const s4Tx = s4Primary.built.txHash;
        await waitForTx(provider, s4Tx);
        vault = await waitForVaultTx(firewall, config, s4Tx);
        expect(vault.lovelace).toBe(900n * ADA);
        expect(vault.datum.remainingBudget).toBe(0n);

        // Submit pre-signed competing tx referencing the already-consumed vault UTxO
        const cp038 = await expectClassifiedRejection(
          () => s4Competing.built.submit(),
          "LEDGER_PHASE1",
        );
        records.push({
          step: "05_Spend_04_25ADA_Exact",
          controlIds: ["CP011"],
          operation: "Spend 25 ADA (exact remaining budget -> 0)",
          expected: "PASS",
          actual: "PASS",
          txHash: s4Tx,
          inputUtxo: `${s4Prev.utxo.input.txHash}#${s4Prev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: s4Prev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: s4Prev.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, s4Tx),
        });
        records.push({
          step: "05b_Concurrent_Spend_SameUTxO",
          controlIds: ["CP038"],
          operation: "Competing pre-signed Spend 10 ADA on consumed vault UTxO",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "LEDGER_PHASE1",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: "0",
          detail: cp038.sanitizedMessage.slice(0, 220),
        });

        // Epoch 1 reconciliation check: recipient received 40 + 35 + 25 = 100 ADA, vault = 900 ADA, budget = 0
        expect(await sumAddressLovelace(provider, recipient.address)).toBe(100n * ADA);

        // 7. Spend 05: 1 ADA when remaining = 0 -> MUST REJECT (CP013)
        const cp013 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialSpend({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              debitLovelace: 1n * ADA,
              recipientAddress: recipient.address,
              settingsUtxo: liveSettings.utxo,
              overrideNextDatum: { ...vault.datum, remainingBudget: 0n },
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "06_Spend_05_1ADA_Exhausted",
          controlIds: ["CP013"],
          operation: "Spend 1 ADA with remaining budget = 0",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: "0",
          detail: cp013.sanitizedMessage.slice(0, 220),
        });

        // 8. Operator attempts RenewBudget -> MUST REJECT (CP022)
        const cp022 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialRenewBudget({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              newBudgetLovelace: 200n * ADA,
              overrideSigner: config.operator,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "07_Renew_ByOperator_Rejected",
          controlIds: ["CP022"],
          operation: "RenewBudget 200 ADA attempted by Operator",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: "0",
          detail: cp022.sanitizedMessage.slice(0, 220),
        });

        // 9. Deposit: negative inflation attempt (CP026) then valid +50 ADA deposit (CP025)
        const cp026 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialDeposit({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              depositLovelace: 50n * ADA,
              signerCredential: config.operator,
              overrideNextDatum: { ...vault.datum, remainingBudget: 50n * ADA },
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "08a_Deposit_BudgetInflation_Rejected",
          controlIds: ["CP026"],
          operation: "Deposit 50 ADA attempting to increase remaining budget",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: "0",
          detail: cp026.sanitizedMessage.slice(0, 220),
        });

        const depPrev = vault;
        const dep = await firewall.buildDeposit({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: depPrev.utxo,
          depositLovelace: 50n * ADA,
          signerCredential: config.operator,
        });
        const depTx = await signAndSubmit(dep.built);
        await waitForTx(provider, depTx);
        vault = await waitForVaultTx(firewall, config, depTx);
        expect(vault.lovelace).toBe(950n * ADA);
        expect(vault.datum.remainingBudget).toBe(0n);
        expect(vault.datum.epoch).toBe(1n);
        records.push({
          step: "08b_Deposit_50ADA",
          controlIds: ["CP025"],
          operation: "Deposit 50 ADA (budget remains 0)",
          expected: "PASS",
          actual: "PASS",
          txHash: depTx,
          inputUtxo: `${depPrev.utxo.input.txHash}#${depPrev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "1",
          epochAfter: "1",
          capitalBeforeLovelace: depPrev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: "0",
          feeLovelace: await fetchTxFee(provider, depTx),
        });

        // 10. Independent Renewal to Epoch 2 with 80 ADA MAOB (CP021)
        const renPrev = vault;
        const ren = await firewall.buildRenewBudget({
          config,
          payerWallet: renewal.wallet,
          vaultUtxo: renPrev.utxo,
          newBudgetLovelace: 80n * ADA,
        });
        const renTx = await signAndSubmit(ren.built);
        await waitForTx(provider, renTx);
        vault = await waitForVaultTx(firewall, config, renTx);
        expect(vault.lovelace).toBe(950n * ADA);
        expect(vault.datum).toEqual({
          stateVersion: 1n,
          epoch: 2n,
          initialBudget: 80n * ADA,
          remainingBudget: 80n * ADA,
        });
        records.push({
          step: "09_RenewBudget_Epoch2_80ADA",
          controlIds: ["CP021"],
          operation: "Independent RenewBudget -> Epoch 2 (80 ADA MAOB)",
          expected: "PASS",
          actual: "PASS",
          txHash: renTx,
          inputUtxo: `${renPrev.utxo.input.txHash}#${renPrev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "1",
          epochAfter: "2",
          capitalBeforeLovelace: renPrev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: "0",
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, renTx),
        });

        // 11. Epoch 2 Spend: 20 ADA -> capital 930 ADA, remaining 60 ADA (CP010)
        const s5Prev = vault;
        const s5 = await firewall.buildSpend({
          config,
          payerWallet: operator.wallet,
          vaultUtxo: s5Prev.utxo,
          debitLovelace: 20n * ADA,
          recipientAddress: recipient.address,
          settingsUtxo: liveSettings.utxo,
        });
        const s5Tx = await signAndSubmit(s5.built);
        await waitForTx(provider, s5Tx);
        vault = await waitForVaultTx(firewall, config, s5Tx);
        expect(vault.lovelace).toBe(930n * ADA);
        expect(vault.datum.remainingBudget).toBe(60n * ADA);
        expect(vault.datum.epoch).toBe(2n);
        records.push({
          step: "10_Spend_Epoch2_20ADA",
          controlIds: ["CP010", "CP039"],
          operation: "Spend 20 ADA in Epoch 2",
          expected: "PASS",
          actual: "PASS",
          txHash: s5Tx,
          inputUtxo: `${s5Prev.utxo.input.txHash}#${s5Prev.utxo.input.outputIndex}`,
          outputUtxo: `${vault.utxo.input.txHash}#${vault.utxo.input.outputIndex}`,
          epochBefore: "2",
          epochAfter: "2",
          capitalBeforeLovelace: s5Prev.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: s5Prev.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          feeLovelace: await fetchTxFee(provider, s5Tx),
        });

        // 12. ContractsLibrary Settings Pause -> blocks ordinary Spend (CP037), does NOT block Recover
        const pauseProp = await settings.proposePaused(true);
        const pausePropTx = await signAndSubmit(pauseProp.built);
        await waitForTx(provider, pausePropTx);
        await waitUntil(provider, pauseProp.applyAfter);
        const pauseApplyTx = await signAndSubmit(await settings.apply());
        await waitForTx(provider, pauseApplyTx);
        const pausedSettings = await settings.fetch();
        expect(pausedSettings.state.paused).toBe(true);

        const cp037 = await expectClassifiedRejection(
          () =>
            firewall.buildSpend({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              debitLovelace: 10n * ADA,
              recipientAddress: recipient.address,
              settingsUtxo: pausedSettings.utxo,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "11_Settings_Pause_Blocks_Spend",
          controlIds: ["CP037"],
          operation: "ContractsLibrary Settings pause=true blocks ordinary Spend",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          txHash: pauseApplyTx,
          epochBefore: "2",
          epochAfter: "2",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: vault.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          detail: cp037.sanitizedMessage.slice(0, 220),
        });

        // 13. Negative Recover checks: by Operator (CP028) & wrong destination (CP029)
        const cp028 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialRecover({
              config,
              payerWallet: operator.wallet,
              vaultUtxo: vault.utxo,
              overrideSigner: config.operator,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "12a_Recover_ByOperator_Rejected",
          controlIds: ["CP028"],
          operation: "Recover attempted by Operator",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "2",
          epochAfter: "2",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: vault.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          detail: cp028.sanitizedMessage.slice(0, 220),
        });

        const cp029 = await expectClassifiedRejection(
          () =>
            adversarial.buildAdversarialRecover({
              config,
              payerWallet: recovery.wallet,
              vaultUtxo: vault.utxo,
              overrideDestination: recipient.address,
            }),
          "VALIDATOR_PHASE2",
        );
        records.push({
          step: "12b_Recover_WrongDestination_Rejected",
          controlIds: ["CP029"],
          operation: "Recover redirected to unauthorized address",
          expected: "REJECT",
          actual: "REJECT",
          rejectLayer: "VALIDATOR_PHASE2",
          epochBefore: "2",
          epochAfter: "2",
          capitalBeforeLovelace: vault.lovelace.toString(),
          capitalAfterLovelace: vault.lovelace.toString(),
          budgetBeforeLovelace: vault.datum.remainingBudget.toString(),
          budgetAfterLovelace: vault.datum.remainingBudget.toString(),
          detail: cp029.sanitizedMessage.slice(0, 220),
        });

        // 14. Terminal Recovery while Settings is PAUSED (CP027, CP030, CP032, CP040)
        const recPrev = vault;
        const rec = await firewall.buildRecover({
          config,
          payerWallet: recovery.wallet,
          vaultUtxo: recPrev.utxo,
        });
        const recTx = await signAndSubmit(rec.built);
        await waitForTx(provider, recTx);

        // Verify 100% of remaining 930 ADA arrived at authorized recovery destination
        const destBalance = await poll(
          () => sumAddressLovelace(provider, recoveryDest.address),
          (bal) => bal === 930n * ADA,
          60,
          1000,
        );
        expect(destBalance).toBe(930n * ADA);

        // Verify vault NFT is burned and no authenticated vault UTxO remains
        const remainingVaultUtxos = await provider.fetchAddressUTxOs(
          scripts.vaultAddress,
          scripts.stateAssetUnit,
        );
        expect(remainingVaultUtxos.length).toBe(0);

        // Verify total recipient payouts across Epoch 1 (100 ADA) + Epoch 2 (20 ADA) = 120 ADA
        const totalRecipient = await sumAddressLovelace(provider, recipient.address);
        expect(totalRecipient).toBe(120n * ADA);

        // Conservation reconciliation: 1000 (init) + 50 (deposit) - 100 (E1) - 20 (E2) = 930 ADA recovered
        expect(1000n * ADA + 50n * ADA - totalRecipient).toBe(destBalance);

        records.push({
          step: "13_Recover_Terminal_930ADA",
          controlIds: ["CP027", "CP030", "CP032", "CP040"],
          operation: "Terminal Recover 930 ADA to recovery_destination (while Settings paused) + Burn NFT",
          expected: "PASS",
          actual: "PASS",
          txHash: recTx,
          inputUtxo: `${recPrev.utxo.input.txHash}#${recPrev.utxo.input.outputIndex}`,
          outputUtxo: `${recTx}#0 (burned NFT; 930 ADA at recovery_destination)`,
          epochBefore: "2",
          epochAfter: "CLOSED",
          capitalBeforeLovelace: recPrev.lovelace.toString(),
          capitalAfterLovelace: "0",
          budgetBeforeLovelace: recPrev.datum.remainingBudget.toString(),
          budgetAfterLovelace: "0",
          feeLovelace: await fetchTxFee(provider, recTx),
        });

        // Write sanitized primary Devnet E2E evidence JSON (no mnemonics/secrets)
        const evidenceOut =
          process.env.RUN005_EVIDENCE_OUT ?? "/tmp/run005_devnet_e2e_evidence.json";
        writeFileSync(
          evidenceOut,
          JSON.stringify(
            {
              generatedAtUtc: new Date().toISOString(),
              policyId: scripts.policyId,
              scriptHash: scripts.scriptHash,
              vaultAddress: scripts.vaultAddress,
              stateAssetUnit: scripts.stateAssetUnit,
              settingsPolicyId: settings.ref.policyId,
              settingsLaunchTx,
              settingsPauseProposeTx: pausePropTx,
              settingsPauseApplyTx: pauseApplyTx,
              roles: {
                operatorKeyHash: operator.keyHash,
                renewalKeyHash: renewal.keyHash,
                recoveryKeyHash: recovery.keyHash,
                recoveryDestinationAddress: recoveryDest.address,
                recipientAddress: recipient.address,
                distinctKeyCount: 5,
              },
              reconciliation: {
                initialCapitalLovelace: (1000n * ADA).toString(),
                epoch1MaobLovelace: (100n * ADA).toString(),
                epoch1TotalDebitsLovelace: (100n * ADA).toString(),
                epoch1EndingCapitalLovelace: (900n * ADA).toString(),
                epoch1EndingBudgetLovelace: "0",
                depositLovelace: (50n * ADA).toString(),
                epoch2MaobLovelace: (80n * ADA).toString(),
                epoch2TotalDebitsLovelace: (20n * ADA).toString(),
                totalRecipientReceivedLovelace: totalRecipient.toString(),
                recoveredCapitalLovelace: destBalance.toString(),
                vaultRemainingUtxosWithNft: remainingVaultUtxos.length,
                balanced: 1000n * ADA + 50n * ADA - totalRecipient === destBalance,
              },
              steps: records,
            },
            null,
            2,
          ) + "\n",
        );
      },
      600_000,
    );
  },
);
