import fs from "node:fs";
import path from "node:path";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const EVIDENCE_ROOT =
  process.env.PLAYWRIGHT_EVIDENCE_DIR ?? "/home/pabme/devex-hackathon-2026/evidence/run008";
const DESKTOP_SHOTS = path.join(EVIDENCE_ROOT, "screenshots/desktop");
const TABLET_SHOTS = path.join(EVIDENCE_ROOT, "screenshots/tablet");
const MOBILE_SHOTS = path.join(EVIDENCE_ROOT, "screenshots/mobile");
const A11Y_OUT = path.join(EVIDENCE_ROOT, "logs/axe_report.json");
const RESP_OUT = path.join(EVIDENCE_ROOT, "logs/responsive_report.json");

for (const dir of [DESKTOP_SHOTS, TABLET_SHOTS, MOBILE_SHOTS, path.dirname(A11Y_OUT)]) {
  fs.mkdirSync(dir, { recursive: true });
}

const OPERATOR_ADDR =
  "addr_test1qqf9a7fun94zyq0ks4dhftfv4qu5zt0r45cfa8z2m7zchyxarwvkeegacecss56lhcyjrpm7r8ndd7swhw9s4qr9z45s3sdxd9";
const MAINNET_ADDR =
  "addr1q9x2g4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6k0y6z4j0u6q8f7w9";

const responsiveAudit: Array<{
  name: string;
  width: number;
  height: number;
  horizontalOverflowPx: number;
  passed: boolean;
}> = [];

const axeSummaries: Array<{
  view: string;
  violations: number;
  criticalOrSerious: number;
  details: Array<{ id: string; impact: string | null | undefined; help: string; nodes: number }>;
}> = [];

async function runAxe(page: import("@playwright/test").Page, viewName: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  const criticalOrSerious = results.violations.filter(
    (v) => v.impact === "critical" || v.impact === "serious",
  );
  axeSummaries.push({
    view: viewName,
    violations: results.violations.length,
    criticalOrSerious: criticalOrSerious.length,
    details: results.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      nodes: v.nodes.length,
    })),
  });
  expect(
    criticalOrSerious,
    `Accessibility critical/serious violations on ${viewName}: ${JSON.stringify(criticalOrSerious)}`,
  ).toHaveLength(0);
}

test.describe("RUN007 Real Browser E2E, Visual QA, Responsive & Accessibility", () => {
  test.afterAll(() => {
    fs.writeFileSync(A11Y_OUT, JSON.stringify(axeSummaries, null, 2) + "\n", "utf8");
    fs.writeFileSync(RESP_OUT, JSON.stringify(responsiveAudit, null, 2) + "\n", "utf8");
  });

  test("FE007–FE018 & Core Views: Live Preprod Overview, Simulator, Audit, Sentinel & About", async ({
    page,
  }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");

    // Wait for live Preprod Demo Vault data
    await expect(page.getByTestId("kpi-capital")).toContainText("1,000.00 tADA", {
      timeout: 20_000,
    });
    await expect(page.getByTestId("kpi-maob")).toContainText("100.00 tADA");
    await expect(page.getByTestId("kpi-outside-budget")).toContainText("900.00 tADA");
    await expect(page.getByTestId("kpi-settings")).toContainText("Operational");
    await expect(page.getByTestId("header-connectivity-badge")).toContainText("Live On-Chain");

    // Screenshot 01: Treasury Overview
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "01_treasury_overview.png"), fullPage: true });
    await runAxe(page, "overview");

    // Verify Financial Exposure Simulator default 1000 / 100
    await expect(page.getByTestId("sim-outside-pct")).toContainText("90.00%");
    await expect(page.getByTestId("sim-ordinary-exposure")).toContainText("100.00 tADA");
    await expect(page.getByTestId("sim-capital-outside")).toContainText("900.00 tADA");
    await page.getByTestId("exposure-simulator").scrollIntoViewIfNeeded();
    // Screenshot 02: Financial Exposure Simulator
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "02_exposure_simulator.png") });

    // Edge cases on Simulator (FE015–FE018)
    await page.getByTestId("sim-maob-input").fill("0");
    await expect(page.getByTestId("sim-outside-pct")).toContainText("100.00%");
    await page.getByTestId("sim-maob-input").fill("1500");
    await expect(page.getByTestId("sim-warning")).toBeVisible();
    await page.getByTestId("sim-capital-input").fill("0");
    await expect(page.getByTestId("sim-warning")).toContainText("0 tADA");

    // Policies View (FE026–FE030, RUN007-F04, RUN007-F09)
    await page.getByTestId("nav-policies").click();
    await expect(page.getByTestId("authorities-grid")).toBeVisible();
    await expect(page.getByTestId("authority-card-OPERATOR")).toBeVisible();
    await expect(page.getByTestId("authority-card-RENEWAL_AUTHORITY")).toBeVisible();
    await expect(page.getByTestId("authority-card-RECOVERY_AUTHORITY")).toBeVisible();
    await expect(page.getByTestId("authority-card-SETTINGS_AUTHORITY")).toBeVisible();
    // Screenshot 04: Authority Center
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "04_authority_center.png"), fullPage: true });
    await runAxe(page, "policies");

    await page.getByTestId("settings-management").scrollIntoViewIfNeeded();
    // Screenshot 10: Settings Management
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "10_settings_management.png") });

    // Operations View — Spend, Rejection Review, Lifecycle, Recovery, Create Vault
    await page.getByTestId("nav-operations").click();
    await expect(page.getByTestId("spend-panel")).toBeVisible();
    // Screenshot 05: Spend form
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "05_spend_form.png") });
    await runAxe(page, "operations");

    // Spend > MAOB -> Rejected Review Modal with Integrated AI Risk Sentinel (FE033 / AI042)
    await page.getByTestId("spend-amount-input").fill("150");
    await page.getByTestId("spend-preflight-btn").click();
    await expect(page.getByTestId("tx-review-modal")).toBeVisible({ timeout: 40_000 });
    await expect(page.getByTestId("tx-review-state")).toContainText("INSUFFICIENT BUDGET");
    await expect(page.getByTestId("tx-review-risk-panel")).toBeVisible();
    await expect(page.getByTestId("tx-risk-severity")).toContainText("CRITICAL");
    await expect(page.getByTestId("confirm-sign-btn")).toBeDisabled();
    // Screenshot 07: Operation Rejected with AI Risk Sentinel
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "07_rejected_operation.png") });
    await page.getByRole("button", { name: "Cancel" }).click();

    // Spend within MAOB (valid amount, read-only -> INVALID AUTHORITY review modal)
    await page.getByTestId("spend-amount-input").fill("25");
    await page.getByTestId("spend-preflight-btn").click();
    await expect(page.getByTestId("tx-review-modal")).toBeVisible({ timeout: 40_000 });
    // Screenshot 06: Transaction Review
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "06_transaction_review.png") });
    await page.getByRole("button", { name: "Cancel" }).click();

    // Screenshot 08: Transaction Lifecycle populated
    await page.getByTestId("lifecycle-tracker").scrollIntoViewIfNeeded();
    await expect(page.getByTestId("lifecycle-tracker")).toContainText("Ordinary Spend (MAOB)");
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "08_transaction_lifecycle.png") });

    // Recovery Center (Screenshot 09)
    await page.getByTestId("ops-tab-recover").click();
    await expect(page.getByTestId("recovery-center")).toBeVisible();
    await expect(page.getByTestId("fixed-recovery-dest")).toContainText("addr_test1qzem43r7z");
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "09_recovery_center.png") });

    // Create Vault (Screenshot 11)
    await page.getByTestId("ops-tab-create").click();
    await expect(page.getByTestId("create-vault-panel")).toBeVisible();
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "11_create_vault.png") });

    // Audit Center (FE059–FE062 / Screenshot 12)
    await page.getByTestId("nav-audit").click();
    await expect(page.getByTestId("reconciliation-formula")).toContainText(
      "1,000 + 50 - 100 - 80 - 870 = 0 tADA",
    );
    await expect(page.getByTestId("certification-ledger")).toContainText("Phase-2 Rejected (Not Submitted)");
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "12_audit_center.png"), fullPage: true });
    await page.getByText("RUN005 — Core Financial Protocol QA").scrollIntoViewIfNeeded();
    // Screenshot 20: Regression & QA Certification summary
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "20_regression_pass.png") });
    await runAxe(page, "audit");

    // Business Overview (RUN007-F13 / Screenshot 13)
    await page.getByTestId("nav-about").click();
    await expect(page.getByTestId("about-view")).toContainText("The Business Problem");
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "13_business_overview.png"), fullPage: true });
    await runAxe(page, "about");

    // AI Risk Sentinel Functional Dashboard (RUN008 / AI049)
    await page.getByTestId("nav-sentinel").click();
    await expect(page.getByTestId("sentinel-provider-health-card")).toBeVisible();
    await expect(page.getByTestId("sentinel-scenarios-panel")).toBeVisible();
    await expect(page.getByTestId("sentinel-non-authority-card")).toBeVisible();
    await page.getByTestId("run-scenario-SCENARIO_B").click();
    await expect(page.getByTestId("sentinel-current-assessment")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId("sentinel-signals-table")).toBeVisible();
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "14_risk_sentinel_dashboard.png"), fullPage: true });
    await runAxe(page, "sentinel");
  });

  test("FE019–FE026 & FE043: CIP-30 Lace-First Discovery, Operator Connection, Rejection & Mainnet Block (Controlled CIP-30 Test Double)", async ({
    page,
  }) => {
    // Inject controlled CIP-30 test double simulating Lace on Preprod (Operator address)
    await page.addInitScript((opAddr) => {
      (window as unknown as Record<string, unknown>).cardano = {
        lace: {
          key: "lace",
          name: "Lace",
          apiVersion: "0.1.0",
          enable: async () => ({
            getNetworkId: async () => 0,
            getUsedAddresses: async () => [opAddr],
            getChangeAddress: async () => opAddr,
            getUtxos: async () => ["82825820"],
            getCollateral: async () => ["82825820"],
            signTx: async () => {
              throw new Error("User declined to sign the transaction");
            },
          }),
        },
        eternl: {
          key: "eternl",
          name: "Eternl",
          apiVersion: "0.1.0",
          enable: async () => {
            throw new Error("User rejected connection");
          },
        },
      };
    }, OPERATOR_ADDR);

    await page.goto("/");
    await expect(page.getByTestId("kpi-capital")).toContainText("1,000.00 tADA", { timeout: 20_000 });

    await page.getByTestId("header-connect-wallet-btn").click();
    await expect(page.getByTestId("wallet-modal")).toBeVisible();
    await expect(page.getByTestId("wallet-list")).toContainText("Preferred (Lace)");
    // Screenshot 03: Wallet Connection
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "03_wallet_connection.png") });

    // Connect Lace -> Operator verified live against Preprod UTxOs!
    await page.getByTestId("connect-wallet-lace").click();
    await expect(page.getByTestId("wallet-modal-role")).toContainText("OPERATOR", { timeout: 15_000 });
    await page.getByRole("button", { name: "Done" }).click();
    await expect(page.getByTestId("header-authority-badge")).toContainText("OPERATOR");

    // Disconnect cleanly (FE021)
    await page.getByTestId("header-connect-wallet-btn").click();
    await page.getByTestId("wallet-disconnect-btn").click();
    await expect(page.getByTestId("wallet-list")).toBeVisible();

    // User rejects Eternl connection (FE023)
    await page.getByTestId("connect-wallet-eternl").click();
    await expect(page.getByTestId("wallet-error-banner")).toContainText("rejected by user");
  });

  test("FE024: Mainnet Wallet Strictly Blocked (Controlled Test Double)", async ({ page }) => {
    await page.addInitScript((mnAddr) => {
      (window as unknown as Record<string, unknown>).cardano = {
        lace: {
          key: "lace",
          name: "Lace (Mainnet)",
          apiVersion: "0.1.0",
          enable: async () => ({
            getNetworkId: async () => 1,
            getUsedAddresses: async () => [mnAddr],
            getChangeAddress: async () => mnAddr,
            getUtxos: async () => [],
            getCollateral: async () => [],
            signTx: async () => "",
          }),
        },
      };
    }, MAINNET_ADDR);

    await page.goto("/");
    await expect(page.getByTestId("kpi-capital")).toContainText("1,000.00 tADA", { timeout: 20_000 });
    await page.getByTestId("header-connect-wallet-btn").click();
    await page.getByTestId("connect-wallet-lace").click();
    await expect(page.getByTestId("mainnet-blocked-banner")).toContainText("MAINNET BLOCKED");
    // Screenshot 19: Mainnet Blocked
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "19_mainnet_blocked.png") });
  });

  test("FE013 & FE068: Provider Unavailable & Stale State Banners (Controlled Fault Injection)", async ({
    page,
  }) => {
    // 1. Load real live state first, then fail next refresh -> STALE banner (Screenshot 18)
    await page.goto("/");
    await expect(page.getByTestId("kpi-capital")).toContainText("1,000.00 tADA", { timeout: 20_000 });

    await page.route("**/api/vaults/live", (route) =>
      route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({
          ok: false,
          stale: true,
          error: "Simulated Koios 503 Service Unavailable (Controlled QA Test Double)",
        }),
      }),
    );

    await page.getByRole("button", { name: "Refresh on-chain state" }).click();
    await expect(page.getByTestId("stale-state-banner")).toBeVisible();
    await expect(page.getByTestId("header-connectivity-badge")).toContainText("Stale State");
    // Screenshot 18: Stale State
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "18_stale_state.png") });

    // 2. Fresh load with provider down -> Provider Unavailable banner (Screenshot 17)
    await page.goto("/");
    await expect(page.getByTestId("provider-error-banner")).toBeVisible();
    await page.screenshot({ path: path.join(DESKTOP_SHOTS, "17_provider_error.png") });
  });

  test("FE065–FE067: Responsive Multi-Viewport Verification (1920x1080, 1440x900, 1366x768, 768x1024, 390x844) & Keyboard Focus", async ({
    page,
  }) => {
    const viewports = [
      { name: "desktop_1920x1080", width: 1920, height: 1080 },
      { name: "desktop_1440x900", width: 1440, height: 900 },
      { name: "laptop_1366x768", width: 1366, height: 768 },
      { name: "tablet_768x1024", width: 768, height: 1024 },
      { name: "mobile_390x844", width: 390, height: 844 },
    ];

    for (const vp of viewports) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.goto("/");
      await expect(page.getByTestId("kpi-capital")).toContainText("1,000.00 tADA", {
        timeout: 20_000,
      });

      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      responsiveAudit.push({
        name: vp.name,
        width: vp.width,
        height: vp.height,
        horizontalOverflowPx: overflow,
        passed: overflow <= 1,
      });
      expect(overflow, `Horizontal overflow detected on ${vp.name}: ${overflow}px`).toBeLessThanOrEqual(1);

      if (vp.name === "tablet_768x1024") {
        await page.screenshot({ path: path.join(TABLET_SHOTS, "tablet_overview_768x1024.png"), fullPage: true });
      }
      if (vp.name === "mobile_390x844") {
        // Screenshot 15: Mobile Dashboard
        await page.screenshot({ path: path.join(MOBILE_SHOTS, "15_dashboard_mobile.png"), fullPage: true });
        await page.getByTestId("mobile-menu-btn").click();
        await expect(page.getByTestId("mobile-nav-drawer")).toBeVisible();
        // Screenshot 16: Mobile Navigation Drawer
        await page.screenshot({ path: path.join(MOBILE_SHOTS, "16_navigation_mobile.png") });
      }
    }

    // Keyboard navigation verification (Tab focuses skip-link -> interactive controls)
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto("/");
    await page.keyboard.press("Tab");
    const focusedText = await page.evaluate(() => document.activeElement?.textContent?.trim() ?? "");
    expect(focusedText).toContain("Skip to main content");
  });
});
