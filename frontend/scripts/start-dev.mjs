import { spawn } from "node:child_process";
import process from "node:process";

const BFF_PORT = process.env.BFF_PORT ?? "4310";
const FRONTEND_PORT = process.env.FRONTEND_PORT ?? "5173";

console.log("=================================================================");
console.log("  AI Financial Firewall — Enterprise Treasury Protection Console");
console.log(`  Local API (BFF): http://127.0.0.1:${BFF_PORT}/api/health`);
console.log(`  Web Console:     http://127.0.0.1:${FRONTEND_PORT}`);
console.log("  Mode: Read-only Preprod verified + CIP-30 / Devnet compatible");
console.log("=================================================================");

const IS_WIN = process.platform === "win32";
const spawnOpts = {
  stdio: "inherit",
  env: { ...process.env, BFF_PORT },
  shell: IS_WIN,
  detached: !IS_WIN,
};

const bff = spawn("npx", ["tsx", "server/index.ts"], spawnOpts);

function terminateChildTree(child, signal = "SIGTERM") {
  if (!child || child.exitCode !== null || child.killed) return;
  try {
    if (!IS_WIN && child.pid) {
      process.kill(-child.pid, signal);
    } else {
      child.kill(signal);
    }
  } catch {
    try {
      child.kill(signal);
    } catch {
      // Process already exited
    }
  }
}

async function waitForBffReady(timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`http://127.0.0.1:${BFF_PORT}/api/health`);
      if (resp.ok) return;
    } catch {
      // keep polling
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Local BFF failed to become ready on port ${BFF_PORT}`);
}

let web = null;
let shuttingDown = false;

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\nShutting down AI Financial Firewall console (${signal})...`);
  terminateChildTree(web, "SIGTERM");
  terminateChildTree(bff, "SIGTERM");

  const waitExit = (child) =>
    !child || child.exitCode !== null
      ? Promise.resolve()
      : new Promise((resolve) => child.once("exit", () => resolve()));

  Promise.race([
    Promise.all([waitExit(web), waitExit(bff)]),
    new Promise((resolve) => setTimeout(resolve, 2500)),
  ]).then(() => {
    terminateChildTree(web, "SIGKILL");
    terminateChildTree(bff, "SIGKILL");
    process.exit(0);
  });
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));

bff.on("exit", (code) => {
  if (!shuttingDown && code !== null && code !== 0) {
    console.error(`Local BFF exited unexpectedly with code ${code}`);
    terminateChildTree(web, "SIGTERM");
    process.exit(code);
  }
});

await waitForBffReady();

web = spawn(
  "npx",
  ["vite", "--host", "127.0.0.1", "--port", FRONTEND_PORT, "--strictPort"],
  {
    stdio: "inherit",
    env: { ...process.env, BFF_PORT, FRONTEND_PORT },
    shell: IS_WIN,
    detached: !IS_WIN,
  },
);

web.on("exit", (code) => {
  if (!shuttingDown && code !== null && code !== 0) {
    console.error(`Vite web server exited unexpectedly with code ${code}`);
    terminateChildTree(bff, "SIGTERM");
    process.exit(code);
  }
});
