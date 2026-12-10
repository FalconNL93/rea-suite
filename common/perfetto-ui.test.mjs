// `rea-suite perfetto view` in a headless browser: the pinned UI loads, opens a recording, and no
// request leaves this computer. Run it on every move of the perfetto-ui pin (tools.yml).
//
// Opt-in: REA_PERFETTO_UI_INTEGRATION=1 (the local server); REA_PERFETTO_UI_DOCKER=1 runs the
// container instead. Needs the perfetto-ui tool, uv, and a Chrome or Chromium: Playwright (the one
// rea-agents brings) drives REA_PERFETTO_UI_BROWSER, else the installed Chrome.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { request } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ON = process.env.REA_PERFETTO_UI_INTEGRATION === "1";
const DOCKER = process.env.REA_PERFETTO_UI_DOCKER === "1";
const PORT = Number(process.env.REA_PERFETTO_UI_PORT || 10123);
const HOST = "perfetto.localhost";
const LOCAL_HOSTS = new Set([HOST, "127.0.0.1", "[::1]", "localhost"]);
// Outside requests this UI release tries and the server's Content-Security-Policy blocks before they
// leave (README, "Perfetto": what the UI calls). A new one fails the test: look at it, then list it.
const KNOWN_BLOCKED = new Set([
  // the legacy userscript for Google's own users (ExtensionServers plugin, every origin)
  "https://storage.cloud.google.com/perfetto-ui-internal/internal-data-v1/amalgamated.js",
]);

function ready(deadline) {
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const req = request({ host: "127.0.0.1", port: PORT, path: "/", headers: { Host: `${HOST}:${PORT}` } }, (res) => {
        res.resume();
        resolve();
      });
      req.on("error", () => (Date.now() > deadline ? reject(new Error("viewer did not start")) : setTimeout(attempt, 250)));
      req.end();
    };
    attempt();
  });
}

test("the viewer opens a recording with no request leaving this computer", { skip: !ON && "REA_PERFETTO_UI_INTEGRATION=1", timeout: 300_000 }, async (t) => {
  const dir = await mkdtemp(join(ROOT, "work", "perfetto-ui-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const trace = join(dir, "game_20261210_hitch.pftrace");
  const made = spawnSync(
    "uv",
    ["run", "--offline", "--no-sync", "python", "-c", "import sys; from rea_suite.test_perfetto import make_pftrace; open(sys.argv[1], 'wb').write(make_pftrace())", trace],
    { cwd: ROOT, env: { ...process.env, PYTHONPATH: join(ROOT, "common") }, encoding: "utf8" },
  );
  assert.equal(made.status, 0, made.stderr);

  const args = ["perfetto", "view", trace, "--port", String(PORT), ...(DOCKER ? [] : ["--local"])];
  const viewer = spawn(join(ROOT, "bin", "rea-suite"), args, { stdio: ["ignore", "pipe", "pipe"], detached: true });
  let log = "";
  viewer.stdout.on("data", (d) => (log += d));
  viewer.stderr.on("data", (d) => (log += d));
  t.after(() => {
    if (DOCKER) spawnSync("docker", ["stop", `rea-perfetto-${PORT}`]);
    try {
      process.kill(-viewer.pid, "SIGINT");
    } catch {}
  });
  await ready(Date.now() + 240_000).catch((e) => assert.fail(`${e.message}\n${log}`));

  const require = createRequire(join(ROOT, "node_modules", "rea-agents", "package.json"));
  const { chromium } = require("playwright-core");
  const executablePath = process.env.REA_PERFETTO_UI_BROWSER;
  const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : { channel: "chrome" }) });
  t.after(() => browser.close());
  const context = await browser.newContext();
  const left = []; // outside requests that reached the network layer: none may
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (["http:", "https:", "ws:", "wss:"].includes(url.protocol) && !LOCAL_HOSTS.has(url.hostname)) {
      left.push(url.href);
      return route.abort();
    }
    return route.continue();
  });
  const blocked = [];
  context.on("requestfailed", (r) => {
    const url = new URL(r.url());
    if (!LOCAL_HOSTS.has(url.hostname) && /BLOCKED_BY_CSP|csp/i.test(r.failure()?.errorText ?? "")) blocked.push(r.url());
  });
  const consoleLines = [];
  const page = await context.newPage();
  page.on("console", (m) => consoleLines.push(m.text()));

  const name = trace.split("/").pop();
  await page.goto(`http://${HOST}:${PORT}/#!/?url=http://${HOST}:${PORT}/trace/${name}`);
  await page.waitForFunction((n) => document.title.startsWith(n), name, { timeout: 120_000 });
  await page.waitForTimeout(3000); // what the UI asks for after the trace is open

  assert.deepEqual(left, [], "requests to an outside host reached the network");
  const unknown = [...new Set(blocked)].filter((u) => !KNOWN_BLOCKED.has(u));
  assert.deepEqual(unknown, [], "new outside requests (blocked by the CSP): review and list them");
  assert.ok(!consoleLines.some((l) => l.includes("GA initialized")), "Google Analytics started");
  const settings = await page.evaluate(() => JSON.parse(localStorage.getItem("perfettoSettings") || "{}"));
  assert.equal(settings.analyticsEnable, false);
});
