#!/usr/bin/env node
// Unit and static policy tests for the AIXNN Device Management Dashboard.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const siteRoot = path.dirname(fileURLToPath(import.meta.url));
const ts = createRequire(path.join(siteRoot, "package.json"))("typescript");

const apiPath = path.join(siteRoot, "src/dashboard-api.ts");
const apiTs = readFileSync(apiPath, "utf8");
const apiJs = ts.transpile(apiTs, {
  target: ts.ScriptTarget.ES2020,
  module: ts.ModuleKind.CommonJS,
});

const sandbox = {
  exports: {},
  module: { exports: {} },
  fetch: globalThis.fetch,
  Date,
  Math,
  Number,
  Error,
  JSON,
};
sandbox.module.exports = sandbox.exports;
vm.runInNewContext(apiJs, sandbox, { timeout: 2000, filename: apiPath });
const api = sandbox.module.exports;

const sampleDevices = [
  {
    id: "dev-cli-01",
    form_factor: "headless_cli",
    receiver_policy_version: 2,
    allowed_owner_scopes: ["ssh.terminal", "sftp.read", "sftp.write"],
    receiver_readiness: "ready",
    online: true,
    display_name: "prod-ubuntu-01",
    status: "active",
    last_seen_at: "2026-12-09T23:10:00Z",
    claimed_at: "2026-12-01T10:00:00Z",
  },
  {
    id: "dev-mac-02",
    form_factor: "desktop",
    receiver_policy_version: 2,
    allowed_owner_scopes: ["desktop.control", "screen.share"],
    receiver_readiness: "standby",
    online: false,
    display_name: "office-macbook",
    status: "active",
    last_seen_at: "2026-12-09T21:00:00Z",
    claimed_at: "2026-12-01T11:00:00Z",
  },
  {
    id: "dev-iso-03",
    form_factor: "desktop",
    receiver_policy_version: 1,
    allowed_owner_scopes: [],
    receiver_readiness: "standby",
    online: true,
    display_name: "isolated-box",
    status: "isolated",
    last_seen_at: null,
    claimed_at: null,
  },
  {
    id: "dev-ret-04",
    form_factor: "headless_cli",
    receiver_policy_version: 1,
    allowed_owner_scopes: [],
    receiver_readiness: "standby",
    online: false,
    display_name: "old-relay-vm",
    status: "retired",
    last_seen_at: null,
    claimed_at: null,
  },
];

const sampleLans = [
  {
    id: "lan-1",
    name: "prod-mesh",
    cidr: "100.96.12.0/24",
    owner_account_id: "acct-1",
    expires_at: "2026-12-10T23:00:00Z",
    created_at: "2026-12-09T20:00:00Z",
    membership_status: "accepted",
  },
  {
    id: "lan-2",
    name: "pending-lan",
    cidr: "100.96.13.0/24",
    owner_account_id: "acct-2",
    expires_at: "2026-12-10T23:00:00Z",
    created_at: "2026-12-09T20:00:00Z",
    membership_status: "pending",
  },
];

assert.equal(api.deviceMagicDnsHost("dev-cli-01"), "dev-cli-01.aixnn.com");
assert.equal(api.deviceMagicDnsHost("  "), "");

assert.deepEqual(
  { ...api.summarizeDevices(sampleDevices, sampleLans) },
  {
    total: 4,
    online: 1,
    ready: 1,
    activeLans: 1,
  },
);

assert.equal(api.filterDevices(sampleDevices, "", "all").length, 4);
assert.deepEqual(
  Array.from(api.filterDevices(sampleDevices, "", "online"), d => d.id),
  ["dev-cli-01"],
  "online filter excludes isolated machines even if online=true",
);
assert.deepEqual(
  Array.from(api.filterDevices(sampleDevices, "", "offline"), d => d.id),
  ["dev-mac-02"],
);
assert.deepEqual(
  Array.from(api.filterDevices(sampleDevices, "", "isolated"), d => d.id),
  ["dev-iso-03"],
);
assert.deepEqual(
  Array.from(api.filterDevices(sampleDevices, "", "retired"), d => d.id),
  ["dev-ret-04"],
);
assert.deepEqual(
  Array.from(api.filterDevices(sampleDevices, "ubuntu", "all"), d => d.id),
  ["dev-cli-01"],
);

const nowMs = Date.parse("2026-12-09T23:15:00Z");
assert.equal(api.formatRelativeTime(null, "zh-CN", nowMs), "从未上线");
assert.equal(api.formatRelativeTime(null, "en", nowMs), "Never seen");
assert.equal(api.formatRelativeTime("2026-12-09T23:10:00Z", "zh-CN", nowMs), "5 分钟前");
assert.equal(api.formatRelativeTime("2026-12-09T21:00:00Z", "en", nowMs), "2h ago");

// Validate backend tagged LoginOutcome handling (no boolean mfa_required field on wire).
assert.equal(
  api.isMfaChallengeOutcome({
    status: "mfa_required",
    challenge_token: "chal_tok_123",
    expires_at: "2026-12-10T00:00:00Z",
  }),
  true,
);
assert.equal(
  api.isMfaChallengeOutcome({
    status: "authenticated",
    access_token: "sess_tok_123",
    account_id: "acct_123",
    expires_at: "2026-12-10T00:00:00Z",
  }),
  false,
);

assert.equal(api.normalizeUserCodeInput("abcd efgh"), "ABCD-EFGH");
assert.equal(api.normalizeUserCodeInput("a1b2c3d4z9"), "A1B2-C3D4");
assert.equal(api.normalizeUserCodeInput("ab"), "AB");

// Verify shared web session helpers (`preferences.ts`) used by `/cli-auth/` and `/dashboard/`.
const prefsPath = path.join(siteRoot, "src/preferences.ts");
const prefsTs = readFileSync(prefsPath, "utf8");
const prefsJs = ts.transpile(prefsTs, {
  target: ts.ScriptTarget.ES2020,
  module: ts.ModuleKind.CommonJS,
});
const storageMap = new Map();
const prefsSandbox = {
  exports: {},
  module: { exports: {} },
  Date,
  Number,
  JSON,
  require: id => {
    if (id === "react") {
      return { useEffect: () => {}, useState: v => [typeof v === "function" ? v() : v, () => {}] };
    }
    if (id === "./i18n") {
      return { browserLocale: () => "en", isLocale: () => true };
    }
    throw new Error(`Unexpected require in preferences test: ${id}`);
  },
  localStorage: {
    getItem: key => storageMap.get(key) ?? null,
    setItem: (key, val) => storageMap.set(key, String(val)),
    removeItem: key => storageMap.delete(key),
  },
};
prefsSandbox.module.exports = prefsSandbox.exports;
vm.runInNewContext(prefsJs, prefsSandbox, { timeout: 2000, filename: prefsPath });
const prefs = prefsSandbox.module.exports;

// 1. Roundtrip valid session.
prefs.saveWebSession({
  accessToken: "web_tok_123",
  email: "muse@example.com",
  expiresAt: "2027-01-01T00:00:00Z",
});
assert.deepEqual(
  { ...prefs.loadWebSession(Date.parse("2026-12-18T00:00:00Z")) },
  {
    accessToken: "web_tok_123",
    email: "muse@example.com",
    expiresAt: "2027-01-01T00:00:00Z",
  },
);

// 2. Expired session is auto-removed and returns null.
assert.equal(prefs.loadWebSession(Date.parse("2027-01-02T00:00:00Z")), null);
assert.equal(storageMap.has(prefs.WEB_SESSION_KEY), false);

// 3. Malformed JSON or missing token safely returns null.
storageMap.set(prefs.WEB_SESSION_KEY, "{bad json");
assert.equal(prefs.loadWebSession(), null);
storageMap.set(prefs.WEB_SESSION_KEY, JSON.stringify({ accessToken: "  " }));
assert.equal(prefs.loadWebSession(), null);
assert.equal(storageMap.has(prefs.WEB_SESSION_KEY), false);

// 4. Explicit clear removes stored session.
prefs.saveWebSession({ accessToken: "web_tok_456" });
prefs.clearWebSession();
assert.equal(prefs.loadWebSession(), null);

// Enforce strict CSP (`style-src 'self'`) & non-native modal/toast UX rules on executable code.
for (const file of ["src/dashboard.tsx", "src/cli-auth.tsx"]) {
  const raw = readFileSync(path.join(siteRoot, file), "utf8");
  const codeOnly = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  assert.doesNotMatch(codeOnly, /\bstyle\s*=/, `${file} must not use inline style attributes`);
  assert.doesNotMatch(codeOnly, /\b(?:window\.)?(?:alert|confirm)\s*\(/, `${file} must not call browser alert/confirm`);
}

console.log("Dashboard API helper and CSP/UI policy tests passed");
