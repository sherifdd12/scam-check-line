// One-time browser-calling setup for Scam Check Line.
// Calls /admin/browser-setup on the deployed Worker to create a dedicated TwiML App
// ("scam-check-line-web" pointing at /voice) and a Twilio API key, then stores
// TWIML_APP_SID, TWILIO_API_KEY, and TWILIO_API_SECRET via `wrangler secret put`.
// Nothing secret is printed or committed.
// Run from E:\My Digital Product\scam-check-line:  npm run setup:browser

import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const BASE = process.env.SCAMCHECK_URL || "https://scam-check-line.sherifdd.workers.dev";
const key = readFileSync(".secrets.env", "utf8").match(/^TEST_CALL_KEY=(.+)$/m)?.[1]?.trim();
if (!key) {
  throw new Error("No TEST_CALL_KEY found in .secrets.env. Run `npm run setup:secrets` first.");
}

const r = await fetch(`${BASE}/admin/browser-setup`, {
  method: "POST",
  headers: { authorization: `Bearer ${key}` },
});
const j = await r.json();
if (!r.ok || !j.secret) {
  throw new Error(`Browser setup failed (${r.status}): ${JSON.stringify(j)}`);
}

const put = (name, value) =>
  spawnSync("npx", ["wrangler", "secret", "put", name], {
    input: value,
    stdio: ["pipe", "inherit", "inherit"],
    shell: true,
  }).status === 0;

const ok =
  put("TWIML_APP_SID", j.appSid) &&
  put("TWILIO_API_KEY", j.keySid) &&
  put("TWILIO_API_SECRET", j.secret);

console.log(
  ok
    ? `\nBrowser calling is ON at ${BASE} (no phone number needed!).`
    : "\nOne or more wrangler secret put calls failed — see output above.",
);
if (!ok) process.exit(1);
