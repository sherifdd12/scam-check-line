// Interactive one-time secret setup for Scam Check Line.
// Run this yourself from the project directory:  npm run setup:secrets
// Prompts for each secret (hidden input when interactive), pipes directly into
// `npx wrangler secret put <NAME>`, and never prints or commits any secret value.
// Optional: saves ONLY TEST_CALL_KEY to gitignored .secrets.env for robot_browser.py.

import crypto from "node:crypto";
import { writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import readline from "node:readline";

function ask(promptText, defaultVal = "") {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    const suffix = defaultVal ? ` [press Enter to auto-generate]` : "";
    rl.question(`${promptText}${suffix}: `, (ans) => {
      rl.close();
      resolve(ans.trim() || defaultVal);
    });
  });
}

function putSecret(name, value) {
  const res = spawnSync("npx", ["wrangler", "secret", "put", name], {
    input: value,
    stdio: ["pipe", "inherit", "inherit"],
    shell: true,
  });
  return res.status === 0;
}

console.log("=== Scam Check Line — Worker Secrets Setup ===");
console.log("Values are piped straight to Wrangler and never printed or committed.\n");

const llmKey = await ask("1. LLM_API_KEY (Groq API key for openai/gpt-oss-120b)");
const twilioSid = await ask("2. TWILIO_ACCOUNT_SID (AC...)");
const twilioAuth = await ask("3. TWILIO_AUTH_TOKEN");
const callerSalt = await ask("4. CALLER_SALT (hashes caller IDs)", crypto.randomBytes(24).toString("hex"));
const testKey = await ask("5. TEST_CALL_KEY (for browser-setup & robot tests)", crypto.randomBytes(24).toString("hex"));

const entries = [
  ["LLM_API_KEY", llmKey],
  ["TWILIO_ACCOUNT_SID", twilioSid],
  ["TWILIO_AUTH_TOKEN", twilioAuth],
  ["CALLER_SALT", callerSalt],
  ["TEST_CALL_KEY", testKey],
];

let allOk = true;
for (const [name, value] of entries) {
  if (!value) {
    console.log(`Skipping ${name} (empty).`);
    continue;
  }
  console.log(`\nSetting Worker secret ${name}...`);
  if (!putSecret(name, value)) {
    console.error(`Failed to set ${name}.`);
    allOk = false;
  }
}

if (testKey) {
  writeFileSync(".secrets.env", `TEST_CALL_KEY=${testKey}\n`, { mode: 0o600 });
  console.log("\nSaved TEST_CALL_KEY to gitignored .secrets.env for tools/setup-browser-calls.mjs and robot tests.");
}

if (allOk) {
  console.log("\nCore secrets set! Next step to enable browser calling (no phone number needed):");
  console.log("  npm run setup:browser");
} else {
  process.exit(1);
}
