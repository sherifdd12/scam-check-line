// Local fake phone call simulator against a running Worker (default http://127.0.0.1:8788).
// Usage:
//   node tools/sim.mjs                              interactive mode ("#1" presses DTMF 1)
//   node tools/sim.mjs "Someone from the IRS..." "Yes gift cards" "Yes keep secret" "#1" "#2"
import WebSocket from "ws";
import readline from "node:readline";

const base = process.env.SIM_URL ?? "http://127.0.0.1:8788";
const from = process.env.SIM_FROM ?? "+15550109988";

const voiceRes = await fetch(`${base}/voice`, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ CallSid: "CAsim0000000000000000000000000001", From: from, To: "+15550000000" }),
});
const twiml = await voiceRes.text();
const greeting = /welcomeGreeting="([^"]*)"/.exec(twiml)?.[1]?.replace(/&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
const relayUrl = /url="([^"]*)"/.exec(twiml)?.[1]?.replace(/&amp;/g, "&");
const ticket = relayUrl ? new URL(relayUrl).searchParams.get("ticket") : null;
console.log(`\n[TwiML ${voiceRes.status}]\nCLAIRE (greeting): ${greeting}\n`);

const ws = new WebSocket(base.replace(/^http/, "ws") + "/relay" + (ticket ? `?ticket=${encodeURIComponent(ticket)}` : ""));
let buf = "";
let resolveTurn = null;

ws.on("message", (raw) => {
  const m = JSON.parse(raw.toString());
  if (m.type === "text") {
    buf += m.token;
    if (m.last) {
      console.log(`  CLAIRE: ${buf.trim()}`);
      buf = "";
      clearTimeout(resolveTurn?.t);
      if (resolveTurn) resolveTurn.t = setTimeout(resolveTurn.done, 400);
    }
  }
  if (m.type === "end") {
    console.log("  [call ended by app]");
    process.exit(0);
  }
});

await new Promise((r) => ws.on("open", r));
ws.send(
  JSON.stringify({
    type: "setup",
    callSid: "CAsim0000000000000000000000000001",
    from,
    to: "+15550000000",
    customParameters: {},
  }),
);

function turn(input) {
  return new Promise((done) => {
    resolveTurn = { done, t: setTimeout(done, 15000) };
    if (input.startsWith("#")) {
      for (const d of input.slice(1)) ws.send(JSON.stringify({ type: "dtmf", digit: d }));
    } else {
      ws.send(JSON.stringify({ type: "prompt", voicePrompt: input, lang: "en-US", last: true }));
    }
  });
}

const script = process.argv.slice(2);
if (script.length) {
  await new Promise((r) => setTimeout(r, 400));
  for (const s of script) {
    console.log(`> ${s}`);
    await turn(s);
  }
  const radar = await (await fetch(`${base}/api/radar`)).json();
  console.log(`\n[RADAR] today=${radar.todayTotal} week=${radar.weekTotal} latest=${radar.recentReports?.[0]?.code ?? "none"} (${radar.recentReports?.[0]?.verdict ?? "-"})`);
  ws.close();
  process.exit(0);
} else {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: "> " });
  rl.prompt();
  for await (const line of rl) {
    if (line.trim()) await turn(line.trim());
    rl.prompt();
  }
}
