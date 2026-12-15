# Scam Check Line

**"Got a strange call or text? Call us before you pay anyone."**

Scam Check Line is a calm, voice-first phone hotline and live **Scam Radar** built for older adults and their families. Call **+1 251 512 2376** (or click **"Talk to it in your browser"** on the website, no phone needed), describe a suspicious call, text, or pop-up out loud, answer 3–5 short questions, and get a clear verdict (**Likely scam / Suspicious / Probably fine**), concrete next steps, and a short report code (e.g., `SC-4821`) that family members can look up online.

Built for the **Twilio Voice AI Hackathon — Track 1**.

## Architecture

```
Caller (Phone or Browser Voice JS SDK)
   │  (inbound only — no outbound calls, no SMS)
   ▼
Twilio Voice / TwiML App ──POST /voice (X-Twilio-Signature verified)──▶ Cloudflare Worker
   │                                                                        │
   │  TwiML <ConversationRelay> (Google Chirp3-HD-Leda, <10s greeting,      │ signs 5-min HMAC
   │  interruptible="any", DTMF 1/2/9/0, scam STT hints)                    │ relay ticket
   ▼                                                                        ▼
Twilio STT / TTS ◀─────────────── WebSocket /relay?ticket=... ────────▶ ScamCheckSession
                                                                          ├─ 1. Deterministic Safety Guard
                                                                          │     (stops card/SSN/OTP/password
                                                                          │      readouts BEFORE logging or LLM)
                                                                          ├─ 2. Deterministic Red-Flag Classifier
                                                                          │     (9 scam types + safe signals)
                                                                          ├─ 3. Groq openai/gpt-oss-120b stream
                                                                          │     (calm 1-2 sentence follow-ups)
                                                                          ├─ 4. Cloudflare KV (SCAMCHECK)
                                                                          │     ├─ report:SC-XXXX (PII-stripped)
                                                                          │     └─ radar:snapshot (today + 7d)
                                                                          └─ 5. Live Scam Radar (SSE + JSON)
                                                                                GET /api/radar/stream
                                                                                GET /api/radar
                                                                                GET /api/report/:code
```

## Key Features

- **Inbound-only voice + zero-phone browser calling:** Works over PSTN or directly from any browser via the Twilio Voice JS SDK (`/token` with per-IP rate limiting and HS256 JWT access tokens).
- **Calm, elder-friendly pacing:** Uses a single clear Google Chirp3-HD voice (`en-US-Chirp3-HD-Leda`), an under-10-second welcome greeting, natural barge-in (`interruptible="any"`), non-interruptible verdicts, and keypad shortcuts (`1` repeat steps, `2` repeat report code, `9` official reporting channels, `0` start a new check).
- **Deterministic safety + hybrid classification:** The red-flag checklist (gift cards/wire/crypto, secrecy, urgency, remote access, one-time codes/credentials, unsolicited contact, suspicious links) and 9 scam categories (government impersonation, tech support, grandparent emergency, bank fraud, romance, prize/lottery, delivery fee, job offer, investment/crypto) run in deterministic TypeScript, paired with Groq `openai/gpt-oss-120b` streaming for natural, reassuring conversation.
- **Family report codes (`SC-XXXX`):** Spoken slowly digit by digit and lookable on the website (`/?code=SC-4821`) so children or caregivers can read the verdict, red flags, and next steps together.
- **Live Scam Radar:** Real-time Server-Sent Events (`/api/radar/stream` + JSON polling fallback) showing an anonymized live-call indicator while a call is underway, today and 7-day counts by scam type, and the latest PII-free summaries.

## Safety & Privacy Notes

- **Never asks for secrets — and interrupts if you start sharing one:** The advisor never asks for credit/debit card numbers, passwords, PINs, Social Security numbers, bank logins, or one-time verification codes. If a caller begins reading one aloud (in digits or spoken words), deterministic interception stops them immediately before the utterance touches chat history, logs, or the LLM.
- **Safety guidance, not legal or financial advice:** Every verdict includes a clear disclaimer and directs callers to official channels: the phone number printed on the back of their card, the FTC at `reportfraud.ftc.gov`, and local police for threats.
- **Minimal, anonymized data:** Phone numbers are never stored (only a salted SHA-256 hash when present), raw audio is never stored, and all report and radar summaries pass through PII sanitization that strips names, phone numbers, emails, addresses, URLs, and account/card numbers.
- **Security:** `X-Twilio-Signature` HMAC-SHA1 verification on `/voice`, short-lived HMAC-SHA256 tickets on `/relay`, constant-time comparisons, IP rate limits on `/token` and `/api/report/:code`, and no outbound calling or SMS endpoints.

## Run Locally (No API Keys Required)

```bash
npm install
npm run typecheck
npm test

# Terminal 1: start offline mock LLM
node tools/mock-llm.mjs

# Terminal 2: start local Worker
npx wrangler dev --port 8788 --var LLM_API_KEY:mock --var LLM_BASE_URL:http://127.0.0.1:8798

# Terminal 3: run a simulated call in your terminal
node tools/sim.mjs "Someone from the IRS called saying I owe taxes today" "Yes, Apple gift cards" "Yes, keep it secret" "#1" "#2"
```

Open `http://127.0.0.1:8788` in your browser to see the Live Scam Radar update and look up the generated `SC-XXXX` report code.

## Deploy & Configure Secrets

1. Create the KV namespace and add its `id` under `kv_namespaces` in `wrangler.jsonc`:
   ```bash
   npx wrangler kv namespace create SCAMCHECK
   ```
2. Deploy the Worker:
   ```bash
   npm run deploy
   ```
3. Run the interactive secrets script yourself (prompts for keys and pipes straight to `wrangler secret put` — nothing secret is ever printed or committed):
   ```bash
   npm run setup:secrets
   ```
4. Enable browser calling (creates the dedicated `scam-check-line-web` TwiML App pointing at `/voice` + Twilio API key — no phone number purchase required):
   ```bash
   npm run setup:browser
   ```
5. *(Optional)* To also accept PSTN phone calls, point a Twilio number's **A call comes in** webhook to `https://<your-worker>/voice` (HTTP POST) and set `PUBLIC_PHONE` in `wrangler.jsonc`.

## Automated Voice End-to-End Tests (Robot Caller)

`tools/robot_browser.py` opens the deployed page in headless Chromium, clicks **"Talk to it in your browser"**, speaks scripted scenarios via a virtual microphone (`edge-tts` + `ffmpeg`), presses DTMF keys, and checks each scenario's verdict, scam type, report code, and card-number safety guard (~$0.01/run):

```bash
# Run the 8 core scenarios (main scam types + probably_fine + card_guard)
python tools/robot_browser.py core8

# Run all 11 scenarios (all 9 scam types + probably_fine + card_guard)
python tools/robot_browser.py all

# Run one scenario and verify the Live Scam Radar updates during the call
python tools/robot_browser.py irs --radar
```

## License

MIT — see [LICENSE](./LICENSE).
