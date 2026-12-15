# Devpost Submission Draft: Scam Check Line

**Project name:** Scam Check Line
**Tagline:** Got a strange call or text? Call us before you pay anyone. A calm voice hotline with family report codes and a live Scam Radar.
**Track:** Track 1 (Twilio Voice AI Hackathon)
**Phone number:** +1 251 512 2376 (US, inbound voice)
**Live Web & Browser Hotline (no phone needed):** https://scam-check-line.sherifdd.workers.dev
**Code (MIT):** https://github.com/sherifdd12/scam-check-line
**Video:** https://youtu.be/sZy_ALcyH5Q
**Built with:** twilio, conversationrelay, twilio-voice-sdk, cloudflare-workers, cloudflare-kv, typescript, websockets, sse, groq, gpt-oss, google-chirp3-hd

---

## Inspiration

Every day, older adults lose life savings to IRS impersonators, fake bank fraud departments, tech-support pop-ups, and "grandchild in jail" calls. The scam succeeds because the caller is isolated, rushed, and embarrassed to ask for help before wiring money or buying gift cards. We wanted a calm, patient second opinion you can talk to out loud in seconds — and a way for adult children and family members to see the exact same summary right afterward without needing the caller to remember every detail.

## What it does

1. **Talk it out loud (phone or browser):** Call the hotline or click **"Talk to it in your browser"** on the web page. Claire greets you in under 10 seconds with one clear rule: *never share card numbers or passwords.*
2. **3–5 short, smart questions:** Describe the suspicious call, text, or pop-up in your own words. The agent asks focused questions checking the classic scam playbook: gift cards / wire / crypto, secrecy, urgency or threats, remote computer access, and verification codes or logins.
3. **Real-time sensitive-data protection:** If a caller starts reading out a credit card number, Social Security number, password, or one-time code — in digits or spoken words — the system interrupts immediately before the audio transcript touches the LLM or logs, reassures them nothing was saved, and continues safely.
4. **Clear verdict + concrete next steps:** Delivers a calm, non-interruptible verdict (**Likely scam**, **Suspicious**, or **Probably fine**), names the scam type across 9 major categories (government impersonation, tech support, grandparent emergency, bank fraud, romance, prize/lottery, delivery fee, job offer, investment/crypto), gives 2–3 actionable next steps pointing to official channels (the number on the back of your card, `reportfraud.ftc.gov`, local police for threats), and clearly states it is safety guidance rather than legal or financial advice.
5. **Family Report Code (`SC-XXXX`) & Keypad Replay:** Speaks a short 4-digit report code slowly twice (e.g., `SC-4821`). Callers can press `1` to hear the next steps again, `2` for the code, `9` for official reporting channels, or `0` to check another message. Family members can enter the code on the website to read the anonymized summary and steps together.
6. **Live Scam Radar:** The homepage updates live *while a call is happening* via Server-Sent Events (`/api/radar/stream`), showing anonymized live check-in activity, today and 7-day counts by scam type, and the latest PII-free one-line summaries.

## How we built it

- **Twilio ConversationRelay** powers real-time STT, TTS (Google Chirp3-HD `en-US-Chirp3-HD-Leda`), natural barge-in (`interruptible="any"`), DTMF keypad controls, and scam-specific speech hints.
- **Twilio Voice JS SDK** powers the browser calling button via a dedicated TwiML App pointing at the same inbound `/voice` webhook, with short-lived HS256 Voice Access Tokens signed via Web Crypto on `/token` (rate-limited per IP). No outbound calling or SMS is used anywhere.
- **Cloudflare Workers + KV** hosts the webhook, HMAC-ticket-protected `/relay` WebSocket, report-code lookup (`/api/report/:code`), and Live Scam Radar (`/api/radar` + `/api/radar/stream` SSE).
- **Hybrid deterministic + LLM intelligence:** A deterministic TypeScript safety interceptor (`src/safety.ts`) and red-flag checklist classifier (`src/classifier.ts`) control sensitive-data blocking, risk scoring, scam-type classification, and verdict safety floors, while Groq `openai/gpt-oss-120b` streams warm, unhurried 1–2 sentence conversational turns.
- **Privacy by design:** Caller IDs are hashed with a secret salt (SHA-256) and never stored raw; no audio is stored; all report and radar summaries are passed through strict PII sanitization.

## Challenges we ran into

- **Distinguishing reporting a scam from leaking a secret:** Saying *"They asked me for a six-digit verification code"* is a crucial red flag, whereas saying *"My card number is four five three two eight nine..."* must trigger an immediate safety stop. We built a dual numeric + spoken-word digit-run analyzer so card/SSN/OTP readouts are caught mid-sentence without false positives on scam descriptions.
- **Keeping Live Scam Radar fast inside Workers limits:** Rather than hitting KV with 7+ daily reads per SSE tick, we maintain a single compact `radar:snapshot` KV record plus in-isolate pub/sub listeners and bounded 30-second SSE streams (with `EventSource` automatic reconnect), delivering instant updates during calls while staying well inside Cloudflare Workers subrequest quotas.
- **Protecting verdicts from STT split-turns:** Long spoken answers can be split by speech recognition into two turns; verdicts and safety stop warnings are sent with `interruptible: false, preemptible: false` and a brief quiet window so callers always hear their next steps and report code cleanly.

- **Slow speakers split into many turns:** In our recorded demo, an older-sounding caller paused mid-sentence and speech-to-text delivered one sentence as four turns, each counted as an answered question, so the verdict came far too early. A caller turn that arrives within 4 seconds of a question is now treated as the rest of their sentence, with a regression test.

## Accomplishments that we're proud of

- End-to-end voice safety hotline accessible to international judges right in the browser without needing a phone number.
- Deterministic safety guardrails that catch both typed and spoken card numbers, SSNs, passwords, and OTPs before they ever reach the LLM.
- Live Scam Radar that visibly animates and updates in real time while a call is in progress.
- Full automated test coverage: TypeScript strict mode, 26 Vitest tests across all 9 scam categories + genuine safe calls + card-number interception + security/rate-limiting, plus an automated headless-Chromium robot caller covering 8–11 voice scenarios.

## What we learned

For high-stakes consumer voice agents, deterministic code should own safety boundaries, red-flag checklists, and official-channel guidance, while the streaming LLM focuses on empathy, clarity, and natural turn-taking.

## What's next for Scam Check Line

Multilingual support (Spanish, Arabic, Mandarin, and more via ConversationRelay language switching), optional caregiver notifications with explicit consent, and community-vetted scam alerts for emerging regional fraud waves.

---

## Testing Instructions (for Judges)

1. Call **+1 251 512 2376**, or open **https://scam-check-line.sherifdd.workers.dev** and click **"Talk to it in your browser"** (allow microphone access). The browser works from any country at no cost to you.
2. Wait for the short greeting, then describe a suspicious call — for example: *"Someone claiming to be from the IRS called saying I owe back taxes and must pay with Apple gift cards today."*
3. Answer Claire's 2–3 follow-up questions (or try starting to read a fake card number like *"My card number is four five three two eight nine zero one"* to see the instant safety interruption).
4. Watch the **Live Scam Radar** below update while the call is active and immediately when the verdict is delivered.
5. Press **1** on your phone keypad (or the on-screen keypad) to hear your next steps again, or type the spoken `SC-XXXX` code into **Family Report Lookup** to view the anonymized report.

## New & Existing

New project built specifically for Twilio Voice AI Hackathon Track 1 (started December 13, 2026). Shares only standard Twilio ConversationRelay / Cloudflare Worker / Twilio Voice JS SDK infrastructure patterns with our Track 2 project; all domain logic, safety guardrails, classifier, prompts, live SSE radar, report-code system, and UI are newly designed and written for Scam Check Line.

## AI Tools Disclosure

Built with Antigravity (Google DeepMind) and reviewed/tested with Claude (Anthropic) under the author's direction. Live conversational turns during calls are streamed from `openai/gpt-oss-120b` on Groq alongside deterministic TypeScript classification and safety guardrails.
