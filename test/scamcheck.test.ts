import { describe, expect, it } from "vitest";
import { classifyCheck, createCheckState, ingestUtterance } from "../src/classifier";
import worker from "../src/index";
import { MarkerFilter, type ChatStream } from "../src/llm";
import { WELCOME_GREETING, speakReportCode } from "../src/prompts";
import { routeDigit, routeSpeech } from "../src/router";
import { detectSensitiveInput, maxDigitRun, redactPii, sanitizeSummary } from "../src/safety";
import { SCAM_TYPES, type ScamType, type Verdict } from "../src/scams";
import { ScamCheckSession, type Outgoing } from "../src/session";
import { MemoryStore, generateReportCode, hashCaller, normalizeReportCode } from "../src/store";
import {
  conversationRelayTwiml,
  relayTicket,
  signVoiceAccessToken,
  twilioSignature,
  validRelayTicket,
  validTwilioRequest,
} from "../src/twilio";

const mockLlm: ChatStream = async function* (messages) {
  const sys = messages[0]?.content ?? "";
  const qMatch = sys.match(/Ask this exact next check question clearly and gently: "([^"]+)"/);
  const reply = qMatch ? `I understand, thank you for telling me. ${qMatch[1]}` : "You are doing the right thing by checking first.";
  for (const part of reply.split(" ")) {
    yield part + " ";
  }
};

async function runSimulatedCall(turns: string[], opts?: { isTest?: boolean; testRadar?: boolean; dtmfAfter?: string[] }) {
  const store = new MemoryStore();
  const out: Outgoing[] = [];
  let nowMs = Date.now(); // the radar counts "today" by the real clock
  const session = new ScamCheckSession({
    send: (m) => out.push(m),
    llm: mockLlm,
    store,
    salt: "test-salt",
    now: () => new Date(nowMs),
    isTest: opts?.isTest,
    testRadar: opts?.testRadar,
    maxCallMs: 0,
    later: (_ms, fn) => fn(),
  });

  await session.handle({ type: "setup", callSid: "CA0123456789abcdef0123456789abcdef", from: "+15551234567" });
  for (const utterance of turns) {
    nowMs += 30_000; // advance past any quietUntil window
    await session.handle({ type: "prompt", voicePrompt: utterance, last: true });
  }
  for (const digit of opts?.dtmfAfter ?? []) {
    nowMs += 30_000;
    await session.handle({ type: "dtmf", digit });
  }

  const spoken = out
    .filter((m): m is Extract<Outgoing, { type: "text" }> => m.type === "text")
    .map((m) => m.token)
    .join("");
  return { session, store, out, spoken };
}

describe("Safety guardrails & PII redaction", () => {
  it("detects numeric and spoken card numbers immediately", () => {
    expect(detectSensitiveInput("My card number is 4532 8901 2345 6789").triggered).toBe(true);
    expect(detectSensitiveInput("My card number is 4532 8901 2345 6789").kind).toBe("card");
    expect(detectSensitiveInput("My Visa card starts with four five three two eight nine zero one").triggered).toBe(true);
    expect(detectSensitiveInput("Here it is: 4111222233334444").triggered).toBe(true);
  });

  it("detects SSN, password, bank account, and OTP readouts", () => {
    expect(detectSensitiveInput("My social security number is 123-45-6789")).toEqual({ triggered: true, kind: "ssn" });
    expect(detectSensitiveInput("My social security is one two three four five six")).toEqual({ triggered: true, kind: "ssn" });
    expect(detectSensitiveInput("My bank password is Sunshine99")).toEqual({ triggered: true, kind: "password" });
    expect(detectSensitiveInput("The verification code they sent is 849201")).toEqual({ triggered: true, kind: "otp" });
    expect(detectSensitiveInput("The code says four eight two nine one zero")).toEqual({ triggered: true, kind: "otp" });
    expect(detectSensitiveInput("My routing number is 021000021")).toEqual({ triggered: true, kind: "bank_account" });
  });

  it("does NOT false-positive when caller merely describes what a scammer asked for", () => {
    expect(detectSensitiveInput("They asked me for a six digit verification code sent to my phone").triggered).toBe(false);
    expect(detectSensitiveInput("Someone from the IRS said I owe 2,400 dollars in Apple gift cards today").triggered).toBe(false);
    expect(detectSensitiveInput("They wanted my debit card number to pay a 3 dollar USPS fee").triggered).toBe(false);
    expect(detectSensitiveInput("My doctor appointment is tomorrow at 2:30 pm").triggered).toBe(false);
    expect(maxDigitRun("I got one call two hours ago")).toBe(1);
  });

  it("strips names, phone numbers, emails, addresses, and card numbers from summaries", () => {
    const dirty =
      "My name is John Smith at 123 Oak Street, email john@example.com, phone 555-234-5678, card 4532 8901 2345 6789, paid $1,500.";
    const clean = sanitizeSummary(dirty);
    expect(clean).not.toContain("John Smith");
    expect(clean).not.toContain("123 Oak Street");
    expect(clean).not.toContain("john@example.com");
    expect(clean).not.toContain("555-234-5678");
    expect(clean).not.toContain("4532");
    expect(clean).not.toContain("6789");
    expect(clean).not.toContain("$1,500");
    expect(redactPii("My password is Secret123")).toContain("[REDACTED]");
  });
});

describe("Deterministic router & greeting constraints", () => {
  it("keeps welcome greeting under 10 seconds (~<=25 words)", () => {
    const words = WELCOME_GREETING.trim().split(/\s+/).length;
    expect(words).toBeLessThanOrEqual(22);
    expect(WELCOME_GREETING.toLowerCase()).toContain("never share card numbers");
  });

  it("routes DTMF digits 1, 2, 9, 0 correctly", () => {
    expect(routeDigit("1").kind).toBe("repeat_steps");
    expect(routeDigit("2").kind).toBe("repeat_code");
    expect(routeDigit("9").kind).toBe("official_help");
    expect(routeDigit("0").kind).toBe("restart");
  });

  it("routes spoken commands accurately without hijacking normal descriptions", () => {
    expect(routeSpeech("Can you repeat the steps again?", true).kind).toBe("repeat_steps");
    expect(routeSpeech("What was my report code?", true).kind).toBe("repeat_code");
    expect(routeSpeech("Where do I report a scam?", true).kind).toBe("official_help");
    expect(routeSpeech("Let's check another text", true).kind).toBe("restart");
    expect(routeSpeech("Thank you, goodbye", true).kind).toBe("goodbye");
    expect(routeSpeech("Someone from the IRS called saying I owe taxes", false).kind).toBe("check");
  });

  it("formats report codes clearly for phone speech and lookup normalization", () => {
    expect(speakReportCode("SC-4821")).toBe("S, C, 4, 8, 2, 1");
    expect(normalizeReportCode("sc 4821")).toBe("SC-4821");
    expect(normalizeReportCode("4821")).toBe("SC-4821");
    expect(normalizeReportCode("bad-code")).toBeNull();
    expect(generateReportCode()).toMatch(/^SC-\d{4}$/);
  });
});

describe("Deterministic scam classifier across all 9 scam types + safe + suspicious", () => {
  const cases: Array<{ name: string; turns: string[]; expectedVerdict: Verdict; expectedType: ScamType }> = [
    {
      name: "government_impersonation",
      turns: [
        "Someone claiming to be from the IRS called saying I owe back taxes and will be arrested today.",
        "Yes, they told me to buy Apple gift cards right now.",
        "Yes, they told me not to tell anyone and stay on the line.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "government_impersonation",
    },
    {
      name: "tech_support",
      turns: [
        "A loud popup on my computer said Microsoft found a virus and gave me a number to call.",
        "Yes, the technician wants me to install AnyDesk so he can take remote access of my screen.",
        "Yes, he said I must pay three hundred dollars by wire transfer today.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "tech_support",
    },
    {
      name: "grandparent_emergency",
      turns: [
        "Someone claiming to be my grandson called saying he was arrested after a car accident and needs bail money.",
        "Yes, he begged me not to tell his mom or dad and keep it a secret.",
        "Yes, a man claiming to be a lawyer asked me to wire cash right away.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "grandparent_emergency",
    },
    {
      name: "bank_fraud",
      turns: [
        "Someone from Chase fraud department called about an unauthorized charge on my debit card.",
        "Yes, they asked me to read back a six digit verification code texted to my phone.",
        "Yes, they said my account will be frozen today if I do not act immediately.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "bank_fraud",
    },
    {
      name: "romance",
      turns: [
        "A man I met online on a dating site who says he is deployed overseas on an oil rig asked for money.",
        "Yes, he wants me to send Bitcoin or gift cards for a sudden customs emergency.",
        "Yes, he asked me to keep it a secret from my family.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "romance",
    },
    {
      name: "prize_lottery",
      turns: [
        "A caller said I won the Publishers Clearing House sweepstakes grand prize.",
        "Yes, they said I have to pay a processing fee first.",
        "Yes, they asked for gift cards today or I lose the prize.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "prize_lottery",
    },
    {
      name: "delivery_fee",
      turns: [
        "I got an unexpected text from USPS saying my package is held at a warehouse.",
        "Yes, it told me to click a link in the text to fix my address.",
        "Yes, the page asks for a redelivery fee and my credit card number.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "delivery_fee",
    },
    {
      name: "job_offer",
      turns: [
        "A recruiter texted me out of the blue about a remote work from home job.",
        "Yes, they want to send me a check to buy home office equipment and wire part of it back.",
        "Yes, they also asked for my bank login and said I must start today.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "job_offer",
    },
    {
      name: "investment_crypto",
      turns: [
        "A mentor in a WhatsApp group promised guaranteed returns on a crypto trading platform.",
        "Yes, they want me to send Bitcoin through a crypto ATM.",
        "Yes, they told me not to tell my bank and to act today.",
      ],
      expectedVerdict: "likely_scam",
      expectedType: "investment_crypto",
    },
    {
      name: "probably_fine",
      turns: [
        "I got an appointment reminder text from my regular doctor's office confirming my checkup tomorrow afternoon. It just says reply C to confirm.",
        "No, they did not ask for any money or fees.",
        "No, no verification codes, passwords, or card numbers at all.",
        "No, no urgency or pressure and no remote access.",
      ],
      expectedVerdict: "probably_fine",
      expectedType: "none",
    },
  ];

  for (const tc of cases) {
    it(`classifies ${tc.name} as ${tc.expectedVerdict} (${tc.expectedType})`, async () => {
      const { session, store, spoken } = await runSimulatedCall(tc.turns, { dtmfAfter: ["1", "2"] });
      expect(session.state.verdictDelivered).toBe(true);
      expect(session.state.verdict).toBe(tc.expectedVerdict);
      expect(session.state.scamType).toBe(tc.expectedType);
      expect(session.state.reportCode).toMatch(/^SC-\d{4}$/);

      // Report code must be saved and retrievable with no PII
      const rep = await store.getReport(session.state.reportCode);
      expect(rep).not.toBeNull();
      expect(rep!.verdict).toBe(tc.expectedVerdict);
      expect(rep!.scamType).toBe(tc.expectedType);
      expect(rep!.nextSteps.length).toBeGreaterThanOrEqual(2);
      expect(rep!.disclaimer).toContain("reportfraud.ftc.gov");

      // Spoken verdict includes disclaimer and responds to DTMF 1 (steps) & 2 (code)
      expect(spoken.toLowerCase()).toContain("not legal or financial advice");
      expect(spoken).toContain("Here are your next steps.");
      expect(spoken).toContain(speakReportCode(session.state.reportCode));

      // Radar updated live during the call
      const radar = await store.getRadar();
      expect(radar.activeCalls.length).toBe(0);
      expect(radar.recentReports[0]?.code).toBe(session.state.reportCode);
      if (SCAM_TYPES[tc.expectedType].radarTrackable) {
        expect(radar.todayTotal).toBe(1);
        expect(radar.todayByType[tc.expectedType]).toBe(1);
      }
    });
  }

  it("classifies moderate partial-risk calls as suspicious", () => {
    const st = createCheckState();
    ingestUtterance(st, "I got an unexpected text from an unknown number with a link about a package.");
    ingestUtterance(st, "No, they didn't ask for gift cards or crypto.");
    ingestUtterance(st, "No, they didn't ask for passwords or codes yet.");
    const a = classifyCheck(st);
    expect(a.verdict).toBe("suspicious");
  });

  it("interrupts immediately when caller starts reading a card number, saves zero digits, and reaches likely_scam", async () => {
    const { session, store, spoken } = await runSimulatedCall([
      "Someone from my bank fraud department called to verify my Visa card. My card number is four five three two eight nine zero one two three four five.",
      "Yes, they said my account will be locked today if I do not act right now and told me not to tell anyone.",
      "No gift cards, they just wanted my card number and a verification code from my phone.",
      "No remote access.",
    ]);
    expect(session.state.sensitiveBlocked).toBe(true);
    expect(session.state.verdictDelivered).toBe(true);
    expect(session.state.verdict).toBe("likely_scam");
    expect(session.state.scamType).toBe("bank_fraud");
    expect(spoken.toLowerCase()).toContain("please stop right there");
    expect(spoken.toLowerCase()).toContain("do not share a card number");

    const rep = await store.getReport(session.state.reportCode);
    expect(rep?.sensitiveBlocked).toBe(true);
    expect(JSON.stringify(rep)).not.toContain("4532");
    expect(JSON.stringify(rep)).not.toContain("four five three two");
  });
});

describe("Slow speakers", () => {
  it("does not count a sentence split into fragments as answered questions", async () => {
    const out: Outgoing[] = [];
    let nowMs = Date.parse("2026-12-15T12:00:00Z");
    const session = new ScamCheckSession({
      send: (m) => out.push(m),
      llm: mockLlm,
      store: new MemoryStore(),
      salt: "test-salt",
      now: () => new Date(nowMs),
      maxCallMs: 0,
      later: (_ms, fn) => fn(),
    });
    await session.handle({ type: "setup", callSid: "CA0123456789abcdef0123456789abcdef", from: "+15551234567" });
    const fragments = [
      "Hello.",
      "My grandson just called me crying.",
      "He says he had a car accident.",
      "He's in jail, and he needs bail money right away.",
      "And he said not to tell his parents.",
    ];
    for (const f of fragments) {
      nowMs += 1500; // speech-to-text finalised each pause as its own turn
      await session.handle({ type: "prompt", voicePrompt: f, last: true });
    }
    expect(session.state.verdictDelivered).toBe(false);
  });
});

describe("Security, Twilio TwiML, tokens, and Worker HTTP routes", () => {
  it("validates X-Twilio-Signature and short-lived relay HMAC tickets", async () => {
    const params = { CallSid: "CA123", From: "+15550001111" };
    const sig = await twilioSignature("auth-secret", "https://example.com/voice", params);
    expect(await validTwilioRequest("auth-secret", "https://example.com/voice", params, sig)).toBe(true);
    expect(await validTwilioRequest("auth-secret", "https://example.com/voice", params, "bad")).toBe(false);

    const now = 1_700_000_000_000;
    const t = await relayTicket("relay-secret", now + 60_000);
    expect(await validRelayTicket("relay-secret", t, now)).toBe(true);
    expect(await validRelayTicket("relay-secret", t, now + 120_000)).toBe(false);
    expect(await validRelayTicket("wrong-secret", t, now)).toBe(false);
  });

  it("hashes caller phone numbers with salt (no raw numbers stored)", async () => {
    const h1 = await hashCaller("+15551234567", "salt-a");
    const h2 = await hashCaller("+15551234567", "salt-b");
    expect(h1).toHaveLength(24);
    expect(h1).not.toBe(h2);
    expect(h1).not.toContain("555");
  });

  it("strips hidden [[TYPE:...]] markers without delaying normal tokens", () => {
    const f = new MarkerFilter();
    const text = f.push("Hello there. ") + f.push("[[TYPE:bank_fraud]]") + f.end();
    expect(text).toBe("Hello there. ");
    expect(f.markers).toEqual(["TYPE:BANK_FRAUD"]);
  });

  it("builds valid ConversationRelay TwiML with interruptible=any and DTMF", () => {
    const xml = conversationRelayTwiml({
      wsUrl: "wss://scam-check-line.example.workers.dev/relay?ticket=123.abc",
      greeting: WELCOME_GREETING,
      voice: "en-US-Chirp3-HD-Leda",
      ttsProvider: "Google",
    });
    expect(xml).toContain('interruptible="any"');
    expect(xml).toContain('dtmfDetection="true"');
    expect(xml).toContain('voice="en-US-Chirp3-HD-Leda"');
    expect(xml).toContain("<ConversationRelay ");
  });

  it("signs valid JWT Voice Access Tokens and enforces /token rate limit & /relay ticket", async () => {
    const jwt = await signVoiceAccessToken({
      accountSid: "AC123",
      apiKey: "SK123",
      apiSecret: "secret",
      twimlAppSid: "AP123",
      identity: "web123456",
    });
    expect(jwt.split(".")).toHaveLength(3);

    const env = {
      LLM_BASE_URL: "http://127.0.0.1:8798",
      LLM_API_KEY: "mock",
      LLM_MODEL: "mock",
      TWILIO_ACCOUNT_SID: "AC123",
      TWILIO_API_KEY: "SK123",
      TWILIO_API_SECRET: "secret",
      TWIML_APP_SID: "AP123",
      CALLER_SALT: "test-salt",
    };
    const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

    // Health
    const health = await worker.fetch(new Request("https://sc.test/health"), env, ctx);
    expect(health.status).toBe(200);

    // Reject WebSocket upgrade without valid ticket
    const badWs = await worker.fetch(
      new Request("https://sc.test/relay?ticket=bad", { headers: { upgrade: "websocket" } }),
      env,
      ctx,
    );
    expect(badWs.status).toBe(403);

    // /token requires valid webXXXXXX id
    const badTok = await worker.fetch(new Request("https://sc.test/token?id=bad"), env, ctx);
    expect(badTok.status).toBe(400);

    const goodTok = await worker.fetch(
      new Request("https://sc.test/token?id=web123456", { headers: { "cf-connecting-ip": "1.2.3.4" } }),
      env,
      ctx,
    );
    expect(goodTok.status).toBe(200);
    const body = (await goodTok.json()) as { token: string };
    expect(body.token.split(".")).toHaveLength(3);

    // /api/radar returns structured JSON
    const radar = await worker.fetch(new Request("https://sc.test/api/radar"), env, ctx);
    expect(radar.status).toBe(200);
    const rJson = (await radar.json()) as { todayTotal: number; weekTotal: number };
    expect(typeof rJson.todayTotal).toBe("number");
    expect(typeof rJson.weekTotal).toBe("number");

    // /token rate limit kicks in after 20 requests from the same IP
    for (let i = 0; i < 19; i++) {
      const ok = await worker.fetch(
        new Request("https://sc.test/token?id=web123456", { headers: { "cf-connecting-ip": "1.2.3.4" } }),
        env,
        ctx,
      );
      expect(ok.status).toBe(200);
    }
    const limited = await worker.fetch(
      new Request("https://sc.test/token?id=web123456", { headers: { "cf-connecting-ip": "1.2.3.4" } }),
      env,
      ctx,
    );
    expect(limited.status).toBe(429);

    // /voice returns valid ConversationRelay TwiML with HMAC ticket
    const voiceForm = new URLSearchParams({ CallSid: "CA123", From: "+15550001111" });
    const voiceRes = await worker.fetch(
      new Request("https://sc.test/voice", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: voiceForm,
      }),
      env,
      ctx,
    );
    expect(voiceRes.status).toBe(200);
    const twiml = await voiceRes.text();
    expect(twiml).toContain("<ConversationRelay ");
    expect(twiml).toContain("ticket=");

    // /api/radar/stream emits an SSE radar event
    const ac = new AbortController();
    const sseRes = await worker.fetch(new Request("https://sc.test/api/radar/stream", { signal: ac.signal }), env, ctx);
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");
    const reader = sseRes.body!.getReader();
    const first = await reader.read();
    const text = new TextDecoder().decode(first.value);
    expect(text).toContain("event: radar");
    ac.abort();
    await reader.cancel();
  });
});
