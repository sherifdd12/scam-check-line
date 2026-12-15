// One phone/browser call = one ScamCheckSession.
// Transport-agnostic ConversationRelay controller: deterministic safety guardrails,
// deterministic red-flag checklist & scam classifier, streaming LLM dialogue,
// report-code persistence, and live Scam Radar updates while the call is happening.

import {
  buildAnonymizedSummary,
  classifyCheck,
  createCheckState,
  ingestUtterance,
  type Assessment,
  type CheckState,
} from "./classifier";
import { cleanForSpeech, MarkerFilter, type ChatMessage, type ChatStream } from "./llm";
import {
  buildPostVerdictSystemPrompt,
  buildQuestionSystemPrompt,
  DEFAULT_VOICE,
  OFFICIAL_HELP_LINE,
  speakNextSteps,
  speakReportCode,
  speakVerdict,
} from "./prompts";
import { routeDigit, routeSpeech, type CallIntent } from "./router";
import { detectSensitiveInput, redactPii, safetyInterruptionLine, sanitizeSummary } from "./safety";
import { RED_FLAGS, SAFETY_DISCLAIMER, SCAM_TYPES, type ScamType } from "./scams";
import {
  dayNumber,
  generateReportCode,
  hashCaller,
  type ScamReport,
  type Store,
} from "./store";

export type Outgoing =
  | { type: "text"; token: string; last: boolean; interruptible?: boolean; preemptible?: boolean }
  | { type: "language"; ttsLanguage: string; ttsProvider?: string; voice: string }
  | { type: "end"; handoffData?: string };

export interface SessionDeps {
  send: (m: Outgoing) => void;
  llm: ChatStream;
  store: Store;
  salt: string;
  voice?: string;
  ttsLanguage?: string;
  ttsProvider?: string;
  isTest?: boolean;
  testRadar?: boolean;
  now?: () => Date;
  log?: (s: string) => void;
  later?: (ms: number, fn: () => void) => void;
  maxCallMs?: number;
}

const MAX_HISTORY = 14;
const DEFAULT_MAX_CALL_MS = 10 * 60_000;
/** A caller turn this soon after we asked a question is the rest of their sentence, not an answer
 *  (slow speakers pause mid-sentence and speech-to-text splits the turn). */
const SPLIT_TURN_MS = 4000;

const VALID_SCAM_TYPES = new Set<string>([
  "government_impersonation",
  "tech_support",
  "grandparent_emergency",
  "bank_fraud",
  "romance",
  "prize_lottery",
  "delivery_fee",
  "job_offer",
  "investment_crypto",
]);

export class ScamCheckSession {
  private check: CheckState = createCheckState();
  private history: ChatMessage[] = [];
  private reportCode = "";
  private activeCallId = "";
  private callSid = "";
  private callerHash = "anon";
  private verdictDelivered = false;
  private finalAssessment: Assessment | null = null;
  private lastRadarKey = "";
  private quietUntil = 0;
  private abort: AbortController | null = null;
  private turn = 0;
  private now: () => Date;
  private startedAt: Date;
  private maxCallMs: number;
  private ended = false;
  private maxTimer: ReturnType<typeof setTimeout> | null = null;
  private voiceSent = false;
  private lastQuestionAt = 0;

  constructor(private d: SessionDeps) {
    this.now = d.now ?? (() => new Date());
    this.startedAt = this.now();
    this.maxCallMs = d.maxCallMs ?? DEFAULT_MAX_CALL_MS;
  }

  private get updatesPublicRadar(): boolean {
    return !this.d.isTest || !!this.d.testRadar;
  }

  async handle(raw: string | Record<string, unknown>): Promise<void> {
    const m = (typeof raw === "string" ? JSON.parse(raw) : raw) as Record<string, unknown>;
    switch (m.type) {
      case "setup":
        return this.onSetup(m);
      case "prompt":
        if (m.last === false) return;
        return this.onSpeech(String(m.voicePrompt ?? ""));
      case "dtmf":
        return this.onDigit(String(m.digit ?? ""));
      case "interrupt":
        return this.onInterrupt(String(m.utteranceUntilInterrupt ?? ""));
      case "error":
        this.d.log?.(JSON.stringify({ event: "relay_error", description: String(m.description ?? "") }));
        return;
      default:
        return;
    }
  }

  private async onSetup(m: Record<string, unknown>) {
    this.callSid = String(m.callSid ?? "");
    const from = String(m.from ?? "");
    if (from) {
      this.callerHash = await hashCaller(from, this.d.salt);
    }
    this.reportCode = await this.allocateReportCode();
    this.activeCallId = `live-${crypto.randomUUID().slice(0, 10)}`;
    this.armMaxCallTimer();
    this.ensureVoice();

    this.d.log?.(
      JSON.stringify({
        event: "call_setup",
        callerHash: this.callerHash.slice(0, 8),
        reportCode: this.reportCode,
        isTest: !!this.d.isTest,
      }),
    );

    if (this.updatesPublicRadar) {
      await this.d.store.upsertActiveCall(
        {
          id: this.activeCallId,
          startedAt: this.startedAt.toISOString(),
          updatedAt: this.now().toISOString(),
          scamType: "unknown",
          scamTypeLabel: "Checking a call...",
          redFlagCount: 0,
          stage: "listening",
        },
        this.now(),
      );
    }
    await this.syncTestSession();
  }

  private async allocateReportCode(): Promise<string> {
    for (let i = 0; i < 6; i++) {
      const candidate = generateReportCode();
      const exists = await this.d.store.getReport(candidate);
      if (!exists) return candidate;
    }
    return generateReportCode();
  }

  private async onDigit(digit: string) {
    if (this.ended || this.checkExpired()) return;
    if (this.now().getTime() < this.quietUntil) return;
    this.cancel();
    return this.act(routeDigit(digit));
  }

  private async onSpeech(rawText: string) {
    if (this.ended || this.checkExpired()) return;
    if (this.now().getTime() < this.quietUntil) return;
    this.cancel();

    const trimmed = rawText.trim();
    if (!trimmed) return;

    // 1. SAFETY FIRST: intercept card numbers, SSNs, passwords, PINs, OTPs BEFORE logging or LLM!
    const sensitive = detectSensitiveInput(trimmed);
    if (sensitive.triggered) {
      this.check.sensitiveBlocked = true;
      this.check.redFlags.add("otp_or_credentials");
      // Ingest only heavily redacted context (e.g. "card", "bank", "IRS") with ZERO digits/secrets.
      const safeContext = redactPii(trimmed);
      ingestUtterance(this.check, safeContext);
      this.check.lastAskedFlag = "urgency";
      this.check.askedFlags.add("otp_or_credentials");
      this.check.questionsAsked += 1;

      this.d.log?.(
        JSON.stringify({
          event: "sensitive_input_blocked",
          kind: sensitive.kind,
          reportCode: this.reportCode,
        }),
      );

      this.history.push({
        role: "user",
        content: "[Caller began sharing sensitive personal or financial numbers and was safely stopped.]",
      });
      const warning = safetyInterruptionLine(sensitive.kind);
      this.sayProtected(warning);
      await this.pushLiveRadarProgress();
      await this.syncTestSession();
      return;
    }

    // Redact any incidental PII (names, phone numbers, addresses) before storing or routing.
    const cleanText = redactPii(trimmed);
    return this.act(routeSpeech(cleanText, this.verdictDelivered), cleanText);
  }

  private onInterrupt(spoken: string) {
    this.cancel();
    const last = this.history[this.history.length - 1];
    if (last?.role === "assistant" && spoken) {
      last.content = `${spoken}...`;
    }
  }

  private async act(intent: CallIntent, utterance = "") {
    switch (intent.kind) {
      case "repeat_steps": {
        if (!this.finalAssessment) {
          return this.say(
            "I am still checking a couple of details before giving your steps. Go ahead and tell me what happened, or answer my last question.",
          );
        }
        return this.sayProtected(speakNextSteps(this.finalAssessment));
      }
      case "repeat_code": {
        const spokenCode = speakReportCode(this.reportCode);
        if (!this.verdictDelivered) {
          return this.say(
            `Your report code will be ${spokenCode}. Let's finish one more question so I can save your full summary under that code.`,
          );
        }
        return this.sayProtected(
          `Your report code is ${spokenCode}. Again, that is ${spokenCode}. Type that code on our website to view your summary.`,
        );
      }
      case "official_help": {
        return this.sayProtected(OFFICIAL_HELP_LINE);
      }
      case "restart": {
        await this.resetForNewCheck();
        return this.say("Okay, let's check a new call or message. Never share card numbers or passwords. Tell me what happened.");
      }
      case "goodbye": {
        if (!this.verdictDelivered && this.check.turns > 0) {
          await this.deliverVerdict();
          this.say("Take care, and thank you for checking before paying anyone. Goodbye.", false);
          this.endSoon(3500);
          return;
        }
        this.say("You did the right thing by checking first. Stay safe, and call back anytime. Goodbye.", false);
        this.endSoon(3500);
        return;
      }
      case "give_verdict_now": {
        if (this.check.turns === 0) {
          return this.say("Tell me briefly what the caller or text said first, and I will check it right away.");
        }
        return this.deliverVerdict();
      }
      case "check": {
        if (this.verdictDelivered) {
          return this.chatPostVerdict(utterance);
        }
        return this.handleCheckTurn(utterance);
      }
    }
  }

  private async handleCheckTurn(utterance: string) {
    const nowMs = this.now().getTime();
    if (this.check.lastAskedFlag && nowMs - this.lastQuestionAt < SPLIT_TURN_MS) {
      // The caller was still talking: the question was never heard, so it is not asked or answered yet.
      this.check.askedFlags.delete(this.check.lastAskedFlag);
      this.check.questionsAsked = Math.max(0, this.check.questionsAsked - 1);
      this.check.lastAskedFlag = null;
    }
    ingestUtterance(this.check, utterance);
    const assessment = classifyCheck(this.check);

    await this.pushLiveRadarProgress(assessment);
    await this.syncTestSession(assessment);

    if (assessment.readyForVerdict || !assessment.nextQuestionFlag) {
      return this.deliverVerdict(assessment);
    }

    const nextFlag = assessment.nextQuestionFlag;
    this.check.lastAskedFlag = nextFlag;
    this.check.askedFlags.add(nextFlag);
    this.check.questionsAsked += 1;
    this.lastQuestionAt = nowMs;

    const system = buildQuestionSystemPrompt(assessment, nextFlag, this.check.turns);
    const fallbackQuestion = `Thank you for sharing that. ${RED_FLAGS[nextFlag].question}`;
    await this.streamLlmReply(system, utterance, fallbackQuestion);
  }

  private async deliverVerdict(precomputed?: Assessment) {
    const assessment = precomputed ?? classifyCheck(this.check);
    this.finalAssessment = assessment;
    this.verdictDelivered = true;

    const now = this.now();
    const info = SCAM_TYPES[assessment.scamType];
    const summary = sanitizeSummary(buildAnonymizedSummary(assessment, this.check.sensitiveBlocked));

    const report: ScamReport = {
      code: this.reportCode,
      status: "completed",
      createdAt: this.startedAt.toISOString(),
      updatedAt: now.toISOString(),
      day: dayNumber(now),
      verdict: assessment.verdict,
      scamType: assessment.scamType,
      scamTypeLabel: info.label,
      redFlags: assessment.redFlags,
      redFlagLabels: assessment.redFlags.map((f) => RED_FLAGS[f].label),
      sensitiveBlocked: this.check.sensitiveBlocked,
      summary,
      nextSteps: info.nextSteps,
      disclaimer: SAFETY_DISCLAIMER,
    };

    await this.d.store.putReport(report, this.d.isTest ? 60 * 60 * 24 : undefined);

    if (this.updatesPublicRadar) {
      await this.d.store.recordCompletedRadarReport(report, this.activeCallId, now);
    }

    await this.syncTestSession(assessment, summary);

    this.d.log?.(
      JSON.stringify({
        event: "verdict_delivered",
        reportCode: this.reportCode,
        verdict: assessment.verdict,
        scamType: assessment.scamType,
        redFlags: assessment.redFlags,
        sensitiveBlocked: this.check.sensitiveBlocked,
      }),
    );

    const spoken = speakVerdict(assessment, this.reportCode);
    this.sayProtected(spoken);
  }

  private async chatPostVerdict(utterance: string) {
    if (!this.finalAssessment) return;
    const system = buildPostVerdictSystemPrompt(this.finalAssessment, this.reportCode);
    const fallback =
      "You can press 1 to hear your next steps again, press 2 to hear your report code, or press 9 for official reporting numbers.";
    await this.streamLlmReply(system, utterance, fallback);
  }

  private async streamLlmReply(systemPrompt: string, userText: string, fallback: string) {
    this.history.push({ role: "user", content: userText });
    while (this.history.length > MAX_HISTORY) this.history.shift();
    const messages: ChatMessage[] = [{ role: "system", content: systemPrompt }, ...this.history];

    const myTurn = ++this.turn;
    const ac = new AbortController();
    this.abort = ac;
    const filter = new MarkerFilter();
    let said = "";
    let pending = "";

    try {
      for await (const delta of this.d.llm(messages, ac.signal)) {
        if (myTurn !== this.turn) return;
        let clean = cleanForSpeech(filter.push(delta));
        if (!clean) continue;
        if (/[.!?]$/.test(said) && /^[A-Z]/.test(clean)) clean = " " + clean;
        if (pending) this.d.send({ type: "text", token: pending, last: false });
        pending = clean;
        said += clean;
      }
      if (myTurn !== this.turn) return;
      const tail = cleanForSpeech(filter.end());
      pending += tail;
      said += tail;
      if (!said.trim()) {
        pending = fallback;
        said = fallback;
      }
      this.d.send({ type: "text", token: pending, last: true });
    } catch (e) {
      if (ac.signal.aborted || myTurn !== this.turn) return;
      this.d.log?.(JSON.stringify({ event: "llm_error", message: (e as Error).message }));
      if (pending) this.d.send({ type: "text", token: pending, last: false });
      this.d.send({ type: "text", token: said ? "" : fallback, last: true });
      if (!said) said = fallback;
    } finally {
      if (this.abort === ac) this.abort = null;
    }

    this.history.push({ role: "assistant", content: said.trim() });

    // Optional LLM scam-type hint enrichment (never overrides deterministic red-flag safety floor)
    for (const marker of filter.markers) {
      if (marker.startsWith("TYPE:")) {
        const candidate = marker.slice(5).trim().toLowerCase();
        if (VALID_SCAM_TYPES.has(candidate)) {
          this.check.llmHintType = candidate as ScamType;
        }
      }
    }
  }

  private async pushLiveRadarProgress(precomputed?: Assessment) {
    if (!this.updatesPublicRadar || !this.activeCallId || this.verdictDelivered) return;
    const assessment = precomputed ?? classifyCheck(this.check);
    const key = `${assessment.scamType}:${assessment.redFlags.length}`;
    if (key === this.lastRadarKey) return;
    this.lastRadarKey = key;
    const label =
      assessment.scamType !== "unknown" && assessment.scamType !== "none"
        ? SCAM_TYPES[assessment.scamType].shortLabel
        : "Evaluating call";
    await this.d.store.upsertActiveCall(
      {
        id: this.activeCallId,
        startedAt: this.startedAt.toISOString(),
        updatedAt: this.now().toISOString(),
        scamType: assessment.scamType,
        scamTypeLabel: label,
        redFlagCount: assessment.redFlags.length,
        stage: "checking",
      },
      this.now(),
    );
  }

  private async syncTestSession(precomputed?: Assessment, summaryOverride?: string) {
    if (!this.callSid) return;
    const assessment = precomputed ?? this.finalAssessment ?? classifyCheck(this.check);
    await this.d.store.putTestSession({
      callSid: this.callSid,
      reportCode: this.reportCode,
      verdict: this.verdictDelivered ? assessment.verdict : "checking",
      scamType: assessment.scamType,
      redFlags: assessment.redFlags,
      sensitiveBlocked: this.check.sensitiveBlocked,
      summary: summaryOverride ?? buildAnonymizedSummary(assessment, this.check.sensitiveBlocked),
      updatedAt: this.now().toISOString(),
    });
  }

  private async resetForNewCheck() {
    if (this.updatesPublicRadar && this.activeCallId && !this.verdictDelivered) {
      await this.d.store.removeActiveCall(this.activeCallId, this.now());
    }
    this.check = createCheckState();
    this.history = [];
    this.verdictDelivered = false;
    this.finalAssessment = null;
    this.lastRadarKey = "";
    this.reportCode = await this.allocateReportCode();
    this.activeCallId = `live-${crypto.randomUUID().slice(0, 10)}`;
    if (this.updatesPublicRadar) {
      await this.d.store.upsertActiveCall(
        {
          id: this.activeCallId,
          startedAt: this.now().toISOString(),
          updatedAt: this.now().toISOString(),
          scamType: "unknown",
          scamTypeLabel: "Checking a call...",
          redFlagCount: 0,
          stage: "listening",
        },
        this.now(),
      );
    }
  }

  private say(text: string, remember = true) {
    this.d.send({ type: "text", token: text, last: true });
    if (remember) this.history.push({ role: "assistant", content: text });
  }

  /**
   * Non-interruptible speech for verdicts and sensitive-data stop warnings,
   * with a brief quiet window so trailing STT chunks cannot cut them off.
   */
  private sayProtected(text: string) {
    this.d.send({ type: "text", token: text, last: true, interruptible: false, preemptible: false });
    this.history.push({ role: "assistant", content: text });
    const words = text.split(/\s+/).length;
    this.quietUntil = this.now().getTime() + Math.min(words * 360, 26_000);
  }

  private ensureVoice() {
    if (this.voiceSent) return;
    this.voiceSent = true;
    this.d.send({
      type: "language",
      ttsLanguage: this.d.ttsLanguage ?? "en-US",
      ...(this.d.ttsProvider ? { ttsProvider: this.d.ttsProvider } : {}),
      voice: this.d.voice ?? DEFAULT_VOICE,
    });
  }

  private cancel() {
    this.turn++;
    this.abort?.abort();
    this.abort = null;
  }

  private armMaxCallTimer() {
    if (this.maxCallMs <= 0) return;
    const onTimeout = () => this.endForTimeout();
    if (this.d.later) this.d.later(this.maxCallMs, onTimeout);
    else this.maxTimer = setTimeout(onTimeout, this.maxCallMs);
  }

  private checkExpired(): boolean {
    if (this.maxCallMs > 0 && this.now().getTime() - this.startedAt.getTime() >= this.maxCallMs) {
      this.endForTimeout();
      return true;
    }
    return false;
  }

  private endForTimeout() {
    if (this.ended) return;
    this.ended = true;
    this.cancel();
    this.say("We have reached the ten-minute limit for this call. Please call back anytime if you need to check another message.", false);
    this.endSoon(4000, "timeout");
  }

  async close(): Promise<void> {
    this.ended = true;
    this.cancel();
    if (this.maxTimer) {
      clearTimeout(this.maxTimer);
      this.maxTimer = null;
    }
    if (this.updatesPublicRadar && this.activeCallId && !this.verdictDelivered) {
      try {
        await this.d.store.removeActiveCall(this.activeCallId, this.now());
      } catch {
        /* ignore close cleanup error */
      }
    }
  }

  private endSoon(ms: number, reason?: string) {
    this.ended = true;
    if (this.maxTimer) {
      clearTimeout(this.maxTimer);
      this.maxTimer = null;
    }
    const payload = {
      reportCode: this.reportCode,
      verdict: this.finalAssessment?.verdict ?? "incomplete",
      ...(reason ? { reason } : {}),
    };
    const fn = () => this.d.send({ type: "end", handoffData: JSON.stringify(payload) });
    if (this.d.later) this.d.later(ms, fn);
    else setTimeout(fn, ms);
  }

  /** Inspect state in tests and simulator. */
  get state() {
    const assessment = this.finalAssessment ?? classifyCheck(this.check);
    return {
      reportCode: this.reportCode,
      verdictDelivered: this.verdictDelivered,
      verdict: assessment.verdict,
      scamType: assessment.scamType,
      redFlags: [...this.check.redFlags],
      sensitiveBlocked: this.check.sensitiveBlocked,
      turns: this.check.turns,
      questionsAsked: this.check.questionsAsked,
    };
  }
}
