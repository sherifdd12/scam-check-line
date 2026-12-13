// Calm, respectful, elder-friendly prompts and deterministic spoken templates.

import type { Assessment } from "./classifier";
import {
  RED_FLAGS,
  SCAM_TYPES,
  SPOKEN_DISCLAIMER,
  VERDICT_LABELS,
  type RedFlagId,
} from "./scams";

/** Calm, clear Google Chirp3-HD voice verified on Twilio ConversationRelay. */
export const DEFAULT_VOICE = "en-US-Chirp3-HD-Leda";

/** Speech-to-text hints to improve recognition of common scam vocabulary. */
export const STT_HINTS = [
  "IRS",
  "Social Security",
  "Medicare",
  "AnyDesk",
  "TeamViewer",
  "USPS",
  "FedEx",
  "UPS",
  "DHL",
  "Zelle",
  "Venmo",
  "Bitcoin",
  "crypto",
  "gift card",
  "Apple card",
  "Google Play",
  "wire transfer",
  "verification code",
  "fraud department",
  "sweepstakes",
  "Publishers Clearing House",
].join(",");

/**
 * Welcome greeting — strictly under 10 seconds (~17 words, ~7 seconds spoken).
 * Sets the safety boundary immediately.
 */
export const WELCOME_GREETING =
  "Hello, this is the Scam Check Line. Never share card numbers or passwords. Tell me what happened.";

const VOICE_STYLE_RULES = `
You are Claire, a calm, patient, reassuring advisor on the Scam Check Line, a free phone hotline helping older adults and families check suspicious calls, texts, or messages before paying anyone.

Hard safety rules (NEVER break these):
- NEVER ask for credit or debit card numbers, passwords, PINs, Social Security numbers, bank account numbers, bank logins, or one-time verification codes.
- NEVER give legal or financial advice; only practical safety guidance pointing to official channels (the number printed on the back of their card, reportfraud.ftc.gov, or local police for threats).
- NEVER scold, blame, or frighten the caller. Always stay warm, respectful, clear, and unhurried.

Phone speech rules:
- Speak in 1 to 2 short, plain sentences. Maximum 38 words total.
- Plain spoken English only: no bullet points, no markdown, no emojis, no asterisks, no stage directions.
- Ask only ONE simple question at a time.
- Do not repeat the full verdict or read long lists unless asked.`;

export function buildQuestionSystemPrompt(
  assessment: Assessment,
  nextFlag: RedFlagId,
  turnsSoFar: number,
): string {
  const flagInfo = RED_FLAGS[nextFlag];
  const suspected = SCAM_TYPES[assessment.scamType].shortLabel;
  const spotted = assessment.redFlags.length
    ? assessment.redFlags.map((f) => RED_FLAGS[f].label).join(", ")
    : "none confirmed yet";

  return [
    VOICE_STYLE_RULES,
    ``,
    `Current check status (internal context — do not read aloud as a list):`,
    `- Caller turns so far: ${turnsSoFar}`,
    `- Red flags spotted so far: ${spotted}`,
    `- Closest category so far: ${suspected}`,
    ``,
    `Your goal for THIS turn:`,
    `1. Briefly and warmly acknowledge what the caller just said (in a few calm words).`,
    `2. Ask this exact next check question clearly and gently: "${flagInfo.question}"`,
    `3. Do NOT deliver the final verdict yet; we are gathering the remaining facts first.`,
    `4. If the situation clearly matches one of these categories, optionally append ONE hidden tag at the very end (it will be stripped before speaking): [[TYPE:government_impersonation]], [[TYPE:tech_support]], [[TYPE:grandparent_emergency]], [[TYPE:bank_fraud]], [[TYPE:romance]], [[TYPE:prize_lottery]], [[TYPE:delivery_fee]], [[TYPE:job_offer]], or [[TYPE:investment_crypto]].`,
  ].join("\n");
}

export function buildPostVerdictSystemPrompt(assessment: Assessment, reportCode: string): string {
  const info = SCAM_TYPES[assessment.scamType];
  return [
    VOICE_STYLE_RULES,
    ``,
    `You have ALREADY delivered the verdict to the caller:`,
    `- Verdict: ${VERDICT_LABELS[assessment.verdict]}`,
    `- Type: ${info.label}`,
    `- Report code: ${reportCode}`,
    `- Key next steps: ${info.nextSteps.join(" ")}`,
    ``,
    `Now answer any follow-up question calmly in 1 to 2 short sentences.`,
    `Point to official channels when helpful: the number printed on the back of their card, reportfraud.ftc.gov, or local police for threats.`,
    `Remind them if helpful that they can press 1 to hear the steps again, or press 2 to hear their report code.`,
  ].join("\n");
}

/** Spell a report code like "SC-4821" slowly for clear phone TTS. */
export function speakReportCode(code: string): string {
  const [prefix, digits] = code.split("-");
  const spelledPrefix = (prefix ?? "SC").split("").join(", ");
  const spelledDigits = (digits ?? "").split("").join(", ");
  return `${spelledPrefix}, ${spelledDigits}`;
}

/** Build the spoken next-steps summary (also used when caller presses 1). */
export function speakNextSteps(assessment: Assessment): string {
  const info = SCAM_TYPES[assessment.scamType];
  const steps = info.nextSteps.slice(0, 3).join(" ");
  return `Here are your next steps. ${steps} ${SPOKEN_DISCLAIMER}`;
}

/** Build the full non-interruptible spoken verdict + next steps + report code. */
export function speakVerdict(assessment: Assessment, reportCode: string): string {
  const info = SCAM_TYPES[assessment.scamType];
  const verdictLine =
    assessment.verdict === "likely_scam"
      ? `Based on what you told me, this is a likely scam. It matches a ${info.label}.`
      : assessment.verdict === "suspicious"
        ? `Based on what you told me, this looks suspicious${assessment.scamType !== "unknown" && assessment.scamType !== "none" ? `, with signs of a ${info.label}` : ""}.`
        : `Based on what you told me, this is probably fine. I did not hear the usual scam warning signs.`;

  const steps = info.nextSteps.slice(0, 3).join(" ");
  const spokenCode = speakReportCode(reportCode);

  return (
    `${verdictLine} ` +
    `${steps} ` +
    `${SPOKEN_DISCLAIMER} ` +
    `Your report code is ${spokenCode}. Again, that is ${spokenCode}. ` +
    `You or a family member can type that code on our website to read this summary. ` +
    `Press 1 to hear these steps again, or press 2 to hear your code again.`
  );
}

export const OFFICIAL_HELP_LINE =
  "For official help, hang up and call your bank using only the phone number printed on the back of your card. " +
  "You can report scams to the Federal Trade Commission at report fraud dot F T C dot gov. " +
  "If anyone threatened you or you feel unsafe, call your local police right away. " +
  "This is safety guidance, not legal or financial advice.";
