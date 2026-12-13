// Deterministic safety guardrails:
// 1. Detect if a caller starts reading out card numbers, SSNs, passwords, PINs,
//    bank account/routing numbers, or one-time verification codes — in digits OR spoken words.
// 2. Redact all PII before anything touches chat history, logs, or KV storage.
// 3. Sanitize public summaries so no names, phone numbers, emails, or addresses ever appear.

export type SensitiveKind = "card" | "ssn" | "otp" | "password" | "bank_account";

export interface SensitiveCheck {
  triggered: boolean;
  kind?: SensitiveKind;
}

const SPOKEN_DIGITS: Record<string, string> = {
  zero: "0",
  oh: "0",
  one: "1",
  two: "2",
  three: "3",
  four: "4",
  five: "5",
  six: "6",
  seven: "7",
  eight: "8",
  nine: "9",
};

const SPOKEN_DIGIT_WORD = "(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)";

/**
 * Find the longest contiguous run of digits (combining both numeric digits and spoken digit words).
 * Ignores isolated single words like "one" in "one day" unless surrounded by other digits.
 */
export function maxDigitRun(text: string): number {
  const tokens = text
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/[\s-]+/)
    .filter(Boolean);

  let best = 0;
  let cur = 0;
  for (const tok of tokens) {
    if (/^\d+$/.test(tok)) {
      cur += tok.length;
      if (cur > best) best = cur;
    } else if (tok in SPOKEN_DIGITS) {
      cur += 1;
      if (cur > best) best = cur;
    } else if (tok === "dash" || tok === "space" || tok === "and") {
      // Allow brief connector inside a spoken sequence only if already in a run >= 2.
      if (cur < 2) cur = 0;
    } else {
      cur = 0;
    }
  }
  return best;
}

/**
 * Detect if the caller is actually reading out sensitive credentials/numbers right now
 * (as opposed to merely describing what a scammer asked for).
 */
export function detectSensitiveInput(raw: string): SensitiveCheck {
  const text = raw.trim();
  if (!text) return { triggered: false };
  const lower = text.toLowerCase();
  const longestRun = maxDigitRun(text);

  // 1. Explicit password / PIN / bank login being read out
  if (
    /\b(?:my|the)\s+(?:bank\s+)?(?:password|passcode|pin(?:\s+number)?|login|username)\s+(?:is|was)\s+[a-z0-9!@#$%^&*._-]{2,}/i.test(
      text,
    )
  ) {
    return { triggered: true, kind: "password" };
  }

  // 2. Social Security Number (formatted 3-2-4 digits, or spoken/numeric digits in SSN context)
  if (/\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/.test(text)) {
    return { triggered: true, kind: "ssn" };
  }
  if (/\b(?:social\s+security|s\.?\s*s\.?\s*n\.?)\b/i.test(lower) && longestRun >= 4) {
    return { triggered: true, kind: "ssn" };
  }

  // 3. Credit / debit card number (12-19 digits anywhere, OR >= 6 digits in card context)
  if (longestRun >= 12) {
    return { triggered: true, kind: "card" };
  }
  const hasCardContext =
    /\b(?:card\s+number|credit\s+card|debit\s+card|visa|mastercard|american\s+express|amex|discover|card\s+is|starts\s+with|expir(?:ation|es)|cvv|security\s+code\s+on\s+the\s+back)\b/i.test(
      lower,
    );
  const isReadingNumber =
    /\b(?:is|it'?s|number\s+is|starts\s+with|here\s+it\s+is|ready)\b/i.test(lower) ||
    new RegExp(`(?:\\d[\\d\\s-]{5,}|(?:${SPOKEN_DIGIT_WORD}[\\s,-]+){5,}${SPOKEN_DIGIT_WORD})`, "i").test(lower);
  if (hasCardContext && longestRun >= 6 && isReadingNumber) {
    return { triggered: true, kind: "card" };
  }

  // 4. Bank routing / account number being read out
  if (
    /\b(?:account|routing|checking|savings)\s+(?:number\s+)?(?:is|was)\s*(?:\d[\d\s-]{4,}|(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,-]*){4,}/i.test(
      lower,
    ) ||
    (/\b(?:routing\s+number|account\s+number)\b/i.test(lower) && longestRun >= 6)
  ) {
    return { triggered: true, kind: "bank_account" };
  }

  // 5. One-time verification code being read out (distinguish from "they asked for a six digit code")
  const otpDisclosure = new RegExp(
    `\\b(?:code|o\\.?t\\.?p\\.?|passcode|verification\\s+code|security\\s+code|text\\s+code)(?:\\s+(?:they\\s+sent|on\\s+my\\s+phone|i\\s+got|i\\s+received))?\\s+(?:is|was|says|reads)\\s+(?:\\d[\\d\\s-]{3,7}|(?:${SPOKEN_DIGIT_WORD}[\\s,-]+){3,7}${SPOKEN_DIGIT_WORD})\\b`,
    "i",
  );
  if (otpDisclosure.test(lower)) {
    return { triggered: true, kind: "otp" };
  }

  return { triggered: false };
}

export function safetyInterruptionLine(kind?: SensitiveKind): string {
  const what =
    kind === "card"
      ? "a card number"
      : kind === "ssn"
        ? "a Social Security number"
        : kind === "password"
          ? "a password or PIN"
          : kind === "otp"
            ? "a verification code"
            : kind === "bank_account"
              ? "a bank account number"
              : "private numbers or passwords";
  return (
    `Hold on, please stop right there. Do not share ${what} with anyone, including me. ` +
    `I did not save what you said, and you are safe. ` +
    `Anyone asking you for that on a surprise call or text is a major warning sign. ` +
    `Without reading any numbers, can you tell me if they also asked you to rush or keep it a secret?`
  );
}

/**
 * Redact sensitive numbers, codes, passwords, phone numbers, emails, and addresses
 * before text enters logs, LLM prompts, or storage.
 */
export function redactPii(input: string): string {
  let s = input;
  // Passwords / PINs disclosed
  s = s.replace(
    /(\b(?:my|the)\s+(?:bank\s+)?(?:password|passcode|pin(?:\s+number)?|login|username)\s+(?:is|was)\s+)\S+/gi,
    "$1[REDACTED]",
  );
  // Emails
  s = s.replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, "[email removed]");
  // URLs
  s = s.replace(/\bhttps?:\/\/\S+|\bwww\.\S+/gi, "[link removed]");
  // Credit card / long digit runs (8+ digits with optional separators)
  s = s.replace(/\b(?:\d[\s-]?){8,19}\b/g, "[number removed]");
  // SSN formatted
  s = s.replace(/\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g, "[number removed]");
  // US/Intl phone numbers
  s = s.replace(/(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g, "[phone removed]");
  // 4-8 digit OTP right after "code is/was/says"
  s = s.replace(/(\b(?:code|otp|passcode)\s+(?:is|was|says|reads)\s+)\d[\d\s-]{3,7}\b/gi, "$1[code removed]");
  // Long spoken digit runs (5+ spoken digits in a row)
  const spokenRun = new RegExp(`\\b(?:${SPOKEN_DIGIT_WORD}(?:[\\s,-]+|$)){5,}`, "gi");
  s = s.replace(spokenRun, "[number removed] ");
  // Street addresses like "123 Oak Street"
  s = s.replace(
    /\b\d{1,5}\s+[A-Z0-9][a-zA-Z0-9\s]{1,28}\b(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Way|Place|Pl\.?)\b/gi,
    "[address removed]",
  );
  // Self-introduction or relative names ("My name is John Smith", "grandson Tommy")
  s = s.replace(
    /(\b(?:[Mm]y name is|[Ii] am|[Tt]his is|[Cc]all me|[Gg]randson|[Gg]randdaughter|[Nn]ephew|[Nn]iece|[Ss]on|[Dd]aughter)\s+)([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)/g,
    "$1[name removed]",
  );
  return s.replace(/\s+/g, " ").trim();
}

/**
 * Extra-strict sanitizer for public Radar summaries and report lookup summaries.
 * Ensures zero personal data (names, numbers, addresses, emails, URLs, long digits) ever gets published.
 */
export function sanitizeSummary(summary: string): string {
  let s = redactPii(summary);
  // Remove any remaining standalone 4+ digit numbers (e.g. ZIPs, PINs, account tails) except years 2020-2039
  s = s.replace(/\b(?!20[23]\d\b)\d{4,}\b/g, "[redacted]");
  // Remove dollar amounts with specific figures if they look identifying, keep generic phrasing
  s = s.replace(/\$[\d,]+(?:\.\d{2})?/g, "a sum of money");
  // Clean leftover double spaces or brackets
  s = s.replace(/\s+/g, " ").trim();
  if (s.length > 180) s = s.slice(0, 177).trimEnd() + "...";
  return s;
}
