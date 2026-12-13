// Deterministic scam-type classifier, red-flag checklist tracker, and smart question planner.
// Plain code owns the red-flag checklist and verdict safety floor; the LLM handles natural conversation.

import {
  RED_FLAGS,
  SCAM_TYPES,
  type RedFlagId,
  type SafeSignalId,
  type ScamType,
  type Verdict,
} from "./scams";

export interface CheckState {
  turns: number;
  questionsAsked: number;
  redFlags: Set<RedFlagId>;
  clearedFlags: Set<RedFlagId>;
  askedFlags: Set<RedFlagId>;
  lastAskedFlag: RedFlagId | null;
  safeSignals: Set<SafeSignalId>;
  scamScores: Record<ScamType, number>;
  sensitiveBlocked: boolean;
  llmHintType: ScamType | null;
  utterances: string[];
}

export interface Assessment {
  verdict: Verdict;
  scamType: ScamType;
  confidence: "high" | "medium" | "low";
  redFlags: RedFlagId[];
  nextQuestionFlag: RedFlagId | null;
  readyForVerdict: boolean;
  riskScore: number;
}

export function createCheckState(): CheckState {
  return {
    turns: 0,
    questionsAsked: 0,
    redFlags: new Set(),
    clearedFlags: new Set(),
    askedFlags: new Set(),
    lastAskedFlag: null,
    safeSignals: new Set(),
    scamScores: {
      government_impersonation: 0,
      tech_support: 0,
      grandparent_emergency: 0,
      bank_fraud: 0,
      romance: 0,
      prize_lottery: 0,
      delivery_fee: 0,
      job_offer: 0,
      investment_crypto: 0,
      none: 0,
      unknown: 0,
    },
    sensitiveBlocked: false,
    llmHintType: null,
    utterances: [],
  };
}

// ---------------------------------------------------------------------------
// Deterministic keyword / pattern detectors
// ---------------------------------------------------------------------------

const RED_FLAG_PATTERNS: Record<RedFlagId, RegExp[]> = {
  unusual_payment: [
    /\bgift\s*cards?\b/i,
    /\b(?:apple|google\s*play|target|amazon|steam|ebay|vanilla|visa)\s*(?:gift\s*)?cards?\b/i,
    /\b(?:bitcoin|crypto(?:currency)?|btc|ethereum|eth|usdt|tether|crypto\s*atm|bitcoin\s*atm|coinbase|wallet\s*address)\b/i,
    /\b(?:wire\s+(?:\w+\s+){0,3}(?:transfer|money|cash|funds|back|it)|western\s*union|moneygram|money\s*order|zelle|venmo|cash\s*app|gold\s*bars?|cash\s*courier|courier\s*to\s*pick\s*up)\b/i,
    /\bcheck\b[^.!?]{0,60}\b(?:send|wire|return)\b[^.!?]{0,30}\bback\b/i,
  ],
  money_requested: [
    /\b(?:owe|owed|owing)\s+(?:money|taxes|back\s*taxes|a\s*fine|a\s*fee)\b/i,
    /\b(?:pay|paid|send|sending|transfer|deposit|wire|buy)\s+(?:them\s+|me\s+|a\s+|some\s+|the\s+)?(?:money|cash|fee|fees|taxes|tax|bail|bond|deposit|check|dollars?|hundred|thousand|\$?\d+)\b/i,
    /\b(?:customs|shipping|processing|redelivery|release|withdrawal|unlock|upfront|training)\s+fee\b/i,
    /\b(?:send|sent|mailed)\s+(?:me\s+)?a\s+check\b/i,
    /\b(?:dollars?|bucks|\$\s*\d+)\b/i,
  ],
  secrecy: [
    /\b(?:don'?t|do\s+not|never)\s+tell\s+(?:anyone|anybody|your|my|mom|dad|family|bank|teller|the\s+police|them)\b/i,
    /\b(?:keep\s+(?:it|this)\s+(?:a\s+)?secret|keep\s+quiet|confidential|stay\s+on\s+the\s+(?:line|phone)|don'?t\s+hang\s+up|not\s+to\s+tell)\b/i,
    /\b(?:secrecy|secret)\b/i,
  ],
  urgency: [
    /\b(?:right\s+now|immediately|today|within\s+(?:an?\s+hour|\d+\s*(?:minutes?|hours?))|urgent(?:ly)?|emergency|hurry|as\s+soon\s+as\s+possible|before\s+(?:five|noon|midnight|closing|the\s+end\s+of\s+the\s+day))\b/i,
    /\b(?:arrest|arrested|warrant|sheriff|jail|prison|lawsuit|sue|sued|deport|suspend(?:ed)?|frozen|locked|cancel(?:ed|led)?|shut\s+off|disconnect(?:ed)?|lose\s+the\s+(?:prize|money|account|package))\b/i,
  ],
  remote_access: [
    /\b(?:remote\s+access|remote\s+into|control\s+(?:my|your)\s+(?:computer|pc|laptop|screen|phone)|screen\s*shar(?:e|ing))\b/i,
    /\b(?:anydesk|teamviewer|ultraviewer|logmein|quick\s*assist|splashtop|supremo|connectwise)\b/i,
    /\b(?:download|install)\s+(?:a\s+|some\s+|their\s+)?(?:program|software|app|tool)\s+(?:so\s+they\s+can|to\s+fix|to\s+clean|to\s+check|to\s+connect)\b/i,
  ],
  otp_or_credentials: [
    /\b(?:one[- ]time\s+code|verification\s+code|security\s+code|passcode|six[- ]digit\s+code|text\s+code|code\s+(?:sent|texted)\s+to\s+my\s+phone|read\s+(?:back|out)\s+(?:the|a)\s+code)\b/i,
    /\b(?:ask(?:s|ed|ing)?\s+(?:me\s+)?for\s+(?:[^.!?]{0,35}\b)?(?:password|pin|card\s+number|credit\s+card|debit\s+card|social\s+security|ssn|bank\s+login|account\s+number|routing\s+number))\b/i,
    /\b(?:verify|confirm|enter|type|provide|share|give\s+them)\s+(?:my\s+|your\s+)?(?:card\s+number|credit\s+card|debit\s+card|social\s+security|ssn|password|pin|bank\s+login)\b/i,
    /\bmove\s+(?:my\s+)?money\s+to\s+a\s+(?:safe|protected|new|federal)\s+account\b/i,
  ],
  unsolicited_contact: [
    /\b(?:out\s+of\s+the\s+blue|unexpected(?:ly)?|random\s+(?:call|text|number|email|message)|never\s+heard\s+of\s+them|didn'?t\s+order|wasn'?t\s+expecting|pop[- ]?up|strange\s+(?:call|text|message|email)|unknown\s+number|stranger)\b/i,
  ],
  suspicious_link: [
    /\b(?:click\s+(?:a|the|this)?\s*link|tap\s+(?:a|the)?\s*link|link\s+in\s+(?:a|the)\s+(?:text|email|message)|website\s+link|short\s+link|bit\.ly|tiny\s*url)\b/i,
    /\b(?:call\s+(?:a|the|this)\s+number\s+(?:in\s+the\s+text|on\s+the\s+screen|they\s+gave)|number\s+on\s+the\s+pop[- ]?up)\b/i,
  ],
};

const SCAM_TYPE_PATTERNS: Record<Exclude<ScamType, "none" | "unknown">, Array<{ re: RegExp; weight: number }>> = {
  government_impersonation: [
    { re: /\b(?:i\.?\s*r\.?\s*s\.?|internal\s+revenue|tax\s+(?:agency|department|office)|back\s+taxes|unpaid\s+taxes)\b/i, weight: 4 },
    { re: /\b(?:social\s+security(?:\s+administration)?|medicare|medicaid)\b/i, weight: 4 },
    { re: /\b(?:federal\s+(?:agent|marshal|officer|trade)|police\s+(?:officer|department)|sheriff|court\s+clerk|jury\s+duty|arrest\s+warrant|warrant\s+out\s+for\s+my\s+arrest|customs\s+and\s+border|government\s+agency)\b/i, weight: 3 },
  ],
  tech_support: [
    { re: /\b(?:microsoft|apple\s+support|windows\s+defender|geek\s+squad|norton|mcafee)\b/i, weight: 4 },
    { re: /\b(?:virus|malware|hacked|infected|computer\s+(?:is\s+)?locked|pop[- ]?up\s+(?:warning|alert|on\s+my\s+screen)|flashing\s+screen|tech\s+support)\b/i, weight: 3 },
    { re: /\b(?:anydesk|teamviewer|ultraviewer|quick\s*assist|remote\s+access)\b/i, weight: 3 },
  ],
  grandparent_emergency: [
    { re: /\b(?:grandson|granddaughter|grandchild|nephew|niece)\b/i, weight: 4 },
    { re: /\b(?:in\s+jail|car\s+accident|arrested|bail\s+money|bond\s+money|public\s+defender|broke\s+my\s+nose|voice\s+sounded\s+(?:different|weird|sick))\b/i, weight: 3 },
    { re: /\b(?:don'?t\s+tell\s+(?:mom|dad|my\s+parents|your\s+daughter|your\s+son))\b/i, weight: 3 },
  ],
  bank_fraud: [
    { re: /\b(?:bank|chase|wells\s+fargo|bank\s+of\s+america|citibank|capital\s+one|credit\s+union)\b/i, weight: 3 },
    { re: /\b(?:fraud\s+department|suspicious\s+(?:charge|activity|transaction)|unauthorized\s+charge|debit\s+card|credit\s+card|visa\s+card|mastercard|safe\s+account|compromised\s+account)\b/i, weight: 3 },
    { re: /\b(?:verify\s+my\s+(?:card|account)|cancel\s+a\s+charge|read\s+back\s+a\s+code)\b/i, weight: 2 },
  ],
  romance: [
    { re: /\b(?:met\s+online|dating\s+(?:app|site)|facebook\s+friend|online\s+(?:boyfriend|girlfriend|partner|fianc[eé]|sweetheart)|in\s+love\s+with\s+me|never\s+met\s+in\s+person)\b/i, weight: 4 },
    { re: /\b(?:oil\s+rig|deployed\s+overseas|military\s+doctor|stuck\s+(?:at\s+the\s+airport|in\s+customs|overseas)|plane\s+ticket\s+to\s+visit|customs\s+fee\s+to\s+come\s+see)\b/i, weight: 4 },
  ],
  prize_lottery: [
    { re: /\b(?:lottery|sweepstakes|publishers?\s+clearing\s+house|mega\s+millions|powerball|jackpot|raffle)\b/i, weight: 4 },
    { re: /\b(?:won\s+(?:a\s+)?(?:prize|million|car|money|cash|sweepstakes|lottery)|claim\s+(?:my|the)\s+(?:prize|winnings)|grand\s+prize)\b/i, weight: 4 },
  ],
  delivery_fee: [
    { re: /\b(?:u\.?\s*s\.?\s*p\.?\s*s\.?|post\s+office|postal\s+service|u\.?\s*p\.?\s*s\.?|fedex|dhl)\b/i, weight: 4 },
    { re: /\b(?:package|parcel|delivery|redelivery|missing\s+address|incomplete\s+address|warehouse|customs\s+fee\s+for\s+a\s+package)\b/i, weight: 3 },
  ],
  job_offer: [
    { re: /\b(?:job\s+offer|work\s+from\s+home|remote\s+job|part[- ]time\s+job|recruiter|hiring\s+manager|mystery\s+shopper|data\s+entry\s+job|task\s+app)\b/i, weight: 4 },
    { re: /\b(?:buy\s+(?:home\s+)?(?:office\s+)?equipment|send\s+(?:me\s+)?a\s+check\s+for\s+supplies|pay\s+for\s+training|rate\s+products\s+for\s+commission)\b/i, weight: 4 },
  ],
  investment_crypto: [
    { re: /\b(?:invest(?:ment|ing)?|trading\s+platform|crypto(?:currency)?|bitcoin|ethereum|forex|gold\s+trading|pig\s+butchering|guaranteed\s+returns?|double\s+my\s+money|profit\s+withdrawal)\b/i, weight: 4 },
    { re: /\b(?:whatsapp|telegram)\s+(?:group|mentor|advisor|professor|coach)\b/i, weight: 3 },
  ],
};

const SAFE_SIGNAL_PATTERNS: Record<SafeSignalId, RegExp[]> = {
  self_initiated: [
    /\bi\s+called\s+(?:them|my\s+bank|the\s+doctor|the\s+pharmacy|the\s+office)\b/i,
    /\bnumber\s+on\s+the\s+back\s+of\s+my\s+card\b/i,
    /\bi\s+(?:signed\s+up|asked\s+for|requested|scheduled|booked)\b/i,
  ],
  expected_contact: [
    /\b(?:doctor'?s?\s+office|dentist|clinic|hospital\s+appointment|pharmacy|prescription\s+(?:is\s+)?ready|walgreens|cvs|appointment\s+reminder|confirm(?:ing)?\s+my\s+appointment|lab\s+results\s+on\s+the\s+portal)\b/i,
    /\b(?:expected|expecting\s+(?:their|the)\s+(?:call|text|reminder)|i\s+know\s+(?:them|him|her)\s+in\s+person|my\s+(?:regular|usual)\s+(?:doctor|dentist|pharmacy|mechanic|plumber))\b/i,
    /\b(?:just\s+(?:a\s+)?reminder|confirm\s+(?:my|the)\s+time|reply\s+c\s+to\s+confirm|press\s+one\s+to\s+confirm)\b/i,
  ],
  verified_official: [
    /\b(?:recognized\s+(?:the|their)\s+(?:number|voice)|called\s+back\s+on\s+the\s+official\s+number|in\s+my\s+contacts|same\s+number\s+as\s+(?:always|usual|my\s+card))\b/i,
  ],
};

const NEGATIVE_ANSWER = /^(?:no|nope|nah|not\s+at\s+all|nothing\s+like\s+that|no\s+they\s+didn'?t|they\s+didn'?t|none|never|no\s+way)\b/i;
const POSITIVE_ANSWER = /^(?:yes|yeah|yep|yup|uh[- ]?huh|they\s+did|yes\s+they\s+did|definitely|absolutely|correct|right)\b/i;

/** Check if an utterance explicitly negates a specific red flag. */
function explicitlyNegates(text: string, flag: RedFlagId): boolean {
  const lower = text.toLowerCase();
  const neg = /\b(?:no|not|didn'?t|did\s+not|never|none|nothing|without)\b/i.test(lower);
  if (!neg) return false;
  switch (flag) {
    case "unusual_payment":
      return /\b(?:gift\s*card|crypto|bitcoin|wire|money|cash|pay)\b/i.test(lower);
    case "money_requested":
      return /\b(?:money|pay|payment|fee|cost|charge|dollars?|check)\b/i.test(lower);
    case "secrecy":
      return /\b(?:secret|secrecy|quiet|tell\s+anyone|stay\s+on\s+the\s+line)\b/i.test(lower);
    case "urgency":
      return /\b(?:rush|urgent|urgency|hurry|threat|arrest|pressure|today|right\s+now)\b/i.test(lower);
    case "remote_access":
      return /\b(?:remote|computer|install|software|screen|download|app)\b/i.test(lower);
    case "otp_or_credentials":
      return /\b(?:code|password|pin|card|ssn|social\s+security|bank|login|account|personal\s+info)\b/i.test(lower);
    case "suspicious_link":
      return /\b(?:link|website|click|url)\b/i.test(lower);
    case "unsolicited_contact":
      return /\b(?:expecting|expected|scheduled|my\s+doctor|my\s+pharmacy|i\s+called)\b/i.test(lower);
  }
}

/**
 * Update deterministic state from one caller utterance (already PII-redacted).
 */
export function ingestUtterance(state: CheckState, text: string): void {
  const clean = text.trim();
  if (!clean) return;
  state.turns += 1;
  state.utterances.push(clean);

  // 1. Handle direct yes/no reply to the question we just asked
  if (state.lastAskedFlag) {
    const asked = state.lastAskedFlag;
    if (NEGATIVE_ANSWER.test(clean) && !matchesFlagPositive(clean, asked)) {
      state.clearedFlags.add(asked);
      state.redFlags.delete(asked);
    } else if (POSITIVE_ANSWER.test(clean)) {
      state.redFlags.add(asked);
      state.clearedFlags.delete(asked);
    }
  }

  // 2. Scan all red-flag patterns (skipping any flag the caller is explicitly negating in this utterance)
  for (const [flag, patterns] of Object.entries(RED_FLAG_PATTERNS) as [RedFlagId, RegExp[]][]) {
    if (explicitlyNegates(clean, flag)) {
      if (!state.redFlags.has(flag)) state.clearedFlags.add(flag);
      continue;
    }
    if (patterns.some((re) => re.test(clean))) {
      state.redFlags.add(flag);
      state.clearedFlags.delete(flag);
    }
  }

  // 3. Scan scam-type clues
  for (const [scamType, rules] of Object.entries(SCAM_TYPE_PATTERNS) as [
    Exclude<ScamType, "none" | "unknown">,
    Array<{ re: RegExp; weight: number }>,
  ][]) {
    for (const { re, weight } of rules) {
      if (re.test(clean)) {
        state.scamScores[scamType] += weight;
      }
    }
  }

  // 4. Scan safe / reassuring signals
  for (const [sig, patterns] of Object.entries(SAFE_SIGNAL_PATTERNS) as [SafeSignalId, RegExp[]][]) {
    if (patterns.some((re) => re.test(clean))) {
      state.safeSignals.add(sig);
    }
  }

  // If the caller explicitly said "no money / no codes / no secrecy" across multiple flags
  if (/\bno\s+money\b/i.test(clean) || /\bdid(?:n'?t| not)\s+ask\s+for\s+(?:any\s+)?money\b/i.test(clean)) {
    state.clearedFlags.add("money_requested");
    state.clearedFlags.add("unusual_payment");
  }
  if (/\bno\s+(?:personal\s+info|codes?|passwords?|card)\b/i.test(clean)) {
    state.clearedFlags.add("otp_or_credentials");
  }
}

function matchesFlagPositive(text: string, flag: RedFlagId): boolean {
  if (explicitlyNegates(text, flag)) return false;
  return RED_FLAG_PATTERNS[flag].some((re) => re.test(text));
}

/** Pick top-scoring scam type (or "none"/"unknown"). */
export function topScamType(state: CheckState): { type: ScamType; score: number } {
  let best: ScamType = "unknown";
  let bestScore = 0;
  for (const [k, v] of Object.entries(state.scamScores) as [ScamType, number][]) {
    if (k === "none" || k === "unknown") continue;
    if (v > bestScore) {
      bestScore = v;
      best = k;
    }
  }
  if (bestScore === 0 && state.llmHintType && state.llmHintType !== "none" && state.llmHintType !== "unknown") {
    return { type: state.llmHintType, score: 2 };
  }
  return { type: best, score: bestScore };
}

/**
 * Deterministic risk scoring + scam type + next smart question + readiness for verdict.
 */
export function classifyCheck(state: CheckState): Assessment {
  const redFlags = [...state.redFlags];
  let riskScore = 0;
  for (const f of redFlags) riskScore += RED_FLAGS[f].weight;
  if (state.sensitiveBlocked) riskScore += 3;

  const { type: detectedType, score: typeScore } = topScamType(state);

  const hasSlamDunk =
    state.redFlags.has("unusual_payment") ||
    state.redFlags.has("remote_access") ||
    state.redFlags.has("otp_or_credentials") ||
    state.sensitiveBlocked;

  // Determine verdict deterministically
  let verdict: Verdict;
  if (riskScore >= 4 || (hasSlamDunk && (riskScore >= 3 || typeScore >= 3))) {
    verdict = "likely_scam";
  } else if (riskScore >= 2 || (riskScore >= 1 && state.safeSignals.size === 0 && typeScore >= 3)) {
    verdict = "suspicious";
  } else if (riskScore === 0 && (state.safeSignals.size >= 1 || state.clearedFlags.size >= 2)) {
    verdict = "probably_fine";
  } else if (riskScore === 1 && state.safeSignals.size >= 1) {
    // e.g., an unexpected text from a real pharmacy with zero payment/link/code demand
    verdict = state.redFlags.has("unsolicited_contact") && redFlags.length === 1 ? "probably_fine" : "suspicious";
  } else {
    verdict = riskScore === 0 ? "probably_fine" : "suspicious";
  }

  // Final scam type aligned with verdict
  const scamType: ScamType =
    verdict === "probably_fine" ? "none" : detectedType;

  // Pick next unanswered high-value question from tailored priority list
  const priorityOrder: RedFlagId[] = [
    ...SCAM_TYPES[detectedType === "none" ? "unknown" : detectedType].priorityQuestions,
    "unusual_payment",
    "otp_or_credentials",
    "secrecy",
    "urgency",
    "remote_access",
    "money_requested",
    "suspicious_link",
    "unsolicited_contact",
  ];
  const seen = new Set<RedFlagId>();
  let nextQuestionFlag: RedFlagId | null = null;
  for (const f of priorityOrder) {
    if (seen.has(f)) continue;
    seen.add(f);
    if (state.redFlags.has(f) || state.clearedFlags.has(f) || state.askedFlags.has(f)) continue;
    nextQuestionFlag = f;
    break;
  }

  // Readiness for verdict:
  // Brief target: ask 3–5 short, smart questions, never drag past 5 turns.
  // - If caller already gave overwhelming evidence (riskScore >= 6 && typeScore >= 3) and we've asked at least 2 follow-ups (3 total caller turns), ready!
  // - If we've asked >= 3 questions (4 caller turns) and have clear verdict, ready!
  // - Never exceed 5 questions (6 caller turns) or run out of questions.
  const confidence: "high" | "medium" | "low" =
    verdict === "likely_scam" && riskScore >= 5
      ? "high"
      : verdict === "probably_fine" && state.clearedFlags.size >= 3 && riskScore === 0
        ? "high"
        : riskScore >= 3 || state.clearedFlags.size >= 2
          ? "medium"
          : "low";

  const readyForVerdict =
    state.questionsAsked >= 4 ||
    !nextQuestionFlag ||
    (state.questionsAsked >= 3 && (verdict === "likely_scam" || verdict === "probably_fine" || riskScore >= 2)) ||
    (state.questionsAsked >= 2 && verdict === "likely_scam" && riskScore >= 5 && typeScore >= 3);

  return {
    verdict,
    scamType,
    confidence,
    redFlags,
    nextQuestionFlag,
    readyForVerdict,
    riskScore,
  };
}

/** Build a clean, PII-free one-line public summary from deterministic assessment. */
export function buildAnonymizedSummary(assessment: Assessment, sensitiveBlocked: boolean): string {
  const info = SCAM_TYPES[assessment.scamType];
  if (assessment.verdict === "probably_fine") {
    return info.summaryTemplate;
  }
  const flagSnippets: string[] = [];
  if (assessment.redFlags.includes("unusual_payment")) flagSnippets.push("unusual payment demand");
  if (assessment.redFlags.includes("remote_access")) flagSnippets.push("remote computer access request");
  if (assessment.redFlags.includes("otp_or_credentials") || sensitiveBlocked) {
    flagSnippets.push("request for codes or card details");
  }
  if (assessment.redFlags.includes("secrecy")) flagSnippets.push("demand for secrecy");
  if (assessment.redFlags.includes("urgency")) flagSnippets.push("urgent threat or deadline");
  if (assessment.redFlags.includes("suspicious_link")) flagSnippets.push("suspicious link");
  if (assessment.redFlags.includes("money_requested") && !flagSnippets.includes("unusual payment demand")) {
    flagSnippets.push("request for money or fees");
  }

  if (flagSnippets.length === 0) return info.summaryTemplate;
  const topFlags = flagSnippets.slice(0, 3).join(", ");
  return `${info.shortLabel}: reported ${topFlags}.`;
}
