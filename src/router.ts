// Deterministic call control router for DTMF keys and voice commands.
// Fast, zero-token, predictable on a noisy phone line.

export type CallIntent =
  | { kind: "repeat_steps" }
  | { kind: "repeat_code" }
  | { kind: "official_help" }
  | { kind: "restart" }
  | { kind: "give_verdict_now" }
  | { kind: "goodbye" }
  | { kind: "check"; text: string };

export function routeDigit(digit: string): CallIntent {
  switch (digit) {
    case "1":
      return { kind: "repeat_steps" };
    case "2":
      return { kind: "repeat_code" };
    case "9":
      return { kind: "official_help" };
    case "0":
      return { kind: "restart" };
    default:
      return { kind: "repeat_steps" };
  }
}

export function routeSpeech(utterance: string, verdictDelivered: boolean): CallIntent {
  const t = utterance.trim();
  const lower = t.toLowerCase();

  // Goodbye (short farewell)
  if (
    t.length <= 50 &&
    /\b(?:goodbye|good\s+bye|bye(?:\s+bye)?|have\s+a\s+(?:good|nice)\s+(?:day|night)|that'?s\s+all\s*,?\s*(?:thank\s+you|thanks|bye)|i'?ll\s+hang\s+up|hang\s+up\s+now)\b/i.test(
      lower,
    )
  ) {
    return { kind: "goodbye" };
  }

  // Repeat next steps
  if (
    /\b(?:repeat|say|read|hear)\s+(?:the\s+|those\s+)?(?:next\s+)?steps(?:\s+again)?\b/i.test(lower) ||
    /\b(?:what\s+should\s+i\s+do\s+again|say\s+that\s+again|repeat\s+the\s+(?:advice|verdict))\b/i.test(lower)
  ) {
    return { kind: "repeat_steps" };
  }

  // Repeat report code
  if (
    /\b(?:repeat|say|read|hear|what(?:'s|\s+is|\s+was))\s+(?:the\s+|my\s+)?(?:report\s+)?code\b/i.test(lower) ||
    /\b(?:report\s+number|spell\s+the\s+code)\b/i.test(lower)
  ) {
    return { kind: "repeat_code" };
  }

  // Official channels / where to report
  if (
    /\b(?:where\s+do\s+i\s+report|how\s+do\s+i\s+report|ftc\s+website|official\s+(?:number|website|channels?))\b/i.test(
      lower,
    )
  ) {
    return { kind: "official_help" };
  }

  // Start checking another call/text
  if (
    /\b(?:check\s+another|start\s+over|new\s+(?:check|call|message)|another\s+(?:call|text|scam))\b/i.test(lower)
  ) {
    return { kind: "restart" };
  }

  // Caller asks for verdict directly before all questions are done
  if (
    !verdictDelivered &&
    t.length <= 60 &&
    /\b(?:so\s+is\s+(?:it|this)\s+a\s+scam|what(?:'s|\s+is)\s+(?:your|the)\s+verdict|just\s+tell\s+me\s+if\s+it'?s\s+a\s+scam)\b/i.test(
      lower,
    )
  ) {
    return { kind: "give_verdict_now" };
  }

  return { kind: "check", text: t };
}
