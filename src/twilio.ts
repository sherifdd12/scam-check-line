// Twilio security & ConversationRelay TwiML helpers (Web Crypto only, inbound-only).
// Never initiates outbound calls or SMS.

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function twilioSignature(authToken: string, url: string, params: Record<string, string>): Promise<string> {
  const data = url + Object.keys(params).sort().map((k) => k + params[k]).join("");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(authToken),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  let bin = "";
  for (const b of new Uint8Array(sig)) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function validTwilioRequest(
  authToken: string,
  url: string,
  params: Record<string, string>,
  signature: string | null,
): Promise<boolean> {
  if (!signature) return false;
  const expected = await twilioSignature(authToken, url, params);
  return constantTimeEqual(expected, signature);
}

export function toBase64Url(bytes: Uint8Array | string): string {
  let bin = "";
  if (typeof bytes === "string") {
    bin = bytes;
  } else {
    for (const b of bytes) bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function hmacSha256Url(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  return toBase64Url(sig);
}

/** Short-lived HMAC ticket attached by /voice to the ConversationRelay WSS URL. */
export async function relayTicket(secret: string, expMs: number): Promise<string> {
  const exp = String(Math.floor(expMs));
  const sig = await hmacSha256Url(secret, `scamcheck-relay:${exp}`);
  return `${exp}.${sig}`;
}

export async function validRelayTicket(secret: string, ticket: string | null, nowMs = Date.now()): Promise<boolean> {
  if (!ticket || !secret) return false;
  const dot = ticket.indexOf(".");
  if (dot <= 0) return false;
  const expStr = ticket.slice(0, dot);
  const sig = ticket.slice(dot + 1);
  if (!/^\d{10,16}$/.test(expStr) || !sig) return false;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= nowMs || exp > nowMs + 15 * 60_000) return false;
  const expected = await hmacSha256Url(secret, `scamcheck-relay:${expStr}`);
  return constantTimeEqual(expected, sig);
}

/** Sign a short-lived Twilio Voice Access Token (HS256 JWT) for browser-to-TwiML-App calls. */
export async function signVoiceAccessToken(opts: {
  accountSid: string;
  apiKey: string;
  apiSecret: string;
  twimlAppSid: string;
  identity: string;
  ttlSec?: number;
}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const head = toBase64Url(JSON.stringify({ alg: "HS256", typ: "JWT", cty: "twilio-fpa;v=1" }));
  const body = toBase64Url(
    JSON.stringify({
      jti: `${opts.apiKey}-${now}-${crypto.randomUUID().slice(0, 8)}`,
      iss: opts.apiKey,
      sub: opts.accountSid,
      iat: now,
      nbf: now,
      exp: now + (opts.ttlSec ?? 900),
      grants: {
        identity: opts.identity,
        voice: {
          incoming: { allow: false },
          outgoing: { application_sid: opts.twimlAppSid },
        },
      },
    }),
  );
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(opts.apiSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${head}.${body}`)));
  return `${head}.${body}.${toBase64Url(sig)}`;
}

export function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export interface RelayOptions {
  wsUrl: string;
  greeting: string;
  voice: string;
  ttsProvider?: string;
  language?: string;
  hints?: string;
  /** Test call isolation flag (robot runner). */
  test?: boolean;
  /** Allow a test call to also update the live radar (for demo recordings). */
  testRadar?: boolean;
}

export function conversationRelayTwiml(o: RelayOptions): string {
  const attrs: Record<string, string> = {
    url: o.wsUrl,
    welcomeGreeting: o.greeting,
    language: o.language ?? "en-US",
    voice: o.voice,
    dtmfDetection: "true",
    interruptible: "any",
    welcomeGreetingInterruptible: "any",
    ignoreBackchannel: "true",
    ...(o.ttsProvider ? { ttsProvider: o.ttsProvider } : {}),
    ...(o.hints ? { hints: o.hints } : {}),
  };
  const attrStr = Object.entries(attrs)
    .map(([k, v]) => `${k}="${escapeXml(v)}"`)
    .join(" ");
  const params =
    (o.test ? `<Parameter name="test" value="1"/>` : "") +
    (o.testRadar ? `<Parameter name="testRadar" value="1"/>` : "");
  return `<?xml version="1.0" encoding="UTF-8"?><Response><Connect><ConversationRelay ${attrStr}>${params}</ConversationRelay></Connect></Response>`;
}
