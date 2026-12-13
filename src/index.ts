// Cloudflare Worker entrypoint for Scam Check Line (Twilio Voice AI Hackathon, Track 1).
// Inbound-only voice hotline (PSTN + Twilio Voice JS SDK browser calls), ConversationRelay WebSocket,
// report-code lookup, and live Scam Radar (SSE + JSON). No outbound calls, no SMS.

import { openAiCompatibleStream } from "./llm";
import { pageHtml } from "./page";
import { DEFAULT_VOICE, STT_HINTS, WELCOME_GREETING } from "./prompts";
import { redactPii } from "./safety";
import { ScamCheckSession } from "./session";
import { KvStore, MemoryStore, normalizeReportCode, subscribeRadar, type RadarSnapshot, type Store } from "./store";
import {
  constantTimeEqual,
  conversationRelayTwiml,
  relayTicket,
  signVoiceAccessToken,
  validRelayTicket,
  validTwilioRequest,
} from "./twilio";

export interface Env {
  LLM_BASE_URL: string;
  LLM_API_KEY: string;
  LLM_MODEL: string;
  LLM_REASONING_EFFORT?: string;
  TWILIO_AUTH_TOKEN?: string;
  TWILIO_ACCOUNT_SID?: string;
  TWILIO_API_KEY?: string;
  TWILIO_API_SECRET?: string;
  TWIML_APP_SID?: string;
  CALLER_SALT?: string;
  TTS_PROVIDER?: string;
  TTS_VOICE?: string;
  PUBLIC_PHONE?: string;
  LOG_DIALOGUE?: string;
  TEST_CALL_KEY?: string;
  SCAMCHECK?: KVNamespace;
}

const memoryFallback = new MemoryStore();
const storeFor = (env: Env): Store => (env.SCAMCHECK ? new KvStore(env.SCAMCHECK) : memoryFallback);
const relaySecretFor = (env: Env): string => env.TWILIO_AUTH_TOKEN || env.CALLER_SALT || "scam-check-line";

const TOKEN_RATE_LIMIT = 20;
const TOKEN_RATE_WINDOW_SEC = 600;
const REPORT_RATE_LIMIT = 60;
const REPORT_RATE_WINDOW_SEC = 600;

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);

    // 1. ConversationRelay WebSocket (protected by short-lived HMAC ticket from /voice)
    if (url.pathname === "/relay" && req.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const ok = await validRelayTicket(relaySecretFor(env), url.searchParams.get("ticket"));
      if (!ok) return new Response("invalid relay ticket", { status: 403 });
      return relay(env, ctx);
    }

    // 2. Inbound Twilio voice webhook (handles both PSTN inbound and Browser Voice SDK TwiML App)
    if (url.pathname === "/voice" && req.method === "POST") {
      const form = await req.formData();
      const params: Record<string, string> = {};
      for (const [k, v] of form.entries()) params[k] = String(v);

      if (env.TWILIO_AUTH_TOKEN) {
        const ok = await validTwilioRequest(
          env.TWILIO_AUTH_TOKEN,
          req.url,
          params,
          req.headers.get("x-twilio-signature"),
        );
        if (!ok) return new Response("bad signature", { status: 403 });
      }

      const isTest =
        !!env.TEST_CALL_KEY &&
        typeof params.testKey === "string" &&
        constantTimeEqual(params.testKey, env.TEST_CALL_KEY);
      const testRadar = isTest && params.testRadar === "1";

      const ticket = await relayTicket(relaySecretFor(env), Date.now() + 5 * 60_000);
      const wsProto = url.protocol === "http:" ? "ws:" : "wss:";
      const wsUrl = `${wsProto}//${url.host}/relay?ticket=${encodeURIComponent(ticket)}`;
      const twiml = conversationRelayTwiml({
        wsUrl,
        greeting: WELCOME_GREETING,
        voice: env.TTS_VOICE || DEFAULT_VOICE,
        ttsProvider: env.TTS_PROVIDER || "Google",
        hints: STT_HINTS,
        test: isTest,
        testRadar,
      });
      return new Response(twiml, { headers: { "content-type": "text/xml; charset=utf-8" } });
    }

    // 3. Live Scam Radar JSON snapshot
    if (url.pathname === "/api/radar" && req.method === "GET") {
      const snap = await storeFor(env).getRadar();
      return Response.json(snap, { headers: { "cache-control": "no-store" } });
    }

    // 4. Live Scam Radar SSE stream (in-isolate push + bounded KV poll safe for Workers Free limits)
    if (url.pathname === "/api/radar/stream" && req.method === "GET") {
      return radarStream(req, env);
    }

    // 5. Family Report Code Lookup (/api/report/SC-4821)
    if (url.pathname.startsWith("/api/report/") && req.method === "GET") {
      const ip = clientIp(req);
      const store = storeFor(env);
      if (!(await store.allowRate(`rep:${ip}`, REPORT_RATE_LIMIT, REPORT_RATE_WINDOW_SEC))) {
        return new Response("too many requests", {
          status: 429,
          headers: { "retry-after": String(REPORT_RATE_WINDOW_SEC) },
        });
      }
      const rawCode = decodeURIComponent(url.pathname.slice("/api/report/".length));
      const norm = normalizeReportCode(rawCode);
      if (!norm) return Response.json({ error: "invalid report code format" }, { status: 400 });
      const report = await store.getReport(norm);
      if (!report) return Response.json({ error: "report not found" }, { status: 404 });
      return Response.json(report, { headers: { "cache-control": "no-store" } });
    }

    // 6. Browser Voice JS SDK Access Token (rate-limited per IP)
    if (url.pathname === "/token" && req.method === "GET") {
      if (!browserCallsEnabled(env)) return new Response("browser calling is not configured", { status: 404 });
      const id = url.searchParams.get("id") ?? "";
      if (!/^web\d{6}$/.test(id)) return new Response("bad id", { status: 400 });
      const isTest =
        !!env.TEST_CALL_KEY &&
        (adminOk(req, env) || constantTimeEqual(url.searchParams.get("testKey") ?? "", env.TEST_CALL_KEY));
      if (!isTest) {
        const ip = clientIp(req);
        const allowed = await storeFor(env).allowRate(`tok:${ip}`, TOKEN_RATE_LIMIT, TOKEN_RATE_WINDOW_SEC);
        if (!allowed) {
          return new Response("too many requests", {
            status: 429,
            headers: { "retry-after": String(TOKEN_RATE_WINDOW_SEC) },
          });
        }
      }
      const token = await signVoiceAccessToken({
        accountSid: env.TWILIO_ACCOUNT_SID!,
        apiKey: env.TWILIO_API_KEY!,
        apiSecret: env.TWILIO_API_SECRET!,
        twimlAppSid: env.TWIML_APP_SID!,
        identity: id,
      });
      return Response.json({ token }, { headers: { "cache-control": "no-store" } });
    }

    // 7. Landing page + Live Scam Radar UI
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(
        pageHtml({
          phone: env.PUBLIC_PHONE ?? "",
          browser: browserCallsEnabled(env),
        }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    }

    // 8. Health check
    if (url.pathname === "/health") {
      return Response.json({
        status: "ok",
        service: "scam-check-line",
        browserCalls: browserCallsEnabled(env),
        kvBound: !!env.SCAMCHECK,
      });
    }

    // 9. One-time TwiML App + API key setup for browser calling (run by tools/setup-browser-calls.mjs)
    if (url.pathname === "/admin/browser-setup" && req.method === "POST") {
      if (!adminOk(req, env)) return new Response("forbidden", { status: 403 });
      if (!env.TWILIO_ACCOUNT_SID || !env.TWILIO_AUTH_TOKEN) {
        return Response.json({ error: "missing TWILIO_ACCOUNT_SID or TWILIO_AUTH_TOKEN" }, { status: 500 });
      }
      const apps = (await (
        await twilioApi(env, "/Applications.json?FriendlyName=scam-check-line-web")
      ).json()) as { applications?: { sid: string }[] };
      let appSid = apps.applications?.[0]?.sid;
      if (!appSid) {
        const created = (await (
          await twilioApi(
            env,
            "/Applications.json",
            new URLSearchParams({
              FriendlyName: "scam-check-line-web",
              VoiceUrl: `${url.origin}/voice`,
              VoiceMethod: "POST",
            }),
          )
        ).json()) as Record<string, string>;
        if (!created.sid) return Response.json({ error: "app: " + created.message }, { status: 502 });
        appSid = created.sid;
      } else {
        // Ensure VoiceUrl stays pointed at this Worker's /voice
        await twilioApi(
          env,
          `/Applications/${appSid}.json`,
          new URLSearchParams({
            VoiceUrl: `${url.origin}/voice`,
            VoiceMethod: "POST",
          }),
        );
      }
      const key = (await (
        await twilioApi(env, "/Keys.json", new URLSearchParams({ FriendlyName: "scam-check-line-web" }))
      ).json()) as Record<string, string>;
      if (!key.sid) return Response.json({ error: "key: " + key.message }, { status: 502 });
      return Response.json({ appSid, keySid: key.sid, secret: key.secret });
    }

    // 10. Robot test inspection routes (inbound browser test calls only; NO outbound calls, NO SMS)
    if (url.pathname === "/admin/session" && req.method === "GET") {
      if (!adminOk(req, env)) return new Response("forbidden", { status: 403 });
      const sid = url.searchParams.get("sid") ?? "";
      if (!/^CA[0-9a-f]{32}$/.test(sid)) return new Response("bad sid", { status: 400 });
      const rec = await storeFor(env).getTestSession(sid);
      if (!rec) return Response.json({ error: "not found" }, { status: 404 });
      return Response.json(rec, { headers: { "cache-control": "no-store" } });
    }

    if (url.pathname === "/admin/record" && req.method === "POST") {
      if (!adminOk(req, env)) return new Response("forbidden", { status: 403 });
      const sid = url.searchParams.get("sid") ?? "";
      if (!/^CA[0-9a-f]{32}$/.test(sid)) return new Response("bad sid", { status: 400 });
      const r = await twilioApi(env, `/Calls/${sid}/Recordings.json`, new URLSearchParams({ RecordingChannels: "dual" }));
      const j = (await r.json()) as Record<string, unknown>;
      return Response.json({ status: r.status, sid: j.sid, message: j.message });
    }

    if (url.pathname === "/admin/call" && req.method === "GET") {
      if (!adminOk(req, env)) return new Response("forbidden", { status: 403 });
      const sid = url.searchParams.get("sid") ?? "";
      if (!/^CA[0-9a-f]{32}$/.test(sid)) return new Response("bad sid", { status: 400 });
      const auth = { authorization: "Basic " + btoa(`${env.TWILIO_ACCOUNT_SID}:${env.TWILIO_AUTH_TOKEN}`) };
      const base = `https://api.twilio.com/2010-04-01/Accounts/${env.TWILIO_ACCOUNT_SID}`;
      const call = (await (await fetch(`${base}/Calls/${sid}.json`, { headers: auth })).json()) as Record<string, unknown>;
      const recs = (await (await fetch(`${base}/Calls/${sid}/Recordings.json`, { headers: auth })).json()) as {
        recordings?: { sid: string; duration: string }[];
      };
      const want = url.searchParams.get("audio");
      if (want) {
        const rec = recs.recordings?.find((x) => x.sid === want);
        if (!rec) return new Response("no such recording", { status: 404 });
        const a = await fetch(`${base}/Recordings/${rec.sid}.mp3`, { headers: auth });
        return new Response(a.body, { headers: { "content-type": "audio/mpeg" } });
      }
      const session = await storeFor(env).getTestSession(sid);
      return Response.json({
        status: call.status,
        duration: call.duration,
        price: call.price,
        recordings: recs.recordings?.map((x) => ({ sid: x.sid, duration: x.duration })),
        session,
      });
    }

    return new Response("Not found", { status: 404 });
  },
} satisfies ExportedHandler<Env>;

function clientIp(req: Request): string {
  return req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

function adminOk(req: Request, env: Env): boolean {
  if (!env.TEST_CALL_KEY) return false;
  const auth = req.headers.get("authorization") ?? "";
  return constantTimeEqual(auth, `Bearer ${env.TEST_CALL_KEY}`);
}

function browserCallsEnabled(env: Env): boolean {
  return !!(env.TWILIO_ACCOUNT_SID && env.TWILIO_API_KEY && env.TWILIO_API_SECRET && env.TWIML_APP_SID);
}

function twilioApi(env: Env, path: string, body?: URLSearchParams, method?: string): Promise<Response> {
  return fetch(`https://api.twilio.com/2010-04-01/Accounts/${env.TWILIO_ACCOUNT_SID}${path}`, {
    method: method ?? (body ? "POST" : "GET"),
    headers: { authorization: "Basic " + btoa(`${env.TWILIO_ACCOUNT_SID}:${env.TWILIO_AUTH_TOKEN}`) },
    body,
  });
}

function radarStream(req: Request, env: Env): Response {
  const store = storeFor(env);
  const encoder = new TextEncoder();
  let cleanup: (() => void) | null = null;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      let closed = false;
      let lastVersion = -1;
      let ticks = 0;

      const sendEvent = (snap: RadarSnapshot) => {
        if (closed) return;
        if (snap.version === lastVersion) return;
        lastVersion = snap.version;
        try {
          controller.enqueue(encoder.encode(`retry: 2500\nevent: radar\ndata: ${JSON.stringify(snap)}\n\n`));
        } catch {
          close();
        }
      };

      const close = () => {
        if (closed) return;
        closed = true;
        cleanup?.();
        cleanup = null;
        try {
          controller.close();
        } catch {
          /* already closed */
        }
      };

      const unsub = subscribeRadar(sendEvent);
      // Bounded polling (10 ticks x 3s = 30s) stays safely within Workers subrequest limits,
      // and EventSource automatically reconnects via retry: 2500.
      const timer = setInterval(async () => {
        if (closed) return;
        ticks++;
        if (ticks > 10) {
          close();
          return;
        }
        try {
          const snap = await store.getRadar();
          sendEvent(snap);
        } catch {
          /* transient read error */
        }
      }, 3000);

      cleanup = () => {
        unsub();
        clearInterval(timer);
      };

      req.signal.addEventListener("abort", close);

      store
        .getRadar()
        .then(sendEvent)
        .catch(() => {});
    },
    cancel() {
      cleanup?.();
      cleanup = null;
    },
  });

  return new Response(stream, {
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-store",
      connection: "keep-alive",
    },
  });
}

function relay(env: Env, ctx: ExecutionContext): Response {
  const pair = new WebSocketPair();
  const [client, server] = [pair[0], pair[1]];
  server.accept();

  let session: ScamCheckSession | null = null;
  let chain: Promise<void> = Promise.resolve();
  const llm = openAiCompatibleStream({
    baseUrl: env.LLM_BASE_URL,
    apiKey: env.LLM_API_KEY,
    model: env.LLM_MODEL,
    reasoningEffort: env.LLM_REASONING_EFFORT || undefined,
  });

  const logDialogue = env.LOG_DIALOGUE === "1";
  let outBuf = "";
  const send = (m: unknown) => {
    if (logDialogue) {
      const t = m as { type?: string; token?: string; last?: boolean };
      if (t.type === "text") {
        outBuf += t.token ?? "";
        if (t.last) {
          console.log(JSON.stringify({ event: "tts_out", text: outBuf.slice(0, 260) }));
          outBuf = "";
        }
      }
    }
    try {
      server.send(JSON.stringify(m));
    } catch {
      /* socket closed */
    }
  };

  server.addEventListener("message", (ev) => {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(typeof ev.data === "string" ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer));
    } catch {
      return;
    }

    if (logDialogue && msg.type === "prompt" && msg.last !== false) {
      // Never log unredacted caller speech
      console.log(JSON.stringify({ event: "stt_in", text: redactPii(String(msg.voicePrompt ?? "")).slice(0, 200) }));
    }

    if (msg.type === "setup" && !session) {
      const custom = (msg.customParameters ?? {}) as Record<string, unknown>;
      session = new ScamCheckSession({
        send,
        llm,
        store: storeFor(env),
        salt: env.CALLER_SALT ?? "scam-check-line",
        voice: env.TTS_VOICE || DEFAULT_VOICE,
        ttsProvider: env.TTS_PROVIDER || "Google",
        isTest: custom.test === "1",
        testRadar: custom.testRadar === "1",
        log: (line) => console.log(line),
      });
    }
    if (!session) return;
    const s = session;

    if (msg.type === "interrupt" || msg.type === "prompt" || msg.type === "dtmf") {
      const p = s.handle(msg).catch((e) => console.log(JSON.stringify({ event: "handle_error", err: String(e) })));
      ctx.waitUntil(p);
      return;
    }
    chain = chain
      .then(() => s.handle(msg))
      .catch((e) => console.log(JSON.stringify({ event: "handle_error", err: String(e) })));
    ctx.waitUntil(chain);
  });

  server.addEventListener("close", () => {
    const closing = session;
    session = null;
    if (closing) ctx.waitUntil(closing.close());
  });

  return new Response(null, { status: 101, webSocket: client });
}
