// Privacy-first persistence layer:
// - Caller IDs are NEVER stored in plaintext (salted SHA-256 hash only).
// - No raw audio is ever stored.
// - Report codes (SC-XXXX) store PII-stripped summaries and next steps.
// - Live Scam Radar stores a single compact KV snapshot (today + 7-day counts, active calls, recent reports)
//   so SSE & polling need only 1 KV read per check.

import { RADAR_SCAM_TYPES, SCAM_TYPES, type RedFlagId, type ScamType, type Verdict } from "./scams";
import { sanitizeSummary } from "./safety";

export interface ScamReport {
  code: string; // e.g. "SC-4821"
  status: "live" | "completed";
  createdAt: string;
  updatedAt: string;
  day: number;
  verdict: Verdict | "checking";
  scamType: ScamType;
  scamTypeLabel: string;
  redFlags: RedFlagId[];
  redFlagLabels: string[];
  sensitiveBlocked: boolean;
  summary: string;
  nextSteps: string[];
  disclaimer: string;
}

export interface PublicRadarReport {
  code: string;
  createdAt: string;
  verdict: Verdict;
  scamType: ScamType;
  scamTypeLabel: string;
  redFlags: RedFlagId[];
  summary: string;
}

export interface ActiveCallSummary {
  id: string; // random anonymous call token, never CallSid or phone
  startedAt: string;
  updatedAt: string;
  scamType: ScamType;
  scamTypeLabel: string;
  redFlagCount: number;
  stage: "listening" | "checking";
}

interface StoredRadarState {
  version: number;
  updatedAt: string;
  /** Map of UTC dayNumber string -> counts per ScamType (pruned to last 14 days). */
  dailyCounts: Record<string, Partial<Record<ScamType, number>>>;
  /** Map of UTC dayNumber string -> counts per Verdict (pruned to last 14 days). */
  dailyVerdicts: Record<string, Partial<Record<Verdict, number>>>;
  activeCalls: ActiveCallSummary[];
  recentReports: PublicRadarReport[];
}

export interface RadarSnapshot {
  version: number;
  updatedAt: string;
  activeCalls: ActiveCallSummary[];
  todayTotal: number;
  weekTotal: number;
  todayByType: Record<string, number>;
  weekByType: Record<string, number>;
  verdictTotalsWeek: Record<Verdict, number>;
  recentReports: PublicRadarReport[];
}

export interface TestSessionRecord {
  callSid: string;
  reportCode: string;
  verdict: Verdict | "checking";
  scamType: ScamType;
  redFlags: RedFlagId[];
  sensitiveBlocked: boolean;
  summary: string;
  updatedAt: string;
}

export interface Store {
  getReport(code: string): Promise<ScamReport | null>;
  putReport(report: ScamReport, ttlSec?: number): Promise<void>;
  getRadar(now?: Date): Promise<RadarSnapshot>;
  upsertActiveCall(call: ActiveCallSummary, now?: Date): Promise<RadarSnapshot>;
  removeActiveCall(callId: string, now?: Date): Promise<RadarSnapshot>;
  recordCompletedRadarReport(report: ScamReport, activeCallId?: string, now?: Date): Promise<RadarSnapshot>;
  getTestSession(callSid: string): Promise<TestSessionRecord | null>;
  putTestSession(rec: TestSessionRecord): Promise<void>;
  allowRate(key: string, limit: number, windowSec: number, nowMs?: number): Promise<boolean>;
}

const RADAR_KEY = "radar:snapshot:v1";
const ACTIVE_TTL_MS = 10 * 60_000;
const MAX_RECENT_REPORTS = 20;
const REPORT_TTL_SEC = 60 * 60 * 24 * 30; // 30 days
const TEST_SESSION_TTL_SEC = 60 * 60 * 2; // 2 hours

/** In-isolate pub/sub listeners for zero-latency SSE pushes when caller & dashboard hit the same isolate. */
const radarListeners = new Set<(snap: RadarSnapshot) => void>();

export function subscribeRadar(fn: (snap: RadarSnapshot) => void): () => void {
  radarListeners.add(fn);
  return () => radarListeners.delete(fn);
}

function broadcastRadar(snap: RadarSnapshot): void {
  for (const fn of radarListeners) {
    try {
      fn(snap);
    } catch {
      /* listener closed */
    }
  }
}

export function dayNumber(d: Date): number {
  return Math.floor(d.getTime() / 86_400_000);
}

export async function hashCaller(phone: string, salt: string): Promise<string> {
  const data = new TextEncoder().encode(`${salt}:${phone}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, 24);
}

/** Generate a cryptographically random 4-digit report code like "SC-4821". */
export function generateReportCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  const num = 1000 + ((buf[0] ?? 0) % 9000);
  return `SC-${num}`;
}

export function normalizeReportCode(raw: string): string | null {
  const cleaned = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (/^SC\d{4}$/.test(cleaned)) return `SC-${cleaned.slice(2)}`;
  if (/^\d{4}$/.test(cleaned)) return `SC-${cleaned}`;
  return null;
}

function emptyStoredRadar(now: Date): StoredRadarState {
  return {
    version: 1,
    updatedAt: now.toISOString(),
    dailyCounts: {},
    dailyVerdicts: {},
    activeCalls: [],
    recentReports: [],
  };
}

function pruneStoredRadar(state: StoredRadarState, now: Date): StoredRadarState {
  const today = dayNumber(now);
  const minKeepDay = today - 13;
  const dailyCounts: StoredRadarState["dailyCounts"] = {};
  for (const [k, v] of Object.entries(state.dailyCounts)) {
    if (Number(k) >= minKeepDay) dailyCounts[k] = v;
  }
  const dailyVerdicts: StoredRadarState["dailyVerdicts"] = {};
  for (const [k, v] of Object.entries(state.dailyVerdicts)) {
    if (Number(k) >= minKeepDay) dailyVerdicts[k] = v;
  }
  const cutoff = now.getTime() - ACTIVE_TTL_MS;
  const activeCalls = state.activeCalls.filter((c) => Date.parse(c.updatedAt) >= cutoff).slice(0, 12);
  return {
    ...state,
    dailyCounts,
    dailyVerdicts,
    activeCalls,
    recentReports: state.recentReports.slice(0, MAX_RECENT_REPORTS),
  };
}

function toSnapshot(raw: StoredRadarState, now: Date): RadarSnapshot {
  const state = pruneStoredRadar(raw, now);
  const today = dayNumber(now);
  const todayByType: Record<string, number> = {};
  const weekByType: Record<string, number> = {};
  for (const t of RADAR_SCAM_TYPES) {
    todayByType[t] = 0;
    weekByType[t] = 0;
  }
  todayByType.unknown = 0;
  weekByType.unknown = 0;

  let todayTotal = 0;
  let weekTotal = 0;
  const verdictTotalsWeek: Record<Verdict, number> = {
    likely_scam: 0,
    suspicious: 0,
    probably_fine: 0,
  };

  for (let d = today - 6; d <= today; d++) {
    const dayKey = String(d);
    const counts = state.dailyCounts[dayKey];
    if (counts) {
      for (const [t, n] of Object.entries(counts)) {
        const val = Number(n ?? 0);
        if (val <= 0) continue;
        weekByType[t] = (weekByType[t] ?? 0) + val;
        weekTotal += val;
        if (d === today) {
          todayByType[t] = (todayByType[t] ?? 0) + val;
          todayTotal += val;
        }
      }
    }
    const vCounts = state.dailyVerdicts[dayKey];
    if (vCounts) {
      for (const v of ["likely_scam", "suspicious", "probably_fine"] as Verdict[]) {
        verdictTotalsWeek[v] += Number(vCounts[v] ?? 0);
      }
    }
  }

  return {
    version: state.version,
    updatedAt: state.updatedAt,
    activeCalls: state.activeCalls,
    todayTotal,
    weekTotal,
    todayByType,
    weekByType,
    verdictTotalsWeek,
    recentReports: state.recentReports,
  };
}

abstract class BaseStore implements Store {
  abstract readRawReport(code: string): Promise<ScamReport | null>;
  abstract writeRawReport(report: ScamReport, ttlSec: number): Promise<void>;
  abstract readRawRadar(): Promise<StoredRadarState | null>;
  abstract writeRawRadar(state: StoredRadarState): Promise<void>;
  abstract getTestSession(callSid: string): Promise<TestSessionRecord | null>;
  abstract putTestSession(rec: TestSessionRecord): Promise<void>;
  abstract allowRate(key: string, limit: number, windowSec: number, nowMs?: number): Promise<boolean>;

  async getReport(code: string): Promise<ScamReport | null> {
    const norm = normalizeReportCode(code);
    if (!norm) return null;
    return this.readRawReport(norm);
  }

  async putReport(report: ScamReport, ttlSec = REPORT_TTL_SEC): Promise<void> {
    const cleanReport: ScamReport = {
      ...report,
      summary: sanitizeSummary(report.summary),
    };
    await this.writeRawReport(cleanReport, ttlSec);
  }

  async getRadar(now = new Date()): Promise<RadarSnapshot> {
    const raw = (await this.readRawRadar()) ?? emptyStoredRadar(now);
    return toSnapshot(raw, now);
  }

  async upsertActiveCall(call: ActiveCallSummary, now = new Date()): Promise<RadarSnapshot> {
    const prev = pruneStoredRadar((await this.readRawRadar()) ?? emptyStoredRadar(now), now);
    const filtered = prev.activeCalls.filter((c) => c.id !== call.id);
    const next: StoredRadarState = {
      ...prev,
      version: prev.version + 1,
      updatedAt: now.toISOString(),
      activeCalls: [call, ...filtered].slice(0, 12),
    };
    await this.writeRawRadar(next);
    const snap = toSnapshot(next, now);
    broadcastRadar(snap);
    return snap;
  }

  async removeActiveCall(callId: string, now = new Date()): Promise<RadarSnapshot> {
    const prev = pruneStoredRadar((await this.readRawRadar()) ?? emptyStoredRadar(now), now);
    const filtered = prev.activeCalls.filter((c) => c.id !== callId);
    if (filtered.length === prev.activeCalls.length) return toSnapshot(prev, now);
    const next: StoredRadarState = {
      ...prev,
      version: prev.version + 1,
      updatedAt: now.toISOString(),
      activeCalls: filtered,
    };
    await this.writeRawRadar(next);
    const snap = toSnapshot(next, now);
    broadcastRadar(snap);
    return snap;
  }

  async recordCompletedRadarReport(
    report: ScamReport,
    activeCallId?: string,
    now = new Date(),
  ): Promise<RadarSnapshot> {
    const prev = pruneStoredRadar((await this.readRawRadar()) ?? emptyStoredRadar(now), now);
    const dayKey = String(dayNumber(now));
    const verdict: Verdict = report.verdict === "checking" ? "suspicious" : report.verdict;

    const dayVerdicts = { ...(prev.dailyVerdicts[dayKey] ?? {}) };
    dayVerdicts[verdict] = (dayVerdicts[verdict] ?? 0) + 1;

    const dayTypes = { ...(prev.dailyCounts[dayKey] ?? {}) };
    if (SCAM_TYPES[report.scamType].radarTrackable) {
      dayTypes[report.scamType] = (dayTypes[report.scamType] ?? 0) + 1;
    }

    const publicItem: PublicRadarReport = {
      code: report.code,
      createdAt: report.updatedAt,
      verdict,
      scamType: report.scamType,
      scamTypeLabel: SCAM_TYPES[report.scamType].shortLabel,
      redFlags: report.redFlags,
      summary: sanitizeSummary(report.summary),
    };

    const next: StoredRadarState = {
      version: prev.version + 1,
      updatedAt: now.toISOString(),
      dailyCounts: { ...prev.dailyCounts, [dayKey]: dayTypes },
      dailyVerdicts: { ...prev.dailyVerdicts, [dayKey]: dayVerdicts },
      activeCalls: activeCallId ? prev.activeCalls.filter((c) => c.id !== activeCallId) : prev.activeCalls,
      recentReports: [publicItem, ...prev.recentReports.filter((r) => r.code !== report.code)].slice(
        0,
        MAX_RECENT_REPORTS,
      ),
    };
    await this.writeRawRadar(next);
    const snap = toSnapshot(next, now);
    broadcastRadar(snap);
    return snap;
  }
}

export class MemoryStore extends BaseStore {
  reports = new Map<string, ScamReport>();
  radarState: StoredRadarState | null = null;
  testSessions = new Map<string, TestSessionRecord>();
  rates = new Map<string, number>();

  async readRawReport(code: string) {
    return this.reports.get(code) ?? null;
  }
  async writeRawReport(report: ScamReport) {
    this.reports.set(report.code, report);
  }
  async readRawRadar() {
    return this.radarState;
  }
  async writeRawRadar(state: StoredRadarState) {
    this.radarState = state;
  }
  async getTestSession(callSid: string) {
    return this.testSessions.get(callSid) ?? null;
  }
  async putTestSession(rec: TestSessionRecord) {
    this.testSessions.set(rec.callSid, rec);
  }
  async allowRate(key: string, limit: number, windowSec: number, nowMs = Date.now()) {
    const bucket = Math.floor(nowMs / (windowSec * 1000));
    const k = `${key}:${bucket}`;
    const n = this.rates.get(k) ?? 0;
    if (n >= limit) return false;
    this.rates.set(k, n + 1);
    return true;
  }
}

export class KvStore extends BaseStore {
  constructor(private kv: KVNamespace) {
    super();
  }
  async readRawReport(code: string) {
    return (await this.kv.get<ScamReport>(`report:${code}`, "json")) ?? null;
  }
  async writeRawReport(report: ScamReport, ttlSec: number) {
    await this.kv.put(`report:${report.code}`, JSON.stringify(report), { expirationTtl: ttlSec });
  }
  async readRawRadar() {
    return (await this.kv.get<StoredRadarState>(RADAR_KEY, "json")) ?? null;
  }
  async writeRawRadar(state: StoredRadarState) {
    await this.kv.put(RADAR_KEY, JSON.stringify(state));
  }
  async getTestSession(callSid: string) {
    return (await this.kv.get<TestSessionRecord>(`testcall:${callSid}`, "json")) ?? null;
  }
  async putTestSession(rec: TestSessionRecord) {
    await this.kv.put(`testcall:${rec.callSid}`, JSON.stringify(rec), {
      expirationTtl: TEST_SESSION_TTL_SEC,
    });
  }
  async allowRate(key: string, limit: number, windowSec: number, nowMs = Date.now()) {
    const bucket = Math.floor(nowMs / (windowSec * 1000));
    const k = `rl:${key}:${bucket}`;
    const cur = Number((await this.kv.get(k)) ?? "0");
    if (cur >= limit) return false;
    await this.kv.put(k, String(cur + 1), { expirationTtl: windowSec + 60 });
    return true;
  }
}
