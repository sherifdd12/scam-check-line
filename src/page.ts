// Accessible, calm, high-contrast web page for older adults & families:
// - Talk in the browser via Twilio Voice JS SDK (no phone required)
// - Family Report Code lookup (SC-XXXX)
// - Live Scam Radar updating in real time via SSE (/api/radar/stream) with polling fallback

import { RADAR_SCAM_TYPES, SCAM_TYPES, type ScamType } from "./scams";
import { escapeXml as esc } from "./twilio";

export function pageHtml(opts: { phone: string; browser: boolean }): string {
  const tel = opts.phone.replace(/[^\d+]/g, "");
  const allTypes: ScamType[] = [...RADAR_SCAM_TYPES, "unknown", "none"];
  const typeMeta = Object.fromEntries(
    allTypes.map((id) => [
      id,
      { label: SCAM_TYPES[id].shortLabel, full: SCAM_TYPES[id].label },
    ]),
  );

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scam Check Line — Call before you pay anyone</title>
<style>
  :root {
    --bg: #f6f4ef;
    --surface: #ffffff;
    --surface-soft: #eef3f1;
    --ink: #10233f;
    --muted: #4b5d73;
    --border: #d7dfe6;
    --teal: #0f6e5d;
    --teal-dark: #0a5144;
    --teal-soft: #e3f3ef;
    --amber: #b45309;
    --amber-soft: #fef3c7;
    --red: #b91c1c;
    --red-soft: #fee2e2;
    --shadow: 0 6px 24px rgba(16, 35, 63, 0.07);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(1200px 540px at 85% -10%, #dff0ea 0%, var(--bg) 55%);
    color: var(--ink);
    font: 18px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    min-height: 100vh;
  }
  a { color: var(--teal-dark); }
  main { max-width: 980px; margin: 0 auto; padding: 36px 20px 72px; }
  .eyebrow {
    display: inline-flex; align-items: center; gap: 8px;
    background: var(--teal-soft); color: var(--teal-dark);
    font-weight: 700; font-size: 13px; letter-spacing: .08em; text-transform: uppercase;
    padding: 6px 12px; border-radius: 999px;
  }
  h1 {
    font-size: clamp(34px, 6vw, 54px); line-height: 1.08;
    margin: 14px 0 10px; letter-spacing: -.02em; color: var(--ink);
  }
  .lede { font-size: 21px; color: var(--muted); margin: 0 0 24px; max-width: 680px; }
  .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 20px; align-items: start; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 18px; padding: 24px; box-shadow: var(--shadow);
  }
  .card h2 { margin: 0 0 10px; font-size: 22px; line-height: 1.25; }
  .call-card { border-top: 5px solid var(--teal); }
  .phone-pill {
    display: flex; flex-direction: column; gap: 2px;
    padding: 14px 16px; border-radius: 12px; background: var(--surface-soft);
    text-decoration: none; color: var(--ink); margin-bottom: 14px; border: 1px solid #c7ddd6;
  }
  .phone-pill b { font: 700 clamp(24px, 4vw, 32px)/1.15 ui-monospace, Consolas, monospace; color: var(--teal-dark); }
  .phone-pill span { font-size: 15px; color: var(--muted); }
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 8px;
    font: 700 18px/1.2 inherit; padding: 14px 22px; border-radius: 12px;
    border: 2px solid transparent; cursor: pointer; transition: transform .08s, background .15s;
  }
  .btn:focus-visible, input:focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
  .btn-primary { background: var(--teal); color: #fff; width: 100%; }
  .btn-primary:hover:not(:disabled) { background: var(--teal-dark); }
  .btn-primary:disabled { opacity: .65; cursor: not-allowed; }
  .btn-danger { background: var(--red); color: #fff; }
  .btn-key { background: #f3f6f9; color: var(--ink); border-color: var(--border); font-size: 15px; padding: 10px 14px; }
  .btn-key.hit { background: var(--teal); color: #fff; border-color: var(--teal); }
  .pad { display: none; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
  .web.live .pad { display: flex; }
  .status-line { margin-top: 12px; font-size: 16px; color: var(--muted); min-height: 24px; }
  .safety-strip {
    margin-top: 16px; padding: 12px 14px; border-radius: 12px;
    background: #fff7ed; border: 1px solid #fed7aa; color: #7c2d12; font-size: 15px;
  }
  .lookup-form { display: flex; gap: 10px; margin-top: 12px; }
  .lookup-form input {
    flex: 1; font: 700 20px ui-monospace, Consolas, monospace; text-transform: uppercase;
    padding: 12px 14px; border: 2px solid var(--border); border-radius: 12px; color: var(--ink);
  }
  .lookup-form button { width: auto; white-space: nowrap; }
  .report-box { margin-top: 16px; display: none; border-radius: 14px; padding: 16px; border: 1px solid var(--border); background: #fafbfd; }
  .report-box.show { display: block; }
  .badge {
    display: inline-block; font-size: 13px; font-weight: 800; letter-spacing: .04em;
    text-transform: uppercase; padding: 4px 10px; border-radius: 999px;
  }
  .b-likely_scam { background: var(--red-soft); color: var(--red); }
  .b-suspicious { background: var(--amber-soft); color: var(--amber); }
  .b-probably_fine { background: var(--teal-soft); color: var(--teal-dark); }
  .b-checking { background: #e0f2fe; color: #0369a1; }
  .flags { display: flex; flex-wrap: wrap; gap: 6px; margin: 10px 0; }
  .flag-pill {
    font-size: 13px; font-weight: 600; background: #f1f5f9; color: #334155;
    border: 1px solid #cbd5e1; border-radius: 999px; padding: 3px 10px;
  }
  .steps-list { margin: 10px 0 0; padding-left: 20px; font-size: 16px; }
  .steps-list li { margin: 6px 0; }

  /* Live Scam Radar */
  .radar-section { margin-top: 26px; }
  .radar-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
  .live-pill {
    display: inline-flex; align-items: center; gap: 8px;
    font-size: 14px; font-weight: 700; color: var(--teal-dark);
    background: var(--teal-soft); padding: 6px 12px; border-radius: 999px;
  }
  .dot {
    width: 10px; height: 10px; border-radius: 50%; background: #10b981;
    box-shadow: 0 0 0 0 rgba(16,185,129,.7); animation: pulse 1.8s infinite;
  }
  @keyframes pulse {
    0% { box-shadow: 0 0 0 0 rgba(16,185,129,.65); }
    70% { box-shadow: 0 0 0 9px rgba(16,185,129,0); }
    100% { box-shadow: 0 0 0 0 rgba(16,185,129,0); }
  }
  .active-banner {
    display: none; margin-bottom: 16px; padding: 14px 18px; border-radius: 14px;
    background: #eff6ff; border: 2px solid #93c5fd; color: #1e3a8a; font-weight: 600;
  }
  .active-banner.show { display: block; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .kpi { background: var(--surface-soft); border-radius: 12px; padding: 14px 16px; }
  .kpi small { display: block; font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
  .kpi b { font: 800 32px/1.1 ui-monospace, Consolas, monospace; color: var(--ink); }
  .bar-row { display: grid; grid-template-columns: 185px 1fr 78px; gap: 10px; align-items: center; margin: 7px 0; font-size: 15px; }
  .bar-track { height: 12px; background: #e8edf2; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--teal); border-radius: 999px; transition: width .35s ease; }
  .bar-nums { text-align: right; font: 700 14px ui-monospace, Consolas, monospace; color: var(--muted); }
  .feed { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }
  .feed-item {
    border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; background: #fff;
    animation: fadeIn .35s ease;
  }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(-4px); } to { opacity: 1; transform: translateY(0); } }
  .feed-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .feed-time { font-size: 13px; color: var(--muted); }
  .feed-summary { margin: 6px 0 0; font-size: 16px; color: var(--ink); }
  .how-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-top: 22px; }
  .how-step { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }
  .how-step b { display: block; color: var(--teal-dark); margin-bottom: 4px; }
  footer { margin-top: 34px; font-size: 14px; color: var(--muted); border-top: 1px solid var(--border); padding-top: 18px; }
  @media (max-width: 560px) {
    .bar-row { grid-template-columns: 140px 1fr 64px; }
    .lookup-form { flex-direction: column; }
  }
</style>
</head>
<body>
<main>
  <div class="eyebrow">Free 24/7 Voice Safety Check</div>
  <h1>Scam Check Line</h1>
  <p class="lede">Got a strange call, text, or pop-up? Talk to us out loud <strong>before you pay anyone</strong>. We ask 3 to 5 quick questions, give a clear verdict, and give you a report code to share with family.</p>

  <div class="grid-2">
    <section class="card call-card">
      <h2>Check a call or text now</h2>
      ${
        opts.phone
          ? `<a class="phone-pill" href="tel:${esc(tel)}"><b>${esc(opts.phone)}</b><span>Tap to dial · inbound voice hotline</span></a>`
          : `<div class="phone-pill"><b>Browser Hotline Ready</b><span>Talk free from your computer or phone microphone — no phone number needed</span></div>`
      }
      <div class="web" id="web">
        ${
          opts.browser
            ? `<button class="btn btn-primary" id="go">Talk to it in your browser</button>
               <div class="pad">
                 <button class="btn btn-key" data-d="1">1 · Repeat steps</button>
                 <button class="btn btn-key" data-d="2">2 · Repeat code</button>
                 <button class="btn btn-key" data-d="9">9 · Official numbers</button>
                 <button class="btn btn-key" data-d="0">0 · New check</button>
                 <button class="btn btn-danger" id="end">Hang up</button>
               </div>
               <div class="status-line" id="st">Allow your microphone when prompted. Speak naturally — you can interrupt anytime.</div>`
            : `<button class="btn btn-primary" id="go" disabled>Browser calling pending Twilio setup</button>
               <div class="status-line" id="st">Run <code>npm run setup:secrets</code> and <code>npm run setup:browser</code> to activate browser calls.</div>`
        }
      </div>
      <div class="safety-strip">
        <strong>Privacy &amp; Safety Rule:</strong> We will <strong>never</strong> ask for card numbers, passwords, Social Security numbers, bank logins, or one-time codes. If you start reading one, we will stop you immediately.
      </div>
    </section>

    <section class="card">
      <h2>Family Report Lookup</h2>
      <p style="margin:0;color:var(--muted);font-size:16px;">Enter the short code given at the end of a call (for example, <strong>SC-4821</strong>) to read the verdict and next steps together.</p>
      <form class="lookup-form" id="lookupForm">
        <input id="codeInput" type="text" placeholder="SC-4821" maxlength="9" aria-label="Report code" autocomplete="off">
        <button class="btn btn-primary" type="submit">View Report</button>
      </form>
      <div class="status-line" id="lookupStatus"></div>
      <div class="report-box" id="reportBox"></div>
    </section>
  </div>

  <section class="card radar-section" aria-live="polite">
    <div class="radar-head">
      <div>
        <h2 style="margin:0;">Live Scam Radar</h2>
        <div style="font-size:15px;color:var(--muted);">Anonymised scam counts and latest summaries — updates live during calls. Zero personal data.</div>
      </div>
      <div class="live-pill"><span class="dot"></span><span id="liveState">Connecting live...</span></div>
    </div>

    <div class="active-banner" id="activeBanner"></div>

    <div class="kpis">
      <div class="kpi"><small>Scams Today</small><b id="kpiToday">0</b></div>
      <div class="kpi"><small>Scams This Week</small><b id="kpiWeek">0</b></div>
      <div class="kpi"><small>Likely Scam (7d)</small><b id="kpiLikely">0</b></div>
      <div class="kpi"><small>Probably Fine (7d)</small><b id="kpiFine">0</b></div>
    </div>

    <div class="grid-2">
      <div>
        <h3 style="margin:0 0 8px;font-size:17px;">Reported Scam Types (Today / 7 Days)</h3>
        <div id="radarBars"></div>
      </div>
      <div>
        <h3 style="margin:0 0 8px;font-size:17px;">Latest Anonymised Reports</h3>
        <div class="feed" id="radarFeed">
          <div style="color:var(--muted);font-size:15px;">No reports recorded yet. Start a call above to watch the radar update live.</div>
        </div>
      </div>
    </div>
  </section>

  <section class="how-steps">
    <div class="how-step"><b>1. Tell us what happened</b>Explain the strange call, text, email, or pop-up in your own words.</div>
    <div class="how-step"><b>2. Answer 3–5 quick checks</b>We check for gift cards, crypto, secrecy, urgency, remote access, and codes.</div>
    <div class="how-step"><b>3. Get a verdict &amp; code</b>Hear clear next steps, press 1 to repeat them, and share your SC code with family.</div>
  </section>

  <footer>
    <strong>Safety guidance only — not legal or financial advice.</strong> Always verify using the official number printed on the back of your card, report fraud at <a href="https://reportfraud.ftc.gov" target="_blank" rel="noopener">reportfraud.ftc.gov</a>, and call local police for threats. No phone numbers or audio recordings are stored; summaries strip names, numbers, and addresses.
  </footer>
</main>

<script>
const TYPE_META = ${JSON.stringify(typeMeta)};
const RADAR_ORDER = ${JSON.stringify(RADAR_SCAM_TYPES)};

function escHtml(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function verdictText(v) {
  return v === 'likely_scam' ? 'Likely scam' : v === 'suspicious' ? 'Suspicious' : v === 'probably_fine' ? 'Probably fine' : 'Checking';
}

function relTime(iso) {
  const sec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (sec < 10) return 'just now';
  if (sec < 60) return sec + 's ago';
  const min = Math.floor(sec / 60);
  if (min < 60) return min + 'm ago';
  const hr = Math.floor(min / 60);
  if (hr < 24) return hr + 'h ago';
  return Math.floor(hr / 24) + 'd ago';
}

function renderRadar(snap) {
  if (!snap) return;
  document.getElementById('kpiToday').textContent = snap.todayTotal ?? 0;
  document.getElementById('kpiWeek').textContent = snap.weekTotal ?? 0;
  document.getElementById('kpiLikely').textContent = (snap.verdictTotalsWeek && snap.verdictTotalsWeek.likely_scam) || 0;
  document.getElementById('kpiFine').textContent = (snap.verdictTotalsWeek && snap.verdictTotalsWeek.probably_fine) || 0;

  const banner = document.getElementById('activeBanner');
  if (snap.activeCalls && snap.activeCalls.length > 0) {
    const c = snap.activeCalls[0];
    const extra = snap.activeCalls.length > 1 ? ' (+' + (snap.activeCalls.length - 1) + ' more)' : '';
    const detail = c.redFlagCount > 0
      ? c.scamTypeLabel + ' · ' + c.redFlagCount + ' red flag' + (c.redFlagCount === 1 ? '' : 's') + ' spotted'
      : 'Listening to caller description...';
    banner.innerHTML = 'Live check in progress' + escHtml(extra) + ': ' + escHtml(detail);
    banner.classList.add('show');
  } else {
    banner.classList.remove('show');
  }

  const maxWeek = Math.max(1, ...RADAR_ORDER.map(id => (snap.weekByType && snap.weekByType[id]) || 0));
  document.getElementById('radarBars').innerHTML = RADAR_ORDER.map(id => {
    const today = (snap.todayByType && snap.todayByType[id]) || 0;
    const week = (snap.weekByType && snap.weekByType[id]) || 0;
    const pct = Math.round((week / maxWeek) * 100);
    return '<div class="bar-row">' +
      '<div>' + escHtml(TYPE_META[id].label) + '</div>' +
      '<div class="bar-track"><div class="bar-fill" style="width:' + pct + '%"></div></div>' +
      '<div class="bar-nums">' + today + ' / ' + week + '</div>' +
    '</div>';
  }).join('');

  const feed = document.getElementById('radarFeed');
  if (!snap.recentReports || !snap.recentReports.length) {
    feed.innerHTML = '<div style="color:var(--muted);font-size:15px;">No reports recorded yet. Start a call above to watch the radar update live.</div>';
    return;
  }
  feed.innerHTML = snap.recentReports.slice(0, 8).map(r =>
    '<div class="feed-item">' +
      '<div class="feed-top">' +
        '<div><span class="badge b-' + escHtml(r.verdict) + '">' + escHtml(verdictText(r.verdict)) + '</span> ' +
        '<strong>' + escHtml(r.scamTypeLabel) + '</strong></div>' +
        '<span class="feed-time">' + escHtml(relTime(r.createdAt)) + '</span>' +
      '</div>' +
      '<p class="feed-summary">' + escHtml(r.summary) + '</p>' +
    '</div>'
  ).join('');
}

async function fetchRadar() {
  try {
    const r = await fetch('/api/radar', { cache: 'no-store' });
    if (r.ok) renderRadar(await r.json());
  } catch {}
}

function connectRadarStream() {
  const liveLabel = document.getElementById('liveState');
  if (typeof EventSource !== 'undefined') {
    const es = new EventSource('/api/radar/stream');
    es.addEventListener('radar', ev => {
      try {
        renderRadar(JSON.parse(ev.data));
        liveLabel.textContent = 'Live updates connected';
      } catch {}
    });
    es.onopen = () => { liveLabel.textContent = 'Live updates connected'; };
    es.onerror = () => { liveLabel.textContent = 'Live updates active'; };
  }
  fetchRadar();
  setInterval(fetchRadar, 5000);
}
connectRadarStream();

async function lookupReport(code) {
  const st = document.getElementById('lookupStatus');
  const box = document.getElementById('reportBox');
  const clean = String(code || '').trim();
  if (!clean) return;
  st.textContent = 'Looking up report...';
  box.classList.remove('show');
  try {
    const r = await fetch('/api/report/' + encodeURIComponent(clean), { cache: 'no-store' });
    if (r.status === 404) {
      st.textContent = 'No report found for "' + clean.toUpperCase() + '". Double-check the 4 digits.';
      return;
    }
    if (!r.ok) {
      st.textContent = 'Could not load report (HTTP ' + r.status + ').';
      return;
    }
    const rep = await r.json();
    st.textContent = '';
    const flagsHtml = (rep.redFlagLabels || []).map(f => '<span class="flag-pill">' + escHtml(f) + '</span>').join('');
    const stepsHtml = (rep.nextSteps || []).map(s => '<li>' + escHtml(s) + '</li>').join('');
    const guardNote = rep.sensitiveBlocked
      ? '<div class="safety-strip" style="margin:10px 0 0;">Caller began reading private numbers during the call and was safely interrupted. Nothing private was saved.</div>'
      : '';
    box.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">' +
        '<div><span class="badge b-' + escHtml(rep.verdict) + '">' + escHtml(verdictText(rep.verdict)) + '</span> ' +
        '<strong>' + escHtml(rep.scamTypeLabel) + '</strong></div>' +
        '<code style="font-weight:800;">' + escHtml(rep.code) + '</code>' +
      '</div>' +
      '<p style="margin:10px 0 6px;">' + escHtml(rep.summary) + '</p>' +
      (flagsHtml ? '<div class="flags">' + flagsHtml + '</div>' : '') +
      guardNote +
      '<h4 style="margin:12px 0 4px;font-size:15px;">Recommended Next Steps</h4>' +
      '<ol class="steps-list">' + stepsHtml + '</ol>' +
      '<p style="margin:12px 0 0;font-size:13px;color:var(--muted);">' + escHtml(rep.disclaimer) + '</p>';
    box.classList.add('show');
  } catch (e) {
    st.textContent = 'Error looking up report.';
  }
}

document.getElementById('lookupForm').onsubmit = ev => {
  ev.preventDefault();
  lookupReport(document.getElementById('codeInput').value);
};

const urlCode = new URLSearchParams(location.search).get('code');
if (urlCode) {
  document.getElementById('codeInput').value = urlCode;
  lookupReport(urlCode);
}
</script>

${
  opts.browser
    ? `<script src="https://cdn.jsdelivr.net/npm/@twilio/voice-sdk@2.19.1/dist/twilio.min.js"></script>
<script>
(() => {
  const box = document.getElementById('web'), st = document.getElementById('st'), goBtn = document.getElementById('go');
  let id = localStorage.getItem('scamcheck-id');
  if (!id || !/^web\\d{6}$/.test(id)) {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    id = 'web' + String(arr[0] % 1000000).padStart(6, '0');
    localStorage.setItem('scamcheck-id', id);
  }
  let call = null;
  const reset = () => { box.classList.remove('live'); goBtn.disabled = false; call = null; };
  goBtn.onclick = async () => {
    goBtn.disabled = true; st.textContent = 'Connecting to Scam Check Line...';
    try {
      const tk = window.scamCheckTest && window.scamCheckTest.testKey
        ? '&testKey=' + encodeURIComponent(window.scamCheckTest.testKey)
        : '';
      const r = await fetch('/token?id=' + encodeURIComponent(id) + tk);
      if (!r.ok) throw new Error(r.status === 429 ? 'Too many calls from this IP — please wait a few minutes.' : 'Token HTTP ' + r.status);
      const { token } = await r.json();
      const device = new Twilio.Device(token, { closeProtection: true });
      call = await device.connect({ params: Object.assign({ source: 'web' }, window.scamCheckTest || {}) });
      window.scamCheckCall = call;
      call.on('accept', () => {
        box.classList.add('live');
        st.textContent = 'Connected. Speak naturally — never share card numbers or passwords.';
      });
      call.on('disconnect', () => {
        st.textContent = 'Call ended. Check the Scam Radar below or enter your SC report code above.';
        reset();
        device.destroy();
        fetchRadar();
      });
      call.on('error', e => { st.textContent = 'Call error: ' + e.message; });
    } catch (e) {
      st.textContent = 'Could not connect: ' + (e.message || e);
      reset();
    }
  };
  box.querySelectorAll('[data-d]').forEach(b => b.onclick = () => {
    if (!call) return;
    call.sendDigits(b.dataset.d);
    b.classList.add('hit');
    setTimeout(() => b.classList.remove('hit'), 400);
  });
  document.getElementById('end').onclick = () => call && call.disconnect();
})();
</script>`
    : ""
}
</body>
</html>`;
}
