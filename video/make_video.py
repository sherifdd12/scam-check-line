"""
Builds the Scam Check Line demo video (< 3 minutes) from a real recorded call.

Inputs (made by video/demo_record.py + video/transcribe.py):
  build/demo-call.mp3   Twilio dual-channel recording (left caller, right Claire)
  build/timeline.json   word-timed transcript per channel
  build/page.webm       the real page in the browser during the call, then the Family Report Lookup
  build/demo.json       call facts and page timings

Only the robot caller's scripted waiting and the middle of the long verdict are cut (marked on
screen). Every reply gap is kept as recorded.

  cd scam-check-line && PHONE="+1 ..." ~/vid/bin/python video/make_video.py  ->  video/scam-check-line-demo.mp4
"""
import asyncio, json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.join(HERE, "build")
NARRATOR = "en-US-AndrewNeural"
W, H = 1280, 720
PHONE = os.environ.get("PHONE", "").strip()
SITE = "scam-check-line.sherifdd.workers.dev"
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
# page.webm runs this far ahead of the script's clock (measured from the key press, hang-up and lookup)
PAGE_LAG = 6.8

end_line = (f"Scam Check Line. Call {PHONE}, or talk to it in your browser. Call before you pay anyone."
            if PHONE else "Scam Check Line. Talk to it in your browser. Call before you pay anyone.")
NARRATION = [
    ("title", "Every year, older Americans lose billions to phone scams. The scam works because the person is alone, "
              "rushed, and embarrassed to ask. Scam Check Line is a calm second opinion you can call before you pay anyone."),
    ("pitch", "Here is a real call. The grandmother is a scripted test voice. Claire, the agent, is live."),
    ("lookup", "Afterwards, her daughter types the report code on the website and reads the same verdict and next steps. "
               "No names, no numbers, and no audio are stored."),
    ("arch", "Twilio Conversation Relay handles speech both ways, barge-in and the keypad, and streams text to a "
             "Cloudflare Worker. Plain code owns the safety: it stops card numbers before the language model sees them, "
             "scores the red flags, and decides the verdict. The model only phrases the questions."),
    ("end", end_line),
]

# Recording-time cuts: robot waiting before a line, the verdict's middle steps, the code repeat and menu.
CUTS = [(45.6, 50.2), (103.5, 126.3), (131.95, 154.0)]
CALL_END = 166.2
MARKED = [(103.5, 126.3), (131.95, 154.0)]  # shown as "shortened"

FIXES = [("SC4572", "SC-4572"), ("Hello My", "Hello. My"), ("crying He", "crying. He")]


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL, **kw)


def dur(path):
    return float(run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", path],
                     capture_output=True, text=True).stdout.strip())


def tts():
    d = {}
    for key, text in NARRATION:
        mp3 = os.path.join(B, f"n_{key}.mp3")
        run([os.path.expanduser("~/vid/bin/edge-tts"), "--voice", NARRATOR, "--rate=+8%", "--text", text,
             "--write-media", mp3], capture_output=True)
        d[key] = dur(mp3)
    return d


def keep_ranges():
    keep, t = [], 0.0
    for a, b in CUTS:
        keep.append((t, a))
        t = b
    keep.append((t, CALL_END))
    return keep


def remap(keep):
    def f(t):
        acc = 0.0
        for a, b in keep:
            if t < a:
                return acc
            if t <= b:
                return acc + t - a
            acc += b - a
        return acc
    return f


def edit_audio(keep, out):
    parts = "".join(f"[0:a]atrim={a:.3f}:{b:.3f},asetpts=PTS-STARTPTS,afade=t=in:d=0.04,afade=t=out:st={b - a - 0.05:.3f}:d=0.05[p{i}];"
                    for i, (a, b) in enumerate(keep))
    cat = "".join(f"[p{i}]" for i in range(len(keep))) + f"concat=n={len(keep)}:v=0:a=1,pan=mono|c0=0.5*c0+0.5*c1,loudnorm=I=-16[o]"
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-i", os.path.join(B, "demo-call.mp3"),
         "-filter_complex", parts + cat, "-map", "[o]", "-ar", "44100", out])


def edit_page(keep, offset, out):
    """The real page during the call, cut exactly like the audio."""
    parts = "".join(f"[0:v]trim={a + offset:.3f}:{b + offset:.3f},setpts=PTS-STARTPTS[p{i}];" for i, (a, b) in enumerate(keep))
    cat = "".join(f"[p{i}]" for i in range(len(keep))) + f"concat=n={len(keep)}:v=1:a=0,fps=30,crop=820:461:230:0,scale=760:428[o]"
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-i", os.path.join(B, "page.webm"),
         "-filter_complex", parts + cat, "-map", "[o]", "-c:v", "libx264", "-preset", "medium", "-crf", "18", out])


# ------------------------------------------------------------------ pages

CSS = """
*{box-sizing:border-box;margin:0}
body{width:1280px;height:720px;overflow:hidden;background:#f5f1e8;color:#12312b;font-family:'DejaVu Sans',sans-serif}
.mono{font-family:'DejaVu Sans Mono',monospace}
.tag{letter-spacing:.28em;text-transform:uppercase;font:700 14px 'DejaVu Sans Mono',monospace;color:#1f6f5c}
.fade{opacity:0;animation:fi .7s ease forwards}
@keyframes fi{to{opacity:1}}
"""


def page(body, extra_css="", script=""):
    return f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{CSS}{extra_css}</style></head><body>{body}<script>{script}</script></body></html>"


def title_page():
    phone = f"<div class='fade mono' style='margin-top:40px;font-size:44px;color:#1f6f5c;font-weight:700;animation-delay:1.4s'>{PHONE}</div>" if PHONE else ""
    return page(f"""
<div style="position:absolute;left:110px;top:150px;right:110px">
  <div class="tag fade">Twilio Voice AI Hackathon · Track 1 · Voice AI Agent</div>
  <div class="fade" style="font:700 104px/1 'DejaVu Sans',sans-serif;margin:26px 0 22px;letter-spacing:-3px;animation-delay:.3s">Scam Check Line</div>
  <div class="fade" style="font-size:30px;color:#3d5a52;max-width:960px;line-height:1.4;animation-delay:.8s">Got a strange call or text? Talk it through out loud, <b style="color:#c0392b">before you pay anyone.</b></div>
  {phone}
</div>""")


def arch_page():
    box = lambda x, y, w, h, t, s, c="#cfd8d2", d=0: (
        f"<div class='fade' style='position:absolute;left:{x}px;top:{y}px;width:{w}px;height:{h}px;border:2px solid {c};border-radius:14px;"
        f"background:#fff;padding:16px 18px;animation-delay:{d}s'><div style='font:700 23px DejaVu Sans,sans-serif;margin-bottom:8px'>{t}</div>"
        f"<div style='font:16px/1.45 DejaVu Sans,sans-serif;color:#4b635c'>{s}</div></div>")
    arrow = lambda x, y, w, label, d: (
        f"<div class='fade' style='position:absolute;left:{x}px;top:{y}px;width:{w}px;animation-delay:{d}s'>"
        f"<div style='height:3px;background:#1f6f5c'></div><div style='position:absolute;right:-2px;top:-7px;border-left:14px solid #1f6f5c;"
        f"border-top:8px solid transparent;border-bottom:8px solid transparent'></div>"
        f"<div class='mono' style='font-size:13px;color:#1f6f5c;margin-top:8px;text-align:center'>{label}</div></div>")
    return page(f"""
<div class="tag" style="position:absolute;left:70px;top:48px">How it works</div>
{box(50,150,230,170,"Caller","A phone number, or the browser (Twilio Voice JS SDK)",d=0)}
{arrow(288,232,72,"voice",.5)}
{box(370,120,300,230,"Twilio","Conversation Relay: speech-to-text, Google Chirp3-HD voice, barge-in, keypad (1, 2, 9, 0)","#1f6f5c",.8)}
{arrow(678,232,82,"websocket",1.3)}
{box(770,80,460,340,"Cloudflare Worker","<b style='color:#12312b'>Safety interceptor</b>: card, SSN, password and code readouts stopped before the LLM or logs<br><br><b style='color:#12312b'>Red-flag classifier</b>: 9 scam types, the verdict and its safety floor<br><br><b style='color:#12312b'>KV + SSE</b>: report codes, Live Scam Radar",d=1.6)}
{box(770,470,460,140,"LLM (Groq, streamed)","Phrases one short, gentle question at a time. Never decides the verdict.",d=2.4)}
<div class='fade' style='position:absolute;left:1000px;top:424px;width:3px;height:44px;background:#1f6f5c;animation-delay:2.2s'></div>
<div class='fade' style='position:absolute;left:50px;top:420px;width:640px;font:20px/1.6 DejaVu Sans,sans-serif;color:#3d5a52;animation-delay:3s'>
Caller IDs are salted hashes. No audio is stored.<br>Verdicts and safety stops are sent as not interruptible.<br>
26 unit tests, and a robot caller that places real calls<br>for all 9 scam types.</div>
""")


def end_page():
    phone = f"<div class='fade mono' style='font-size:54px;color:#1f6f5c;font-weight:700;margin:28px 0 18px;animation-delay:.5s'>{PHONE}</div>" if PHONE else "<div style='height:40px'></div>"
    return page(f"""
<div style="position:absolute;left:0;right:0;top:170px;text-align:center">
  <div class="fade" style="font:700 90px 'DejaVu Sans',sans-serif;letter-spacing:-3px">Scam Check Line</div>
  {phone}
  <div class="fade" style="font-size:26px;color:#3d5a52;animation-delay:1s">or talk to it in your browser · {SITE}</div>
  <div class="fade mono" style="font-size:18px;color:#7c8f89;margin-top:40px;animation-delay:1.5s">github.com/sherifdd12/scam-check-line · MIT</div>
</div>""")


def call_page(lines, keys, badges, total, cut_marks):
    data = json.dumps({"lines": lines, "keys": keys, "badges": badges, "total": total, "cuts": cut_marks})
    css = """
#head{position:absolute;left:20px;top:26px}
#frame{position:absolute;left:16px;top:120px;width:768px;height:436px;border:4px solid #12312b;border-radius:10px;background:#fff}
#pad{position:absolute;left:20px;top:582px;display:flex;gap:10px;align-items:center}
#pad b{font:700 20px 'DejaVu Sans Mono',monospace;border:1px solid #9fb3ab;border-radius:10px;padding:8px 0;width:54px;text-align:center;background:#fff;transition:all .15s}
#pad b.hit{background:#1f6f5c;color:#fff;transform:scale(1.15)}
#clock{font:15px 'DejaVu Sans Mono',monospace;color:#7c8f89;margin-left:16px}
#right{position:absolute;left:810px;right:24px;top:26px;bottom:24px;overflow:hidden;display:flex;flex-direction:column;justify-content:flex-end}
.ln{max-width:94%;margin:6px 0;padding:10px 14px;border-radius:12px;font:17px/1.38 DejaVu Sans,sans-serif;background:#fff;border-left:4px solid #1f6f5c}
.ln.me{align-self:flex-end;background:#fbe9d0;border-left:none;border-right:4px solid #b9770e}
.ln small{display:block;font:700 11px 'DejaVu Sans Mono',monospace;letter-spacing:.14em;text-transform:uppercase;margin-bottom:3px;color:#1f6f5c}
.ln.me small{color:#b9770e;text-align:right}
.ln .w{opacity:.25;transition:opacity .15s} .ln .w.on{opacity:1}
#badge{position:absolute;left:20px;top:640px;width:770px;display:flex;align-items:center;gap:14px;opacity:0;transition:opacity .4s}
#badge.on{opacity:1}
#badge span{font:700 13px 'DejaVu Sans Mono',monospace;letter-spacing:.16em;color:#fff;background:#c0392b;padding:7px 11px;border-radius:6px;white-space:nowrap}
#badge em{font:italic 20px 'DejaVu Serif',serif;color:#12312b}
#cutmark{position:absolute;left:640px;top:86px;font:13px 'DejaVu Sans Mono',monospace;color:#c0392b;opacity:0;transition:opacity .3s}
"""
    body = """
<div id="head"><div class="tag">Live call · real audio · the real page</div>
<div style="font-size:22px;margin-top:10px;color:#3d5a52">A grandmother gets a "grandson in jail" call, and checks before paying.</div></div>
<div id="frame"></div>
<div id="pad"><b data-k="1">1</b><b data-k="2">2</b><b data-k="9">9</b><b data-k="0">0</b><span id="clock"></span></div>
<div id="right"></div><div id="badge"><span></span><em></em></div><div id="cutmark">✂ edited: shortened</div>"""
    script = f"""
const D={data};
const right=document.getElementById('right');
const els=D.lines.map(l=>{{const d=document.createElement('div');d.className='ln'+(l.who==='Caller'?' me':'');
 d.innerHTML='<small>'+(l.who==='Caller'?'Caller (test voice)':'Claire · live agent')+'</small>'+l.words.map(w=>'<span class=w>'+w.w.replace(/</g,'')+'</span>').join('');
 d.style.display='none';right.appendChild(d);return d;}});
const t0=performance.now();
function frame(){{const t=(performance.now()-t0)/1000;
 D.lines.forEach((l,i)=>{{const e=els[i];if(t>=l.start){{e.style.display='';
   e.querySelectorAll('.w').forEach((s,j)=>{{if(t>=l.words[j].s)s.classList.add('on')}});}}}});
 document.querySelectorAll('#pad b').forEach(b=>{{const on=D.keys.some(k=>k.k===b.dataset.k&&t>=k.t&&t<k.t+0.7);b.classList.toggle('hit',on)}});
 const bd=D.badges.filter(b=>t>=b.t&&t<b.t+b.d).pop(),be=document.getElementById('badge');
 if(bd){{be.querySelector('span').textContent=bd.k;be.querySelector('em').textContent=bd.text;be.classList.add('on')}}else be.classList.remove('on');
 document.getElementById('cutmark').style.opacity=D.cuts.some(c=>t>=c-0.2&&t<c+2.2)?1:0;
 const s=Math.floor(t);document.getElementById('clock').textContent='call  '+Math.floor(s/60)+':'+String(s%60).padStart(2,'0');
 if(t<D.total+1)requestAnimationFrame(frame);}}
requestAnimationFrame(frame);"""
    return page(body, css, script)


# ------------------------------------------------------------------ recording

async def record(name, html_text, seconds):
    from playwright.async_api import async_playwright
    path = os.path.join(B, f"pg_{name}.html")
    open(path, "w", encoding="utf8").write(html_text)
    vdir = os.path.join(B, f"v_{name}")
    os.makedirs(vdir, exist_ok=True)
    for f in os.listdir(vdir):
        os.remove(os.path.join(vdir, f))
    async with async_playwright() as p:
        br = await p.chromium.launch()
        ctx = await br.new_context(viewport={"width": W, "height": H}, record_video_dir=vdir,
                                   record_video_size={"width": W, "height": H})
        pg = await ctx.new_page()
        t_open = asyncio.get_event_loop().time()
        await pg.goto("file://" + path)
        lead = asyncio.get_event_loop().time() - t_open
        await pg.wait_for_timeout(int(seconds * 1000) + 600)
        await ctx.close()
        await br.close()
    raw = os.path.join(vdir, os.listdir(vdir)[0])
    out = os.path.join(B, f"s_{name}.mp4")
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-ss", f"{lead + 0.15:.2f}", "-i", raw, "-t", f"{seconds:.2f}",
         "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-an", out])
    return out


def page_clip(name, start, seconds, label):
    out = os.path.join(B, f"s_{name}.mp4")
    text = label.replace(":", r"\:").replace("'", "")
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-ss", f"{start:.2f}", "-i", os.path.join(B, "page.webm"),
         "-t", f"{seconds:.2f}",
         "-vf", f"tpad=stop_mode=clone:stop_duration=4,scale=1152:648,pad=1280:720:64:12:color=0xf5f1e8,"
                f"drawtext=fontfile={FONT}:text='{text}':fontcolor=0x3d5a52:fontsize=20:x=(w-tw)/2:y=686,"
                "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-an", out])
    return out


def main():
    meta = json.load(open(os.path.join(B, "demo.json")))
    offset = meta["page_t_record"] + PAGE_LAG - 0.35  # page.webm time of recording t=0
    d = tts()
    tl = json.load(open(os.path.join(B, "timeline.json")))
    keep = keep_ranges()
    f = remap(keep)
    call_wav = os.path.join(B, "call_edit.wav")
    edit_audio(keep, call_wav)
    call_len = dur(call_wav)
    page_call = os.path.join(B, "page_call.mp4")
    edit_page(keep, offset, page_call)

    def kept(t):
        return t < CALL_END and not any(a <= t < b for a, b in CUTS)

    lines = []
    for x in tl:
        words = [w for w in x["words"] if kept(w["s"])]
        if not words:
            continue
        for w in words:
            for a, b in FIXES:
                w["w"] = w["w"].replace(a, b)
        lines.append({"who": x["who"], "start": round(f(words[0]["s"]), 2),
                      "words": [{"w": w["w"], "s": round(f(w["s"]), 2)} for w in words]})
    lines.sort(key=lambda l: l["start"])

    def first(pred, dt=0.0):
        m = [x for x in tl if pred(x)]
        return round(f(m[0]["start"]) + dt, 2) if m else None

    key1 = round(f(154.0) + 0.3, 2)
    badges = [
        {"k": "BARGE-IN", "text": "Claire stops the moment the caller keeps talking.", "t": first(lambda x: x["who"] == "Claire" and x["start"] > 9), "d": 3.5},
        {"k": "ONE QUESTION", "text": "Short red-flag questions: secrecy, payment, codes.", "t": first(lambda x: "keep this a secret" in x["text"]), "d": 4.5},
        {"k": "SAFETY STOP", "text": "Card number stopped before it reaches the AI. Nothing saved.", "t": first(lambda x: "stop right there" in x["text"]), "d": 6.0},
        {"k": "VERDICT", "text": "Likely scam: grandparent emergency. Not interruptible.", "t": first(lambda x: "likely scam" in x["text"]), "d": 5.0},
        {"k": "LIVE RADAR", "text": "The public Scam Radar on the page updates with the call.", "t": first(lambda x: "likely scam" in x["text"], 5.2), "d": 5.0},
        {"k": "REPORT CODE", "text": "A short code the family can look up later.", "t": round(f(126.4), 2), "d": 4.5},
        {"k": "KEYPAD", "text": "Press 1 to hear the next steps again.", "t": key1, "d": 3.5},
    ]
    badges = [b for b in badges if b["t"] is not None]
    keys = [{"k": "1", "t": key1}]
    cut_marks = [round(f(a), 2) for a, _ in MARKED]

    lookup_at = meta["page_t_lookup"] + PAGE_LAG - 1.8
    lookup_len = d["lookup"] + 0.8
    plan = [("title", "html", title_page(), d["title"] + 0.8),
            ("pitch", "clip", (0.4, "the real page: talk to it in your browser"), d["pitch"] + 0.4),
            ("call", "html", call_page(lines, keys, badges, call_len, cut_marks), call_len + 0.4),
            ("lookup", "clip", (lookup_at, "the same page after the call: Family Report Lookup"), lookup_len),
            ("arch", "html", arch_page(), d["arch"] + 0.8),
            ("end", "html", end_page(), d["end"] + 1.5)]
    clips, starts, t = [], {}, 0.0
    for name, kind, spec, secs in plan:
        starts[name] = t
        if kind == "clip":
            clips.append(page_clip(name, spec[0], secs, spec[1]))
        else:
            clips.append(asyncio.run(record(name, spec, secs)))
        t += secs
    total = t
    print("scenes:", {k: round(v, 1) for k, v in starts.items()}, "total", round(total, 1))

    # the real page, cut like the call, over the call scene's frame
    call_clip = clips[2]
    with_page = os.path.join(B, "s_call_page.mp4")
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-i", call_clip, "-i", page_call, "-filter_complex",
         "[0:v][1:v]overlay=20:124:shortest=0:eof_action=pass,format=yuv420p[v]", "-map", "[v]",
         "-c:v", "libx264", "-preset", "medium", "-crf", "20", "-t", f"{call_len + 0.4:.2f}", with_page])
    clips[2] = with_page

    lst = os.path.join(B, "clips.txt")
    open(lst, "w").write("".join(f"file '{c}'\n" for c in clips))
    video = os.path.join(B, "video_only.mp4")
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy", video])

    inputs, mix = ["-i", video], []
    audio = [(os.path.join(B, f"n_{k}.mp3"), starts[k] + 0.3) for k, _ in NARRATION] + [(call_wav, starts["call"] + 0.2)]
    for i, (a, st) in enumerate(audio, start=1):
        inputs += ["-i", a]
        mix.append(f"[{i}:a]adelay={int(st * 1000)}|{int(st * 1000)}[a{i}]")
    n = len(audio)
    fc = ";".join(mix) + ";" + "".join(f"[a{i}]" for i in range(1, n + 1)) + f"amix=inputs={n}:normalize=0[m]"
    out = os.path.join(HERE, "scam-check-line-demo.mp4")
    run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", *inputs, "-filter_complex", fc, "-map", "0:v", "-map", "[m]",
         "-c:v", "copy", "-c:a", "aac", "-b:a", "160k", "-t", f"{total:.2f}", out])
    print("wrote", out, round(dur(out), 1), "s")


main()
