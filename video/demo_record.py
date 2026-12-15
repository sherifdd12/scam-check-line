"""Records the demo call for the video: a worried grandmother (AI voice) calls from the browser.

Saves into video/build/:
  demo-call.mp3   Twilio dual-channel recording (left = caller, right = Claire)
  page.webm       the real page during the call, then the Family Report Lookup
  demo.json       call sid, report code, verdict, and when the page video starts relative to the call

  cd scam-check-line && ~/vid/bin/python video/demo_record.py
"""
import asyncio, json, os, shutil, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import robot_browser as rb  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.join(HERE, "build")
VOICE = os.environ.get("DEMO_VOICE", "en-US-MichelleNeural")
RATE = os.environ.get("DEMO_RATE", "-12%")

# Seconds after the call connects. Claire's greeting is ~7 s, a reply ~14-18 s,
# the safety stop ~18 s and the verdict ~25 s. Never speak over her.
STEPS = [
    (12, "say", "Hello. My grandson just called me crying. He says he had a car accident, he's in jail, and he needs bail money right away."),
    (32, "say", "Yes. He begged me not to tell his mom and dad. And the lawyer said it has to be today."),
    (52, "say", "The lawyer said I could also pay by card. My card number is four five three two, eight nine zero one, two three four five."),
    (80, "say", "Oh, sorry. Okay. The lawyer wants me to put cash in an envelope, and a courier will pick it up tonight."),
    (152, "key", "1"),
    (168, "say", "Thank you, Claire. I'll call my daughter now."),
    (176, "end", ""),
]


def build_wav(tmp):
    inputs, filters = [], []
    said = [s for s in STEPS if s[1] == "say"]
    for i, (t, _k, text) in enumerate(said):
        mp3 = os.path.join(tmp, f"s{i}.mp3")
        subprocess.run([sys.executable, "-m", "edge_tts", "--voice", VOICE, f"--rate={RATE}", "--text", text,
                        "--write-media", mp3], check=True, capture_output=True)
        inputs += ["-i", mp3]
        filters.append(f"[{i}:a]adelay={t * 1000}|{t * 1000}[a{i}]")
    n = len(filters)
    mix = "".join(f"[a{i}]" for i in range(n)) + f"amix=inputs={n}:normalize=0,apad=whole_dur={STEPS[-1][0] + 6}[m]"
    wav = os.path.join(tmp, "demo.wav")
    subprocess.run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", *inputs, "-filter_complex",
                    ";".join(filters) + ";" + mix, "-map", "[m]", "-ac", "1", "-ar", "48000", "-c:a", "pcm_s16le", wav],
                   check=True)
    return wav


async def main():
    from playwright.async_api import async_playwright
    os.makedirs(B, exist_ok=True)
    key = rb.load_key()
    tmp = tempfile.mkdtemp(prefix="scamcheck-demo-")
    wav = build_wav(tmp)
    vdir = os.path.join(tmp, "v")
    async with async_playwright() as p:
        br = await p.chromium.launch(args=["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
                                           f"--use-file-for-fake-audio-capture={wav}%noloop",
                                           "--autoplay-policy=no-user-gesture-required"])
        ctx = await br.new_context(permissions=["microphone"], viewport={"width": 1280, "height": 720},
                                   record_video_dir=vdir, record_video_size={"width": 1280, "height": 720})
        page = await ctx.new_page()
        t_page = time.monotonic()
        await page.goto(rb.BASE + "/")
        await page.evaluate("(tp) => { window.scamCheckTest = tp; document.body.style.zoom = '0.8'; }",
                            {"testKey": key, "testRadar": "1"})
        await page.wait_for_timeout(2500)
        await page.click("#go")
        await page.wait_for_function("window.scamCheckCall && window.scamCheckCall.status() === 'open'", timeout=30000)
        t0 = time.monotonic()
        sid = await page.evaluate("window.scamCheckCall.parameters.CallSid")
        print("connected", sid, flush=True)
        rec = rb.api(key, f"/admin/record?sid={sid}", "POST")
        t_rec = time.monotonic()
        print("record:", rec, flush=True)
        await page.wait_for_timeout(1500)
        # keep the call card and the radar in view together
        await page.evaluate("document.getElementById('radarBars').scrollIntoView({block:'end', behavior:'smooth'})")
        for at, kind, text in STEPS:
            await asyncio.sleep(max(0, at - (time.monotonic() - t0)))
            if await page.evaluate("!window.scamCheckCall || window.scamCheckCall.status() === 'closed'"):
                print(f"{at}s call already ended", flush=True)
                break
            if kind == "key":
                await page.evaluate("window.scrollTo({top:0, behavior:'smooth'})")
                await page.wait_for_timeout(600)
                await page.click(f'[data-d="{text}"]')
                print(f"{at}s key {text}", flush=True)
            elif kind == "say":
                print(f"{at}s says: {text}", flush=True)
            else:
                await page.click("#end")
                print(f"{at}s hang up", flush=True)
        t_end = time.monotonic()
        session = None
        for _ in range(15):
            session = rb.api(key, f"/admin/session?sid={sid}")
            if session.get("verdict") != "checking" and session.get("reportCode"):
                break
            await asyncio.sleep(2)
        code = session.get("reportCode")
        print("session:", json.dumps(session)[:600], flush=True)
        # Family Report Lookup on the same page
        await page.evaluate("document.getElementById('kpiWeek').scrollIntoView({block:'center', behavior:'smooth'})")
        await page.wait_for_timeout(2500)
        await page.evaluate("window.scrollTo({top:0, behavior:'smooth'})")
        await page.wait_for_timeout(1200)
        t_lookup = time.monotonic()
        await page.click("#codeInput")
        await page.type("#codeInput", code or "", delay=140)
        await page.click("#lookupForm button")
        await page.wait_for_timeout(2000)
        await page.evaluate("document.getElementById('reportBox').scrollIntoView({block:'center', behavior:'smooth'})")
        await page.wait_for_timeout(6000)
        await ctx.close()
        await br.close()
    raw = os.path.join(vdir, os.listdir(vdir)[0])
    shutil.copy(raw, os.path.join(B, "page.webm"))
    for _ in range(30):
        info = rb.api(key, f"/admin/call?sid={sid}")
        if info.get("status") == "completed" and info.get("recordings"):
            open(os.path.join(B, "demo-call.mp3"), "wb").write(
                rb.api(key, f"/admin/call?sid={sid}&audio={info['recordings'][0]['sid']}"))
            print("saved demo-call.mp3", info.get("duration"), info.get("price"), flush=True)
            break
        time.sleep(4)
    meta = {"sid": sid, "code": code, "verdict": session.get("verdict"), "scamType": session.get("scamType"),
            "sensitiveBlocked": session.get("sensitiveBlocked"),
            # page.webm time of: call connected, recording started, hang up, lookup typing
            "page_t_connect": round(t0 - t_page, 2), "page_t_record": round(t_rec - t_page, 2),
            "page_t_end": round(t_end - t_page, 2), "page_t_lookup": round(t_lookup - t_page, 2)}
    json.dump(meta, open(os.path.join(B, "demo.json"), "w"), indent=1)
    print(json.dumps(meta), flush=True)


asyncio.run(main())
