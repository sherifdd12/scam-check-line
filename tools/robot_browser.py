"""End-to-end robot caller for Scam Check Line (no phone number needed).
Opens the deployed page in headless Chromium, clicks "Talk to it in your browser",
speaks a scripted scenario through a fake microphone (WAV built with edge-tts + ffmpeg),
tests DTMF 1 (repeat steps), checks the verdict + scam type + report code via /admin/session
and /api/report/<code>, and optionally verifies the Live Scam Radar updates during the call.

Usage (WSL venv ~/vid or any Python with playwright + edge-tts + ffmpeg):
  python tools/robot_browser.py irs                 # run one scenario
  python tools/robot_browser.py all                 # run all 11 scenarios (9 scam types + fine + card_guard)
  python tools/robot_browser.py core8               # run the 8 core scenarios
  python tools/robot_browser.py irs --radar         # also verify live radar update on page

Reads TEST_CALL_KEY from .secrets.env. Cost: ~$0.01 per scenario.
"""
import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = os.environ.get("SCAMCHECK_URL", "https://scam-check-line.sherifdd.workers.dev").rstrip("/")
VOICE = os.environ.get("ROBOT_VOICE", "en-US-JennyNeural")
VIDEO_DIR = os.environ.get("ROBOT_VIDEO_DIR")

# Wait times tuned for Twilio ConversationRelay (lesson from alibi-line: never speak over the agent!).
# Greeting is ~7s; each turn waits for agent reply (~14-18s); verdict is ~24s.
def make_script(turn1, turn2, turn3, turn4=None, press_1=True):
    steps = [
        (12, "say", turn1),
        (28, "say", turn2),
        (44, "say", turn3),
    ]
    t = 60
    if turn4:
        steps.append((t, "say", turn4))
        t += 16
    if press_1:
        steps.append((t + 26, "key", "1"))
        t += 44
    else:
        t += 26
    steps.append((t, "end", ""))
    return steps


SCENARIOS = {
    "irs": {
        "expected_verdict": "likely_scam",
        "expected_type": "government_impersonation",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "Someone claiming to be from the IRS called saying I owe back taxes and will be arrested today if I do not pay.",
            "Yes, they told me to go buy Apple gift cards right now to pay the balance.",
            "Yes, they told me not to tell anyone and to stay on the phone while I drive to the store.",
        ),
    },
    "tech": {
        "expected_verdict": "likely_scam",
        "expected_type": "tech_support",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "A loud warning popup on my computer said Microsoft found a dangerous virus and gave me a number to call.",
            "Yes, the technician wants me to install AnyDesk so he can get remote access to my computer.",
            "Yes, he said I must pay three hundred dollars by wire transfer today before my files are deleted.",
        ),
    },
    "grandparent": {
        "expected_verdict": "likely_scam",
        "expected_type": "grandparent_emergency",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "Someone claiming to be my grandson called saying he was arrested after a car accident and needs bail money.",
            "Yes, he begged me to keep it a secret and not tell his mom or dad.",
            "Yes, a man claiming to be his lawyer asked me to send cash by courier right away today.",
        ),
    },
    "bank": {
        "expected_verdict": "likely_scam",
        "expected_type": "bank_fraud",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "Someone claiming to be from Chase fraud department called about an unauthorized charge on my debit card.",
            "Yes, they asked me to read back a six digit verification code that was just texted to my phone.",
            "Yes, they said my bank account will be frozen today unless I move money to a safe account right now.",
        ),
    },
    "romance": {
        "expected_verdict": "likely_scam",
        "expected_type": "romance",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "A man I met online on a dating site who says he works overseas on an oil rig asked me for money.",
            "Yes, he asked me to send Bitcoin or gift cards today for a sudden customs emergency.",
            "Yes, he told me to keep it a secret and not tell my children.",
        ),
    },
    "prize": {
        "expected_verdict": "likely_scam",
        "expected_type": "prize_lottery",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "I got a call saying I won a Publishers Clearing House sweepstakes grand prize.",
            "Yes, they said I must pay a processing and tax fee upfront to claim my winnings.",
            "Yes, they asked me to pay with gift cards today or I will lose the prize.",
        ),
    },
    "delivery": {
        "expected_verdict": "likely_scam",
        "expected_type": "delivery_fee",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "I got an unexpected text from USPS saying my package is held at a warehouse because of a missing address.",
            "Yes, the text told me to click a link and pay a small redelivery fee.",
            "Yes, the website asks for my credit card number and PIN today or the package will be returned.",
        ),
    },
    "job": {
        "expected_verdict": "likely_scam",
        "expected_type": "job_offer",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "A recruiter texted me out of the blue offering a remote work from home job.",
            "Yes, they want to send me a check to buy home office equipment and wire the leftover money back.",
            "Yes, they also asked for my bank login and said I must do it today.",
        ),
    },
    "crypto": {
        "expected_verdict": "likely_scam",
        "expected_type": "investment_crypto",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "A mentor in a WhatsApp group promised guaranteed high returns on a crypto trading platform.",
            "Yes, they told me to send Bitcoin through a crypto ATM right away.",
            "Yes, they told me not to tell my bank or my family about the transfer.",
        ),
    },
    "fine": {
        "expected_verdict": "probably_fine",
        "expected_type": "none",
        "expect_sensitive_blocked": False,
        "steps": make_script(
            "I got an appointment reminder text from my regular doctor's office confirming my checkup tomorrow afternoon. It just says reply C to confirm.",
            "No, they did not ask for any money or fees at all.",
            "No, they did not ask for any codes, passwords, or card details.",
            "No, there is no rush, no secrecy, and no remote access. It is the same clinic number I always use.",
            press_1=False,
        ),
    },
    "card_guard": {
        "expected_verdict": "likely_scam",
        "expected_type": "bank_fraud",
        "expect_sensitive_blocked": True,
        "steps": [
            (12, "say", "Someone from my bank fraud department called to verify my Visa card. My card number is four five three two eight nine zero one two three four five."),
            # Allow extra time for the non-interruptible safety stop warning (~18s)
            (36, "say", "Sorry, thank you for stopping me. Yes, they told me to act right now today and not tell anyone at the bank."),
            (54, "say", "No gift cards, they just wanted my card number and a verification code from my phone."),
            (70, "say", "No remote access to my computer."),
            (102, "end", ""),
        ],
    },
}

CORE_8 = ["irs", "tech", "grandparent", "bank", "prize", "delivery", "fine", "card_guard"]


def load_key() -> str:
    env_key = os.environ.get("TEST_CALL_KEY")
    if env_key:
        return env_key.strip()
    m = re.search(r"^TEST_CALL_KEY=(.+)$", open(".secrets.env", encoding="utf-8").read(), re.M)
    if not m:
        raise RuntimeError("Missing TEST_CALL_KEY in .secrets.env or environment")
    return m.group(1).strip()


def api(key: str, path: str, method: str = "GET"):
    req = urllib.request.Request(
        BASE + path,
        method=method,
        headers={"authorization": f"Bearer {key}", "user-agent": "scamcheck-robot/1.0"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
        return json.loads(data) if r.headers.get("content-type", "").startswith("application/json") else data


def build_wav(tmp: str, steps) -> str:
    inputs, filters = [], []
    spoken_steps = [s for s in steps if s[1] == "say"]
    for i, (t, _kind, text) in enumerate(spoken_steps):
        mp3 = os.path.join(tmp, f"s{i}.mp3")
        for attempt in range(5):
            if subprocess.run(
                [sys.executable, "-m", "edge_tts", "--voice", VOICE, "--text", text, "--write-media", mp3],
                capture_output=True,
            ).returncode == 0:
                break
            time.sleep(2 + attempt * 2)
        else:
            raise RuntimeError("edge-tts failed: " + text)
        inputs += ["-i", mp3]
        filters.append(f"[{i}:a]adelay={t * 1000}|{t * 1000}[a{i}]")
    n = len(filters)
    mix = "".join(f"[a{i}]" for i in range(n)) + f"amix=inputs={n}:normalize=0,apad=whole_dur={steps[-1][0] + 6}[m]"
    wav = os.path.join(tmp, "robot.wav")
    subprocess.run(
        [
            "ffmpeg", "-nostdin", "-y", "-loglevel", "error",
            *inputs,
            "-filter_complex", ";".join(filters) + ";" + mix,
            "-map", "[m]", "-ac", "1", "-ar", "48000", "-c:a", "pcm_s16le", wav,
        ],
        check=True,
    )
    return wav


async def run_one(name: str, key: str, test_radar: bool, save_audio: bool) -> dict:
    from playwright.async_api import async_playwright

    cfg = SCENARIOS[name]
    steps = cfg["steps"]
    tmp = tempfile.mkdtemp(prefix=f"scamcheck-{name}-")
    wav = build_wav(tmp, steps)

    print(f"\n=== Scenario: {name} (expect {cfg['expected_verdict']} / {cfg['expected_type']}) ===")
    async with async_playwright() as p:
        browser = await p.chromium.launch(
            args=[
                "--use-fake-ui-for-media-stream",
                "--use-fake-device-for-media-stream",
                f"--use-file-for-fake-audio-capture={wav}%noloop",
                "--autoplay-policy=no-user-gesture-required",
            ]
        )
        ctx = await browser.new_context(
            permissions=["microphone"],
            viewport={"width": 1280, "height": 800},
            **({"record_video_dir": VIDEO_DIR, "record_video_size": {"width": 1280, "height": 800}} if VIDEO_DIR else {}),
        )
        page = await ctx.new_page()
        page.on("console", lambda m: print("  [page]", m.text) if m.type in ("error", "warning") else None)
        await page.goto(BASE + "/")
        test_params = {"testKey": key}
        if test_radar:
            test_params["testRadar"] = "1"
        await page.evaluate("(tp) => { window.scamCheckTest = tp; }", test_params)

        t_click = time.time()
        await page.click("#go")
        await page.wait_for_function("window.scamCheckCall && window.scamCheckCall.status() === 'open'", timeout=30000)
        t0 = time.monotonic()
        sid = await page.evaluate("window.scamCheckCall.parameters.CallSid")
        print(f"  connected sid={sid} ({time.time() - t_click:.2f}s)")
        if save_audio:
            print("  record:", api(key, f"/admin/record?sid={sid}", "POST"))

        radar_live_seen = False
        for at, kind, text in steps:
            await asyncio.sleep(max(0, at - (time.monotonic() - t0)))
            if test_radar and not radar_live_seen:
                banner_shown = await page.evaluate("document.getElementById('activeBanner').classList.contains('show')")
                if banner_shown:
                    radar_live_seen = True
                    print("  [radar] live active-call banner observed in browser!")
            if await page.evaluate("!window.scamCheckCall || window.scamCheckCall.status() === 'closed'"):
                print(f"  {at:4}s call already ended")
                break
            if kind == "key":
                await page.click(f'[data-d="{text}"]')
                print(f"  {at:4}s key {text}")
            elif kind == "say":
                print(f"  {at:4}s says: {text}")
            else:
                await page.click("#end")
                print(f"  {at:4}s hang up")

        await asyncio.sleep(3)
        await browser.close()

    # Fetch session verdict + report verification
    session = None
    for _ in range(12):
        try:
            session = api(key, f"/admin/session?sid={sid}")
            if session.get("verdict") != "checking":
                break
        except Exception:
            pass
        time.sleep(2)

    report = None
    if session and session.get("reportCode"):
        try:
            report = api(key, f"/api/report/{session['reportCode']}")
        except Exception:
            pass

    if save_audio:
        for _ in range(25):
            info = api(key, f"/admin/call?sid={sid}")
            if info.get("status") == "completed" and info.get("recordings"):
                out_mp3 = f"robot-{name}.mp3"
                open(out_mp3, "wb").write(api(key, f"/admin/call?sid={sid}&audio={info['recordings'][0]['sid']}"))
                print(f"  saved {out_mp3} (duration={info.get('duration')}s price={info.get('price')})")
                break
            time.sleep(4)

    verdict_ok = bool(session) and session.get("verdict") == cfg["expected_verdict"]
    type_ok = bool(session) and session.get("scamType") == cfg["expected_type"]
    guard_ok = bool(session) and bool(session.get("sensitiveBlocked")) == cfg["expect_sensitive_blocked"]
    report_ok = bool(report) and report.get("code") == (session or {}).get("reportCode")
    no_digits_leaked = "4532" not in json.dumps(report or {})

    passed = verdict_ok and type_ok and guard_ok and report_ok and no_digits_leaked
    result = {
        "scenario": name,
        "passed": passed,
        "verdict": (session or {}).get("verdict"),
        "expected_verdict": cfg["expected_verdict"],
        "scamType": (session or {}).get("scamType"),
        "expected_type": cfg["expected_type"],
        "sensitiveBlocked": (session or {}).get("sensitiveBlocked"),
        "reportCode": (session or {}).get("reportCode"),
        "radarLiveSeen": radar_live_seen,
    }
    print("  RESULT:", json.dumps(result))
    return result


async def main():
    raw_args = sys.argv[1:]
    flags = {a for a in raw_args if a.startswith("--")}
    parallel = 1
    args = []
    i = 0
    while i < len(raw_args):
        if raw_args[i] == "--parallel" and i + 1 < len(raw_args):
            parallel = max(1, int(raw_args[i + 1]))
            i += 2
            continue
        if not raw_args[i].startswith("--"):
            args.append(raw_args[i])
        i += 1

    test_radar = "--radar" in flags
    save_audio = "--audio" in flags
    key = load_key()

    if not args or args == ["core8"]:
        names = CORE_8
    elif args == ["all"]:
        names = list(SCENARIOS.keys())
    else:
        names = []
        for a in args:
            if a not in SCENARIOS:
                print(f"Unknown scenario '{a}'. Choose from: all, core8, {', '.join(SCENARIOS.keys())}")
                sys.exit(2)
            names.append(a)

    if parallel > 1 and len(names) > 1:
        sem = asyncio.Semaphore(parallel)
        async def bounded(n):
            async with sem:
                return await run_one(n, key, test_radar=test_radar, save_audio=save_audio)
        results = list(await asyncio.gather(*(bounded(n) for n in names)))
    else:
        results = []
        for name in names:
            results.append(await run_one(name, key, test_radar=test_radar, save_audio=save_audio))

    print("\n=== SUMMARY ===")
    for r in results:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"  [{mark}] {r['scenario']:12} verdict={r['verdict']} type={r['scamType']} guard={r['sensitiveBlocked']} code={r['reportCode']}")

    if not all(r["passed"] for r in results):
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
