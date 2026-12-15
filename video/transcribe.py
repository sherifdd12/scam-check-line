"""Transcribe the demo call's two channels (left = caller, right = Claire) with word timestamps.

  cd scam-check-line && ~/vid/bin/python video/transcribe.py   ->  video/build/timeline.json
"""
import json, os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.path.join(HERE, "build")


def channel(i):
    out = os.path.join(B, f"ch{i}.wav")
    subprocess.run(["ffmpeg", "-nostdin", "-y", "-loglevel", "error", "-i", os.path.join(B, "demo-call.mp3"),
                    "-af", f"pan=mono|c0=c{i}", "-ar", "16000", out], check=True)
    return out


def words_of(path, model):
    import wave, numpy as np
    with wave.open(path) as w:
        audio = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(np.float32) / 32768.0
    segs, _ = model.transcribe(audio, word_timestamps=True, vad_filter=True, beam_size=5)
    return [{"w": w.word, "s": round(w.start, 2), "e": round(w.end, 2)} for s in segs for w in (s.words or [])]


def lines(words, who, gap):
    out, cur = [], []
    for w in words:
        if cur and w["s"] - cur[-1]["e"] > gap:
            out.append(cur); cur = []
        cur.append(w)
    if cur:
        out.append(cur)
    return [{"who": who, "start": c[0]["s"], "end": c[-1]["e"], "text": "".join(x["w"] for x in c).strip(), "words": c}
            for c in out]


def main():
    from faster_whisper import WhisperModel
    model = WhisperModel("small.en", device="cpu", compute_type="int8")
    tl = lines(words_of(channel(0), model), "Caller", 1.0) + lines(words_of(channel(1), model), "Claire", 1.2)
    tl.sort(key=lambda x: x["start"])
    json.dump(tl, open(os.path.join(B, "timeline.json"), "w"), indent=1)
    for x in tl:
        print(f'{x["start"]:7.2f}-{x["end"]:7.2f}  {x["who"]:<7} {x["text"]}')


main()
