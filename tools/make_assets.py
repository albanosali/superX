#!/usr/bin/env python3
"""Builds app/src/main/assets from content/*.txt.

Needs: pip install piper-tts faster-whisper pillow; ffmpeg; Piper voices en_US-kristin-medium
and sq_AL-edon-medium; the npm package @lobehub/fluent-emoji-3d unpacked.

  make_assets.py VOICES_DIR EMOJI_DIR [RECORDING...]

Name recordings (such as food_2_en) to redo only those.
"""
import io, re, shutil, subprocess, sys, wave
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "app/src/main/assets"
EXTRA_PICTURES = ["1f3e0", "1f50a", "1f422", "1f389", "2b50", "1f3c6"]
VOICE_FILES = {"en": "en_US-kristin-medium.onnx", "sq": "sq_AL-edon-medium.onnx"}
TAKES = 12
NORMAL, SLOW = 1.15, 1.9   # how drawn out the speech is
# Spellings the recognizer uses for the same sounds.
SAME_SOUND = {"1": "one", "2": "two", "3": "three", "4": "four", "5": "five", "6": "six",
              "7": "seven", "8": "eight", "9": "nine", "10": "ten", "t": "tea", "i": "eye",
              "son": "sun", "shoo": "shoe", "read": "red", "im sick": "i am sick",
              "id like to buy this": "i would like to buy this", "im a grandmother": "i am a grandmother",
              "im just looking": "i am just looking", "its too expensive": "it is too expensive",
              "im tired": "i am tired", "im fine": "i am fine", "im hungry": "i am hungry",
              "im thirsty": "i am thirsty", "its hot": "it is hot", "its cold": "it is cold",
              "i dont understand": "i do not understand", "be": "bee", "blew": "blue",
              "wheres the toilet": "where is the toilet", "meet": "meat",
              "good bye": "goodbye", "grand mother": "grandmother", "tshirt": "shirt"}
_voices = {}


def rows(name):
    for line in (ROOT / "content" / name).read_text("utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            yield line


def lessons():
    topic, n = None, 0
    for line in rows("lessons.txt"):
        if line.startswith("="):
            topic, picture, title = [p.strip() for p in line[1:].split("|")]
            n = 0
            yield "topic", topic, picture, title
        else:
            picture, en, sq, say = [p.strip() for p in line.split("|")]
            yield "word", f"{topic}_{n}", picture, en, sq
            n += 1


def plain(text):
    text = re.sub(r"[^\w ]", "", text.lower()).strip()
    text = text.replace("whats ", "what is ").replace("wi fi", "wifi").replace("head ache", "headache")
    return SAME_SOUND.get(text, text)


def heard(raw):
    """What a speech recognizer makes of an English recording."""
    import numpy as np
    from faster_whisper import WhisperModel
    if "ear" not in _voices:
        _voices["ear"] = WhisperModel("base.en", compute_type="int8", cpu_threads=1)
    pcm = ffmpeg(raw, "adelay=300,apad=pad_dur=0.5", "-ar", "16000", "-f", "s16le", "-")
    sound = np.frombuffer(pcm, np.int16).astype(np.float32) / 32768
    parts, _ = _voices["ear"].transcribe(sound, language="en", beam_size=3)
    return plain(" ".join(p.text for p in parts))


def ffmpeg(data, filters, *output):
    return subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", "-", "-af", filters, "-ac", "1",
                           *output], input=data, check=True, capture_output=True).stdout


def speak(job):
    """Records one text. English is re-recorded until the recognizer understands it."""
    from piper_tts import PiperVoice, SynthesisConfig
    voices, lang, text, pace, name = job
    if lang not in _voices:
        _voices[lang] = PiperVoice.load(Path(voices) / VOICE_FILES[lang])
    first, understood = None, lang != "en"
    for take in range(TAKES):
        sentence = text if text[-1] in ".?!" else text + ".!,"[take % 3]
        buf = io.BytesIO()
        with wave.open(buf, "wb") as w:
            _voices[lang].synthesize_wav(sentence, w, SynthesisConfig(
                length_scale=pace * (1 + 0.04 * (take % 4)),
                noise_scale=0.4 + 0.05 * (take % 5), noise_w_scale=0.4))
        raw = buf.getvalue()
        first = first or raw
        if understood or heard(raw) == plain(text):
            understood = True
            break
    if not understood and name.endswith("_slow"):
        # Slow down a clear recording at normal speed instead.
        return speak((voices, lang, text, NORMAL, name))
    stretch = "atempo=0.7," if name.endswith("_slow") and pace == NORMAL else ""
    # Do not trim silence here: it cuts off soft first sounds such as the H in "hat".
    ffmpeg(raw if understood else first, stretch + "loudnorm=I=-16:TP=-1.5,apad=pad_dur=0.2",
           "-ar", "22050", "-b:a", "40k", "-map_metadata", "-1", str(OUT / "audio" / f"{name}.mp3"))
    return None if understood else name + " (" + text + ")"


def picture(job):
    from PIL import Image
    src, code = job
    im = Image.open(Path(src) / f"{code}.webp").convert("RGBA")
    im.thumbnail((256, 256), Image.LANCZOS)
    # PNG rather than WebP: Android before 4.2 cannot show transparent WebP.
    im.quantize(256, method=Image.Quantize.FASTOCTREE).save(
        OUT / "img" / f"{code}.png", optimize=True)


def main():
    voices, emoji = sys.argv[1:3]
    only = sys.argv[3:]
    for d in ("audio", "img"):
        if not only:
            shutil.rmtree(OUT / d, ignore_errors=True)
        (OUT / d).mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "content/lessons.txt", OUT / "lessons.txt")

    pictures, speech = set(EXTRA_PICTURES), []
    for item in lessons():
        pictures.add(item[2])
        if item[0] == "word":
            _, key, _, en, sq = item
            speech += [(voices, "en", en, NORMAL, key + "_en"),
                       (voices, "en", en, SLOW, key + "_slow"),
                       (voices, "sq", sq, NORMAL, key + "_sq")]
    for line in rows("phrases.txt"):
        key, text = [p.strip() for p in line.split("|")]
        speech.append((voices, "sq", text, 1.1, "say_" + key))

    if only:
        speech = [job for job in speech if job[4] in only]
    with ProcessPoolExecutor(4) as pool:
        list(pool.map(picture, [(emoji, c) for c in sorted(pictures)], chunksize=8))
        unclear = [n for n in pool.map(speak, speech, chunksize=1 if only else 4) if n]
    print(len(pictures), "pictures,", len(speech), "recordings")
    print("Listen to these, the recognizer was unsure:", ", ".join(unclear) or "none")


if __name__ == "__main__":
    main()
