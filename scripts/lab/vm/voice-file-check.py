#!/usr/bin/env python3
"""Feed 16 kHz mono 16-bit WAV files through the product's own voice path, with no microphone.

    cd <app source dir> && .venv/bin/python -B scripts/lab/vm/voice-file-check.py --model /abs/model/dir \
        [--reference "show memory usage"] [--pause 8] [--max-load 3.0] clip1.wav [clip2.wav ...]

This is a lab check, not a product feature. It calls the existing functions unchanged:
voice.pipeline.select_speech (30 ms frames, webrtcvad level 2), voice.pipeline.load_model (faster-whisper,
CPU int8, the product's thread setting) and voice.pipeline.transcribe, then voice.pipeline.wer against an
optional reference. Only the audio source differs from the product: a WAV file instead of
sounddevice.RawInputStream (capture() is not called). It reads each file, never writes, never touches the
agent, the planner or any service. Clips longer than 10 s are refused. Clips run one at a time with a pause
between them and the run stops if the 1-minute load average is above --max-load (this VM stalls under CPU load).
Prints one JSON object per clip, then a summary line. Synthesized speech from a file is not evidence of a
microphone, a speaker, a room or noise.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import time
import wave

ROOT = Path(__file__).resolve()
for candidate in ROOT.parents:
    if (candidate / "voice" / "pipeline.py").exists():
        sys.path.insert(0, str(candidate))
        break

from voice.pipeline import FRAME_BYTES, SAMPLE_RATE, load_model, select_speech, transcribe, wer  # noqa: E402

MAX_SECONDS = 10


def read_pcm(path):
    with wave.open(str(path), "rb") as stream:
        if (stream.getnchannels(), stream.getsampwidth(), stream.getframerate()) != (1, 2, SAMPLE_RATE):
            raise ValueError("Expected 16 kHz mono 16-bit PCM WAV")
        if stream.getnframes() > MAX_SECONDS * SAMPLE_RATE:
            raise ValueError(f"Clip longer than {MAX_SECONDS} s")
        return stream.readframes(stream.getnframes())


def frames_of(pcm):
    for start in range(0, len(pcm) - FRAME_BYTES + 1, FRAME_BYTES):
        yield pcm[start:start + FRAME_BYTES]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", required=True, help="absolute local faster-whisper model directory")
    parser.add_argument("--reference", action="append", default=[], help="expected phrase, one per clip, in order")
    parser.add_argument("--pause", type=float, default=8.0, help="seconds to wait between clips")
    parser.add_argument("--max-load", type=float, default=3.0, help="stop if the 1-minute load average is above this")
    parser.add_argument("clips", nargs="+")
    args = parser.parse_args(argv)
    if args.reference and len(args.reference) != len(args.clips):
        parser.error("give one --reference per clip or none")
    import webrtcvad
    vad = webrtcvad.Vad(2)
    started = time.monotonic()
    model = load_model(args.model)
    load_s = round(time.monotonic() - started, 2)
    print(json.dumps({"event": "model_loaded", "seconds": load_s, "load1": os.getloadavg()[0]}), flush=True)
    done = 0
    for index, clip in enumerate(args.clips):
        load1 = os.getloadavg()[0]
        if load1 > args.max_load:
            print(json.dumps({"event": "stopped", "reason": f"load average {load1:.2f} above {args.max_load}", "clips_done": done}))
            return 2
        row = {"clip": Path(clip).name, "load1_before": round(load1, 2)}
        try:
            pcm = read_pcm(clip)
            row["audio_seconds"] = round(len(pcm) / 2 / SAMPLE_RATE, 2)
            t0 = time.monotonic()
            speech = select_speech(frames_of(pcm), vad)
            row["vad_seconds"] = round(time.monotonic() - t0, 3)
            row["speech_seconds"] = round(len(speech) / 2 / SAMPLE_RATE, 2)
            t1 = time.monotonic()
            row["transcript"] = transcribe(speech, args.model, model=model)
            row["transcribe_seconds"] = round(time.monotonic() - t1, 2)
            if args.reference:
                row["reference"] = args.reference[index]
                row["wer"] = wer(args.reference[index], row["transcript"])
        except Exception as exc:  # report, keep going to the next clip
            row["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"
        row["load1_after"] = round(os.getloadavg()[0], 2)
        print(json.dumps(row), flush=True)
        done += 1
        if index + 1 < len(args.clips):
            time.sleep(args.pause)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
