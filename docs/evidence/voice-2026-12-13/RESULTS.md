# Voice input on the lab VM: packages, model and file-based recognition (13 December 2026)

Scope: install the `voice` extra and one Whisper model on the lab VM as the ordinary user, and run the
product's recognition path on **synthesized speech read from WAV files**. This is not a person at a microphone,
not a real speaker, and not noise. The real microphone is blocked by a permission only the owner can change
(`OWNER_STEPS.md`). No sudo, no password, no PAM, network, firewall, VM setting or root service was touched.

VM: Ubuntu 24.04.5, 2 vCPU, 4 GB, user `linxai` (uid 1000), code `~/linxai-lab/666e429-user/src` (its `.venv`
is a symlink to `~/linxai-lab/cf4f49d-user/src/.venv`, one shared venv). Booted 14:24 UTC; the work took about
8 minutes.

## What was installed

Into the shared venv with `python -m uv pip install --require-hashes` (uv 0.13.3, from the venv), from the
lock-derived requirements of the `voice` extra (`uv export --frozen --extra voice`). The venv had 8 packages
(PyYAML, psutil, PySide6 6.10.0 and its parts, pip, uv) and the project itself is not installed in it. Not
`uv sync`: that would have made the venv exact (and added the project and test group). Additive install, nothing
removed or changed except the replaced `av` below. `freeze-before.txt`, `freeze-after.txt`, `freeze.diff`.

New packages (26): faster-whisper 1.2.1, ctranslate2 4.8.4, onnxruntime 1.31.1, tokenizers 0.23.3,
huggingface-hub 2.4.0, numpy 2.2.6, av 16.1.0, sounddevice 0.5.3, webrtcvad-wheels 2.0.14, cffi 2.1.1,
pycparser 3.12, anyio 4.16.0, click 8.5.0, filelock 4.2.6, flatbuffers 25.12.19, fsspec 2026.9.0, h11 0.16.0,
hf-xet 1.8.0, httpcore2 2.16.0, httpx2 2.16.0, idna 3.20, packaging 26.3, protobuf 7.36.2, tqdm 4.70.1,
truststore 0.10.5, typing-extensions 4.16.0. `libportaudio.so.2` was already on the system (no system package
installed).

After install: `python -B -c "import operations.agent, security.monitor, ui.plain"` prints `imports ok`
(`import-check.txt`). Both user units stayed active; neither was restarted.

### Defect found in the lock, fixed in this commit

The first install used the lock as it was: `av 19.0.2` on Python 3.12. Every transcription then failed with
`TypeError: open() got an unexpected keyword argument 'metadata_errors'` (`file-check-clip1.txt`):
faster-whisper 1.2.1 declares only `av>=11` and passes `metadata_errors` to `av.open`, which av 19 rejects. The
product would have shown "Voice input failed" on every request. (The lock's other branch, av 18.1.0 for Python
below 3.12, was not tested.) With `av 16.1.0` the same clip works (`file-check-clip1-av16.txt`). Fix:
`av==16.1.0` added to the `voice` extra in `pyproject.toml` and `uv.lock` re-resolved with uv 0.13.3 on the VM
(`Updated av v18.1.0, v19.0.2 -> v16.1.0`; lock diff is only the av entries). `av` in the shared venv was
replaced 19.0.2 -> 16.1.0 (`install-output-av16.txt`). A fresh `setup_dev.py --extra voice` from this commit
gets the working version. The offline test suite does not exercise av.

## Model

`Systran/faster-whisper-tiny.en` (English-only, CTranslate2 int8-capable), Hugging Face revision
`0d3d19a32d3338f10357c0889762bd8d64bbdeba`, downloaded once with `huggingface_hub.snapshot_download` into
`/home/linxai/linxai-lab/models/faster-whisper-tiny.en` (75 MB on disk, 6 files). Why this one: the product
loads an explicit absolute model directory only (`voice/pipeline.py` `load_model`: downloads disabled,
`local_files_only=True`, `language='en'`, `beam_size=1`, CPU int8, `cpu_threads=2`), so an English model matches
and the tiny one is the lightest. Nothing was pulled for Ollama and no other model was downloaded.
SHA-256 (`model-sha256.txt`): `model.bin` 75,537,502 bytes
`1a5afae06a4db91c975c9a9d78be5cc110ee4ea022ad57d55492e4550e936b2a`, `tokenizer.json`
`929c5252409436dce1b38a75d1abbcb5e132d170d8e324e4e04ed915fa2d22df`, `config.json`
`14b1b421a90349bc551b881461426b561a874049cb9e4c4864f2ca384f6a7cc5`, `vocabulary.txt`
`ff77588746d3a2595d32ab5b69ffd7b95ce2441ac57533cb66fc3eb575a115cf`. These were computed after download; I did
not compare them to a published value.

## Status line, before and after

`python -B -m operations.cli --status` (run in the CLI process; the line comes from `find_spec` of the three
packages, so no agent restart was needed or done):

* before: `voice    not installed missing faster_whisper, sounddevice, webrtcvad (install the 'voice' extra)`
* after:  `voice    ready         voice packages installed; the desktop needs --voice-model with a local Whisper model`

(`status-before.txt`, `status-after.txt`.) "ready" here means the three packages import-resolve. It does not
check the model directory or the microphone, so the line says "ready" while the microphone cannot be opened.

## Microphone, as found

As `linxai` in an SSH login (`microphone-probe.txt`): `sounddevice.query_devices()` lists nothing and opening
`RawInputStream` raises `PortAudioError: Error querying device -1`. Cause: `/dev/snd/*` is `root:audio 660`,
`linxai` is not in `audio`, and the SSH session is `Seat=` empty, `Remote=yes`. The sound devices carry the
`uaccess` udev tag, so a seat0 (console) session would get an ACL; that was not tested. The product's one-shot
worker fails the same way (`worker-probe.txt`). Owner step: `OWNER_STEPS.md`.

## Recognition of synthesized speech from files

Audio: three 16 kHz mono 16-bit WAV files made on the Windows host with the built-in
`System.Speech.Synthesis` voice (the default US English voice), 2.1 to 2.5 s each, copied by scp
(`clips/`). The VM has `ffmpeg` only; no `espeak`, `spd-say` or `pico2wave`, and no system package was installed.

Path: there is no file input in the product. `voice.pipeline.capture()` reads the microphone, while
`select_speech`, `load_model` and `transcribe` take bytes. So I added the lab script
`scripts/lab/vm/voice-file-check.py`, which reads a WAV and calls those three existing functions unchanged
(30 ms frames, webrtcvad level 2, then the product's faster-whisper settings) and `voice.pipeline.wer`. Only the
audio source differs from the product. There is no vocabulary or normalisation step in `voice/`: the
`vocabulary.json` file is only the phrase list for the WER corpus, so the transcript goes to the planner as
written. Run under `nice -n 19`, model loaded once (1.0 s), one clip at a time, 10 s pause between clips
(`file-check-3clips.txt`).

| clip | reference | transcript | VAD | transcribe | WER vs reference |
|---|---|---|---|---|---|
| 1 | show memory usage | `Show memory usage.` | 0.001 s | 0.91 s | 0 of 3 words |
| 2 | is port twenty two blocked | `is port 22 blocked.` | 0.001 s | 0.60 s | 2 of 5 (0.40) |
| 3 | restart the nginx service | `restart the ninks service` | 0.001 s | 0.55 s | 1 of 4 (0.25) |

The WER scorer ignores case and punctuation and does not convert number words, so clip 2 counts "twenty two"
against "22" as two errors although the meaning is right. Three clips from one synthetic voice are not a word
error rate for the product (the 15 % target needs the 25-phrase corpus, spoken by a person). Times are the
transcription of a 2 s clip with the model already loaded; they exclude microphone capture, the 45 s worker
deadline and the Qt button.

### Planner preview of each transcript (preview only)

`python -B -m operations.cli --ask "<transcript>"`, then the preview was cancelled through the agent API
(`preview-outputs.txt`). Nothing was confirmed or executed. Each took under 1.2 s and used the deterministic
path (`normalize, deterministic, classify_fast, validate, adapt`), so the local model was not called.

1. `Show memory usage.` -> `memory.usage`, unprivileged, checks `linux_runtime, trusted_executable,
   readable_path`, conflict decision `approve`.
2. `is port 22 blocked.` -> `firewall.inspect` port 22 tcp, `authenticated_admin`, conflict decision `approve`.
3. `restart the ninks service` -> `service.restart` of `ninks.service`, `authenticated_admin`, conflict decision
   **`block`**: `unit_not_found: ninks.service is not installed`, with alternatives `nginx.service`,
   `udisks2.service`, `iscsi.service`. A mis-heard service name is stopped at the preview by the existing
   service-exists check, which is the intended safety property.

"twenty two" spelled as words would not have been classified without the model (checked offline with
`classify_fast`); the tiny model wrote digits, so the model was not needed.

## VM load and state

Load average (1 min) around the runs: 1.3 to 1.9 (the VM had booted two minutes before; the 4.8 peak was boot).
During the three clips it moved 1.30 -> 1.51 -> 1.27 and nothing slowed. The install ran under `nice -n 19` with
`UV_CONCURRENT_INSTALLS=1` (about 65 s of download, load 1.5 at the end). The VM answered
throughout; `monitor-lab` and `agent-lab` stayed active; memory 450 MB free plus 1.7 GB cache at the end. No
load generator was used.

State changes on the VM: 26 packages added to the shared venv and `av` replaced (19.0.2 -> 16.1.0); model in
`~/linxai-lab/models/faster-whisper-tiny.en`; scratch and outputs in `~/linxai-lab/voice-2026-12-13/` (clips,
script copy, a `relock/` copy of pyproject, uv.lock and README used for `uv lock`) and the uv package cache
under `~/.cache/uv`. No units restarted.

## Limits (what this does not show)

1. No microphone: the real capture path (`sounddevice` stream, overflow handling, VAD on live audio) has not run.
2. Synthetic voice, one speaker, no accent, no room, no noise, no speaker/microphone path. WER here is
   three phrases only.
3. The 45 s worker deadline, the supervised `VoiceSession` and the desktop Voice button were not run.
4. `voice.client.VoiceSession` (and so `scripts/accept_voice.py` and the desktop button) starts the worker as
   `python -I -B -m voice.worker` from `/`. That needs the project importable from the venv. This shared lab venv
   has no installed or editable `linxai`, and the worker fails there with `No module named 'voice'`
   (`worker-probe.txt`). A normal install (`install.sh`, `setup_dev.py`) does install it. Run the one-shot
   `python -B -m voice.worker` from the source directory for the live test.
5. The model checksums are not compared with an upstream value; the model's accuracy on technical terms is
   weak ("nginx" -> "ninks").
6. av 16.1.0 was chosen because it works with faster-whisper 1.2.1; no other av version (including the lock's
   Python < 3.12 branch, 18.1.0) was tried.

## Live microphone run, 14 December 2026 (UTC 13 December, about 20:26)

The owner added `linxai` to the `audio` group (`sudo usermod -aG audio linxai`),
then ran `scripts/lab/vm/voice-live-run.sh` at a terminal over `ssh -t` and spoke
each phrase into the Windows host microphone, passed through to the VM by
VirtualBox. Each phrase was recorded for 8 seconds by the product's one-shot
worker (`python -B -m voice.worker --model … --duration 8`) with the
`faster-whisper-tiny.en` model. One speaker, one take per phrase, a quiet room.

| Phrase spoken | Heard | Preview (`operations.cli --ask`, never confirmed) |
|---|---|---|
| show memory usage | "Show memory usage." | `memory.usage`, decision approve |
| is port twenty two blocked | "is port 22 block." | `firewall.inspect` port 22 tcp, decision approve |
| restart the nginx service | "restart the engine service." | `service.restart engine.service`, decision **block** (`engine.service is not installed`), nginx offered as an alternative |

Raw files: `live-microphone-run.txt`, `live-preview-outputs.txt`.

What this shows: a live human voice reaches the product's recogniser on the VM
and two of three phrases produce the intended preview. "nginx" was misheard
(as "ninks" from the synthesized clip, as "engine" from the live voice); in both
cases the request was blocked because no such unit exists, and nothing ran.

What it does not show: accuracy over more than three phrases, other speakers,
noise, a larger model, or the Voice button in the desktop window (the lab's
shared environment has no installed package for the isolated worker). The three
previews were left to expire after 60 seconds; none was confirmed. An earlier
take in which the owner spoke free sentences instead of the phrases is kept on
the VM only and is not part of this evidence.
