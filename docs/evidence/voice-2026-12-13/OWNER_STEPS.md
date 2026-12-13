# Owner steps: the live microphone test (13 December 2026)

Prepared on the lab VM without a password. What is already done there is in `RESULTS.md`. One step needs sudo
and a password, and only you can do it.

## 1. Allow the ordinary user to open the sound device (the only sudo step)

On the VM, `/dev/snd/*` is `root:audio 660` and user `linxai` is not in group `audio`. An SSH login has no seat,
so logind gives it no access either (`Seat=` empty, `Remote=yes`, recorded in `microphone-probe.txt`). The
minimal fix is one command, typed by you in an app Terminal tab over `ssh -t` (the usual way for VM sudo):

```sh
ssh -t -p 2222 linxai@127.0.0.1 'sudo usermod -aG audio linxai'
```

It changes only `/etc/group`. It does not touch PAM, the network, the firewall or any service.

**Restart needed: none for the test below.** Group membership is read when a login starts, so a NEW ssh login
(or a new console login) picks it up. Check it in that new login:

```sh
id | grep -o 'audio'      # must print: audio
```

The running user manager (the one that holds `linxai-monitor-lab` and `linxai-agent-lab`) keeps the old group
list. That does not matter here, because the agent and the monitor do not open the microphone and the test
below runs from your new login. It would matter only if the desktop (which starts the voice worker) were
launched from those units. To refresh the user manager anyway, restart the VM; do not run
`systemctl restart user@1000` while a soak is running, because it stops the monitor and the agent.

Alternative without sudo, not verified: a login on the VirtualBox console window (tty1) is a seat0 session,
and `70-uaccess.rules` tags sound devices `uaccess`, so logind would add an ACL for `linxai` while that session
is active (`udevadm` shows `TAGS=:uaccess:` on `pcmC0D0c`). I could not test this from SSH, so the group
command above is the supported step.

## 2. Check the Windows side

* Windows Settings > Privacy & security > Microphone: "Microphone access" on, and "Let desktop apps access
  your microphone" on (VirtualBox is a desktop app).
* The Windows default recording device is the microphone you will speak into (Settings > System > Sound > Input;
  watch the level bar move when you talk).
* VirtualBox: audio input is already on for this VM. Do not change the VM settings. The guest card is
  `Intel 82801AA-ICH with AD1980` (`/proc/asound/cards`).
* Speak at normal volume, 20 to 40 cm from the microphone, in a quiet room.

## 3. The live test (three phrases, one at a time)

Open a new login (an app Terminal tab is fine):

```sh
ssh -p 2222 linxai@127.0.0.1
id | grep -o audio
cd ~/linxai-lab/666e429-user/src
```

First the device check (no model, no load). It must list an input device (an ICH / AD1980 entry) and not print
an error:

```sh
.venv/bin/python -I -B -c "import sounddevice as sd; print(sd.query_devices())"
```

Then, for each phrase, run the product's own one-shot worker. Press Enter, then say the phrase at once; it
records up to 8 seconds and stops after you finish speaking:

```sh
.venv/bin/python -B -m voice.worker --model ~/linxai-lab/models/faster-whisper-tiny.en --duration 8
```

Say, one per run, waiting about 15 seconds between runs (this VM stalls under sustained CPU load):

1. "show memory usage"
2. "is port twenty two blocked"
3. "restart the nginx service"

Expected: one line of JSON each, for example

```json
{"text": "Show memory usage.", "authorization": "none; preview/confirmation and OS policy still required"}
```

With synthetic speech from files the model heard "Show memory usage.", "is port 22 blocked." and "restart the
ninks service". A real voice may differ; "nginx" is the likely miss with the tiny model, and that is a result,
not a fault. Errors you may see:

* `PortAudioError: Error querying device -1` : still no access to the device; the group step did not take
  effect in this login (run `id`).
* `ValueError: No speech detected; no operation proposed` : the microphone path is open but silent. Check the
  Windows input level, the Windows privacy setting and that the VM window has audio input enabled. The guest
  has no `amixer`, so a muted capture channel cannot be checked from here; say so in the report if it happens.

Then preview each transcript, never confirm. A preview expires after 60 seconds on its own:

```sh
.venv/bin/python -B -m operations.cli --ask "show memory usage"
.venv/bin/python -B -m operations.cli --ask "is port 22 blocked"
.venv/bin/python -B -m operations.cli --ask "restart the nginx service"
```

Expected from the file-based run: `memory.usage` (unprivileged), `firewall.inspect` for port 22 (authenticated
admin), `service.restart` for `nginx.service` (authenticated admin; the review may say the unit is not installed,
which is correct for this VM). Do not run `--confirm`.

Optional, once the three phrases work: the 25-phrase corpus with word error rate. Note that
`scripts/accept_voice.py` starts the worker with `python -I` from `/`, which needs the project importable from
the venv. This shared venv does not have it installed (see `RESULTS.md`, limit 4), so that runner will fail here
until the venv is given an editable install of the project or the runner is given the source path. Do not run it
unmodified.

## 4. Send back

Copy the three JSON lines, the output of the device check, and `id`, into
`docs/evidence/voice-2026-12-13/live-microphone-run.txt`. Those, and nothing from this document, are the first
evidence of a real microphone.
