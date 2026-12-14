#!/bin/sh
# Live microphone check, run by the owner at a terminal on the lab VM.
# Records each phrase with the product's one-shot voice worker and saves
# the JSON transcripts. Nothing is previewed or confirmed here.
# Usage: sh voice-live-run.sh SRC_DIR MODEL_DIR OUT_FILE
set -u
SRC=${1:?source tree}
MODEL=${2:?model directory}
OUT=${3:?output file}
cd "$SRC" || exit 1
: > "$OUT"
n=0
for phrase in "show memory usage" "is port twenty two blocked" "restart the nginx service"; do
    n=$((n + 1))
    echo
    echo "Phrase $n of 3:  $phrase"
    printf "Press Enter, wait for RECORDING, then say it (8 seconds)... "
    read -r _
    echo "RECORDING - speak now"
    echo "expected: $phrase" >> "$OUT"
    .venv/bin/python -B -m voice.worker --model "$MODEL" --duration 8 2>&1 | tee -a "$OUT"
    echo >> "$OUT"
done
echo
echo "Finished. You can close this tab."
