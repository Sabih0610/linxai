# Single-test rerun after the cf4f49d root deploy (13 December 2026)

The owner ran `sudo bash ~/linxai-lab/cf4f49d/root-final.sh` at 12:01 UTC. The log is `root-final-cf4f49d.txt`:
the pre-check compiled every probe and the two execve programs (256-byte argument slots) passed the verifier
before anything was deployed; the LSM observe check ended `RESULT: PASS (0 failing check(s))`; ring drops 0.

After the monitor reported ready again (12:18 UTC), one Atomic test was re-run as the ordinary user:

    T1059.004-9    exit=0     DETECTED base64_pipe_to_shell

This test was missed in the full runs because the earlier probe cut arguments at 96 bytes.

Limits: only this one test was re-run. The full 67-test list was not repeated on this build, so the full-run
figure stays 21 of 67 (run c); with this test the count would be 22, but that is a combination of two runs,
not one measured run.
