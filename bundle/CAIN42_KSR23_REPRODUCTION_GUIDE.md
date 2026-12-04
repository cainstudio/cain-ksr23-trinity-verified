# CAIN-42 KSR-23 Independent Reproduction Guide

- **Organization:** FIRME AI CORPORATION
- **Status:** `AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED`
- **Preregistration Freeze SHA-256:** `e7cb5ea11e528761cbfeb09e802a62eb9e99cf0690654af8c17fdf68bd8aa0a2`
- **Track 1 (Deterministic, $0 API):** `python3 -m cain.ksr23.run --worlds 32 --procs 8 --skip-live`
- **Full Track 1 + Track 2 (Anthropic key, <= $2.00):** `python3 -m cain.ksr23.run --worlds 32 --procs 8`
- **Zero-Import Offline Verification:** `python3 -I cain/ksr23/verify_ksr23_offline.py artifacts/ksr23/bundle`
- **Trinity & Regression Tests:** `pytest tests/test_ksr23.py`
