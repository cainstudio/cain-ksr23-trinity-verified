# KSR-23 — trinity-verified RSI

**Status:** `AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED`

Sealed evidence bundle: `ksr23-trinity-verified-rsi-2026-12-02`.

- OMEGA seal: **OMEGA-000001642** (ALLOWED)
- Merkle root: `None`

## Verify

```bash
cd bundle
python3 -I verify_ksr23_offline.py .
```

The verifier imports no CAIN code. A seal certifies re-verification at sealing time; it is not an
external review. See `bundle/LIMITATIONS.md` and `bundle/MANIFEST.json`.
