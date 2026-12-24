# MerkleTrust — Live Demonstration Script (≈ 12 minutes)

All APKs used here are already in the repository (`evaluation/dataset/`), so the demo
needs no Android SDK and no internet.

| File | Role in the story |
|---|---|
| `baseline_demo.apk` | The developer's official build 1.2.0 |
| `demo_official_copy.apk` | A byte-identical copy that a user downloaded |
| `demo_repackaged.apk` | The same app repackaged by an attacker: injected code-loading and SMS code, an extra permission, an extra native library, re-signed with the attacker's key |

## 0. Before the viva (pre-flight)

```bash
pip install -r requirements-dev.txt
python -m pytest -q                                    # expect: all passed
# fresh demo data directory (any empty folder)
#   PowerShell: $env:MERKLETRUST_DATA_DIR = "demo-data"
#   bash:       export MERKLETRUST_DATA_DIR=demo-data
python -m scripts.generate_signing_key --out ~/.merkletrust/keys/demo.pem   # optional; otherwise a dev key is created
python -m scripts.manage_users create admin --role admin
python -m scripts.manage_users create analyst --role analyst
uvicorn api.main:app --port 8000
```

Open http://127.0.0.1:8000 and sign in as **admin**. Keep `evaluation/dataset/` open in a
file browser. Rehearse once; to reset, stop the server and delete the demo data folder.

Optional automated rehearsal of every screen: `python -m scripts.seed_demo
http://127.0.0.1:8000` against a *separate* fresh data folder, then `node
tests/e2e/ui_smoke.mjs …` (see the script header).

## 1–2. Upload a clean APK — and see that nothing is trusted by default

1. **Check a file** → drop `demo_official_copy.apk` → **Check this file**.
   *Say:* "Every file inside the APK is fingerprinted with SHA-256, its signature is
   verified, its code and configuration are inspected, and the result is recorded."
2. Result: **Not verified**. "Is it the trusted version?" → *Cannot tell yet*; "Is it
   dangerous?" → *Low risk*.
   *Say:* "The app is validly signed — but by whom? Android only checks that *someone*
   signed it. Without an approved reference we refuse to call it clean. Many systems
   trust the first upload; that would let an attacker poison the baseline."

## 3. Create and verify the trusted version

3. **Trusted versions** → **Add official APK** → `baseline_demo.apk` → it appears as
   *Awaiting approval*. **Approve** (note: "Official release 1.2.0"), then **Verify**.
   *Say:* "Approval signs a canonical record with ECDSA P-256: package, version, the
   certificate fingerprint, the Merkle root over every file's hash. Before every use the
   record is re-verified — if anyone edits it in the database, it is rejected."
   Check `demo_official_copy.apk` again → **Matches original**.

## 4–5. Upload a modified APK

4. *Say:* "An attacker took the official app, injected a code loader and SMS-sending
   code, added a permission and a native library, and re-signed it with their own key —
   they don't have the developer's key." (The file is `demo_repackaged.apk`; it was built
   with the real Android toolchain.)
5. **Check a file** → `demo_repackaged.apk`.

## 6–8. What changed, the certificate, and why it is risky

6. Result: **High risk**; "Is it the trusted version?" → **No, someone else signed it**.
   *What changed* shows the Merkle tree: `AndroidManifest.xml` and `classes.dex` changed,
   `lib/x86_64/libpayload.so` added, with red lines running from them to the root.
   *Say:* "Per-file hashing tells us exactly *which* files changed, not just that the
   bytes differ."
7. Under the tree: *Signed by* compares both certificates, and the added permission and
   code are listed. *Say:* "A self-signed certificate is normal on Android. What matters is
   that it is not the trusted developer's. Our dataset even includes an attacker certificate
   that copies the developer's *name* — we compare fingerprints, never names."
8. **Findings**: open one for its evidence and what to do; each shows its points.
   *Say:* "Integrity and risk are separate questions. The score is an explained
   indicator, not a malware probability — and nothing is counted twice."

## 9–10. A Merkle proof and the signed record

9. In the tree, select `classes.dex`: "its fingerprint does not lead to the trusted root",
   with the trusted and uploaded fingerprints side by side.
   *Say:* "A Merkle proof needs only log₂(n) hashes. The trusted fingerprint of
   classes.dex proves into the signed root; the uploaded one cannot."
10. **Signed record** → **Verify report** → *Verified*.
    *Say:* "The report's canonical SHA-256 is sealed in a signed audit entry. If anyone
    edits the stored report, this check fails." **Download proof** saves a bundle that
    `scripts/verify_offline.py` checks without the server.

## 11. The audit log

11. **Audit log**: trusted version added and approved, files uploaded and checked, *File
    differs from its trusted version*, *Report verified* — each with actor and time. Open an
    entry: its own fingerprint, and the fingerprint of the entry before it. **Verify log**.

## 12. Alter a stored record and get caught

12. The application has no way to change an existing record, so this runs in a terminal
    against the ledger file, as an attacker with access to the disk would:

    ```bash
    python -m scripts.tamper_demo
    ```

    It verifies the ledger, changes one character of one entry, verifies again, and puts the
    file back. *Say:* "It names the exact entry and why. Every later entry depends on this
    one's fingerprint, so changing anything breaks the sequence from that point."
    For the signed audit log the same attack, including recomputed hashes, is covered by
    `tests/test_audit_chain.py::test_rewritten_block_breaks_signature_and_next_link`.

## Fallbacks

* Browser problem: every step has an API equivalent at http://127.0.0.1:8000/api/docs.
* If the server will not start because of an old database: point
  `MERKLETRUST_DATA_DIR` at a new folder.
* If time is short: steps 1–3, 5–6, 9–10 and 12 carry the story.

## Questions to expect at this point

See [VIVA_QUESTION_BANK.md](VIVA_QUESTION_BANK.md).
