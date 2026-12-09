# CVE-2026-145705 lab validation

Date: 2026-12-09

## Result

The fixed client reproduced the stale-count HTTP.sys disclosure primitive on the pre-patch Windows Server 2025 snapshot and did not report the primitive on the matched patched snapshot.

A later run extended this to full target-file disclosure and to live validation of the leaked key. With `web.config` sized so it lands in the heap block behind the cached vehicle, the out-of-bounds tail contained the file's `connectionStrings` and `machineKey`, and the leaked `validationKey` was then **verified against the running application**: it reproduces that application's own `__VIEWSTATE` MAC byte for byte.

This satisfies a major prerequisite for ViewState deserialization RCE. It does **not** demonstrate code execution: no crafted ViewState was constructed or sent, and no command was run on the target. See *Scope limit* below.

## Matched targets

| Target | OS build | `http.sys` version | `http.sys` SHA-256 |
|---|---:|---|---|
| Pre-patch `S0-vuln` | 26100.1742 | 10.0.26100.1301 | `FD3BFC62D44C02A1D7AD7333D5800F5ECFD1DBD720FC80286A98FB1623406EC9` |
| Patched control | 26100.34029 | 10.0.26100.33648 | `63B03E0DD1BF259FDC172AB3259DD5E214929E42CD50FF843287B1474046A8AD` |

Both runs used the same `NemesIIS-Lab` VirtualBox VM and IIS site. The VM had one host-only NIC at `192.168.56.101`; other NICs were disabled. The pre-patch guest had no default route.

## Run 1 — primitive confirmation (canary-only target)

### Synthetic test inputs

- TLS/ALPN negotiated HTTP/2 with `Microsoft-IIS/10.0`.
- Vehicle: `/iis2bleed/vehicle.bin`, 131,072 bytes.
- Vehicle SHA-256: `CE834EFB3635FDFE0A37C3F5D4DF8E0391A156E31E143C5C72DE25761F71C9B6`.
- Target: canary-only `/iis2bleed/web.config`, short name `WEB~1.CON`.
- Target SHA-256: `B6FE7D392121A7541B9F3DA7F1B0197506FF878F7EEC2DBF88F6181C1C18E5A1`.
- Canary: `IIS2BLEED_CANARY_20261209_A7D4F1C9`.
- No production data or real secret was placed in the target.

### Pre-patch evidence

- 14 bounded range trials were attempted.
- Seven completed with HTTP 206 and exactly two multipart parts.
- All seven contained the request-bound wrapped range `N-(N-2)` and passed the vehicle length, prefix, response length, and hash checks.
- Confirmed `N` values: 256, 512, 1024, 2048, 3072, 4096, and 6144.
- The remaining seven larger trials returned stream resets; the VM did not reset or bugcheck.
- Only each sample's final `N`-byte out-of-bounds tail was scanned.
- The target canary was not observed, so heap/alias placement was not established with this target size (see Run 2).

Verdict: **stale-count memory-disclosure primitive confirmed; target-file leak not demonstrated at this target size**.

### Patched-control evidence

- The same 14 trials all returned HTTP 206.
- No response contained the exact request-bound wrapped range.
- No stale sample or canary hit was recorded.

Verdict: **no primitive observed on the patched control**. HTTP 206 alone was not treated as a vulnerability result.

## Run 2 — target-file disclosure and live key validation

Run 1 confirmed the primitive but not the file leak, because a ~230-byte canary-only `web.config` never landed next to the cached vehicle. Run 2 changed only the *placement*, not the primitive.

### Lab configuration

Built from the `S0-vuln` snapshot by one idempotent script, `work/vmshare/rce-lab.ps1`:

- `/iis2bleed` converted to a real IIS **Application** under its own pool. Without this, `<machineKey>` in the directory's `web.config` is silently ignored.
- `web.config` padded to 57,205 bytes with `connectionStrings` and `machineKey` held at the top of the file, so the first few hundred bytes of the following heap block carry the secrets.
- `app.aspx`, a WebForms page that emits a signed `__VIEWSTATE` under that `machineKey`.
- Self-signed certificate, HTTPS binding and a host-only firewall rule; HTTP/2 requires TLS.
- A second application, `/iis2bleed45`, identical `machineKey` but `httpRuntime targetFramework="4.8"`, used only to exercise the Framework45 verification path. It is not part of the leak chain.

All planted values are synthetic and recorded in `work/synthetic-lab-secrets.txt`. No production data was used.

### Evidence

- 14 bounded range trials: 13 returned HTTP 206 with the exact request-bound wrapped range `N-(N-2)`; 1 stream reset.
- Confirmed `N` values: 256, 512, 1024, 2048, 3072, 4096, 6144, 8192, 10240, 12288, 16384, 24576, 32768.
- The out-of-bounds tail began 16 bytes past the vehicle, after a heap block header, and the config text followed at `tail+56`.
- Recovered from the tail: `connectionString` at `tail+126`, the `machineKey` element at `tail+399`, `validationKey` at `tail+411`, `decryptionKey` at `tail+556`.
- The connection string carried the synthetic SQL password in cleartext.

### Key validation method

ASP.NET publishes enough in the clear for a leaked `validationKey` to be tested against a live application without sending anything crafted. The tool fetches one page with a plain `GET`, reads its `__VIEWSTATE`, and recomputes the MAC offline. Two constructions exist and the tool detects which is in use:

| | Framework20SP1/SP2 | Framework45 |
|---|---|---|
| ViewState | plaintext | encrypted, opaque |
| Signing key | master `validationKey` | per-purpose derived key |
| Keyed by | `LE32(__VIEWSTATEGENERATOR)` | page directory and type name |
| Derivation | none | SP800-108 counter mode, HMACSHA512 |

Both were confirmed against live applications:

- `/iis2bleed/app.aspx` — `Framework20SP1/SP2`, HMACSHA256, modifier `generator-le32`, generator `8DC67581`, MAC `08b8c6a5…`.
- `/iis2bleed45/app.aspx` — `Framework45`, HMACSHA256 over the ciphertext, key derived via `SP800-108-CTR/HMACSHA512`, 64-byte derived key, purpose context `/IIS2BLEED45|APP_ASPX`, MAC `373d61b9…`.

The Framework45 parameters were established empirically against the lab's own ViewState, not assumed. Note that the configuration API reports `compatibilityMode=Framework20SP1` for **both** applications, because it returns the literal attribute default; only the ViewState itself reveals the effective mode.

Negative controls: a one-nibble change to the `validationKey` fails in both modes; a correct key against the wrong page path fails in Framework45, confirming the purpose context binds to the page; a page with no `__VIEWSTATE` is reported as such and leaves `rce_ready` false.

Verdict: **target file disclosed, and the leaked `validationKey` proven to be the live ViewState signing key.**

## Scope limit

The strongest accurate conclusion is: **a live ViewState signing key was verified. This satisfies a major prerequisite for ViewState deserialization RCE, but RCE was not demonstrated.**

Specifically, none of the following was established:

- that a crafted ViewState is accepted by the application;
- that the required encryption/decryption parameters work;
- that `ViewStateUserKey` or any other per-user modifier is satisfied;
- that a compatible deserialization gadget is reachable in the target's assemblies;
- that any command executed.

Every request the tool sends is a `GET`. It constructs, signs and delivers nothing. Accordingly the run output reports:

```json
{
  "viewstate_signing_key_verified": true,
  "application_path_validated": true,
  "command_execution_tested": false,
  "rce_ready": false
}
```

The practical consequence stands on its own: the patch stops the leak but cannot un-leak a key. Any `machineKey` exposed before patching must be rotated.

## Parser defect found during product testing

IIS emits a closing multipart delimiter followed by an additional epilogue CRLF. The earlier parser interpreted the valid `--\r\n\r\n` ending as a malformed extra part and discarded the complete multipart response. `parse_multipart()` now recognizes the closing delimiter with optional transport padding and epilogue CRLF, and accepts case-insensitive MIME boundary parameters. Regression tests cover both behaviors.

## Verification

- Python bytecode compilation: passed.
- Focused parser, chunked HTTP/1.1, Framework45/legacy key validation, binding, tail-isolation, provenance, authority, and stream-isolation tests: passed.
- Synthetic end-to-end TLS/HTTP/2 integration test: passed.
- Ruff: passed.
- Real IIS pre-patch positive and patched negative control: passed.

## Safety and cleanup

- A patched-state checkpoint, `pre-iis2bleed-patched-20261209T1200`, was created before triggering the primitive.
- The vehicle exceeded the 4 KiB small-buffer crash path and the run used a bounded offset set.
- The lab remained host-only and the target contained only a synthetic canary.
- No bugcheck event was recorded.

After run 1, the patched checkpoint was restored and restarted, and cleanup was verified: synthetic directory absent; HTTPS test binding absent; test firewall rule absent; test certificate absent; patched `http.sys` identity restored; VM running host-only.

**Current state (after run 2): the lab is deliberately left standing, not cleaned up.** `NemesIIS-Lab` is running on the `S0-vuln` (unpatched) snapshot with both test applications deployed and a job-runner script attached to the guest console over a transient shared folder. The VM remains host-only on `192.168.56.101` with no default route. Restoring `pre-iis2bleed-patched-20261209T1200`, or powering off and discarding the current state, returns it to the patched baseline; the shared folder is transient and does not survive a power cycle.

An attempted live-memory snapshot failed with VirtualBox `VERR_VM_UNEXPECTED_UNSTABLE_STATE` and left the guest wedged. The exact `NemesIIS-Lab` process chain was terminated, the original disk and `S0-vuln` metadata were verified intact, and a successful offline patched-state checkpoint was then created. No other VM was affected.

## Artifact hashes

| Artifact | SHA-256 |
|---|---|
| `iis2bleed.py` | `4BD0A8B4C457CD932575F3A8C36DB491AE04BA52128D69F3A27DBE3946B5EC32` |
| `iis2bleed-vulnerable-s0.json` | `9698D89832A79068C16F55F9BFC2AB1DCB6806107C186B5C2BA2573B9F1E5A7E` |
| `iis2bleed-patched-control.json` | `E614FAFA50E0B2704F6BFEEA5ADB107FB5A5F6E2808901261E10331850D524B0` |
| `video/data/hunt/verified/result.json` (run 2) | `95D8145C98DFE7B3B3987FD0B2BB062A9193434DD8354D6E01CF594AB8D19E09` |
| `work/vmshare/rce-lab.ps1` | `4AFFA5B5194E6EFBEE0D77E0B976F447973F5486366DC362F87DCB379792F555` |
