<h1 align="center">IIS2BLEED</h1>

<p align="center">
  Pre-authentication memory disclosure in the Windows <code>HTTP.sys</code> kernel driver.<br>
</p>

<p align="center">
  <img alt="CVE" src="https://img.shields.io/badge/CVE-2026--145705-ff5a52">
</p>

## The bug

A malformed HTTP/2 multi-range request leaves `HTTP.sys` with a stale part count. The response is framed with a wrapped `Content-Range` of the form `N-(N-2)/total` and carries `N` bytes from **past the end** of the cached file — straight out of the adjacent heap block. HTTP/3 is built by the same `http.sys` function and is affected too; this PoC implements the HTTP/2 path only.

Independent lab reconstruction and detection rules: [CVE-2026-145705 leaks the IIS machineKey via one stale range slot](https://ahmedmemon.io/posts/iis2bleed-cve-2026-145705/) and [detection rules](https://ahmedmemon.io/detection/#cve-2026-145705).

## What you get

Three tiers of impact, depending on the environment.

### 1. Memory disclosure - always

Any cached static file serves as the vehicle. Point the PoC at a host speaking HTTP/2 and the over-read reproduces. Whatever sits in the heap block behind that file comes back in the response body; the application does not have to cooperate in any way.

### 2. `web.config` secrets - a matter of placement

Reaching the file at all comes down to the 8.3 alias. Request filtering rejects `web.config` by name, but `WEB~1.CON` passes it: IIS caches the file and then 404s, but the cached copy is what the over-read reads. Short-name generation is on by default on the system volume.

This route has one more requirement: `runAllManagedModulesForAllRequests` must not be `true`. When it is, ASP.NET handles the short-name request and rejects it *before* IIS caches the file, so `web.config` never enters the cache this way. Note this only closes the `web.config` route — the over-read and other cached files (tier 1) keep leaking regardless.

What remains is aim. The over-read sees exactly one thing: the heap block immediately after the vehicle's cached buffer. `web.config` has to occupy that block, and its size is what puts it there — roughly 57 KB in the lab. An earlier run against a 230-byte config leaked the heap just as reliably and never yielded a byte of the file.

Line it up and the file comes back as plain text, unmodified:

```
[+] connectionString at tail+126: Server=sql-lab01.corp.local;Database=ShopProd;User ID=shop_app;Password=...
[+] machineKeyElement  at tail+399: <machineKey validationKey="B4F1AD0C..." decryptionKey="CB0FFB63..."
```

`tail+N` is the offset within the out-of-bounds bytes.

Connection strings, database passwords, API keys — in cleartext, exactly as the file stores them.

### 3. Remote code execution - depends on the environment

Here the target has to have made a specific choice:

**The `machineKey` must be hardcoded in `web.config`.** Auto-generated keys are derived per application and never written to the file, so no amount of over-reading will surface them. Exposure is limited to applications that pin an explicit `<machineKey validationKey="..." decryptionKey="...">` — web farms, load-balanced deployments, and products that need one key across nodes.

Given that, a leaked `validationKey` signs `__VIEWSTATE`, and ASP.NET deserializes any ViewState whose MAC checks out. Without it, tiers 1 and 2 are unaffected; there is simply no key to recover.

## What this PoC does

It carries the chain as far as the evidence goes, and stops before RCE.

| Step | Status |
|---|---|
| Stale-count over-read | **confirmed** |
| `web.config` disclosure | **confirmed** |
| `machineKey` recovered | **confirmed** |
| Leaked key is the live ViewState signing key | **confirmed** |
| Code execution | **not implemented** |

`--verify-page` proves the fourth row cryptographically by recomputing a real page's own `__VIEWSTATE` MAC using the leaked key, offline. A byte-exact match means the key signs that application's ViewState.

A verified signing key is a major prerequisite, not RCE. Whether a crafted ViewState is accepted, whether the encryption parameters line up, `ViewStateUserKey`, and gadget availability all remain unverified here.

**Every request it sends is a `GET`.** It constructs, signs and delivers nothing. A successful run reports exactly that:

```json
{
  "viewstate_signing_key_verified": true,
  "application_path_validated": true,
  "command_execution_tested": false,
  "rce_ready": false
}
```

## Quick start

Python 3.9+ and [`h2`](https://pypi.org/project/h2/). Inline script metadata is included, so `uv` resolves the dependency itself:

```bash
# is the target even reachable over HTTP/2?
uv run iis2bleed.py https://host/ --probe

# leak web.config
uv run iis2bleed.py https://host/app/ --file web.config

# full chain, with key verification
uv run iis2bleed.py https://host/app/ --file web.config \
    --vehicle /app/static.bin \
    --verify-page /app/default.aspx \
    --json result.json
```

| Flag | Purpose |
|---|---|
| `--probe` | only check whether the targets speak HTTP/2 |
| `--vehicle PATH` | pin the over-read vehicle instead of discovering one |
| `--file PATH[,PATH...]` | target files, comma-separated (default `web.config`) |
| `--shortname NAME` | 8.3 alias to request (default `WEB~1.CON`) |
| `--verify-page PATH` | ASP.NET page used to verify a leaked `machineKey` |
| `--expect TEXT` | marker that must appear only in an out-of-bounds tail |
| `--save-leak FILE` | write each validated out-of-bounds tail |
| `--save-file FILE` | write extracted target-file regions |
| `--hosts FILE` | run several targets, one URL per line |
| `--json FILE` | machine-readable report, one file per host |
| `--verbose` | log every sweep request and `Content-Range` part |

`--timeout`, `--max-body` and `--insecure` tune the per-request budget and TLS verification.

Exit status is `0` when a finding is confirmed, `1` otherwise, `2` on usage error.

## How key verification works

ASP.NET publishes enough in the clear to test a leaked key without sending anything crafted. Fetch one page, read its `__VIEWSTATE`, recompute the MAC offline. Two constructions exist and the PoC detects which is in use:

| | Framework20SP1/SP2 | Framework45 |
|---|---|---|
| ViewState | plaintext | encrypted, opaque |
| Signing key | master `validationKey` | per-purpose derived key |
| Keyed by | `LE32(__VIEWSTATEGENERATOR)` | page directory and type name |
| Derivation | none | SP800-108 counter mode, HMACSHA512 |

A wrong key fails. A correct key against the wrong page path fails under Framework45, because the purpose context binds to the page.

> The configuration API reports `compatibilityMode=Framework20SP1` for applications running in **either** mode, because it returns the literal attribute default. Only the ViewState itself reveals the effective mode.

## Reproducing the lab

`lab/rce-lab.ps1` builds the target from a clean Windows Server + IIS snapshot and is idempotent. **Isolated VM only.** It:

- converts the app directory to a real IIS Application — without this, `<machineKey>` in its `web.config` is silently ignored;
- writes a `web.config` with an explicit `<machineKey>`, padded so it lands in the heap block behind the cached vehicle, secrets held at the top of the file;
- assigns the `WEB~1.CON` short name via `fsutil` and reports whether it took;
- deploys a WebForms page that emits a signed `__VIEWSTATE`;
- creates a self-signed certificate and HTTPS binding, since HTTP/2 requires TLS.

`lab/agent.ps1` is a job-runner for driving the guest from a shared folder.

Every planted secret is a **synthetic, random, lab-only value**, listed in `lab/synthetic-lab-secrets.txt`. They are credentials to nothing.

## Tests

```bash
uv run --with h2 python tests/test_iis2bleed.py
uv run --with h2 --with trustme python tests/integration_test_iis2bleed.py
```

Focused coverage of multipart parsing, chunked HTTP/1.1 framing, tail isolation, both ViewState verification modes, and stream isolation. The integration test stands up a local TLS/HTTP/2 server and runs the chain end to end.

## Layout

```
iis2bleed.py              the PoC
docs/lab-validation.md    full write-up, evidence, scope limits
lab/                      scripted lab build
tests/                    focused + end-to-end tests
evidence/                 recorded runs, incl. the patched-control negative
```

## Credits

The vulnerability was discovered by **Pietro Foroni** (HWG Sababa) and weaponized in partnership with **Daniele Farronato** (HWG Sababa) and **Alessio Dalla Piazza** (Equixly). The full technical write-up is published at [iis2bleed.com](https://iis2bleed.com/), and the vendor advisory is [MSRC CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705).

This repository is an independent reproduction and lab validation of that disclosed bug — not an original discovery. Its contribution is a GET-only PoC that stops at verifying the leaked `validationKey` against the live application's own ViewState, with a reproducible lab, a patched-build negative control, and tests.

## Remediation

Patched by Microsoft on 2026-12-08.

Patching stops the leak but **cannot un-leak a key**. Any `machineKey` exposed before patching should be rotated, along with every credential that appeared in a leaked `web.config`. `evidence/patched-control.json` records the negative control: the same 14 trials against a patched build produce no wrapped range and no stale sample.

## Authorized use only

Run this against systems you own or have written permission to test.
