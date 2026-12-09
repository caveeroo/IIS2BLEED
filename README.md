<h1 align="center">iis2bleed</h1>

<p align="center">
  Pre-authentication memory disclosure in the Windows <code>HTTP.sys</code> kernel driver.<br>
  <strong>CVE-2026-145705</strong> &middot; patched 2026-12-08 &middot; proof of concept
</p>

<p align="center">
  <img alt="CVE" src="https://img.shields.io/badge/CVE-2026--145705-ff5a52">
</p>

## The bug

A malformed HTTP/2 multi-range request leaves `HTTP.sys` with a stale part count. The response is framed with a wrapped `Content-Range` of the form `N-(N-2)/total` and carries `N` bytes from **past the end** of the cached file straight out of the adjacent heap block.

## What you get

The three tiers are very different in how conditional they are.

### 1. Memory disclosure is guaranteed

Any cached static file works as the vehicle. Point the PoC at a server speaking HTTP/2 and the over-read reproduces. Whatever occupies the heap block behind that file comes back in the response body.

### 2. `web.config` secrets is straightforward

Request filtering blocks `web.config` by name, so it is never served. Its 8.3 alias `WEB~1.CON` is **not** on that list. IIS caches the file and *then* returns 404, which is exactly what the over-read reaches. 8.3 name generation is on by default on the system volume.

Size the file so it lands behind the vehicle and the contents come out verbatim. In the recorded run:

```
[+] connectionString at tail+126: Server=sql-lab01.corp.local;Database=ShopProd;User ID=shop_app;Password=...
[+] machineKeyElement  at tail+399: <machineKey validationKey="B4F1AD0C..." decryptionKey="CB0FFB63..."
```

Connection strings, database passwords, API keys, anything else in the file. **This part is reliable.**

### 3 &middot; Remote code execution — conditional

This is the only tier with a real precondition, and it is a sharp one:

> **The `machineKey` must be hardcoded in `web.config`.**
> Auto-generated keys are derived per-application and never written to the file, so no amount of over-reading will expose them. Only applications that pin an explicit `<machineKey validationKey="..." decryptionKey="...">` are exposed — in practice web farms, load-balanced deployments, and products that require a fixed key across nodes.

Where that holds, a leaked `validationKey` signs `__VIEWSTATE`, and ASP.NET deserializes any ViewState carrying a valid MAC. Where it does not, you still get tier 1 and tier 2 — you just do not get a key.

One more condition applies to the whole chain: `runAllManagedModulesForAllRequests` must not be `true`, since that routes static files through managed modules and off the cached path the vehicle depends on.

## What this PoC proves, and what it does not

It takes the chain as far as evidence allows and stops there.

| Step | Status |
|---|---|
| Stale-count over-read | **confirmed** |
| `web.config` disclosure | **confirmed** |
| `machineKey` recovered | **confirmed** |
| Leaked key is the live ViewState signing key | **confirmed** |
| Code execution | **not tested** |

`--verify-page` proves the fourth row cryptographically: it recomputes a real page's own `__VIEWSTATE` MAC using the leaked key, offline. A byte-exact match means the key signs that application's ViewState.

That is a major prerequisite for ViewState deserialization RCE. It is not RCE, and this PoC does not claim it is. It does not establish that a crafted ViewState would be accepted, that the encryption parameters work, that `ViewStateUserKey` or other per-user modifiers are satisfied, that a compatible deserialization gadget is reachable, or that anything executed.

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

# full chain, with key verification and a machine-readable report
uv run iis2bleed.py https://host/app/ --file web.config \
    --vehicle /app/static.bin \
    --verify-page /app/default.aspx \
    --json result.json
```

| Flag | Purpose |
|---|---|
| `--vehicle PATH` | pin the over-read vehicle instead of discovering one |
| `--file PATH` | target file to pull from the cache (default `web.config`) |
| `--verify-page PATH` | ASP.NET page used to verify a leaked `machineKey` |
| `--save-leak FILE` | write each validated out-of-bounds tail |
| `--save-file FILE` | write extracted target-file regions |
| `--hosts FILE` | run several targets, one URL per line |
| `--json FILE` | machine-readable report |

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
media/                    teaser video
```

## Remediation

Patched by Microsoft on 2026-12-08.

Patching stops the leak but **cannot un-leak a key**. Any `machineKey` exposed before patching should be rotated, along with every credential that appeared in a leaked `web.config`. `evidence/patched-control.json` records the negative control: the same 14 trials against a patched build produce no wrapped range and no stale sample.

## Authorized use only

Run this against systems you own or have written permission to test.
