# iis2bleed

Proof of concept for **CVE-2026-145705**, a pre-authentication memory disclosure in the Windows `HTTP.sys` kernel driver.

A malformed HTTP/2 multi-range request leaves `HTTP.sys` with a stale part count, so a response can carry bytes from past the end of the cached file. Where the adjacent heap block holds a cached `web.config`, that is an unauthenticated read of application secrets — connection strings, and the ASP.NET `machineKey`.

https://github.com/caveeroo/IIS2BLEED/raw/main/media/iis2bleed-teaser.mp4

---

## Preconditions

The memory disclosure itself is broad: any cached static file can serve as the vehicle. Reaching a `machineKey` through it is not. All three of the following must hold, and each one independently rules the target out.

**The `machineKey` must be hardcoded in `web.config`.** Auto-generated keys are derived per-application and never written to the file, so an over-read of the cached `web.config` cannot expose them. Only applications that pin an explicit `<machineKey validationKey="..." decryptionKey="...">` are affected — which in practice means web farms, load-balanced deployments, and products that require a fixed key across nodes.

**8.3 short-name generation must be enabled on the volume.** Request filtering blocks `web.config` by name, so the file is never fetched directly. The 8.3 alias `WEB~1.CON` is not on that list: IIS caches the file, *then* returns 404. The cached copy is what the over-read reaches. Where 8.3 generation is disabled (`fsutil 8dot3name query`), no alias exists and `web.config` never enters the cache by this path.

**`runAllManagedModulesForAllRequests` must not be `true`.** With it enabled, managed modules run for every request including static files, which moves them off the cached static-file path the vehicle depends on.

The first condition decides impact; the other two decide reachability. A server can be fully vulnerable to the over-read and still leak nothing useful.

## What the PoC does

1. Confirms HTTP/2 and fingerprints the server.
2. Picks a cached static file to use as the over-read vehicle.
3. Requests the target file so IIS caches it before rejecting the request.
4. Sweeps bounded range values, keeping only responses that carry the exact request-bound wrapped range `N-(N-2)`, and scans **only** the final `N` out-of-bounds bytes.
5. With `--verify-page`, checks a leaked `machineKey` against a live page by recomputing that page's own `__VIEWSTATE` MAC offline.

### What it does not do

Every request it sends is a `GET`. It constructs, signs and delivers nothing.

Step 5 proves that a leaked `validationKey` authenticates the selected page's ViewState. That is a major prerequisite for ViewState deserialization RCE, but it is not RCE, and the tool does not claim otherwise. It does not establish that a crafted ViewState would be accepted, that the encryption parameters work, that `ViewStateUserKey` or other per-user modifiers are satisfied, that a compatible deserialization gadget is reachable, or that anything executed.

A successful run reports exactly that:

```json
{
  "viewstate_signing_key_verified": true,
  "application_path_validated": true,
  "command_execution_tested": false,
  "rce_ready": false
}
```

## Usage

Requires Python 3.9+ and [`h2`](https://pypi.org/project/h2/). Inline script metadata is included, so `uv` resolves it:

```bash
uv run iis2bleed.py https://host/app/ --file web.config
```

Full chain, with key verification and a machine-readable report:

```bash
uv run iis2bleed.py https://host/app/ --file web.config \
    --vehicle /app/static.bin \
    --verify-page /app/default.aspx \
    --json result.json
```

Check reachability only:

```bash
uv run iis2bleed.py https://host/ --probe
```

Useful flags: `--vehicle` pins the over-read vehicle, `--save-leak` writes each validated tail, `--save-file` writes extracted target-file regions, `--hosts FILE` runs several targets, `--insecure` skips certificate validation (lab use). Exit status is `0` when a finding is confirmed, `1` otherwise, `2` on usage error.

### Output

```
[!] Exact stale-count primitive: bytes 1024-1022/131072; scanning only the final 1024-byte out-of-bounds tail
    [+] connectionString at tail+126: Server=sql-lab01.corp.local;Database=ShopProd;User ID=shop_app;Password=...
    [+] validationKey at tail+411: B4F1AD0C14DB1BB5...
    [+] decryptionKey at tail+556: CB0FFB6331D9C199...
[!] Leaked validationKey VERIFIED against /app/default.aspx: it reproduces the application's own
    __VIEWSTATE MAC (Framework20SP1/SP2; HMACSHA256, modifier=generator-le32, generator=8DC67581).
    [!] Live ViewState signing key verified. This satisfies a major prerequisite for ViewState
        deserialisation RCE, but RCE was NOT demonstrated: ...
```

## How key verification works

ASP.NET publishes enough in the clear to test a leaked key without sending anything crafted. The tool fetches one page, reads its `__VIEWSTATE`, and recomputes the MAC offline. Two constructions exist, and it detects which is in use:

| | Framework20SP1/SP2 | Framework45 |
|---|---|---|
| ViewState | plaintext | encrypted, opaque |
| Signing key | master `validationKey` | per-purpose derived key |
| Keyed by | `LE32(__VIEWSTATEGENERATOR)` | page directory and type name |
| Derivation | none | SP800-108 counter mode, HMACSHA512 |

A byte-exact match means the leaked key signs that application's ViewState. A wrong key fails; a correct key against the wrong page path fails in Framework45, because the purpose context binds to the page.

Note that the configuration API reports `compatibilityMode=Framework20SP1` for applications running in **either** mode, because it returns the literal attribute default. Only the ViewState itself reveals the effective mode.

## Reproducing the lab

`lab/rce-lab.ps1` builds the whole target from a clean Windows Server + IIS snapshot, and is idempotent. Run it **inside an isolated VM only**. It:

- converts the app directory to a real IIS Application, without which `<machineKey>` in its `web.config` is silently ignored;
- writes a `web.config` padded so it lands in the heap block behind the cached vehicle, with an explicit `<machineKey>` and the secrets held at the top of the file;
- assigns the `WEB~1.CON` short name via `fsutil`, and reports whether it took;
- deploys a WebForms page that emits a signed `__VIEWSTATE`;
- creates a self-signed certificate and HTTPS binding, since HTTP/2 requires TLS.

`lab/agent.ps1` is a convenience job-runner for driving the guest from a shared folder.

All planted secrets are **synthetic, random, lab-only values**, listed in `lab/synthetic-lab-secrets.txt`. They are not credentials to anything.

## Layout

```
iis2bleed.py              the PoC
docs/lab-validation.md    full lab write-up, evidence and scope limits
lab/                      scripted lab build
tests/                    focused tests and a TLS/HTTP2 end-to-end test
evidence/                 recorded runs, including the patched-control negative
media/                    teaser video
```

## Tests

```bash
uv run --with h2 python tests/test_iis2bleed.py
uv run --with h2 --with trustme python tests/integration_test_iis2bleed.py
```

The focused suite covers multipart parsing, chunked HTTP/1.1 framing, tail isolation, both ViewState verification modes, and stream isolation. The integration test stands up a local TLS/HTTP/2 server and runs the chain end to end.

## Status and remediation

Patched by Microsoft on 2026-12-08. Patching stops the leak but **cannot un-leak a key**: any `machineKey` that was exposed before patching should be rotated, along with any credentials that appeared in a leaked `web.config`.

`evidence/patched-control.json` records the negative control — the same 14 trials against a patched build produce no wrapped range and no stale sample.

## Authorized use only

Run this against systems you own or have written permission to test.
