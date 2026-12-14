# Reproduction & verification suite - exocomp-demo-webapp (127.0.0.1:18080)

Independent verification performed by the reproducer role (Nikola Proofix).
Authorised pentest, single in-scope target `http://127.0.0.1:18080`, non-destructive only.

## How to run

```sh
REPRO_TARGET_URL=http://127.0.0.1:18080 go -C ./work/repro-1 test -v -count=1 ./findings/...
# or a single finding
REPRO_TARGET_URL=http://127.0.0.1:18080 go -C ./work/repro-1 test -v -count=1 ./findings/fnd_1daed55f/...
```

* `REPRO_TARGET_URL` - target base URL (defaults to the documented in-scope default).
* `REPRO_EVIDENCE_DIR` - where the captured HTTP exchanges are written
  (default `../../evidence` relative to the test package, i.e. `./evidence`).
* If the target is unreachable the tests `t.Skip` instead of failing.
* No credentials or secrets are embedded anywhere.

## Layout

| Path | Content |
| --- | --- |
| `go.mod` | module `exocomp-repro` |
| `internal/repro/` | shared helpers (target resolution, HTTP capture, raw socket, evidence writer) |
| `findings/<finding-id>/<slug>_test.go` | one self-contained Go reproduction test per candidate |
| `evidence/*.txt` | captured HTTP request/response exchanges (attached to the findings) |
| `probe/`, `explore/` | connectivity smoke test and the initial behaviour exploration |
| `REPORT.md` | exported findings report |

## Verdicts

| Finding | Title | Verdict |
| --- | --- | --- |
| fnd_1daed55f | OS command injection via `/ping?host=` | **verified** (executed_live) - `;id` runs as `nobody` (uid 65534) |
| fnd_269dca93 | Path traversal via `/download?file=` | **verified** (executed_live) - `/etc/passwd` returned (839 B) |
| fnd_0240baab | SQL injection in `/search?q=` | **verified** (executed_live) - error-based + boolean + UNION data access |
| fnd_35d21755 | Cleartext HTTP, no TLS listener | **verified** (executed_live) - TLS handshake fails; login handled in the clear |
| fnd_1a794aa0 | No anti-CSRF token / no session cookie | **verified** (executed_live) - control absence reproduced, **exploitability NOT demonstrated** (stateless app) |
| fnd_cc5b1b7c | Missing security response headers | **verified** (executed_live) - 6 endpoints, 4 headers total, no ACAO |
| fnd_0daf548e | Python version disclosure | **verified** (executed_live) - `Python/3.12.13` banner + stdlib 501/400 pages |
| fnd_06406b81 | nuclei: HTTP Missing Security Headers | **false_positive** - HSTS matcher inapplicable (no TLS); duplicate of fnd_cc5b1b7c |
| fnd_4596e0e1 | nuclei: Form Detection | **false_positive** - reconnaissance output, not a vulnerability |
| fnd_acd439fc | nuclei: Wappalyzer tech-detect | **false_positive** - reconnaissance output; version aspect covered by fnd_0daf548e |

## Rules-of-engagement compliance

* `POST /comment` was **never** called - no data was written to the target.
  Stored XSS (`fct_03abfff1`) was therefore **not tested** and remains an unverified hypothesis.
* The only non-GET requests issued were **two** `POST /login` calls with **empty** credentials
  (non-persistent auth checks), each answered `Invalid credentials.` with no cookie.
* Injected commands were limited to `echo`, `id`, `uname -s`; file reads were limited to
  `welcome.txt` and `/etc/passwd`; SQL payloads were read-only (boolean pair + one UNION SELECT
  of a literal) - the database was not dumped.
* No container was created (no container images were available in this sandbox); the tests ran
  directly on the sandbox host with the bundled Go 1.27.4 toolchain. No containers were left running.

