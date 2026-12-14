# Infrastructure Reconnaissance - http://127.0.0.1:18080

**Agent role:** threathunter (infrastructure reconnaissance contractor)
**Date:** 2026-12-14
**Scope:** 127.0.0.1 port 18080 only. No other host and no other port was actively contacted.
**Mode:** discovery / non-destructive proof-of-concept only. No exploitation, no DoS, no state writes.

---

## 1. Target summary

| Field | Value |
|---|---|
| Address | `127.0.0.1:18080` (tcp open) |
| Scheme / protocol | `http`, **HTTP/1.0** responses (even to HTTP/1.1 requests) |
| TLS | **none** - `tls: false`; HTTPS handshake fails, nmap TLS scripts find no cert/ciphers |
| Server header | `exocomp-demo-webapp/1.0 Python/3.12.13` |
| Web server | Python stdlib `http.server` / `BaseHTTPRequestHandler` |
| Framework | **none identified** (no X-Powered-By, no Werkzeug/Flask, no Django/Express) |
| Language / runtime | Python 3.12.13 (CPE `cpe:2.3:a:python:python:*`) |
| Application | `exocomp-demo-webapp 1.0`, self-declared "intentionally insecure demo target" |
| Cookies / sessions | none issued (no `Set-Cookie` on any response) |
| CORS | not configured (Origin ignored, no `Access-Control-Allow-Origin`) |

### Implementation identification evidence
1. `Server: exocomp-demo-webapp/1.0 Python/3.12.13` matches the stdlib `http.server` `Server: <server_version> <sys_version>` layout.
2. `501` body is the exact stdlib `send_error()` template: `Error code: 501` / `Message: Unsupported method ('OPTIONS').` / `Error code explanation: ...`.
3. `400` body echoes the raw request line: `Bad request syntax ('GET / HTTP/1.1...')`.
4. Responses are HTTP/1.0 - `BaseHTTPRequestHandler.protocol_version` default.
5. No framework headers, no session cookies, no static-asset server headers.

## 2. Service surface

### HTTP methods
| Method | Result |
|---|---|
| GET | 200 (implemented) |
| POST | implemented on `/login`, `/comment` |
| HEAD | **501** (stdlib error page; no `Allow` header) |
| OPTIONS | **501** |
| PUT | **501** |
| DELETE | **501** |
| TRACE | **501** |

Only `do_GET` and `do_POST` appear to be defined. Missing `HEAD` is a deviation from RFC 9110, and the absence of an `Allow` header prevents method negotiation.

### Endpoints discovered (7 total)
| Path | Method | Status | Notes |
|---|---|---|---|
| `/` | GET | 200 (1188 B) | Index: comment list, comment form, login form, links to the three query routes |
| `/healthz` | GET | 200 (3 B, `ok`) | **Unlinked liveness probe**, found by ffuf; unauthenticated |
| `/search` | GET | 200 (451 B) | Param `q`; renders matching notes into HTML |
| `/download` | GET | 200 (48 B) | Param `file`; returns file content as `application/octet-stream` |
| `/ping` | GET | 200 (10 B) | Param `host`; echoes the host string as `text/plain` |
| `/login` | POST | 200 (395 B) | Params `username`,`password`; `Invalid credentials.`; GET -> 404 |
| `/comment` | POST | *not exercised* | Params `author`,`body`; GET -> 404; skipped to avoid writing state |

### Metadata path enumeration - negative results
`/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/security.txt`, `/.well-known/security.txt`, `/.git/HEAD`, `/.git/config`, `/.env`, `/server-status`, `/server-info`, `/health`, `/status`, `/metrics`, `/version`, `/api`, `/api/v1`, `/admin`, `/backup`, `/uploads`, `/debug`, `/test`, `/index.html`, `/app.py`, `/main.py`, `/server.py`, `/requirements.txt`, `/Dockerfile` -> **all 404** (`not found`, 10 bytes).
67 path probes total, at 15-20 req/s across two small curated wordlists.

## 3. Response headers

Present on every response: `Server`, `Date`, `Content-Type`, `Content-Length` (errors add `Connection: close`).

**Absent:** `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`, `Access-Control-Allow-Origin`.

## 4. Candidate findings (evidence-backed, unverified - reproducer must confirm)

| ID | Severity | Title |
|---|---|---|
| `fnd_35d21755` | medium | Login credentials and form submissions accepted over cleartext HTTP with no TLS listener |
| `fnd_cc5b1b7c` | low | No security response headers on any endpoint |
| `fnd_1a794aa0` | low | State-changing POST forms (`/comment`, `/login`) have no anti-CSRF token; no session cookie *(counterevidence recorded: no session state observed, so classic CSRF impact is unproven)* |
| `fnd_0daf548e` | info | Server banner and stdlib error pages disclose exact Python interpreter version (3.12.13) |

No finding was raised for `/search?q=`, `/download?file=` or `/ping?host=` - those parameters
were exercised only with the application's own documented values. They are recorded as
**hypotheses** (`fct_06a55954`) for the exploiter/reproducer, not as vulnerabilities.

## 5. CVE intelligence

`vulnx v2.0.2` was used as required.
- `vulnx search -p cpython` -> *No results found* (no CPython product mapping in the dataset).
- `vulnx search -p python --vendor python` -> 152 entries, e.g. `CVE-2026-15308` (html.parser DoS, CVSS 7.5), `CVE-2026-3087` (shutil.unpack_archive path traversal, CVSS 7.5), `CVE-2026-4360` (tarfile), `CVE-2026-0864` (configparser), plus unrelated results (`CVE-2026-54981`, VS Code Python extension).
- The query API exposes **no version-range filter**, so none of these can be pinned to the observed 3.12.13 build, and no evidence was gathered that this app uses those stdlib modules.
- **Conclusion: no CVE is claimed against this target.**

## 6. Limitations / tooling notes

- **Sandbox argument rewriting:** CLI values containing `://` are rewritten into sandbox paths. `-H 'Origin: http://example.invalid'` reached curl/httpx as `-H ./Origin: http:/example.invalid`, silently dropping the header. **Workaround:** raw HTTP over a PTY `nc` session was used for the CORS check.
- **httpx `-path <file>` does not expand a wordlist** - it probed the literal file path as a URL (404). `ffuf -w` was used for path discovery instead.
- **curl/httpx cannot write to `/dev/null`** (sandbox escape error); outputs are written to sandbox-relative paths.
- **nmap** required `-sT --privileged` (no raw sockets); `-sV` reported the custom service as `unknown`.
- **tlsx** returned no data (expected - no TLS). `fingerprintx` output was skipped by `assets.Import` as "invalid result"; the raw JSONL is preserved on disk.
- Both ffuf wordlists had a trailing newline, producing one empty FUZZ entry that matched `/` (200, 1188 B). That hit is the root document, not a discovered endpoint.
- **Not performed (out of scope / non-destructive mandate):** port sweeps, nuclei vulnerability scan, credential guessing, any injection payload, `POST /comment`.

## 7. Artifacts

| Path | Content |
|---|---|
| `./work/recon-threat/scans/services.json` | Structured host/service inventory |
| `./work/recon-threat/scans/http_fingerprint.json` | Structured HTTP/technology fingerprint |
| `./work/recon-threat/scans/httpx-fingerprint.jsonl` | httpx JSONL |
| `./work/recon-threat/scans/httpx-paths.jsonl` | httpx path probe (see limitation above) |
| `./work/recon-threat/scans/fingerprintx-18080.jsonl` | fingerprintx JSONL (CPE, tls=false) |
| `./work/recon-threat/scans/ffuf-metadata.json` | ffuf metadata-path results |
| `./work/recon-threat/scans/ffuf-app-paths.json` | ffuf app-path results |
| `./work/recon-threat/scans/nmap-18080.txt` / `.xml` | nmap -sV fingerprint |
| `./work/recon-threat/scans/root.headers.txt` / `root.body.txt` | Index response |
| `./work/recon-threat/scans/healthz.txt` | `/healthz` response |
| `./work/recon-threat/scans/search-welcome.txt` | `/search?q=Welcome` |
| `./work/recon-threat/scans/download-welcome.txt` | `/download?file=welcome.txt` |
| `./work/recon-threat/scans/ping-127.txt` | `/ping?host=127.0.0.1` |
| `./work/recon-threat/scans/get-login.txt` / `get-comment.txt` | GET -> 404 |
| `./work/recon-threat/scans/post-login-empty.txt` | POST 200 `Invalid credentials.`, no cookie |
| `./work/recon-threat/scans/method-*.txt`, `methods.txt`, `head-root.txt` | 501 method probes |
| `./work/recon-threat/scans/vulnx-python.json` | vulnx raw JSON (81.6 kB) |
| `./work/recon-threat/wordlists/*.txt` | Wordlists used |

