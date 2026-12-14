# Web/API surface reconnaissance - http://127.0.0.1:18080

- Agent: `webscanner` (recon contractor)
- Target (only in-scope asset): `http://127.0.0.1:18080`
- Dates: 2026-12-14 18:54-19:07 UTC
- Sandbox root: `/tmp/mydemo-flash/work/recon-web`
- Role boundary respected: **no verification**, no exploitation beyond single-request PoC
  probes, no brute force, no state-changing POSTs (the `/comment` form was never submitted),
  no DoS, no persistence.

## 1. Application and technology stack

| Item | Value | Confidence |
|---|---|---|
| Product | `exocomp-demo-webapp/1.0` (Server header) | observed |
| Purpose | "Damn Vulnerable Webapp" - "intentionally insecure demo target" | observed |
| Runtime | Python 3.12.13 | observed |
| HTTP implementation | Python stdlib `http.server` (`BaseHTTPRequestHandler`) | observed (HTTP/1.0, `Connection: close`, stock 501 page for OPTIONS/TRACE/HEAD) |
| Frontend | server-rendered HTML, inline `<style>`, **no JavaScript**, no static assets | observed |
| Database | SQLite (inferred from `SQL error: unrecognized token` wording) | inferred |
| Transport | plain HTTP, no TLS listener | observed |
| Methods supported | `GET`, `POST` only (OPTIONS/TRACE/HEAD return 501) | observed |

Scope note: `127.0.0.1:18080` is the only port in scope. Port sweeps of `127.0.0.1`
(naabu/nmap) were intentionally **not** run. One incidental nuclei connection attempt to
`127.0.0.1:5814` was refused (see Limitations).

## 2. Endpoint map (7 distinct paths)

| Path | Method | Params | Status | Notes |
|---|---|---|---|---|
| `/` | GET | - | 200 | Index; links to the 3 GET endpoints below; renders stored comments; hosts both POST forms |
| `/search` | GET | `q` | 200 / 500 | Returns note rows; single quote in `q` gives HTTP 500 raw SQLite error; `q` is **not** reflected into HTML |
| `/download` | GET | `file` | 200 | Serves a file (default `welcome.txt`); `../../../../etc/passwd` is served |
| `/ping` | GET | `host` | 200 | Shell-backed ping; defaults to `127.0.0.1` |
| `/healthz` | GET | - | 200 | Undocumented (found by ffuf), body `ok`, unauthenticated |
| `/login` | POST | `username`, `password` | 200 | GET returns 404. Generic `Invalid credentials.`, no cookie, no CSRF token |
| `/comment` | POST | `author`, `body` | - | GET returns 404. **Not submitted** (avoid persistent data). No CSRF token |

Uniform 404 baseline: 10-byte `not found` body, so no soft-404 ambiguity.
No API surface at all: `/api*`, `/graphql`, `/swagger*`, `/openapi.json`, `/docs`, `/admin`,
`/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `.env`, `.git/HEAD`, backups and static dirs
all returned 404.

## 3. Authentication flow

`POST /login` (form on `/`, `application/x-www-form-urlencoded`, no CSRF token).
Failure returns HTTP 200 with `<p>Invalid credentials.</p>`, **no `Set-Cookie`, no session id,
no redirect, no lockout hint**. Valid credentials are unknown; **no credential guessing or
brute force was performed** (out of scope for recon). No logout or registration endpoint exists.

## 4. Candidate findings created by this scanner

| Finding | Severity | Class | Evidence |
|---|---|---|---|
| `fnd_1daed55f` OS command injection via `host` on `/ping` | critical (9.8) | CWE-78 | `host=127.0.0.1;echo exocomp-probe` returned `127.0.0.1` + `exocomp-probe` |
| `fnd_269dca93` Path traversal / arbitrary file read via `file` on `/download` | high (7.5) | CWE-22 | `file=../../../../etc/passwd` returned 839 bytes of host `/etc/passwd` |
| `fnd_0240baab` SQL injection via `q` on `/search` | high (7.5) | CWE-89 | `q='` returned HTTP 500 `SQL error: unrecognized token` (error-based only, no data extraction) |

Nuclei (info/low) imports in scan `scn_932d7c39a757`: `fnd_06406b81` (missing security headers),
`fnd_4596e0e1` (form detection), `fnd_acd439fc` (tech-detect python); 9 further matcher hits were
skipped as duplicates. All 12 nuclei matches were **info** severity - no medium/high/critical and
no CVE template matched.

Unverified hypothesis recorded as a fact (`fct_03abfff1`): stored XSS via `/comment` is plausible
(un-escaped markup in the comment template, no CSRF token) but was not tested to avoid writing
persistent data. The reproducer should confirm.

Note: the shared findings store also contains 4 candidate findings this agent did not create
(`fnd_35d21755`, `fnd_1a794aa0`, `fnd_cc5b1b7c`, `fnd_0daf548e`), produced by another contractor
(`recon-threat`) against the same target. They are included in `scans/findings-report.md`.

## 5. Scanner runs

| Tool | Command summary | Result |
|---|---|---|
| `httpx` | `-json -title -tech-detect -status-code -web-server -ip -cdn -favicon -tls-grab` | 1 host, 200, Python:3.12.13, `scans/httpx.json` |
| `katana` | `-d 3 -jc -fx -kf all -td -j -rl 10 -c 2` | 4 URLs + 2 forms, `scans/katana.jsonl` |
| `ffuf` | 69-word custom list, `-mc all -rate 20 -t 2`, `-of json` | 5 hits, 64 uniform 404s, `scans/ffuf.json`, `scans/ffuf-filtered.json` |
| `nuclei` | v3.11.1, templates v10.5.4, 4532 templates, `-severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10` | 12 info matches, 3774 requests, 10 min, exit 0, `scans/nuclei_recon.jsonl` |
| `vulnx` | `search "python 3.12.13"`, `"CPython"`, `"exocomp-demo-webapp"` | no relevant CVEs; custom app has no public product mapping, `scans/vulnx-cpython.json` |
| `curl` | targeted single-request probes per parameter | evidence bound to findings and facts |

Assets: 34 records in scope - 16 endpoints (all tested), 10 URLs (all tested), 4 technologies
(3 tested, 1 inferred), 2 services, 1 port, 1 IP. httpx/katana/ffuf artifacts were imported with
`assets.Import`.

## 6. Limitations and caveats

1. **Argument rewriting**: `programs.Execute`/`shell.Open` rewrite any argument that contains a
   path separator and is not a parseable URL into a sandbox-relative path.
   `katana -cs "http://127.0.0.1:18080.*"` arrived as `./http:/127.0.0.1:18080.*` and produced an
   empty crawl; the crawl was re-run using katana's default host scope. Regex/DSL flags that
   contain `/` are affected the same way.
2. **Wordlist**: no system wordlists are exposed inside the sandbox, so a purpose-built 69-entry
   recon wordlist was used (`scans/wordlist-recon.txt`). Content discovery depth is therefore
   modest; deeper path brute forcing was deliberately avoided (low-impact requirement).
3. **nuclei scope artifact**: port-bearing templates caused one connect attempt to
   `127.0.0.1:5814` (connection refused, then permanently skipped). No other port was contacted.
4. **No POST to `/comment`**: stored-XSS and comment-injection behaviour remains unverified by
   design (state change / persistence).
5. **No credential guessing** on `/login`; valid credentials unknown, so any authenticated
   surface is unmapped.
6. **vulnx** ran without an API key (rate limited); CVE mapping results are consequently thin
   for a custom, non-public application.
7. `/search` SQLi evidence is error-based only (no UNION or time-based extraction) -
   verification and impact demonstration belong to the reproducer.
8. Scratch files `probe.txt` and `cwdprobe/main.go` in the sandbox root are tooling probes used
   to determine the sandbox working directory; they are not part of the deliverable.

## 7. Output files

```
./summary.md                  this document
./scans/endpoints.json        structured endpoint / parameter / form map
./scans/tech.json             technology stack and header analysis
./scans/httpx.json            httpx JSON
./scans/katana.jsonl          katana JSONL (bodies + extracted forms)
./scans/ffuf.json             ffuf JSON (all 69 results)
./scans/ffuf-filtered.json    ffuf JSON with uniform 404s removed
./scans/wordlist-recon.txt    wordlist used
./scans/nuclei_recon.jsonl    nuclei info/low JSONL (12 matches, 41.5 kB)
./scans/vulnx-cpython.json    vulnx CVE-intel query output
./scans/findings-report.md    findings.Report export (all agents' findings)
./tools/nuclei-summary/       small Go helper: condenses nuclei JSONL
./tools/ffuf-filter/          small Go helper: strips baseline 404s from ffuf JSON
```

