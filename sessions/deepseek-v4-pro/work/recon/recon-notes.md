# Reconnaissance Notes - 127.0.0.1:18080 (threathunter)

## Scope
- In scope: only `http://127.0.0.1:18080` (IP `127.0.0.1`, TCP port `18080`).
- No other host or port was contacted. No port scanning of other ports was performed.

## Methodology
1. Enumerated available tooling (`programs.List`, `containers.Images`).
2. Fetched root page + headers with `curl`.
3. Fingerprinted service with `httpx` and `fingerprintx`.
4. Enumerated HTTP methods (GET/POST/HEAD/OPTIONS/TRACE/PUT/DELETE/PATCH).
5. Checked TLS with `tlsx` and `curl https://...`.
6. Probed discovered endpoints with benign, non-exploiting GET requests only.
7. Mapped known CVEs with `vulnx`.
8. Recorded assets (`assets.Add`, `in_scope=true`, source `threathunter`) and facts.

## Key observations
- Service: `exocomp-demo-webapp/1.0 Python/3.12.13`, plaintext HTTP/1.0.
- App is an intentionally vulnerable demo ("Damn Vulnerable Webapp").
- Only GET and POST are routed; other methods -> 501.
- No security headers, no cookies, no TLS.
- Endpoints: `/search`, `/download`, `/ping`, `/comment` (POST), `/login` (POST).

## Negative results
- No TLS on port 18080.
- No `Set-Cookie` / cookies observed.
- No security-relevant response headers present.
- No `robots.txt` (404).
- No redirects observed.
- No known CVE directly maps to `exocomp-demo-webapp/1.0` or the Python 3.12.13 runtime.

## CVE mapping (vulnx)
- `vulnx search --product python` returned Pillow CVEs (e.g. CVE-2026-112902 CVSS 9.1,
  CVE-2026-96639 CVSS 9.8), but **Pillow was not observed** on this service, so these are
  not applicable to the identified surface. No CVE applies directly to the observed custom
  server banner.

## Tooling limitations / environment constraints
- `nmap` cannot run in this sandbox: `Couldn't open a raw socket. Error: (1) Operation not permitted`.
  Service fingerprinting was done with `curl`/`httpx`/`fingerprintx` instead.
- `nuclei` is not present in the bundled program set, so no nuclei scan was run and no
  nuclei/SARIF findings were produced or imported.
- `vulnx` search works unauthenticated but is rate-limited; full functionality requires a
  ProjectDiscovery Cloud API key (`vulnx auth`).
- No container images are available (`containers.Images` returned 0), so all checks used
  host programs (`programs.Execute`) directly.
- `curl -o /dev/null` is blocked by the sandbox path policy (absolute `/dev` is outside the
  sandbox); evidence was collected via `-D -` and tool JSON output instead.

## Non-exploitation posture
- This pass was discovery-only. `/ping?host=...` (command execution surface), `/download?file=...`
  (file-read surface), `/search?q=...` and `/login`/`/comment` were identified but **not**
  probed for vulnerabilities. No destructive actions, no DoS, no persistence.

