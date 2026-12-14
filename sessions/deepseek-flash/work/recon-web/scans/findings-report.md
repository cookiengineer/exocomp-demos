# Findings Report

Generated: 2026-12-14 20:06:49

Total findings: 10

## Summary

- critical: 1
- high: 2
- medium: 1
- low: 2
- info: 4

- candidate: 10
- verified: 0
- fixed: 0
- false_positive: 0
- accepted_risk: 0

## Findings

### fnd_1daed55f - OS command injection via host parameter on /ping

- Severity: critical
- CVSS: 9.8
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-78
- OWASP: A03:2021
- Endpoint: http://127.0.0.1:18080/ping
- Parameter: host
- Assets: ast_21a41152, ast_6925081f

#### Preconditions

None - endpoint is unauthenticated and reachable from the network.

#### Reproduction

1) GET http://127.0.0.1:18080/ping?host=127.0.0.1 -> body "127.0.0.1".
2) GET http://127.0.0.1:18080/ping?host=127.0.0.1%3Becho%20exocomp-probe -> body "127.0.0.1\nexocomp-probe" (HTTP 200, 24 bytes). The injected shell metacharacter is executed by the server.

#### Impact

Unauthenticated remote code execution as the webapp service user: full read/write of the filesystem reachable by the service, ability to run arbitrary commands, exfiltrate application data, and pivot inside the container/network.

#### Remediation

Never pass user input to a shell. Use subprocess with an argument list (no shell=True) and strict allow-list validation of the host value (e.g. IPv4/IPv6 literal or resolvable hostname regex), and drop the ping diagnostic endpoint from production.

#### Evidence

- ev_17baac98: Command injection PoC: injected '; echo exocomp-probe' is executed
  - SHA-256: b23c1c5c81da69673ec4eb6ef9237fb5e802d266f18eccd105901a01799b440d
  - Size: 505 B
  - Command: curl -sS -i -m 15 "http://127.0.0.1:18080/ping?host=127.0.0.1%3Becho%20exocomp-probe"

### fnd_0240baab - SQL injection in q parameter on /search (raw SQLite error on single quote)

- Severity: high
- CVSS: 7.5
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-89
- OWASP: A03:2021
- Endpoint: http://127.0.0.1:18080/search
- Parameter: q
- Assets: ast_6f1c8a56, ast_6925081f

#### Preconditions

None - endpoint is unauthenticated and reachable from the network.

#### Reproduction

1) GET http://127.0.0.1:18080/search?q=Welcome -> 200, returns note #1.
2) GET http://127.0.0.1:18080/search?q=%27 -> HTTP 500 text/plain body: SQL error: unrecognized token: "'" - proof that the parameter is concatenated into the SQL statement (SQLite error wording). Only error-based evidence was collected; no data extraction was performed by the scanner.

#### Impact

Unauthenticated SQL injection in the notes search: an attacker can alter the query, read arbitrary rows from the application database (e.g. users/credentials tables) and likely bypass authentication or extract the hidden note referenced on the index page.

#### Remediation

Use parameterised queries / bound parameters (e.g. sqlite3 execute with placeholders) instead of string concatenation, and return a generic error page rather than raw database error text.

#### Evidence

- ev_6d1b7a87: SQLi evidence: single quote in q returns raw SQLite error (HTTP 500)
  - SHA-256: 17a015040ecc68c9ff66ea27dc307a987f2b818b21d806b5ef9ceec430532bbc
  - Size: 800 B
  - Command: curl -sS -i -m 10 "http://127.0.0.1:18080/search?q=%27"

### fnd_269dca93 - Path traversal / arbitrary file read via file parameter on /download

- Severity: high
- CVSS: 7.5
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-22
- OWASP: A01:2021
- Endpoint: http://127.0.0.1:18080/download
- Parameter: file
- Assets: ast_b382103e, ast_6925081f

#### Preconditions

None - endpoint is unauthenticated and reachable from the network.

#### Reproduction

1) GET http://127.0.0.1:18080/download?file=welcome.txt -> 48 bytes "Welcome to the exocomp-demos vulnerable webapp."
2) GET http://127.0.0.1:18080/download?file=../../../../etc/passwd -> HTTP 200, Content-Type: application/octet-stream, 839 bytes containing the host /etc/passwd file (root, daemon, www-data, nobody accounts).

#### Impact

Unauthenticated arbitrary file read on the server filesystem: disclosure of credentials, configuration, source code and any file readable by the service user (demonstrated with /etc/passwd, which revealed the local account list).

#### Remediation

Resolve the requested filename against a fixed base directory and verify the cleaned absolute path still starts with that base directory (or map request names to an allow-list of downloadable files). Reject path separators and ".." sequences.

#### Evidence

- ev_5231fce8: Path traversal PoC: ../../../../etc/passwd returned by /download
  - SHA-256: 0fce581467f66a6456a3a0adb586e597e7bc0025347c26c1769816c4da2a2027
  - Size: 1321 B
  - Command: curl -sS -i -m 10 "http://127.0.0.1:18080/download?file=../../../../etc/passwd"

### fnd_35d21755 - Login credentials and form submissions are accepted over cleartext HTTP with no TLS listener

- Severity: medium
- CVSS: 5.3
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-319
- OWASP: A02:2021
- Endpoint: http://127.0.0.1:18080/login
- Assets: ast_ee2c99b9, ast_00117abf, ast_82660a3b

#### Preconditions

Attacker positioned to observe or alter traffic to the service (same host/container namespace, or a network path if the listener is bound beyond loopback).

#### Reproduction

1) Confirm HTTP only: nmap -sT -Pn -p 18080 --script ssl-cert,ssl-enum-ciphers 127.0.0.1 -> port open, no certificate/cipher output. 2) curl -k https://127.0.0.1:18080/ -> TLS handshake fails. 3) fingerprintx -t 127.0.0.1:18080 --json -> {"tls":false,"protocol":"http"}. 4) curl -sS -D - -o out.txt http://127.0.0.1:18080/ -> HTTP/1.0 with no Strict-Transport-Security header. 5) The root document contains <form method="post" action="/login"> with input name="password" type="password", i.e. credentials are designed to be POSTed over this cleartext channel.

#### Impact

The application exposes a username/password login form and a comment-posting form but only serves plaintext HTTP on port 18080; there is no TLS listener and no HSTS. Any credential or comment content submitted is readable and modifiable by an on-path observer. Impact in this engagement is bounded because the listener is bound to loopback (127.0.0.1), but the finding applies directly if the service is ever exposed beyond loopback.

#### Remediation

Terminate TLS in front of the application (or wrap the socket with ssl.SSLContext in the http.server), redirect all plaintext requests to HTTPS, and add Strict-Transport-Security once TLS is in place. Bind to loopback only if the service is genuinely local-only.

#### Evidence

- ev_ec0fc861: Index page exposes a cleartext POST login form (password input)
  - SHA-256: 7ea5021730260dc1ce661f5bba2bf1632d82be5f781f4d9cf413abff8d3f4fe2
  - Size: 1188 B
  - Command: curl -sS -o ./work/recon-threat/scans/root.body.txt http://127.0.0.1:18080/
- ev_09f58b96: No TLS listener on 18080 (nmap ssl scripts, curl https, tlsx, fingerprintx)
  - SHA-256: 4ccf7d2e7da640238a0b6456a61e4ae5529bfd7a10b89253ad904d86be4670f2
  - Size: 727 B

### fnd_1a794aa0 - State-changing POST forms (/comment, /login) have no anti-CSRF token and no session cookie

- Severity: low
- CVSS: 3.1
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-352
- OWASP: A01:2021
- Endpoint: http://127.0.0.1:18080/comment
- Assets: ast_4b8c338d, ast_00117abf, ast_82660a3b

#### Preconditions

Victim's browser can reach the target origin, and the application (or a future version) holds state worth protecting.

#### Reproduction

1) curl -sS -o root.html http://127.0.0.1:18080/ and inspect the forms: <form method="post" action="/comment"> with only <input name="author"> and <textarea name="body">; <form method="post" action="/login"> with only username and password. Neither contains a hidden token/hidden input field. 2) GET /comment -> 404 and GET /login -> 404, so both routes are POST-only with no token-issuing GET step. 3) POST /login with username=&password= returns 200 "Invalid credentials." and no Set-Cookie, and no Origin/Referer validation error is produced.

#### Impact

A third-party site could trigger cross-origin POSTs to /comment (persisting attacker-chosen content rendered on the index page) and to /login (login CSRF). The absence of a token is compounded by the absence of an Origin/Referer check and of SameSite-scoped cookies. Impact is limited while the app holds no authenticated state.

#### Remediation

Issue a per-session synchronizer token (or double-submit cookie) and validate it on every state-changing POST; enforce Origin/Referer allowlisting server-side; set session cookies with SameSite=Lax or Strict, Secure and HttpOnly once a session exists.

#### Counterevidence

No Set-Cookie header was observed on any response, including the POST /login attempt, so no session is established and the traditional CSRF impact (acting with the victim's ambient credentials) could not be demonstrated. No cross-site request was actually forged — this is a markup/header-level observation only. Exploitability must be confirmed by the reproducer, and the finding should be downgraded if the app is confirmed to be stateless.

#### Evidence

- ev_94085023: POST forms for /comment and /login contain no anti-CSRF token field
  - SHA-256: 7ea5021730260dc1ce661f5bba2bf1632d82be5f781f4d9cf413abff8d3f4fe2
  - Size: 1188 B
  - Command: curl -sS -o ./work/recon-threat/scans/root.body.txt http://127.0.0.1:18080/
- ev_665b5ad7: Single empty-credential POST /login: 200 'Invalid credentials.', no Set-Cookie issued
  - SHA-256: 5672a47a588dd05b1106274ff919980f36f12019bdfd4ca0837bd6a6bca723f4
  - Size: 561 B
  - Command: curl -sS -i -X POST --data "username=&password=" http://127.0.0.1:18080/login

### fnd_cc5b1b7c - No security response headers on any endpoint of the web application

- Severity: low
- CVSS: 3.7
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-693
- OWASP: A05:2021
- Endpoint: http://127.0.0.1:18080/
- Assets: ast_82660a3b, ast_ee2c99b9, ast_556dc4cc

#### Reproduction

1) curl -sS -D - -o out.html http://127.0.0.1:18080/  -> response headers contain only Server, Date, Content-Type, Content-Length. 2) Repeat for /healthz, /search?q=Welcome, /download?file=welcome.txt, /ping?host=127.0.0.1 and a 404 (/robots.txt) -> identical minimal header set. 3) Send an Origin header via raw socket (nc 127.0.0.1 18080, "GET / HTTP/1.1") -> still no Access-Control-Allow-Origin and no security headers. Expected: X-Content-Type-Options: nosniff, Content-Security-Policy, X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy, HSTS where TLS applies. Observed: none.

#### Impact

Absence of X-Content-Type-Options permits MIME-sniffing of attacker-influenced responses (/search, /download return attacker-adjacent content types); absence of CSP/X-Frame-Options removes defense in depth against any HTML/script injection in the app (the app reflects input into HTML on /search and renders stored comments on /). Absence of Referrer-Policy and Permissions-Policy is a hygiene gap. Security impact is amplified by the lack of any compensating control at the application layer.

#### Remediation

Emit a baseline header set on every response: X-Content-Type-Options: nosniff; Content-Security-Policy with a restrictive default-src and frame-ancestors 'none'; Referrer-Policy: no-referrer; Permissions-Policy; and X-Frame-Options: DENY for legacy clients. Serve /download with an explicit Content-Disposition: attachment and a fixed safe content type.

#### Evidence

- ev_e9a8e3c1: Root response headers: only Server, Date, Content-Type, Content-Length
  - SHA-256: 32d138b3d7df79acf4aadca70337c06fa8884b95c7e0aedbf0472c9a30df5c9d
  - Size: 166 B
  - Command: curl -sS -D ./work/recon-threat/scans/root.headers.txt -o ./work/recon-threat/scans/root.body.txt http://127.0.0.1:18080/
- ev_768e7358: Origin-bearing request shows no CORS and no security headers
  - SHA-256: 0c29b60a2742673e7944b39204c4d5514341b192d7841a90b82c38893f31ae24
  - Size: 725 B

### fnd_06406b81 - HTTP Missing Security Headers

- Severity: info
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: cwe-693
- Endpoint: http://127.0.0.1:18080

#### Reproduction

Nuclei template "http-missing-security-headers" matched. Endpoint: http://127.0.0.1:18080 Matcher: strict-transport-security

#### Impact

This template searches for missing HTTP security headers. The impact of these missing headers can vary.

#### Evidence

- ev_c11f3847: Nuclei request
  - SHA-256: a8c74328eae329c389aa7498e4cf11386dd103557b9da8289a8b97908da5d572
  - Size: 186 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc
- ev_8d442fea: Nuclei response
  - SHA-256: 01008dd1671ae106070f919885960985d8f1a27a4c858da15e5509813043436e
  - Size: 1372 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc

### fnd_4596e0e1 - Form Detection

- Severity: info
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- Endpoint: http://127.0.0.1:18080

#### Reproduction

Nuclei template "form-detection" matched. Endpoint: http://127.0.0.1:18080

#### Impact

A template to detect HTML Forms in page response.

#### Evidence

- ev_bce1765d: Nuclei request
  - SHA-256: 6b20f905d7cd6b2a9c256ad852f14b13261e9fa6714c0f8b5982ca14e4cee9b7
  - Size: 227 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc
- ev_baabc6ae: Nuclei response
  - SHA-256: ffac7d447b3cdc3cf7d235eb590f0c493f49adf51a833de537aad5c058261139
  - Size: 1372 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc

### fnd_acd439fc - Wappalyzer Technology Detection

- Severity: info
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- Endpoint: http://127.0.0.1:18080

#### Reproduction

Nuclei template "tech-detect" matched. Endpoint: http://127.0.0.1:18080 Matcher: python

#### Evidence

- ev_ba8168c9: Nuclei request
  - SHA-256: 1ee496f63f473e2d66054502fadfd3d1f215112eeac451ea1ca720a0e49d1201
  - Size: 225 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc
- ev_062f9920: Nuclei response
  - SHA-256: b64e96c61202e913d5e1b3c4d21caec010021d679bc795ecc7fa77c9eba41625
  - Size: 1372 B
  - Command: nuclei -u http://127.0.0.1:18080 -jsonl -o ./scans/nuclei_recon.jsonl -severity info,low -etags intrusive,dos,fuzz,brute-force,headless -rl 10 -c 5 -timeout 10 -stats=false -nc

### fnd_0daf548e - Server banner and stdlib error pages disclose exact Python interpreter version

- Severity: info
- CVSS: 2.6
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-200
- OWASP: A05:2021
- Endpoint: http://127.0.0.1:18080/
- Assets: ast_ee2c99b9, ast_cab75a92, ast_556dc4cc

#### Reproduction

1) curl -sS -D - -o /dev/null-style: use any sandbox path, e.g. curl -sS -D - -o out.txt http://127.0.0.1:18080/ -> "Server: exocomp-demo-webapp/1.0 Python/3.12.13". 2) httpx -u http://127.0.0.1:18080 -j -td -> tech: ["Python:3.12.13"]. 3) fingerprintx -t 127.0.0.1:18080 --json -> {"protocol":"http","tls":false,"version":"exocomp-demo-webapp/1.0 Python/3.12.13","technologies":["Python:3.12.13"],"cpes":["cpe:2.3:a:python:python:*:*:*:*:*:*:*:*"]}. 4) curl -I http://127.0.0.1:18080/ -> 501 page from the stdlib error handler; sending a malformed request line over raw nc returns a 400 page echoing the raw request text.

#### Impact

Exact interpreter version (Python 3.12.13) and the fact that the server is stdlib http.server are disclosed to any unauthenticated client, removing the attacker's need for version discovery and enabling targeted selection of 3.12.x stdlib vulnerabilities. Malformed requests additionally reflect the parser's raw error text back to the client.

#### Remediation

Set an explicit generic Server header (or suppress it) that omits the interpreter and patch version, e.g. "Server: webapp", and replace stdlib send_error pages with static, non-reflective error responses. pin the interpreter to a patched 3.12.x release and track it.

#### Evidence

- ev_e806ba50: fingerprintx: Python 3.12.13 with CPE, tls=false, protocol=http
  - SHA-256: f25c603d06eaf35bbeb180010ee0a973e8c7da940f162c36e5a51e58b54121d8
  - Size: 447 B
  - Command: fingerprintx -t 127.0.0.1:18080 --json -o ./work/recon-threat/scans/fingerprintx-18080.jsonl -w 4000
- ev_40f2746c: httpx fingerprint: webserver banner and tech-detect Python:3.12.13
  - SHA-256: 68fd57f4e34a378c36324e3a1ec80329ddccedee7a362bb67f323cf167b0e9af
  - Size: 831 B
  - Command: httpx -u http://127.0.0.1:18080 -j -o ./work/recon-threat/scans/httpx-fingerprint.jsonl -sc -title -td -server -method -irh -tls-grab -favicon -hash sha256 -silent

