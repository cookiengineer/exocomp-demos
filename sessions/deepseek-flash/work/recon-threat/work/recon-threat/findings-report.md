# Findings Report

Generated: 2026-12-14 19:57:36

Total findings: 4

## Summary

- critical: 0
- high: 0
- medium: 1
- low: 2
- info: 1

- candidate: 4
- verified: 0
- fixed: 0
- false_positive: 0
- accepted_risk: 0

## Findings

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

