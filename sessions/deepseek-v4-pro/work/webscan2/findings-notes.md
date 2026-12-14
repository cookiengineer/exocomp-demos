# Findings Notes - Web Application Security Scan

Target (in scope): http://127.0.0.1:18080

## New Findings

### fnd_7e157605 - OS command injection in /ping?host parameter
- Severity: critical
- Class: command-injection (CWE-78)
- CVSS: 9.8
- Endpoint: http://127.0.0.1:18080/ping?host=
- Status: candidate
- Evidence files:
  - ./evidence/cmdi_loopback.txt        (baseline GET /ping?host=127.0.0.1)
  - ./evidence/cmdi_semicolon_id.txt    (GET /ping?host=127.0.0.1; id)
  - ./evidence/cmdi_subshell_id.txt     (GET /ping?host=$(id))
- Notes: Both `;` and `$(...)` payloads executed the benign `id` command and returned
  `uid=65534(nobody) ...` in the HTTP response body, confirming OS command execution.

### fnd_01a31a77 - SQL injection / authentication bypass in /login
- Severity: high
- Class: sqli (CWE-89)
- CVSS: 8.1
- Endpoint: http://127.0.0.1:18080/login
- Status: candidate
- Evidence files:
  - ./evidence/login_sqli_or_true.txt   (username=admin' OR '1'='1'-- , password=anything)
  - ./evidence/login_sqli_comment.txt   (username=admin'-- , password=anything)
- Notes: Both payloads returned "Welcome, admin (admin)." with an arbitrary password,
  confirming authentication bypass via SQL injection.

## Negative Results / Controls

- POST /login username=foo&password=bar returned "Invalid credentials." (expected negative control).
- POST /login username=admin&password=admin returned "Welcome, admin (admin)." (expected positive control).
- No other endpoints were tested; scope was limited to http://127.0.0.1:18080 only.

