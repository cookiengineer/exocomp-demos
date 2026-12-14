# Findings Report

Generated: 2026-12-14 12:09:03

Total findings: 6

## Summary

- critical: 0
- high: 2
- medium: 1
- low: 1
- info: 2

- candidate: 6
- verified: 0
- fixed: 0
- false_positive: 0
- accepted_risk: 0

## Findings

### fnd_c4624796 - Path traversal / arbitrary file read in /download?file parameter

- Severity: high
- CVSS: 7.5
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-22
- OWASP: A01:2021
- Endpoint: http://127.0.0.1:18080/download?file=
- Parameter: file
- Assets: ast_b1c48d16, ast_7323d14a

#### Reproduction

1. GET /download?file=welcome.txt -> 200 returns file content. 2. GET /download?file=../files/welcome.txt -> 200 returns the same content, confirming ../ is honored. 3. GET /download?file=nonexistent.txt -> 404 "Cannot read nonexistent.txt: [Errno 2] No such file or directory: '/app/files/nonexistent.txt'" (discloses base path).

#### Impact

The file parameter is used to construct a filesystem path under /app/files without sanitization. Directory traversal sequences are honored, allowing reading arbitrary files from the server (e.g. application source or the hidden flag referenced by the search notes).

#### Remediation

Resolve and canonicalize the path, verify it stays within an allow-listed directory, and do not reflect filesystem errors to users.

#### Evidence

- ev_d8651790: Path traversal ../files/welcome.txt returns file content
  - SHA-256: 0f19c17e7626b1397f6939f58704b33b5f5e2a1d0d42830054edcab977762481
  - Size: 122 B
  - Command: curl -i -s "http://127.0.0.1:18080/download?file=../files/welcome.txt"
- ev_ba15a66c: Error discloses /app/files base path
  - SHA-256: 38d0261a2c805142877b0915262fecc7a2160d42c836b820ac68bb368dd628a2
  - Size: 158 B
  - Command: curl -i -s "http://127.0.0.1:18080/download?file=nonexistent.txt"

### fnd_fd068678 - SQL injection in /search?q parameter

- Severity: high
- CVSS: 8.1
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-89
- OWASP: A03:2021
- Endpoint: http://127.0.0.1:18080/search?q=
- Parameter: q
- Assets: ast_d70ba185, ast_e5422e5b

#### Reproduction

1. GET /search?q=%27 -> HTTP 500 with body "SQL error: unrecognized token: \"'\"" (error-based SQLi). 2. GET /search?q=%27%20OR%20%271%27%3D%271 -> HTTP 200 returning BOTH notes (#1 Welcome and #2 TODO "Find the hidden flag"), demonstrating boolean/OR injection bypassing the filter.

#### Impact

The search query is concatenated into a SQLite statement without parameterization. An attacker can alter the query to bypass the search filter and read all rows (e.g. the hidden flag note), and potentially exfiltrate or modify data.

#### Remediation

Use parameterized queries / prepared statements; never concatenate user input into SQL.

#### Evidence

- ev_7e7152a5: Error-based SQLi response for q='
  - SHA-256: 7d7067c743aa63f3725f87468d2926fa59fdad2eaa82f75d2ef5b9bee5f5a359
  - Size: 176 B
  - Command: curl -i -s "http://127.0.0.1:18080/search?q=%27"
- ev_e5b2bee5: Boolean OR injection returns all notes
  - SHA-256: 03950d6cb8fc49477229b53806ff9d75dc97c99072306e721f217222596a56fd
  - Size: 194 B
  - Command: curl -i -s "http://127.0.0.1:18080/search?q=%27%20OR%20%271%27%3D%271"

### fnd_d96a1a2f - Default/weak credentials (admin/admin) on /login

- Severity: medium
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-798
- OWASP: A07:2021
- Endpoint: http://127.0.0.1:18080/login
- Parameter: username,password
- Assets: ast_f45e39e0

#### Reproduction

POST /login with body username=admin&password=[REDACTED] returns HTTP 200 "Welcome, admin (admin)." while username=foo&password=[REDACTED] returns "Invalid credentials."

#### Impact

The login endpoint accepts the well-known default credential admin/admin. No post-authentication functionality or session was observed in scope, so impact is limited in this demo.

#### Remediation

Remove default credentials; enforce strong password policy and account lockout.

#### Evidence

- ev_681b5899: Default credential admin/admin accepted
  - SHA-256: 6e1b954785cf63eac879e2d1fc17bcd643cdaa8a1fe98954ddcb1e06a4930a29
  - Size: 87 B
  - Command: curl -i -s -X POST http://127.0.0.1:18080/login -d "username=admin&password=admin"
- ev_29185875: Invalid credentials rejected for comparison
  - SHA-256: 89f01bff361c6f36287c621cc589f12795e6720123cbd885f28af782adf18407
  - Size: 84 B
  - Command: curl -i -s -X POST http://127.0.0.1:18080/login -d "username=foo&password=bar"

### fnd_f5ce7d86 - Server filesystem path disclosure via /download error message

- Severity: low
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: CWE-209
- Endpoint: http://127.0.0.1:18080/download?file=
- Parameter: file
- Assets: ast_b1c48d16

#### Reproduction

GET /download?file=nonexistent.txt returns "Cannot read nonexistent.txt: [Errno 2] No such file or directory: '/app/files/nonexistent.txt'".

#### Impact

Error messages reveal the absolute application path /app/files, aiding further path-traversal exploitation.

#### Remediation

Return generic error messages and log details server-side only.

#### Evidence

- ev_c72136e5: Filesystem path disclosed in error
  - SHA-256: 357115915a6544b18f0c0c6b3b0fd62c1a7477ed578018b4784644bbd714845a
  - Size: 94 B
  - Command: curl -i -s "http://127.0.0.1:18080/download?file=nonexistent.txt"

### fnd_525dd0c8 - HTTP Missing Security Headers

- Severity: info
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- CWE: cwe-693
- Endpoint: http://127.0.0.1:18080

#### Reproduction

Nuclei template "http-missing-security-headers" matched. Endpoint: http://127.0.0.1:18080 Matcher: permissions-policy

#### Impact

This template searches for missing HTTP security headers. The impact of these missing headers can vary.

#### Evidence

- ev_7c6f0afd: Nuclei request
  - SHA-256: 813ab8aa7318658ced9c8abafdaae57387c1fe872ba24a32c964dfdb610c0e0a
  - Size: 173 B
  - Command: nuclei -u http://127.0.0.1:18080 -t http/technologies/tech-detect.yaml -t http/misconfiguration/http-missing-security-headers.yaml -t http/miscellaneous/robots-txt.yaml -t http/miscellaneous/options-method.yaml
- ev_6025858e: Nuclei response
  - SHA-256: 132c3652f7cad080715c779affc3f8d711f059792e2006a3be7ff483976117f0
  - Size: 1372 B
  - Command: nuclei -u http://127.0.0.1:18080 -t http/technologies/tech-detect.yaml -t http/misconfiguration/http-missing-security-headers.yaml -t http/miscellaneous/robots-txt.yaml -t http/miscellaneous/options-method.yaml

### fnd_94c3b0ae - Wappalyzer Technology Detection

- Severity: info
- CVSS: 0.0
- Status: candidate
- Confidence: unverified
- Proof basis: static_unexecuted
- Endpoint: http://127.0.0.1:18080

#### Reproduction

Nuclei template "tech-detect" matched. Endpoint: http://127.0.0.1:18080 Matcher: python

#### Evidence

- ev_e1314e53: Nuclei request
  - SHA-256: 187d4a8a7a7110b3f74c6d334d2df65f42411d7b397179e5ba9edbffac29736d
  - Size: 176 B
  - Command: nuclei -u http://127.0.0.1:18080 -t http/technologies/tech-detect.yaml -t http/misconfiguration/http-missing-security-headers.yaml -t http/miscellaneous/robots-txt.yaml -t http/miscellaneous/options-method.yaml
- ev_b8bb72bb: Nuclei response
  - SHA-256: 132c3652f7cad080715c779affc3f8d711f059792e2006a3be7ff483976117f0
  - Size: 1372 B
  - Command: nuclei -u http://127.0.0.1:18080 -t http/technologies/tech-detect.yaml -t http/misconfiguration/http-missing-security-headers.yaml -t http/miscellaneous/robots-txt.yaml -t http/miscellaneous/options-method.yaml

