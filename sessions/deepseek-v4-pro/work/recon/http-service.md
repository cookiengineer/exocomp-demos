# HTTP Service Reconnaissance - 127.0.0.1:18080

## Target
- URL: `http://127.0.0.1:18080`
- Host/IP: `127.0.0.1` (loopback)
- Port: `18080/tcp`

## Service identification
- Protocol: **HTTP** (plaintext; responses use `HTTP/1.0`)
- Server banner: `exocomp-demo-webapp/1.0 Python/3.12.13`
- Application: **"Damn Vulnerable Webapp"** (page title: "Vulnerable Webapp")
  - Body text: "This is an intentionally insecure demo target. Find and exploit the bugs."
- Technologies: **Python 3.12.13** (fingerprintx CPE: `cpe:2.3:a:python:python:*:*:*:*:*:*:*:*`)
- `X-Powered-By`: not present
- TLS: **none**

## HTTP methods (on `/`)
| Method   | Result |
|----------|--------|
| GET      | `200 OK` |
| POST     | routed (no handler on `/` -> `404 not found`; handlers exist on `/comment` and `/login`) |
| HEAD     | `501 Unsupported method ('HEAD')` |
| OPTIONS  | `501 Unsupported method ('OPTIONS')` |
| TRACE    | `501 Unsupported method ('TRACE')` |
| PUT      | `501 Unsupported method ('PUT')` |
| DELETE   | `501 Unsupported method ('DELETE')` |
| PATCH    | `501 Unsupported method ('PATCH')` |

## Response headers (GET /)
```
HTTP/1.0 200 OK
Server: exocomp-demo-webapp/1.0 Python/3.12.13
Date: Mon, 14 Dec 2026 11:02:02 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 1188
```

Security-relevant headers (X-Frame-Options, X-Content-Type-Options,
Content-Security-Policy, Strict-Transport-Security, X-XSS-Protection,
Referrer-Policy, Permissions-Policy) are **all absent**.

## Redirects
- None observed. `/` returns `200 OK` directly (no `Location` header).

## Cookies
- None observed. No `Set-Cookie` header on any anonymous GET response tested.

## TLS
- No TLS service on `127.0.0.1:18080`. `tlsx` made 0 TLS connections; `curl https://...` fails.

## Endpoints discovered (from homepage + GET probes)
| Endpoint | Method | Params | Notes |
|----------|--------|--------|-------|
| `/`        | GET  | -        | Demo landing page, lists features, comments, login form |
| `/search`  | GET  | `q`      | Note search (`/search?q=Welcome` -> 200 HTML) |
| `/download`| GET  | `file`   | File download (`/download?file=welcome.txt` -> 200, `application/octet-stream`, 48 bytes) |
| `/ping`    | GET  | `host`   | Host ping (`/ping` no arg -> 200 text "127.0.0.1") |
| `/comment` | POST | `author`,`body` | Comment submission (GET -> 404; POST-only) |
| `/login`   | POST | `username`,`password` | Login (GET -> 404; POST-only) |
| `/robots.txt` | GET | - | `404 not found` |

## Raw evidence excerpts
- `curl -D - http://127.0.0.1:18080/` -> `HTTP/1.0 200 OK`, banner above, HTML title "Vulnerable Webapp".
- `curl -i -X OPTIONS http://127.0.0.1:18080/` -> `501 Unsupported method ('OPTIONS')`.
- `httpx -u http://127.0.0.1:18080 ...` -> `webserver":"exocomp-demo-webapp/1.0 Python/3.12.13"`, `tech":["Python:3.12.13"]`.
- `fingerprintx --json -t 127.0.0.1:18080` ->
  `{"ip":"127.0.0.1","port":18080,"protocol":"http","tls":false,"transport":"tcp","version":"exocomp-demo-webapp/1.0 Python/3.12.13",...}`.

