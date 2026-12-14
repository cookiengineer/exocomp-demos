# Endpoints / Enumeration - http://127.0.0.1:18080

Target origin: http://127.0.0.1:18080 (in scope only).

Server: exocomp-demo-webapp/1.0 Python/3.12.13
Technologies: Python 3.12.13 (custom stdlib HTTP server)

## Discovered endpoints

| Method | Path | Params | Status | Notes |
|--------|------|--------|--------|-------|
| GET | / | - | 200 | Home page (notes, comment + login forms) |
| GET | /healthz | - | 200 | Returns "ok" |
| GET | /search | q (optional) | 200 | Note search (SQL LIKE filter). Empty q lists all notes incl. hidden "TODO: Find the hidden flag" |
| GET | /download | file (optional, default welcome.txt) | 200 | Reads file from /app/files/ (path traversal) |
| GET | /ping | host (optional, default 127.0.0.1) | 200 | Echoes host verbatim (text/plain) |
| POST | /comment | author, body | (see note) | Stores comment rendered on home page (not posted during scan) |
| POST | /login | username, password | 200 | Default cred admin/admin accepted |

## Forms / parameters

- Comment form (POST /comment): author (text), body (textarea)
- Login form (POST /login): username (text), password (password)

## Negative results (404)

/admin, /api, /api/v1, /.git/config, /.env, /robots.txt, /sitemap.xml, /backup, /db, /logs, /phpinfo.php, /server-status, etc.

## Behavior notes

- OPTIONS and HEAD return 501 "Unsupported method".
- 404 body: "not found".
- Missing security headers (no CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy, etc.).

