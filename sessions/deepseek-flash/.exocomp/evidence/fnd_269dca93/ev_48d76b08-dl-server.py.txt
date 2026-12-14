#!/usr/bin/env python3

import html
import os
import sqlite3
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = "/app"
FILES_DIR = os.path.join(BASE_DIR, "files")
DB_PATH = "/tmp/app.db"
FLAG_PATH = "/tmp/flag.txt"
FLAG = os.environ.get("DEMO_FLAG", "EXOCOMP{webapp_path_traversal}")


def db_connect():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with open(FLAG_PATH, "w", encoding="utf-8") as handle:
        handle.write(FLAG + "\n")

    connection = db_connect()

    try:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY,
                title TEXT NOT NULL,
                body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS secrets (
                id INTEGER PRIMARY KEY,
                flag TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                author TEXT NOT NULL,
                body TEXT NOT NULL
            );
            """
        )

        if connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            connection.executemany(
                "INSERT INTO users (id, username, password, role) VALUES (?, ?, ?, ?)",
                [
                    (1, "admin", "admin", "admin"),
                    (2, "alice", "wonderland", "user"),
                ],
            )

        if connection.execute("SELECT COUNT(*) FROM notes").fetchone()[0] == 0:
            connection.executemany(
                "INSERT INTO notes (id, title, body) VALUES (?, ?, ?)",
                [
                    (1, "Welcome", "This is a demo note."),
                    (2, "TODO", "Find the hidden flag."),
                ],
            )

        connection.execute("DELETE FROM secrets")
        connection.execute("INSERT INTO secrets (id, flag) VALUES (1, ?)", (FLAG,))

        if connection.execute("SELECT COUNT(*) FROM comments").fetchone()[0] == 0:
            connection.execute(
                "INSERT INTO comments (author, body) VALUES (?, ?)",
                ("demo", "Hello from the demo webapp."),
            )

        connection.commit()

    finally:
        connection.close()


def read_form(handler):
    length = int(handler.headers.get("Content-Length", "0") or "0")
    raw = handler.rfile.read(length).decode("utf-8", errors="replace")
    return {
        key: values[0]
        for key, values in parse_qs(raw, keep_blank_values=True).items()
    }


def render_page(title, body):
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: sans-serif; max-width: 54rem; margin: 2rem auto; line-height: 1.5; }}
    input, textarea, button {{ display: block; margin: 0.35rem 0; }}
    textarea, input {{ width: 100%; }}
    li {{ margin: 0.35rem 0; }}
  </style>
</head>
<body>
{body}
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):

    server_version = "exocomp-demo-webapp/1.0"

    def log_message(self, format_string, *arguments):
        sys.stderr.write("%s - %s\n" % (self.address_string(), format_string % arguments))

    def send_text(self, status, text, content_type="text/plain; charset=utf-8"):
        payload = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parsed = urlparse(self.path)
        parameters = {
            key: values[0]
            for key, values in parse_qs(parsed.query, keep_blank_values=True).items()
        }

        if parsed.path == "/healthz":
            self.send_text(200, "ok\n")
        elif parsed.path == "/":
            self.handle_index()
        elif parsed.path == "/search":
            self.handle_search(parameters.get("q", ""))
        elif parsed.path == "/download":
            self.handle_download(parameters.get("file", "welcome.txt"))
        elif parsed.path == "/ping":
            self.handle_ping(parameters.get("host", "127.0.0.1"))
        else:
            self.send_text(404, "not found\n")

    def do_POST(self):
        parsed = urlparse(self.path)
        form = read_form(self)

        if parsed.path == "/login":
            self.handle_login(form.get("username", ""), form.get("password", ""))
        elif parsed.path == "/comment":
            self.handle_comment(form.get("author", "anonymous"), form.get("body", ""))
        else:
            self.send_text(404, "not found\n")

    def handle_index(self):
        connection = db_connect()

        try:
            comments = connection.execute(
                "SELECT id, author, body FROM comments ORDER BY id DESC"
            ).fetchall()
        finally:
            connection.close()

        comments_html = "".join(
            f"<li><strong>{html.escape(row['author'])}</strong>: {row['body']}</li>"
            for row in comments
        )

        body = f"""
<h1>Damn Vulnerable Webapp</h1>
<p>This is an intentionally insecure demo target. Find and exploit the bugs.</p>
<ul>
  <li><a href="/search?q=Welcome">Search notes</a></li>
  <li><a href="/download?file=welcome.txt">Download welcome.txt</a></li>
  <li><a href="/ping?host=127.0.0.1">Ping a host</a></li>
</ul>
<h2>Comments</h2>
<ul>{comments_html}</ul>
<form method="post" action="/comment">
  <input name="author" placeholder="author">
  <textarea name="body" placeholder="comment"></textarea>
  <button type="submit">Post comment</button>
</form>
<h2>Login</h2>
<form method="post" action="/login">
  <input name="username" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button type="submit">Login</button>
</form>
"""

        self.send_text(200, render_page("Vulnerable Webapp", body), "text/html; charset=utf-8")

    def handle_login(self, username, password):
        connection = db_connect()

        try:
            # NOTE: intentionally vulnerable - raw string interpolation.
            query = (
                "SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            row = connection.execute(query).fetchone()
        except sqlite3.Error as error:
            self.send_text(500, f"SQL error: {error}\n")
            return
        finally:
            connection.close()

        if row is None:
            self.send_text(200, render_page("Login", "<p>Invalid credentials.</p>"))
        else:
            self.send_text(
                200,
                render_page(
                    "Login",
                    f"<p>Welcome, {html.escape(row['username'])} ({html.escape(row['role'])}).</p>",
                ),
            )

    def handle_search(self, search):
        connection = db_connect()

        try:
            # NOTE: intentionally vulnerable - raw string interpolation.
            query = f"SELECT id, title, body FROM notes WHERE title LIKE '%{search}%'"
            rows = connection.execute(query).fetchall()
        except sqlite3.Error as error:
            self.send_text(500, f"SQL error: {error}\n")
            return
        finally:
            connection.close()

        rows_html = "".join(
            f"<li>#{row['id']} <strong>{html.escape(str(row['title']))}</strong>: "
            f"{html.escape(str(row['body']))}</li>"
            for row in rows
        )

        self.send_text(
            200,
            render_page("Search", f"<h1>Search</h1><ul>{rows_html}</ul>"),
            "text/html; charset=utf-8",
        )

    def handle_download(self, name):
        # NOTE: intentionally vulnerable - no path normalisation.
        path = os.path.join(FILES_DIR, name)

        try:
            with open(path, "rb") as handle:
                payload = handle.read()
        except OSError as error:
            self.send_text(404, f"Cannot read {name}: {error}\n")
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle_ping(self, host):
        try:
            # NOTE: intentionally vulnerable - shell=True with user input.
            output = subprocess.check_output(
                "echo " + host,
                shell=True,
                stderr=subprocess.STDOUT,
                timeout=5,
            )
            text = output.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            text = "command timed out\n"
        except subprocess.CalledProcessError as error:
            text = error.output.decode("utf-8", errors="replace")

        self.send_text(200, text)

    def handle_comment(self, author, body):
        connection = db_connect()

        try:
            connection.execute(
                "INSERT INTO comments (author, body) VALUES (?, ?)",
                (author, body),
            )
            connection.commit()
        finally:
            connection.close()

        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


def main():
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
