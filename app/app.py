#!/usr/bin/env python3
"""Учебное приложение «Заметки» с уязвимостями и без них.

ТОЛЬКО для локального стенда: слушает 127.0.0.1.
python3 app.py vulnerable | fixed [порт]
"""
import hashlib
import hmac
import html
import secrets
import sqlite3
import sys
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PASSWORD = "demo-password"   # тестовая учётная запись стенда: student


def scrypt(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


class App(ThreadingHTTPServer):
    def __init__(self, port, secure):
        super().__init__(("127.0.0.1", port), Handler)
        self.secure = secure
        self.sessions = {}      # sid -> (пользователь, csrf-токен)
        self.salt = secrets.token_bytes(16)
        self.digest = scrypt(PASSWORD, self.salt)
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("CREATE TABLE notes(owner TEXT, text TEXT)")
        self.db.executemany("INSERT INTO notes VALUES(?, ?)",
                            [("student", "моя заметка"), ("teacher", "секрет преподавателя")])


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, *args):
        pass

    def reply(self, status, body="", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if self.server.secure:
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def session(self):
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return self.server.sessions.get(cookie["sid"].value) if "sid" in cookie else None

    def form(self):
        raw = self.headers.get("Content-Length", "0")
        if not raw.isdigit() or int(raw) > 4096:
            return {}
        data = self.rfile.read(int(raw)).decode("utf-8", "replace")
        return {key: values[0] for key, values in parse_qs(data).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        session = self.session()
        if url.path != "/" or not session:
            return self.reply(200 if url.path == "/" else 404,
                              '<form method="post" action="/login">'
                              '<input name="user"><input name="password" type="password">'
                              '<button>Войти</button></form>')
        user, token = session
        query = parse_qs(url.query).get("q", [""])[0]
        if self.server.secure:
            # значения передаются параметрами и не становятся кодом SQL
            sql = "SELECT text FROM notes WHERE owner = ? AND instr(text, ?) > 0"
            args = (user, query)
        else:
            # УЯЗВИМО: SQL-инъекция
            sql = f"SELECT text FROM notes WHERE owner = '{user}' AND text LIKE '%{query}%'"
            args = ()
        try:
            rows = self.server.db.execute(sql, args).fetchall()
        except sqlite3.Error:
            return self.reply(400, "ошибка запроса")
        # УЯЗВИМО в vulnerable: вывод без экранирования (XSS)
        escape = html.escape if self.server.secure else str
        items = "".join(f"<li>{escape(row[0])}</li>" for row in rows)
        hidden = f'<input type="hidden" name="csrf" value="{token}">' if self.server.secure else ""
        self.reply(200, f"<p>Поиск: {escape(query)}</p><ul>{items}</ul>"
                        f'<form method="post" action="/add">{hidden}'
                        '<input name="text"><button>Добавить</button></form>')

    def do_POST(self):
        data = self.form()
        if self.path == "/login":
            ok = (data.get("user") == "student" and
                  hmac.compare_digest(scrypt(data.get("password", ""), self.server.salt),
                                      self.server.digest))
            if not ok:
                return self.reply(401, "неверный логин или пароль")
            sid = secrets.token_urlsafe(32)
            self.server.sessions[sid] = ("student", secrets.token_urlsafe(32))
            flags = "; HttpOnly; SameSite=Strict" if self.server.secure else ""
            return self.reply(303, headers=[("Location", "/"),
                                            ("Set-Cookie", f"sid={sid}; Path=/{flags}")])
        session = self.session()
        if self.path != "/add" or not session:
            return self.reply(403, "запрещено")
        user, token = session
        if self.server.secure:
            origin = self.headers.get("Origin")
            own = f"http://{self.headers.get('Host')}"
            if (origin and origin != own) or not hmac.compare_digest(
                    data.get("csrf", "").encode(), token.encode()):
                return self.reply(403, "проверка CSRF не пройдена")
        text = data.get("text", "")
        if not 0 < len(text) <= 500:
            return self.reply(400, "длина заметки от 1 до 500")
        self.server.db.execute("INSERT INTO notes VALUES(?, ?)", (user, text))
        self.reply(303, headers=[("Location", "/")])


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("vulnerable", "fixed"):
        sys.exit(__doc__)
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    with App(port, sys.argv[1] == "fixed") as app:
        print(f"{sys.argv[1]}: http://127.0.0.1:{port}", flush=True)
        try:
            app.serve_forever()
        except KeyboardInterrupt:
            pass
