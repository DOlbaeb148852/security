#!/usr/bin/env python3
"""Воспроизведение SQLi, XSS и CSRF на своём локальном стенде: до и после."""
import http.client
import threading
from urllib.parse import quote, urlencode

import app


def request(port, method, path, data=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = dict(headers or {})
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, urlencode(data) if data is not None else None, headers)
    res = conn.getresponse()
    body = res.read().decode()
    conn.close()
    return res, body


def run(secure):
    srv = app.App(0, secure)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_port
    res, _ = request(port, "POST", "/login", {"user": "student", "password": app.PASSWORD})
    cookie = {"Cookie": res.getheader("Set-Cookie").split(";")[0]}
    print(f"--- {'fixed' if secure else 'vulnerable'} ---")

    _, body = request(port, "GET", "/?q=" + quote("' OR 1=1 --"), headers=cookie)
    print("SQLi: чужая заметка видна:", "ДА" if "секрет преподавателя" in body else "нет")

    payload = "<script>alert(1)</script>"
    _, body = request(port, "GET", "/?q=" + quote(payload), headers=cookie)
    print("XSS:  скрипт попал в страницу:", "ДА" if payload in body else "нет")

    res, _ = request(port, "POST", "/add", {"text": "подделка"},
                     {**cookie, "Origin": "http://evil.example"})
    print(f"CSRF: запрос с чужого сайта принят: {'ДА' if res.status == 303 else 'нет'} ({res.status})")

    _, body = request(port, "GET", "/", headers=cookie)
    if secure:       # обычная работа после исправлений не сломана
        token = body.split('name="csrf" value="')[1].split('"')[0]
        res, _ = request(port, "POST", "/add", {"text": "обычная", "csrf": token}, cookie)
        print(f"Обычное добавление заметки: {res.status}")
    srv.shutdown()
    srv.server_close()


run(False)
run(True)
