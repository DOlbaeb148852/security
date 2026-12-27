#!/usr/bin/env python3
"""Учебный стенд: три локальных сервиса."""
import socket
import threading

SERVICES = {9001: b"HTTP/1.1 200 OK\r\nServer: study-web\r\nContent-Length: 0\r\n\r\n",
            9002: b"220 study-ftp ready\r\n",
            9003: b"study-debug console\r\n"}


def serve(listener, banner):
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                conn.sendall(banner)
            except OSError:
                pass


for port, banner in SERVICES.items():
    listener = socket.create_server(("127.0.0.1", port))
    threading.Thread(target=serve, args=(listener, banner), daemon=True).start()
print("Стенд: порты 9001-9003", flush=True)
threading.Event().wait()
