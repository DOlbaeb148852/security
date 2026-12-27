#!/usr/bin/env python3
"""TCP connect-сканер (аналог nmap -sT) только для локальных и частных адресов.

python3 scan.py 127.0.0.1 9001-9006
"""
import concurrent.futures
import ipaddress
import socket
import sys


def probe(host, port):
    with socket.socket() as sock:
        sock.settimeout(1)
        try:
            sock.connect((host, port))
        except ConnectionRefusedError:
            return port, "closed"       # пришёл RST
        except TimeoutError:
            return port, "filtered"     # ответа нет
        except OSError as exc:
            return port, f"error: {exc}"
        return port, "open"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    host = socket.gethostbyname(sys.argv[1])
    if not ipaddress.ip_address(host).is_private:
        sys.exit("Отказ: сканируются только локальные и частные адреса")
    first, _, last = sys.argv[2].partition("-")
    ports = range(int(first), int(last or first) + 1)
    with concurrent.futures.ThreadPoolExecutor(50) as pool:
        print(f"Хост {host}\nПОРТ      СОСТОЯНИЕ")
        for port, state in pool.map(lambda p: probe(host, p), ports):
            print(f"{port}/tcp  {state}")


if __name__ == "__main__":
    main()
