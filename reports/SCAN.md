# Отчёт по сканированию учебной сети

Область: только `127.0.0.1` (свой стенд `scan/stand.py`), порты 9001–9005. Инструменты: `scan/scan.py` (TCP connect, аналог `nmap -sT`) и `nc`. `nmap` не использовался. Для порта 9005 на время проверки добавлено правило firewall, отбрасывающее пакеты.

```
Хост 127.0.0.1
ПОРТ      СОСТОЯНИЕ
9001/tcp  open
9002/tcp  open
9003/tcp  open
9004/tcp  closed
9005/tcp  filtered
```

Проверка netcat:

```
Connection to 127.0.0.1 9001 port [tcp/*] succeeded!
rc=0
nc: connect to 127.0.0.1 port 9004 (tcp) failed: Connection refused
rc=1
nc: connect to 127.0.0.1 port 9005 (tcp) timed out: Operation now in progress
rc=1
```

Баннеры:

```
== 9001
HTTP/1.1 200 OK
Server: study-web
Content-Length: 0


== 9002
220 study-ftp ready

== 9003
study-debug console

```

## Состояния портов и рекомендации

| Порт | Состояние | Почему | Риск | Рекомендация |
|---|---|---|---|---|
| 9001 | open | веб-сервис отвечает | баннер раскрывает имя сервера | убрать заголовок `Server`, использовать HTTPS |
| 9002 | open | FTP-подобный сервис | FTP передаёт пароли открытым текстом | заменить на SFTP или отключить |
| 9003 | open | отладочная консоль | высокий: служебный доступ без пароля | отключить |
| 9004 | closed | сервиса нет, приходит RST | низкий | действий не требуется |
| 9005 | filtered | firewall отбрасывает SYN, ответа нет | низкий | оставить политику запрета по умолчанию |

Сервисы учебные: они только имитируют баннеры.

## Как повторить

```sh
python3 scan/stand.py                  # в отдельном терминале
python3 scan/scan.py 127.0.0.1 9001-9005
sudo iptables -A INPUT -i lo -p tcp --dport 9005 -j DROP   # состояние filtered
sudo iptables -D INPUT -i lo -p tcp --dport 9005 -j DROP   # убрать после проверки
```

Без этого правила порт 9005 будет `closed`. Если установлен `nmap`, то же самое: `nmap -sT -sV -p 9001-9005 127.0.0.1`.
