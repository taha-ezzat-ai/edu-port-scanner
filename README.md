# Educational Port Scanner (localhost / allow-list only)

A small Python **TCP connect** scanner. By default it only targets **this computer** (`127.0.0.1`, `::1`, or `localhost`).

**This is a learning project.** Read the code, run it against a local service you start yourself, and then write the "What I learned" section in your own words before you publish the repository. Do not describe the project as work you wrote unaided if you still need the comments to explain it.

## Legal warning

Scanning a host you do not own, or do not have **written permission** to test, can be illegal.

Do **not** scan:

- Delta University, or any other school network
- an ISP, a neighbour, or a company
- random IP addresses on the internet
- a CTF's infrastructure, except when that event's rules clearly allow it

The allow-list is the safety net. The command-line tool also prints this warning every time it runs.

This project is a learning aid. [Nmap](https://nmap.org/) is the professional scanner.

## What it does

- Tries a normal TCP handshake on each port you list (a "connect scan").
- Reports `open`, `closed`, or `filtered_or_timeout`.
- Optionally reads a short banner from an open port. It never sends exploit payloads.
- Refuses targets that are not allow-listed, even if another file imports `scan_host`.

## What a connect scan is

When you visit a website, your computer starts a TCP handshake with that server. This tool does the same thing, then closes the socket. If the host answers, the port is **open**. If it replies "connection refused", the port is **closed**. If nothing useful comes back before the timeout, we say **filtered_or_timeout** — it might be a firewall, or the host might be slow. We cannot be sure.

A SYN (half-open) scan is a different technique used by tools such as Nmap. This project does not implement it, and you do not need raw packets to learn the idea.

## How to run

You need Python 3.10 or newer.

```bash
cd edu-port-scanner
python3 -m venv .venv
source .venv/bin/activate   # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Start a tiny local web server in another terminal, then scan it:

```bash
# terminal 1
python -m http.server 8080 --bind 127.0.0.1

# terminal 2
python -m edu_port_scanner --target 127.0.0.1 --ports 22,80,8080
python -m edu_port_scanner --target 127.0.0.1 --ports 8080 --banner
```

`--allow-host` is only for a lab virtual machine **you own**:

```bash
python -m edu_port_scanner --target 10.0.0.5 --allow-host 10.0.0.5 --ports 22
```

Use that flag only with permission, on machines you control.

## Sample output

After `python -m http.server 8080 --bind 127.0.0.1`:

```text
LEGAL WARNING
-------------
This is an educational TCP connect scanner. By default it only targets
loopback (127.0.0.1, ::1, localhost) — that is, this computer.
...

Target: 127.0.0.1
PORT    STATE                 BANNER
----    -----                 ------
22      closed
80      closed
8080    open
```

(Your open/closed list depends on what is actually listening on your machine.)

## Tests

```bash
pytest
```

The tests bind a short-lived socket on `127.0.0.1` and scan that port. They also check that public addresses such as `8.8.8.8` are refused.

## Project layout

```text
edu_port_scanner/
  allowlist.py   # the safety rule
  scan.py        # one TCP connect per port
  cli.py         # flags and the legal warning
EXPLAIN_AR.md
```

## What I learned

> Fill this in yourself after you run the tool, read `EXPLAIN_AR.md`, and explain the three port states out loud. Write in your own words.

- I learned …
- A connect scan is different from a SYN scan because …
- The allow-list matters because …
- I would not scan … because …

## License

MIT License. Copyright (c) 2026 Taha Ezzat.

## References

- Python [`socket`](https://docs.python.org/3/library/socket.html)
- [Beej's Guide to Network Programming](https://beej.us/guide/bgnet/) (free)
- [Nmap: port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) (read, do not copy into this project)
- [IANA service names and port numbers](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)
