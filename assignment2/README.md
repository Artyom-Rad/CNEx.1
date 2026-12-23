# EX2 - Application Layer Lab

A client, a caching proxy and a server that talk over raw TCP sockets using our
own JSON protocol. The protocol is specified in [protocol.md](protocol.md).

## Files

| File | Content |
|---|---|
| `server.py` | Evaluates expressions, answers GPT requests (stub), has its own LRU cache |
| `client.py` | One-shot mode and an interactive menu over one connection |
| `proxy.py` | Caching proxy between the client and the server |
| `protocol.py` | Code shared by all three: framing, parsing, error format |
| `protocol.md` | Protocol specification |
| `tests/test_smoke.py` | Smoke tests from the skeleton |
| `tests/test_part_a.py` | Our tests: edge cases, hostile clients, server shut down |
| `captures/` | Wireshark captures of the three scenarios (server only, through the proxy, server down) |
| `requirements.txt` | pytest, needed only for the tests |
| `.example.env` | Example of an API-key variable. Not used: GPT answers come from the stub |

## Installation

Python 3.10 or newer. The system itself needs no packages; pytest is needed only
for the tests. Run inside the `assignment2` folder:

```bash
pip install -r requirements.txt
```

## Running

This folder is `assignment2` in the repository. Use a separate terminal for each
program, and enter the folder first in each one:

```bash
cd assignment2
```

```bash
# terminal 1 - server
python server.py --host 127.0.0.1 --port 5555 --cache-size 128

# terminal 2 - proxy (optional)
python proxy.py --listen-port 5554 --server-port 5555 --cache-size 64

# terminal 3 - client: port 5555 = server directly, port 5554 = through the proxy
python client.py --host 127.0.0.1 --port 5554
```

Without `--mode` the client shows a menu and sends all requests over one
connection. With `--mode` it sends one request and exits:

```bash
python client.py --host 127.0.0.1 --port 5555 --mode calc --expr "1+2*3"
python client.py --host 127.0.0.1 --port 5555 --mode calc --expr "1 < 2 and not (3 > 4)"
python client.py --host 127.0.0.1 --port 5555 --mode gpt  --prompt "count to 10"
python client.py --host 127.0.0.1 --port 5554 --mode calc --expr "sqrt(16)" --no-cache
```

An expression that starts with a minus needs `=`: `--expr="-5+3"`.

Stop the server or the proxy with Ctrl+C (it may take up to a second).

## Tests

```bash
python -m pytest tests/
```

## Skeleton and our work

| File | From the skeleton | Completed or changed by us |
|---|---|---|
| `server.py` | LRU cache, arithmetic evaluator, GPT stub, `handle_request` with basic validation, `serve`, command line | completed: comparisons and `and/or/not`, boolean results, protection against huge powers, persistent connection, error handling. Extended: `handle_request` (stricter validation, cache key without `options`), `serve` (Ctrl+C on Windows) |
| `client.py` | request builders, presets, menu text, command line | `Connection.request` / `close`, interactive menu |
| `proxy.py` | command line, thread per client, overall structure | cache key, LRU cache, forwarding, hit / miss / server-down logic |
| `protocol.py` (new file) | `send_json` and `make_error`, moved here from `server.py` | everything else |
| `protocol.md` | - | everything |
| `tests/` | `test_smoke.py` | `meta.proxy_cache` check, `test_part_a.py` |
