# tests/test_part_a.py
"""
Our own tests for part A: edge cases that test_smoke.py does not cover, and
scenario 3 (server shut down) with real processes.

Run (from the project root):
    python -m pytest tests/
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_DIR)

import client    # noqa: E402
import protocol  # noqa: E402
import proxy     # noqa: E402
import server    # noqa: E402

HOST = "127.0.0.1"


def calc(expr, **options):
    """Run one calc request through the server logic, without sockets."""
    request = {"mode": "calc", "data": {"expr": expr}, "options": options}
    return server.handle_request(request, server.LRUCache(8))


# ------------------------------------------------------------ evaluator ----
@pytest.mark.parametrize("expr, expected", [
    ("1 < 2", True), ("2 <= 1", False), ("1 == 1.0", True), ("1 != 1", False),
    ("1 < 2 < 3", True), ("1 < 3 < 2", False), ("3 > 2 >= 2", True),
    ("not (pi > 3) or e < 3", True), ("1 < 2 and 3 >= 4", False),
    ("1 and 2", True), ("0 or 0", False), ("not 0", True), ("True", True),
    ("1 > 2 and 1/0 > 1", False),  # short-circuit: 1/0 is never evaluated
])
def test_logical_expressions_return_real_booleans(expr, expected):
    assert calc(expr)["result"] is expected


@pytest.mark.parametrize("expr, expected", [
    ("1+2*3", 7), (" 2 + 2 ", 4), ("sqrt(16) + 2**10 % 7", 6), ("-5 + 3", -2), ("2**-1", 0.5),
    ("1**20000", 1), ("(-1)**20001", -1),  # a huge exponent, but the result does not grow
])
def test_arithmetic_returns_float(expr, expected):
    result = calc(expr)["result"]
    assert isinstance(result, float) and result == pytest.approx(expected)


@pytest.mark.parametrize("expr", [
    "9**9**9", "1/0", "sqrt(-1)", "(-1)**0.5", "1e999", "exp(1000)", "", "   ", "1 +",
    "import os", "__import__('os')", "(1).real", "'a' < 'b'", "1 in 2", "1 is 1", "x + 1",
    "max(1, 2, key=3)", "sin()", "1" * 2000, "(" * 400 + "1" + ")" * 400,
])
def test_illegal_expressions_return_an_error(expr):
    response = calc(expr)
    assert response["ok"] is False and response["error"]


@pytest.mark.parametrize("request_body", [
    [], "text", None, {}, {"mode": ["calc"]}, {"mode": "calc"}, {"mode": "calc", "data": "1+1"},
    {"mode": "calc", "data": {"expr": 5}}, {"mode": "calc", "data": {"expr": "1"}, "options": "no"},
    {"mode": "calc", "data": {"expr": "1"}, "options": {"cache": "no"}},
])
def test_badly_shaped_requests_return_an_error(request_body):
    assert server.handle_request(request_body, server.LRUCache(8))["ok"] is False


def test_cached_false_is_a_hit():
    cache = server.LRUCache(8)
    request = client.build_calc_request("1 > 2")
    server.handle_request(request, cache)
    response = server.handle_request(request, cache)
    assert response["result"] is False and response["meta"]["from_cache"] is True


# -------------------------------------------------------------- framing ----
def test_recv_line_handles_split_and_joined_messages():
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(b'{"a":1}\n{"b":2}\n{"c"')  # two messages and a half
        first, buf = protocol.recv_line(receiver, b"")
        second, buf = protocol.recv_line(receiver, buf)
        sender.sendall(b":3}\n")
        third, buf = protocol.recv_line(receiver, buf)
        assert [first, second, third, buf] == [b'{"a":1}', b'{"b":2}', b'{"c":3}', b""]

        sender.sendall(b"half a mess")
        sender.close()
        assert protocol.recv_line(receiver, b"") == (None, b"half a mess")


# ---------------------------------------------------------- proxy cache ----
def test_cache_key_ignores_field_order_and_options():
    key = proxy.cache_key({"mode": "calc", "data": {"a": 1, "b": 2}})
    assert key == proxy.cache_key({"options": {"cache": True}, "data": {"b": 2, "a": 1}, "mode": "calc"})
    assert key != proxy.cache_key({"mode": "gpt", "data": {"a": 1, "b": 2}})


def test_proxy_cache_evicts_the_least_recently_used():
    cache = proxy.ProxyCache(2)
    cache.put("a", {"n": 1})
    cache.put("b", {"n": 2})
    cache.get("a")            # "b" is now the least recently used
    cache.put("c", {"n": 3})
    assert cache.get("b") is None
    assert cache.get("a") and cache.get("c")


# ------------------------------------------------------- real processes ----
def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def _start(script: str, port: int, *args: str) -> subprocess.Popen:
    """Start server.py / proxy.py as a process and wait until it accepts connections."""
    process = subprocess.Popen([sys.executable, os.path.join(PROJECT_DIR, script), *args],
                               stdout=subprocess.DEVNULL)
    for _ in range(100):
        try:
            socket.create_connection((HOST, port), timeout=1).close()
            return process
        except OSError:
            time.sleep(0.1)
    process.kill()
    raise RuntimeError(f"{script} did not start")


@pytest.fixture
def system():
    """A fresh server and proxy. Yields (server process, server port, proxy port)."""
    server_port, proxy_port = _free_port(), _free_port()
    server_process = _start("server.py", server_port, "--port", str(server_port))
    proxy_process = _start("proxy.py", proxy_port, "--listen-port", str(proxy_port),
                           "--server-port", str(server_port))
    yield server_process, server_port, proxy_port
    for process in (server_process, proxy_process):
        process.kill()
        process.wait()


def test_scenario_3_server_shut_down(system):
    server_process, _, proxy_port = system
    with client.Connection(HOST, proxy_port) as conn:
        assert conn.request(client.build_calc_request("1+1"))["meta"]["proxy_cache"] == "miss"

        server_process.kill()
        server_process.wait()

        cached = conn.request(client.build_calc_request("1+1"))
        assert cached["result"] == 2 and cached["meta"]["proxy_cache"] == "hit"

        not_cached = conn.request(client.build_calc_request("2+2"))
        assert not_cached["ok"] is False and "Server unavailable" in not_cached["error"]

        # The failure was not cached and the connection still works.
        assert conn.request(client.build_calc_request("1+1"))["ok"] is True


def test_cache_false_bypasses_the_proxy_cache(system):
    _, _, proxy_port = system
    with client.Connection(HOST, proxy_port) as conn:
        for _ in range(2):
            response = conn.request(client.build_calc_request("3+3", use_cache=False))
            assert response["meta"]["proxy_cache"] == "bypass"
            assert response["meta"]["from_cache"] is False


def test_message_without_an_end_is_rejected(monkeypatch):
    monkeypatch.setattr(protocol, "MAX_MESSAGE_BYTES", 100)
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(b"x" * 500)
        with pytest.raises(protocol.MessageTooLongError):
            protocol.recv_line(receiver, b"")


@pytest.mark.parametrize("target", ["server", "proxy"])
def test_hostile_clients_do_not_stop_the_service(system, target):
    _, server_port, proxy_port = system
    port = server_port if target == "server" else proxy_port

    # Disconnect in the middle of a message
    with socket.create_connection((HOST, port)) as raw_socket:
        raw_socket.sendall(b'{"mode": "calc", "da')

    # Bad messages followed by a good one, all on ONE connection
    with client.Connection(HOST, port) as conn:
        for bad_line in (b"{oops", b"", b"\xff\xfe", b"[" * 100_000, b"[1]"):
            conn.sock.sendall(bad_line + b"\n")
            line, conn.buf = client.recv_line(conn.sock, conn.buf)
            assert json.loads(line)["ok"] is False
        assert conn.request(client.build_gpt_request("\ud800"))["ok"] is True
        assert conn.request(client.build_gpt_request("שלום\nעולם"))["ok"] is True


def test_many_clients_at_once(system):
    _, _, proxy_port = system
    results = {}

    def run_client(number: int) -> None:
        with client.Connection(HOST, proxy_port) as conn:
            results[number] = [conn.request(client.build_calc_request(f"{number}*{i}"))["result"]
                               for i in range(10)]

    threads = [threading.Thread(target=run_client, args=(number,)) for number in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == {number: [number * i for i in range(10)] for number in range(12)}
