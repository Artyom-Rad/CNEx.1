# proxy.py
"""
EX2 - Caching proxy.

        client  <--TCP-->  proxy  <--TCP-->  server

Run:
    python proxy.py --listen-port 5554 --server-port 5555 --cache-size 64
    python client.py --host 127.0.0.1 --port 5554 --mode calc --expr "sqrt(16)"

The proxy speaks the same protocol as the server (protocol.md), so the client
only changes the port. For every request the proxy looks in its cache first:
    HIT   answer from the cache - the server is not contacted at all
    MISS  forward to the server, store the answer, reply
If the server is down, cached requests keep working and the others get an error.

From the skeleton : command line, one thread per client, overall structure.
Completed by us   : cache_key, ProxyCache, forward_to_server, handle_client.
Changed by us     : serve (Ctrl+C on Windows), framing moved to protocol.py.
"""
import argparse
import collections
import json
import socket
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple

from protocol import (MS_PER_SECOND, MessageTooLongError, drain_input, make_error,
                      open_listening_socket, parse_message, port_number, recv_line,
                      send_json)

# Together these are shorter than the client's timeout (30 s), so the client
# gets a proper error from us before it gives up waiting.
SERVER_CONNECT_TIMEOUT_SECONDS = 3.0
SERVER_RESPONSE_TIMEOUT_SECONDS = 20.0


# ======================================================================
# Cache
# ======================================================================
def cache_key(request: Dict[str, Any]) -> str:
    """
    Return a string that identifies "the same request" for caching purposes.

    Only `mode` and `data` decide the answer. `options` says how to handle the
    request, so it is not part of the key. sort_keys makes the order of the
    JSON fields irrelevant. The text itself is not normalised: "1+2" and
    "1 + 2" are different keys, which costs an extra miss but is never wrong.
    """
    return json.dumps({"mode": request.get("mode"), "data": request.get("data")}, sort_keys=True)


def is_cache_allowed(request: Dict[str, Any]) -> bool:
    """options.cache=false means: do not read from the cache and do not store."""
    options = request.get("options", {})
    # Invalid options are not cached either; the server will answer with an error.
    return isinstance(options, dict) and options.get("cache", True) is True


class ProxyCache:
    """
    Thread-safe LRU cache: cache_key() -> successful response.

    The OrderedDict is kept in order of use, oldest first. Reading or storing an
    entry moves it to the end, so when the cache is full the entry to evict is
    always the first one. All operations are O(1).
    """

    def __init__(self, capacity: int):
        self.capacity = capacity
        self.hits = 0
        self.misses = 0
        self._lock = threading.Lock()  # all client threads share this object
        self._responses: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Return the stored response, or None, and count it as a hit or a miss."""
        with self._lock:
            if key not in self._responses:
                self.misses += 1
                return None
            self.hits += 1
            self._responses.move_to_end(key)
            return self._responses[key]

    def put(self, key: str, response: Dict[str, Any]) -> None:
        """Store a response, evicting the least recently used one if the cache is full."""
        with self._lock:
            self._responses[key] = response
            self._responses.move_to_end(key)
            if len(self._responses) > self.capacity:
                self._responses.popitem(last=False)  # least recently used


# ======================================================================
# Upstream (proxy -> server)
# ======================================================================
def forward_to_server(server_host: str, server_port: int,
                      request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Send ONE request to the real server and return its ONE response dict.
    Return None if the server cannot be reached or does not answer properly.

    We open a new TCP connection for every forwarded request. It costs a
    handshake per miss, but there is no stale connection to repair after the
    server restarts, and in Wireshark every SYN to the server port is one miss.
    """
    try:
        with socket.create_connection((server_host, server_port),
                                      timeout=SERVER_CONNECT_TIMEOUT_SECONDS) as server_sock:
            server_sock.settimeout(SERVER_RESPONSE_TIMEOUT_SECONDS)
            send_json(server_sock, request)
            line, _ = recv_line(server_sock, b"")
        if line is None:
            print("[proxy] ! server disconnected before answering")
            return None
        response = parse_message(line)
    except (OSError, ValueError) as error:  # refused, timeout, reset / invalid JSON
        print(f"[proxy] ! no valid answer from the server: {error}")
        return None
    return response if isinstance(response, dict) else None


# ======================================================================
# Per-client loop
# ======================================================================
def _with_meta(response: Dict[str, Any], **extra_meta: Any) -> Dict[str, Any]:
    """Return a copy of `response` with extra meta fields; the cached original is untouched."""
    return {**response, "meta": {**response.get("meta", {}), **extra_meta}}


def answer_request(request: Any, cache: ProxyCache,
                   server_host: str, server_port: int) -> Dict[str, Any]:
    """Decide between HIT / MISS / BYPASS / server down and return ONE response."""
    started = time.perf_counter()
    if not isinstance(request, dict):
        return make_error("Bad request: expected a JSON object")

    key = cache_key(request)
    use_cache = is_cache_allowed(request)

    if use_cache:
        cached_response = cache.get(key)
        if cached_response is not None:
            print(f"[proxy]   HIT    {key}")
            took_ms = int((time.perf_counter() - started) * MS_PER_SECOND)
            return _with_meta(cached_response, from_cache=True, took_ms=took_ms, proxy_cache="hit")

    cache_status = "miss" if use_cache else "bypass"
    print(f"[proxy]   {cache_status.upper():<6} {key}")

    response = forward_to_server(server_host, server_port, request)
    if response is None:
        return make_error("Server unavailable: the request is not in the proxy cache "
                          "and the server did not answer")

    # Errors are passed on but never stored: the next attempt might succeed.
    if response.get("ok") is not True:
        return response
    if use_cache:
        cache.put(key, response)
    return _with_meta(response, proxy_cache=cache_status)


def handle_client(conn: socket.socket, addr: Tuple[str, int], cache: ProxyCache,
                  server_host: str, server_port: int) -> None:
    """
    Serve ONE client until it disconnects: many requests, one response each.

    Malformed JSON is answered here. The server could only reject it as well,
    so forwarding it would be a wasted connection.
    """
    print(f"[proxy] + connection from {addr}")
    buf = b""
    with conn:
        try:
            while True:
                line, buf = recv_line(conn, buf)
                if line is None:
                    if buf:
                        print(f"[proxy] ! {addr} disconnected in the middle of a message "
                              f"({len(buf)} bytes dropped)")
                    break
                try:
                    request = parse_message(line)
                except ValueError as error:
                    send_json(conn, make_error(f"Malformed JSON: {error}"))
                    continue
                send_json(conn, answer_request(request, cache, server_host, server_port))
        except MessageTooLongError as error:
            print(f"[proxy] ! {addr}: {error}")
            _try_send_error(conn, f"Bad request: {error}")
        except OSError as error:  # reset by peer, broken pipe, ...
            print(f"[proxy] ! connection error with {addr}: {error}")
    print(f"[proxy] - connection from {addr} closed  (hits={cache.hits}, misses={cache.misses})")


def _try_send_error(conn: socket.socket, message: str) -> None:
    """Send a last error before closing; the client may already be gone."""
    try:
        send_json(conn, make_error(message))
        drain_input(conn)
    except OSError:
        pass


# ======================================================================
# Accept loop
# ======================================================================
def serve(listen_host: str, listen_port: int, server_host: str, server_port: int,
          cache_size: int) -> None:
    """Accept clients until Ctrl+C. Each client is served by its own thread."""
    cache = ProxyCache(cache_size)
    with open_listening_socket(listen_host, listen_port) as listener:
        print(f"[proxy] {listen_host}:{listen_port} -> {server_host}:{server_port} (cache size={cache_size})")
        try:
            while True:
                try:
                    conn, addr = listener.accept()
                except socket.timeout:
                    continue  # nobody connected; see open_listening_socket()
                threading.Thread(target=handle_client,
                                 args=(conn, addr, cache, server_host, server_port),
                                 daemon=True).start()
        except KeyboardInterrupt:
            print(f"\n[proxy] shutting down (hits={cache.hits}, misses={cache.misses})")


def main() -> None:
    """Read the command line and start the proxy."""
    ap = argparse.ArgumentParser(description="EX2 caching proxy")
    ap.add_argument("--listen-host", default="127.0.0.1")
    ap.add_argument("--listen-port", type=port_number, default=5554)
    ap.add_argument("--server-host", default="127.0.0.1")
    ap.add_argument("--server-port", type=port_number, default=5555)
    ap.add_argument("--cache-size", type=int, default=64)
    args = ap.parse_args()
    try:
        serve(args.listen_host, args.listen_port, args.server_host, args.server_port, args.cache_size)
    except OSError as error:
        sys.exit(f"Could not listen on {args.listen_host}:{args.listen_port}: {error}")


if __name__ == "__main__":
    main()
