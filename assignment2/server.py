# server.py
"""
EX2 - JSON-over-TCP server.

Run:
    python server.py --host 127.0.0.1 --port 5555 --cache-size 128

Each client gets its own thread and may send many requests over one
connection. Two request types are supported: mode="calc" and mode="gpt".
The message format is specified in protocol.md.

From the skeleton : LRUCache, arithmetic evaluation, call_gpt stub, handle_request
                    with basic validation, serve, command line. Also send_json
                    and make_error, which are now in protocol.py.
Completed by us   : comparisons and and/or/not, boolean results, limits on
                    expensive expressions, recv_line (in protocol.py),
                    handle_client (persistent connection and error handling).
Extended by us    : handle_request (stricter validation, cache key without
                    `options`), serve (Ctrl+C on Windows).
"""
import argparse
import ast
import collections
import json
import math
import operator
import socket
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple, Union

from protocol import (MS_PER_SECOND, MessageTooLongError, drain_input, make_error,
                      open_listening_socket, parse_message, port_number, recv_line,
                      send_json)

MAX_EXPRESSION_LENGTH = 1000
MAX_POWER_RESULT_BITS = 10_000


# ======================================================================
# LRU cache (from the skeleton)
# ======================================================================
class LRUCache:
    """
    Minimal LRU cache built on OrderedDict.

    * get() moves the key to the "most recently used" end.
    * set() inserts/updates and evicts the LEAST recently used entry
      (the one at the front) when capacity is exceeded.
    """

    def __init__(self, capacity: int = 128):
        self.capacity = capacity
        self._d: "collections.OrderedDict[str, Any]" = collections.OrderedDict()
        self._lock = threading.Lock()  # several client threads share one cache

    def get(self, key: str) -> Optional[Any]:
        """Return the stored value, or None if the key is not in the cache."""
        with self._lock:
            if key not in self._d:
                return None
            self._d.move_to_end(key)
            return self._d[key]

    def set(self, key: str, value: Any) -> None:
        """Store a value, evicting the least recently used one if the cache is full."""
        with self._lock:
            self._d[key] = value
            self._d.move_to_end(key)
            if len(self._d) > self.capacity:
                self._d.popitem(last=False)

    def __len__(self) -> int:
        return len(self._d)


# ======================================================================
# Safe expression evaluation
# ======================================================================
# We never call eval(). The expression is parsed into an AST and only the
# node types / operators / functions listed below are allowed. Anything
# else raises ValueError, which handle_request turns into an error response.

def _safe_power(base: Any, exponent: Any) -> Any:
    """
    Like operator.pow, but refuses results that are huge or not real.

    Python integers have no size limit, so 9**9**9 would keep the CPU busy for
    a very long time. The size of the result is estimated BEFORE computing it.
    Powers of 0, 1 and -1 never grow, so they are not limited.
    """
    can_grow = base not in (0, 1, -1)
    if can_grow and isinstance(base, int) and isinstance(exponent, int) and exponent > 0:
        estimated_bits = base.bit_length() * exponent
        if estimated_bits > MAX_POWER_RESULT_BITS:
            raise ValueError("power result is too large")

    result = operator.pow(base, exponent)
    if isinstance(result, complex):  # e.g. (-1) ** 0.5
        raise ValueError("result is not a real number")
    return result


_ALLOWED_FUNCS = {
    "sin": math.sin, "cos": math.cos, "tan": math.tan, "sqrt": math.sqrt,
    "log": math.log, "exp": math.exp, "max": max, "min": min, "abs": abs,
}
_ALLOWED_CONSTS = {"pi": math.pi, "e": math.e}

# Binary (BinOp) and unary (UnaryOp) operators. `not x` is a UnaryOp too.
_ALLOWED_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: _safe_power, ast.USub: operator.neg, ast.UAdd: operator.pos,
    ast.Not: operator.not_,
}

_ALLOWED_CMP_OPS = {
    ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Eq: operator.eq, ast.NotEq: operator.ne,
    ast.Gt: operator.gt, ast.GtE: operator.ge,
}


def _eval_comparison(node: ast.Compare) -> bool:
    """
    Evaluate `a < b` and chains such as `a < b < c`.

    Python parses a chain into ONE Compare node: left=a, ops=[<, <],
    comparators=[b, c]. It is true only if every neighbouring pair is true.
    """
    left_value = _eval_node(node.left)
    for comparison_op, right_node in zip(node.ops, node.comparators):
        if type(comparison_op) not in _ALLOWED_CMP_OPS:  # `in`, `is`, ...
            raise ValueError("illegal comparison operator")
        right_value = _eval_node(right_node)
        if not _ALLOWED_CMP_OPS[type(comparison_op)](left_value, right_value):
            return False
        left_value = right_value  # the right side is the left side of the next pair
    return True


def _eval_node(node: ast.AST) -> Any:
    """Recursively evaluate a restricted AST node."""
    # Numbers. bool is a subclass of int, so True / False are accepted as well.
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("illegal constant type")

    # Named constants (pi, e)
    if isinstance(node, ast.Name):
        if node.id in _ALLOWED_CONSTS:
            return _ALLOWED_CONSTS[node.id]
        raise ValueError(f"unknown symbol {node.id!r}")

    # Unary operators (-x, +x, not x) and binary arithmetic
    if isinstance(node, ast.UnaryOp) and type(node.op) in _ALLOWED_OPS:
        return _ALLOWED_OPS[type(node.op)](_eval_node(node.operand))

    if isinstance(node, ast.BinOp) and type(node.op) in _ALLOWED_OPS:
        return _ALLOWED_OPS[type(node.op)](_eval_node(node.left), _eval_node(node.right))

    # Function calls
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _ALLOWED_FUNCS:
            raise ValueError("illegal function call")
        if node.keywords:
            raise ValueError("named arguments are not supported")
        args = [_eval_node(arg) for arg in node.args]
        return _ALLOWED_FUNCS[node.func.id](*args)

    if isinstance(node, ast.Compare):
        return _eval_comparison(node)

    # `a and b and c` is ONE BoolOp with three values. all() / any() stop at the
    # first value that decides the result (short-circuit, like Python) and always
    # return a real boolean, so `1 and 2` is True and not 2.
    if isinstance(node, ast.BoolOp):
        operand_values = (_eval_node(value) for value in node.values)
        return all(operand_values) if isinstance(node.op, ast.And) else any(operand_values)

    raise ValueError("illegal expression")


def safe_eval_expr(expr: str) -> Union[bool, float]:
    """
    Parse `expr` and evaluate it safely (no eval()).

    A logical expression returns a bool (JSON true / false) and an arithmetic
    expression returns a float (JSON number), so the two are never confused.
    Every failure is raised as one of the exceptions in EVALUATION_ERRORS.
    """
    if len(expr) > MAX_EXPRESSION_LENGTH:
        raise ValueError(f"expression is longer than {MAX_EXPRESSION_LENGTH} characters")

    # strip(): a leading space would be reported as an indentation error.
    tree = ast.parse(expr.strip(), mode="eval")
    result = _eval_node(tree.body)
    if isinstance(result, bool):
        return result

    number = float(result)
    if not math.isfinite(number):  # JSON has no way to write infinity or NaN
        raise ValueError("result is not a finite number")
    return number


# Everything a bad expression can raise: syntax, disallowed or invalid values,
# 1/0, overflow, wrong argument count, and extremely deep nesting.
EVALUATION_ERRORS = (SyntaxError, ValueError, ZeroDivisionError, OverflowError,
                     TypeError, RecursionError, MemoryError)


# ======================================================================
# GPT component (stub from the skeleton)
# ======================================================================
def call_gpt(prompt: str) -> str:
    """
    Fallback answer, so the whole system runs without an API key.

    The request still travels through our protocol exactly as it would with a
    real model; only the body of this function would have to change.
    """
    return f"[GPT-STUB] Received a prompt of {len(prompt)} characters."


# ======================================================================
# Request handling - no sockets here, which makes it easy to test
# ======================================================================
def _build_success(result: Any, from_cache: bool, started: float) -> Dict[str, Any]:
    """Build a success response. `started` is the time.perf_counter() at arrival."""
    took_ms = int((time.perf_counter() - started) * MS_PER_SECOND)
    return {"ok": True, "result": result, "meta": {"from_cache": from_cache, "took_ms": took_ms}}


def handle_request(msg: Any, cache: LRUCache) -> Dict[str, Any]:
    """Validate ONE parsed request, run it, and return ONE response dict."""
    started = time.perf_counter()

    if not isinstance(msg, dict):
        return make_error("Bad request: expected a JSON object")

    mode = msg.get("mode")
    if mode not in ("calc", "gpt"):
        return make_error(f"Bad request: unknown mode {mode!r}")

    data = msg.get("data")
    if not isinstance(data, dict):
        return make_error("Bad request: 'data' is required (object)")

    options = msg.get("options", {})
    if not isinstance(options, dict):
        return make_error("Bad request: 'options' must be an object")
    use_cache = options.get("cache", True)
    if not isinstance(use_cache, bool):
        return make_error("Bad request: 'options.cache' must be true or false")

    # calc reads data.expr, gpt reads data.prompt
    input_field = "expr" if mode == "calc" else "prompt"
    input_text = data.get(input_field)
    if not isinstance(input_text, str) or not input_text.strip():
        return make_error(f"Bad request: '{input_field}' is required (non-empty string)")

    # `options` is not part of the key: it says HOW to answer, not WHAT is asked.
    cache_key = json.dumps([mode, input_text])
    if use_cache:
        cached_result = cache.get(cache_key)
        if cached_result is not None:  # a cached False is still a hit
            return _build_success(cached_result, from_cache=True, started=started)

    if mode == "calc":
        try:
            result = safe_eval_expr(input_text)
        except EVALUATION_ERRORS as error:
            reason = str(error) or type(error).__name__
            return make_error(f"Bad expression: {reason}")
    else:
        result = call_gpt(input_text)

    if use_cache:
        cache.set(cache_key, result)
    return _build_success(result, from_cache=False, started=started)


# ======================================================================
# Per-connection loop
# ======================================================================
def _answer_line(line: bytes, cache: LRUCache) -> Dict[str, Any]:
    """Turn one received line into exactly one response, whatever it contains."""
    try:
        request = parse_message(line)
    except ValueError as error:
        return make_error(f"Malformed JSON: {error}")

    try:
        return handle_request(request, cache)
    except Exception as error:  # a bug must not leave the client without an answer
        print(f"[server] ! internal error: {error!r}")
        return make_error("Internal server error")


def handle_client(conn: socket.socket, addr: Tuple[str, int], cache: LRUCache) -> None:
    """
    Serve ONE client until it disconnects: many requests, one response each.

    After malformed JSON the connection stays open, because the "\\n" still
    tells us where the next message starts. After a message that is too long we
    do not know that, so the connection is closed.
    """
    print(f"[server] + connection from {addr}")
    buf = b""
    with conn:
        try:
            while True:
                line, buf = recv_line(conn, buf)
                if line is None:
                    if buf:
                        print(f"[server] ! {addr} disconnected in the middle of a message "
                              f"({len(buf)} bytes dropped)")
                    break
                response = _answer_line(line, cache)
                send_json(conn, response)
                print(f"[server]   {addr} answered: ok={response['ok']}")
        except MessageTooLongError as error:
            print(f"[server] ! {addr}: {error}")
            _try_send_error(conn, f"Bad request: {error}")
        except OSError as error:  # reset by peer, broken pipe, ...
            print(f"[server] ! connection error with {addr}: {error}")
    print(f"[server] - connection from {addr} closed")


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
def serve(host: str, port: int, cache_size: int) -> None:
    """Accept clients until Ctrl+C. Each client is served by its own thread."""
    cache = LRUCache(cache_size)
    with open_listening_socket(host, port) as listener:
        print(f"[server] listening on {host}:{port} (cache size={cache_size})")
        try:
            while True:
                try:
                    conn, addr = listener.accept()
                except socket.timeout:
                    continue  # nobody connected; see open_listening_socket()
                threading.Thread(target=handle_client, args=(conn, addr, cache), daemon=True).start()
        except KeyboardInterrupt:
            print("\n[server] shutting down")


def main() -> None:
    """Read the command line and start the server."""
    ap = argparse.ArgumentParser(description="EX2 JSON-over-TCP server (calc / gpt)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=port_number, default=5555)
    ap.add_argument("--cache-size", type=int, default=128)
    args = ap.parse_args()
    try:
        serve(args.host, args.port, args.cache_size)
    except OSError as error:
        sys.exit(f"Could not listen on {args.host}:{args.port}: {error}")


if __name__ == "__main__":
    main()
