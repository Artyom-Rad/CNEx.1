# protocol.py
"""
EX2 - code shared by server.py, client.py and proxy.py.

A new file that was not in the skeleton, except for send_json and make_error:
they come from the skeleton (server.py) and were moved here.

The three programs must agree on exactly the same wire format, so the rules
live in one place instead of being copied three times:

    send_json / recv_line   framing: one JSON object per line, ending in "\\n"
    parse_message           bytes of one line -> Python object
    make_error              the one and only shape of an error response
    open_listening_socket   listening socket used by the server and the proxy
    port_number             command-line port argument of the server and the proxy

The human-readable specification is in protocol.md.
"""
import argparse
import json
import os
import socket
from typing import Any, Dict, Optional, Tuple

RECV_CHUNK_BYTES = 4096
MAX_MESSAGE_BYTES = 1024 * 1024  # a peer that never sends "\n" must not fill our memory
ACCEPT_TIMEOUT_SECONDS = 1.0
LISTEN_BACKLOG = 16              # connections the OS keeps waiting until accept()
MAX_PORT = 65535
MS_PER_SECOND = 1000


class MessageTooLongError(ValueError):
    """The peer sent more than MAX_MESSAGE_BYTES without finishing a message."""


# ======================================================================
# Framing
# ======================================================================
def send_json(sock: socket.socket, message: Dict[str, Any]) -> None:
    """
    Write `message` as ONE framed message.

    json.dumps escapes newlines inside strings, so the "\\n" delimiter can
    never appear in the middle of a message.
    """
    try:
        payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        # Half of a surrogate pair has no UTF-8 form; send it as a \uXXXX escape.
        payload = json.dumps(message).encode("ascii")
    sock.sendall(payload + b"\n")


def recv_line(sock: socket.socket, buf: bytes) -> Tuple[Optional[bytes], bytes]:
    """
    Read ONE complete message and return (line, leftover).

    line     - the message without its trailing b"\\n", or None if the peer
               closed the connection before a complete message arrived.
    leftover - bytes that were received but not consumed. Pass them back as
               `buf` on the next call. If line is None and leftover is not
               empty, the peer disconnected in the middle of a message.

    TCP is a byte stream: one recv() may return part of a message, or several
    messages together. Only the delimiter tells us where a message ends.
    """
    while b"\n" not in buf:
        if len(buf) > MAX_MESSAGE_BYTES:
            raise MessageTooLongError(f"message is longer than {MAX_MESSAGE_BYTES} bytes")
        chunk = sock.recv(RECV_CHUNK_BYTES)
        if not chunk:  # b"" means the peer sent FIN
            return None, buf
        buf += chunk

    line, leftover = buf.split(b"\n", 1)
    return line, leftover


def parse_message(line: bytes) -> Any:
    """Decode one framed message. Raises ValueError if it is not valid UTF-8 JSON."""
    try:
        return json.loads(line.decode("utf-8"))
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


# ======================================================================
# Helpers shared by the server and the proxy
# ======================================================================
def make_error(message: str) -> Dict[str, Any]:
    """Build an error response (see "Error response" in protocol.md)."""
    return {"ok": False, "error": message}


def port_number(text: str) -> int:
    """argparse type for a port: a short usage error instead of a traceback later."""
    if not text.isdecimal() or int(text) > MAX_PORT:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number (0-{MAX_PORT})")
    return int(text)


def open_listening_socket(host: str, port: int) -> socket.socket:
    """Return a TCP socket that is bound to host:port and listening."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # On Linux/macOS this allows a quick restart on the same port. On Windows
        # it would let two servers share one port, so we do not set it there.
        if os.name != "nt":
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(LISTEN_BACKLOG)
        # On Windows a blocking accept() can ignore Ctrl+C. Waking up once a
        # second lets Python notice it, which scenario 3 depends on.
        listener.settimeout(ACCEPT_TIMEOUT_SECONDS)
    except OSError:
        listener.close()
        raise
    return listener


DRAIN_TIMEOUT_SECONDS = 2.0
MAX_DRAIN_BYTES = 64 * 1024 * 1024  # a peer that never stops must not hold us forever


def drain_input(sock: socket.socket) -> None:
    """
    Read and throw away what the peer is still sending, before closing `sock`.

    Closing a socket that has unread data sends RST, and the RST can delete our
    last answer before the peer reads it. So we first send FIN and then read
    until the peer closes. A silent peer raises a timeout, which is an OSError.
    """
    sock.shutdown(socket.SHUT_WR)
    sock.settimeout(DRAIN_TIMEOUT_SECONDS)
    drained_bytes = 0
    while drained_bytes < MAX_DRAIN_BYTES:
        chunk = sock.recv(RECV_CHUNK_BYTES)
        if not chunk:  # b"" means the peer sent FIN
            break
        drained_bytes += len(chunk)
