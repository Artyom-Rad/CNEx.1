# client.py
"""
EX2 - JSON-over-TCP client.

  one-shot:
      python client.py --host 127.0.0.1 --port 5555 --mode calc --expr "1+2*3"
      python client.py --host 127.0.0.1 --port 5555 --mode gpt  --prompt "count to 10"

  interactive (no --mode): a menu that sends many requests over ONE connection:
      python client.py --host 127.0.0.1 --port 5554

The client does not know (or care) whether host:port is the real server or
the proxy - that is the whole point of the proxy being protocol-compatible.

From the skeleton : request builders, preset expressions, menu text, command line.
Completed by us   : Connection.request, Connection.close, interactive_loop.
Changed by us     : framing moved to protocol.py, longer timeout, more
                    connection errors handled in main.
"""
import argparse
import json
import socket
import sys
from typing import Any, Dict, Optional

from protocol import parse_message, recv_line, send_json

# Longer than the proxy's own timeouts, and enough for a slow GPT answer.
RESPONSE_TIMEOUT_SECONDS = 30.0

PRESET_EXPRESSIONS = [
    "1+2*3",
    "sin(max(2, 3*4, 5) / 7) * 3",
    "sqrt(16) + 2**10 % 7",
    "1 < 2 and 3 >= 4",
    "not (pi > 3) or e < 3",
    "1 < 2 < 3",
]


# ======================================================================
# Request builders and printing (from the skeleton)
# ======================================================================
def build_calc_request(expr: str, use_cache: bool = True) -> Dict[str, Any]:
    """Return a request that asks to evaluate one expression."""
    return {"mode": "calc", "data": {"expr": expr}, "options": {"cache": use_cache}}


def build_gpt_request(prompt: str, use_cache: bool = True) -> Dict[str, Any]:
    """Return a request that sends one prompt to the GPT component."""
    return {"mode": "gpt", "data": {"prompt": prompt}, "options": {"cache": use_cache}}


def print_response(resp: Optional[Dict[str, Any]]) -> None:
    """Print a response as indented JSON. None means that no response arrived."""
    if resp is None:
        print("!! no response - the connection is closed")
        return
    print(json.dumps(resp, ensure_ascii=False, indent=2))


# ======================================================================
# One open connection
# ======================================================================
class Connection:
    """
    ONE TCP connection to the server or the proxy, plus the receive buffer
    that framing needs between calls. Open it once, send many requests,
    then close it - that is what "persistent connection" means.
    """

    def __init__(self, host: str, port: int, timeout: float = RESPONSE_TIMEOUT_SECONDS):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self._is_closed = False

    def request(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Send `payload` as ONE framed message and return the ONE response dict.
        Return None if no valid response arrived; the connection is then closed.

        Closing matters after a timeout: the late answer would otherwise be
        read as the answer to the NEXT request.
        """
        if self._is_closed:
            return None
        try:
            send_json(self.sock, payload)
            line, self.buf = recv_line(self.sock, self.buf)
            if line is not None:
                return parse_message(line)
            print("!! the other side closed the connection")
        except socket.timeout:
            print("!! timed out while waiting for a response")
        except OSError as error:
            print(f"!! connection error: {error}")
        except ValueError as error:
            print(f"!! received an invalid response: {error}")
        self.close()
        return None

    def close(self) -> None:
        """
        Close cleanly. shutdown() sends our FIN, so the server's recv() returns
        b"" and its loop ends. Calling close() twice is harmless.
        """
        if self._is_closed:
            return
        self._is_closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # the other side has already disconnected
        self.sock.close()

    # Allow `with Connection(...) as c:`
    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def request(host: str, port: int, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One-shot helper: open, send one request, close. Used by --mode."""
    with Connection(host, port) as conn:
        return conn.request(payload)


# ======================================================================
# Interactive mode
# ======================================================================
MENU = """
--- EX2 client -------------------------------------------
  1) calc  - pick a preset expression
  2) calc  - type an expression (arithmetic or logical)
  3) gpt   - type a prompt
  4) toggle cache option (currently: {cache})
  q) quit
----------------------------------------------------------
> """


def _choose_preset_expression() -> Optional[str]:
    """Show the numbered presets. Return the chosen one, or None if invalid."""
    for number, expression in enumerate(PRESET_EXPRESSIONS, start=1):
        print(f"  {number}) {expression}")
    choice = input("expression number> ").strip()
    valid_choices = [str(number) for number in range(1, len(PRESET_EXPRESSIONS) + 1)]
    if choice not in valid_choices:
        print(f"!! please enter a number between 1 and {len(PRESET_EXPRESSIONS)}")
        return None
    return PRESET_EXPRESSIONS[int(choice) - 1]


def _read_text(label: str) -> Optional[str]:
    """Read one line from the user. Return None (with a message) if it is empty."""
    text = input(f"{label}> ").strip()
    if not text:
        print(f"!! the {label} cannot be empty")
        return None
    return text


def _run_menu(conn: Connection) -> None:
    """Show the menu until the user quits or the connection is lost."""
    use_cache = True
    while True:
        choice = input(MENU.format(cache="on" if use_cache else "off")).strip().lower()

        if choice == "q":
            return
        if choice == "4":
            use_cache = not use_cache
            continue

        if choice in ("1", "2"):
            expression = _choose_preset_expression() if choice == "1" else _read_text("expression")
            payload = build_calc_request(expression, use_cache) if expression else None
        elif choice == "3":
            prompt = _read_text("prompt")
            payload = build_gpt_request(prompt, use_cache) if prompt else None
        else:
            print("!! unknown choice, please enter 1, 2, 3, 4 or q")
            continue

        if payload is None:  # invalid input, already explained to the user
            continue

        response = conn.request(payload)
        print_response(response)
        if response is None:
            print("!! please start the client again to reconnect")
            return


def interactive_loop(conn: Connection) -> None:
    """Run the menu over ONE connection. Ctrl+C and Ctrl+D / Ctrl+Z quit normally."""
    try:
        _run_menu(conn)
    except (KeyboardInterrupt, EOFError):
        print()
    print("Bye.")


# ======================================================================
# Entry point
# ======================================================================
def main() -> None:
    """Read the command line and run one request (--mode) or the interactive menu."""
    ap = argparse.ArgumentParser(description="EX2 client (calc / gpt over JSON TCP)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5555, help="server or proxy port")
    ap.add_argument("--mode", choices=["calc", "gpt"], help="one-shot mode; omit for the interactive menu")
    ap.add_argument("--expr", help="expression for --mode calc")
    ap.add_argument("--prompt", help="prompt for --mode gpt")
    ap.add_argument("--no-cache", action="store_true", help="send options.cache=false")
    args = ap.parse_args()

    try:
        if args.mode is None:
            with Connection(args.host, args.port) as conn:
                interactive_loop(conn)
            return

        if args.mode == "calc":
            if not args.expr:
                sys.exit("Missing --expr")
            payload = build_calc_request(args.expr, not args.no_cache)
        else:
            if not args.prompt:
                sys.exit("Missing --prompt")
            payload = build_gpt_request(args.prompt, not args.no_cache)

        print_response(request(args.host, args.port, payload))
    except ConnectionRefusedError:
        sys.exit(f"Could not connect to {args.host}:{args.port} - is the server/proxy running?")
    except OSError as error:  # unknown host, unreachable network, timeout
        sys.exit(f"Could not connect to {args.host}:{args.port}: {error}")


if __name__ == "__main__":
    main()
