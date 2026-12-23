# EX2 application protocol

The client, the proxy and the server exchange JSON messages over TCP. The proxy
accepts and returns the same messages as the server, so a client only has to
change the port. The shared implementation is in `protocol.py`.

## 1. Framing: where a message ends

**One message is one JSON object, encoded in UTF-8 and followed by one newline
byte (`\n`, 0x0A).**

TCP delivers a stream of bytes, not messages. One `send()` may arrive in several
`recv()` calls, and two messages may arrive in one. The receiver therefore keeps
a buffer, reads until the buffer contains `\n`, takes the bytes before it as one
message, and keeps the rest for the next message (`recv_line`).

Why a newline and not a length prefix:

* JSON escapes a newline inside a string as the two characters `\` and `n`, so
  the delimiter can never appear inside a message.
* Messages are readable as lines in Wireshark ("Follow TCP Stream").
* After a malformed message, the receiver still knows where the next one starts.

The price is that the receiver has to scan for the delimiter and does not know
the size in advance. For that reason a message is limited to about 1 MiB.

## 2. Connection

* A connection is persistent. The client may send any number of requests, and
  each one gets **exactly one** response, in the same order.
* The client ends the conversation by closing the connection (FIN).
* If a peer disconnects in the middle of a message, the partial message is
  dropped and logged.

## 3. Requests

```json
{"mode": "calc", "data": {"expr": "sin(2+3*4)"}, "options": {"cache": true}}
{"mode": "gpt",  "data": {"prompt": "Summarize computer networks"}, "options": {}}
```

| Field | Type | Required | Meaning |
|---|---|---|---|
| `mode` | string | yes | `"calc"` or `"gpt"` |
| `data` | object | yes | The input of the request |
| `data.expr` | string | for `calc` | Expression to evaluate, up to 1000 characters |
| `data.prompt` | string | for `gpt` | Prompt for the GPT component |
| `options` | object | no | How to handle the request. Default `{}` |
| `options.cache` | boolean | no | `false` skips every cache. Default `true` |

Unknown extra fields are ignored.

### Expressions

* Numbers, `pi`, `e`, `True`, `False`, parentheses
* Arithmetic: `+ - * / // % **`
* Functions: `sin cos tan sqrt log exp max min abs`
* Comparisons: `< <= == != > >=`, including chains: `1 < 2 < 3` means
  `1 < 2 and 2 < 3`
* Logic: `and`, `or`, `not`. Evaluation stops as soon as the result is known,
  so `1 > 2 and 1/0 > 1` is `false` and not an error.

Any number other than 0 counts as true. `and` / `or` / `not` always return a
boolean, so `1 and 2` is `true` (Python itself would return `2`). A boolean used
in arithmetic counts as 1 or 0, so `(1 < 2) + 1` is `2.0`.

`max` and `min` return one of their arguments as it is. If the argument they
choose is a boolean, the result is `true` / `false` and not a number:
`max(1 < 2, 3 < 2)` is `true`.

**Limit on powers.** Before computing `a ** b` with whole numbers and `b > 0`,
the server estimates the size of the result as (bits of `a`) x `b`. An estimate
of more than 10,000 bits is rejected with `Bad expression: power result is too
large`, so `9**9**9` cannot keep the server busy. The estimate looks at the power
alone and is an upper bound, so `2**9000 % 7` is rejected too, although its final
result is small. Powers of `0`, `1` and `-1` never grow and have no limit:
`1**20000` is `1.0` and `(-1)**20001` is `-1.0`.

## 4. Success response

```json
{"ok": true, "result": 7.0, "meta": {"from_cache": false, "took_ms": 0}}
{"ok": true, "result": true, "meta": {"from_cache": true, "took_ms": 0, "proxy_cache": "hit"}}
```

| Field | Type | Meaning |
|---|---|---|
| `ok` | boolean | Always `true` here |
| `result` | number, boolean or string | See below |
| `meta.from_cache` | boolean | Was the result taken from a cache (server or proxy)? |
| `meta.took_ms` | integer | Processing time where the answer was produced, in milliseconds |
| `meta.proxy_cache` | string | Added by the proxy only: `"hit"`, `"miss"` or `"bypass"` |

Type of `result`:

* arithmetic expression: JSON number, always a float (`7.0`)
* **logical expression: JSON `true` / `false`**, not `1` / `0`. JSON already has
  a boolean type, and this way `1 < 2` and `0 + 1` give different answers.
* `gpt`: string

**Why we added `meta.proxy_cache`:** both the server and the proxy have a cache,
so `from_cache: true` alone does not say which one answered. With this field the
three cases are visible to the client and in Wireshark:

| `from_cache` | `proxy_cache` | What happened |
|---|---|---|
| `false` | missing / `"miss"` / `"bypass"` | The server computed the result |
| `true` | missing / `"miss"` | The server was contacted and used its own cache |
| `true` | `"hit"` | The proxy answered; the server was not contacted |

## 5. Error response

```json
{"ok": false, "error": "Bad expression: division by zero"}
```

There is no `result` and no `meta`. `error` is a text meant for a person.

| Situation | `error` starts with | Connection afterwards |
|---|---|---|
| Not valid UTF-8 JSON | `Malformed JSON:` | stays open |
| Unknown mode, missing field, wrong type | `Bad request:` | stays open |
| Illegal expression, `1/0`, `sqrt(-1)`, `9**9**9` | `Bad expression:` | stays open |
| Cache miss while the server is down | `Server unavailable:` | stays open |
| Unexpected bug in the server | `Internal server error` | stays open |
| Message over the size limit | `Bad request:` | closed, the next message cannot be located |

## 6. Proxy cache

**Key.** `mode` + `data`, written as JSON with sorted keys. These two fields
decide the answer.

* The order of JSON fields does not matter.
* `options` is not part of the key, because it describes how to handle the
  request and not what is being asked.
* `"1+2"` and `"1 + 2"` are different keys. Treating them as equal would need
  parsing in the proxy; keeping them apart costs one extra miss and is never
  wrong. Spaces in a GPT prompt can matter.

**`options.cache = false`.** The caches of the proxy and the server are neither
read nor updated. The request always reaches the server.

**What is stored.** Only responses with `ok: true`. Errors are not stored,
because a temporary failure would otherwise be repeated after it is over.

**Eviction: LRU (least recently used).** Entries are kept in order of use.
Reading or storing an entry moves it to the "recent" end, and when the cache is
full the entry at the other end is removed. We chose it because a request that
was repeated recently is likely to be repeated again, and with an `OrderedDict`
every operation takes constant time. Example with room for 2 entries: store A,
store B, read A, store C: B is evicted.

Entries do not expire: a calculation never changes, and a repeated prompt gets
the same stored answer. The cache is in memory and is lost when the proxy stops.

### Hit and miss

```
MISS   client --request--> proxy --request--> server
       client <--response- proxy <--response- server     (the proxy stores it)

HIT    client --request--> proxy                         (server not contacted)
       client <--response- proxy
```

**Proxy to server connection.** The client keeps one connection to the proxy,
but the proxy opens a new connection to the server for every forwarded request.
This costs a handshake per miss. In return there is no broken connection to
repair after the server restarts, and in a capture every connection to the
server port is one forwarded request.

## 7. Server down

* **Request in the cache:** answered as usual, with `proxy_cache: "hit"`.
* **Request not in the cache:** the proxy fails to connect and returns

```json
{"ok": false, "error": "Server unavailable: the request is not in the proxy cache and the server did not answer"}
```

The connection to the client stays open, and the proxy works normally again as
soon as the server is back. The proxy waits up to 3 seconds to connect and up to
20 seconds without data for the answer. The client waits 30 seconds, so it
receives this error before it gives up.
