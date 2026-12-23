# PCAP Dashboard V2

A network-traffic analysis dashboard built with Streamlit. Load a PCAP/PCAPNG file, explore capture statistics, inspect HTTP requests and responses, ask questions about the traffic in plain English using Google Gemini, and (new in V2) split the capture into flows and extract per-flow features.

## What is in this repository

| Location | Content |
|---|---|
| Repository root | The dashboard (assignment 1, extended to V2 in assignment 2) |
| [`assignment2/`](assignment2/) | The client, caching proxy and server of assignment 2, their protocol, tests and Wireshark captures. To run them see [Running the client, proxy and server](#running-the-client-proxy-and-server) |

## What is new in V2

Version 2 continues the same project as V1 (assignment 1). Everything in V1 still works; V2 adds:

- **Tab 4 - Flows:** every TCP/UDP packet is assigned to a flow, and for a selected flow the dashboard shows its client, server, times and packet count, the basic features of its first 30 packets, and extra features (see [Tab 4 - Flows](#tab-4---flows)).
- **New columns in the packets table** (`pcap_analyzer.py`): `tcp_flags` (as Wireshark prints them, e.g. `SYN, ACK`), `payload_length` (application bytes) and `flow_id`.
- **CSV export** of the features of one flow or of all flows.

No new libraries were added.

## Quick start (dashboard)

```bash
# 1. Create and activate a virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1          # Windows PowerShell
# source venv/bin/activate           # macOS / Linux

# 2. Install dependencies
python -m pip install -r requirements.txt

# 3. Run
python -m streamlit run app.py
```

Streamlit opens the app in your browser (usually http://localhost:8501).

If PowerShell blocks the activation script, run once:
`Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`

> Always use `python -m streamlit` (not plain `streamlit`). This guarantees Streamlit runs with the same Python and virtual environment your packages were installed into.

## Running the client, proxy and server

The assignment-2 programs are separate from the dashboard and are run from the `assignment2` folder. They need Python 3.10 or newer and no packages. Open a separate terminal for each program, and in each one start from the repository root:

```bash
# terminal 1 - server
cd assignment2
python server.py --host 127.0.0.1 --port 5555 --cache-size 128
```
```bash
# terminal 2 - proxy (optional)
cd assignment2
python proxy.py --listen-port 5554 --server-port 5555 --cache-size 64
```
```bash
# terminal 3 - client
cd assignment2
python client.py --host 127.0.0.1 --port 5554     # through the proxy
python client.py --host 127.0.0.1 --port 5555     # directly to the server
```

Start the server before the proxy and the client. Stop the server or the proxy with Ctrl+C.

Tests (need `pytest`):

```bash
cd assignment2
python -m pip install -r requirements.txt
python -m pytest tests/
```

One-shot client commands, the list of files and the protocol are described in [assignment2/README.md](assignment2/README.md) and [assignment2/protocol.md](assignment2/protocol.md).

To analyse our own traffic, upload a capture from `assignment2/captures/` to the dashboard and open the **Flows** tab.

## Using the app

1. In the **sidebar**, upload a `.pcap` or `.pcapng` file.
2. (Optional, for the Ask AI tab) Enter your Gemini API key - see [Gemini API key](#gemini-api-key).
3. Use the four tabs described below.

### Tab 1 - Overview

A summary of the whole capture:

- **Metrics:** total packets, duration (seconds), start time and end time.
- **Top Talkers:** the IP addresses that appear in the most packets, as a table and a bar chart.
- **Protocol distribution:** a pie chart of packets per protocol (TCP, UDP, DNS, ICMP, ARP, ...).
- **Traffic volume over time:** bytes per time bucket across the capture, as a line chart.

### Tab 2 - HTTP Transactions

Every HTTP request matched with its response:

- **Table** with the method, host, URI, source/destination, status code, response time, and the request/response frame numbers.
- **Filters:** by Method, by Status code, and a free-text search over Host/URI.
- **Counters:** how many transactions match the filters, and how many requests have no response in the capture.
- **Transaction details:** pick a transaction to see the full Request and Response headers and body side by side.
  - Binary bodies (images, archives, downloads) are shown as a short hex preview instead of unreadable characters.
  - Bodies are truncated to the first 4000 bytes.

If the capture contains no plain HTTP (for example, only HTTPS), this tab tells you so.

### Tab 3 - Ask AI

Ask questions about the capture in natural language.

- **Example questions:** click any button to send that question immediately, for example:
  - Give me a short summary of this capture.
  - What is the slowest request?
  - How many requests were sent to each host?
  - Which requests have no response?
  - Which requests returned an error status (4xx or 5xx)?
  - What are the most common HTTP methods and status codes?
  - Explain the selected transaction. (appears only when a transaction is selected in Tab 2)
- **Your own question:** type it in the box and press **Send**.
- **Include the selected transaction:** the checkbox attaches the transaction you selected in Tab 2, so you can ask about that specific stream.
- **History:** previous questions and answers stay on the page, newest first.
- **Answers always end with an "Evidence" section** listing the frame numbers and timestamps the answer relies on, so you can verify it in Wireshark.

**What the AI sees:** only structured data extracted from the capture (a summary, precomputed aggregates over all transactions, an HTTP transactions table limited to the first 400 rows, and optionally the one selected transaction). It never receives the raw PCAP file. If the data does not contain the answer, it says so instead of guessing.

### Tab 4 - Flows

General traffic analysis, for any capture (our assignment-2 captures as well as the HTTP capture of assignment 1).

**How a flow is defined.** A flow is the bidirectional 5-tuple: transport protocol (TCP/UDP) + both (IP, port) endpoints. The two endpoints are sorted before they are used as a key, so packets in both directions belong to the same flow. Packets without ports (ARP, ICMP, ...) do not belong to any flow. Flows are numbered from 1 in the order they first appear in the capture.

**Client and server.** The rules are tried in this order, and the first one that fits decides. The *Client Rule* column shows which rule was used for each flow.

| Client Rule | When it is used | Who is the client |
|---|---|---|
| `SYN` | A SYN without ACK was captured | The side that sent it |
| `SYN-ACK` | No such SYN, but a SYN-ACK was captured | The side that received it (the sender is the server) |
| `Low port` | No SYN at all, and only one side uses a port below 1024 | The other side (the low port is the server) |
| `First packet` | None of the above | The sender of the first packet |

What the tab shows:

1. **Flows table:** client and server (`IP:port`), protocol, packets, bytes, first/last frame, start/end clock time (UTC), duration and client rule (comparable to Wireshark's *Statistics > Conversations*).
2. **Select a flow** and see its details: client, server, protocol, packets, bytes, full start/end time, duration, frames and client rule.
3. **Basic features - first 30 packets:** packet size (full length, as in Wireshark), direction (`1` = client to server, `-1` = server to client) and IAT (ms since the previous packet; `0` for the first). A flow with fewer than 30 packets is padded with rows of size `0`, direction `0` and IAT `0`, and the tab shows how many rows are real packets. A bar chart shows the size of each packet in order, coloured by direction.
4. **Whole flow:** packets and bytes in each direction, and the flow duration.
5. **Extra features**, each with what it describes and why it can help to classify traffic:

| Feature | Meaning |
|---|---|
| `direction_changes` | Times the sender changes between packets that carry data (pure ACKs skipped) |
| `payload_bytes_ratio_s2c_c2s` | Application bytes server→client divided by client→server |
| `iat_mean_ms`, `iat_std_ms` | Mean and standard deviation of the time between packets |
| `max_burst_length` | Longest run of consecutive packets in the same direction |
| `tcp_handshake_complete`, `tcp_syn_count`, `tcp_rst_count`, `tcp_fin_count` | Whether SYN / SYN-ACK / ACK was seen, and counts of connection attempts, resets and closes (TCP only) |
| `json_requests_by_mode`, `json_repeated_requests`, `json_error_responses` | Application features of our assignment-2 JSON protocol: requests per `mode`, repeated identical requests and answers with `ok=false`. Possible only because the traffic is not encrypted; for other traffic they show `n/a` |

6. **Download** the features of the selected flow, or of all flows, as CSV (one row per flow: `size_1..size_30`, `dir_1..dir_30`, `iat_ms_1..iat_ms_30`, the whole-flow values and the extra features).

## Gemini API key

The Ask AI tab needs a Gemini API key. The key is **not** included in this repository - each user needs their own. A free key is available at https://aistudio.google.com/apikey.

There are three ways to provide it (listed by priority; the first one found is used):

**1. Sidebar field (easiest)**
Paste the key into the **Gemini API Key** box in the sidebar. It is hidden while typing and kept only for the running session.

**2. `.env` file**
Copy `.env.example` to `.env` (in the project folder, next to `app.py`) and fill it in:
```
GEMINI_API_KEY=your-key-here
```

**3. Environment variable**
```powershell
# Windows PowerShell
$env:GEMINI_API_KEY="your-key-here"
```
```bash
# macOS / Linux
export GEMINI_API_KEY="your-key-here"
```

Without a key, every part of the app works except the Ask AI tab, which shows a message explaining that the key is missing.

### Choosing a model

The default model is `gemini-3.8-flash`. To use another one, set `GEMINI_MODEL` in `.env` or as an environment variable:
```
GEMINI_MODEL=gemini-3.8-flash
```
Available model names are listed at https://ai.google.dev/gemini-api/docs/pricing (Flash and Flash-Lite models are quick and have a free tier; Pro models are stronger but slower).

## Project structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit UI (the four tabs and the sidebar) |
| `pcap_analyzer.py` | Packet parsing, statistics, HTTP request/response matching, flows and flow features (V2) |
| `ai_engine.py` | Builds the structured context and queries the Gemini API |
| `requirements.txt` | Python dependencies |
| `.env.example` | Template for the API key file |
| `assignment2/` | Client, proxy and server of assignment 2 (`server.py`, `proxy.py`, `client.py`, `protocol.py`), `protocol.md`, `tests/` and `captures/` |

The AI provider is isolated in the `ask_ai` function in `ai_engine.py`. To switch providers, only that function needs to change.

## Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError` (for example `dotenv` or `google`) | Install into the active environment: `python -m pip install -r requirements.txt` |
| `python -m streamlit` says Streamlit is not found | Streamlit is not installed in the active venv. Run `python -m pip install -r requirements.txt` |
| "GEMINI_API_KEY is not set" in the AI tab | Enter the key in the sidebar, or create `.env`, then restart Streamlit |
| `503 UNAVAILABLE` / "high demand" from the AI | The Gemini service is busy. Wait a moment and ask again, or set a different `GEMINI_MODEL` |
| `source venv/bin/activate` fails on Windows | Use `.\venv\Scripts\Activate.ps1` (PowerShell) or `venv\Scripts\activate.bat` (cmd) |

## Known limitations

- Encrypted HTTPS traffic is not decrypted.
- Chunked and gzip-encoded bodies are shown raw.
- HTTP bodies are truncated to 4000 bytes.
- A flow is identified only by its 5-tuple, so if the same client port is reused later for a new connection to the same server, both connections are counted as one flow. Wireshark's *Conversations* window splits them when it sees a new SYN after a RST ("TCP Port numbers reused"), so in our scenario 3 it shows the 5 failed connection attempts to the server as 5 conversations of 2 packets, while the dashboard shows one flow of 10 packets.
- The JSON application features expect one JSON message per line, as in our assignment-2 protocol.
- Only the first 400 transactions are sent to the AI as a table. Aggregates (requests per host, status codes, slowest/fastest requests) are computed over all transactions to reduce errors on large captures.
- AI answers can still be wrong. Check the "Evidence" frame numbers against the HTTP tab or Wireshark.

## Security notes

- Never commit your API key. `.env`, `venv/` and `__pycache__/` should be listed in `.gitignore`.
- If a key is ever pushed to GitHub, revoke it in AI Studio and create a new one; deleting it from the repository is not enough because it remains in the commit history.
