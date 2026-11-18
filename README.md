# PCAP Dashboard V1

A network-traffic analysis dashboard built with Streamlit. Load a PCAP/PCAPNG file, explore capture statistics, inspect HTTP requests and responses, and ask questions about the traffic in plain English using Google Gemini.

## Quick start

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

## Using the app

1. In the **sidebar**, upload a `.pcap` or `.pcapng` file.
2. (Optional, for the Ask AI tab) Enter your Gemini API key - see [Gemini API key](#gemini-api-key).
3. Use the three tabs described below.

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

The default model is `gemini-2.5-flash`. To use another one, set `GEMINI_MODEL` in `.env` or as an environment variable:
```
GEMINI_MODEL=gemini-2.5-flash
```
Available model names are listed at https://ai.google.dev/gemini-api/docs/pricing (Flash and Flash-Lite models are quick and have a free tier; Pro models are stronger but slower).

## Project structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit UI (the three tabs and the sidebar) |
| `pcap_analyzer.py` | Packet parsing, statistics, HTTP request/response matching |
| `ai_engine.py` | Builds the structured context and queries the Gemini API |
| `requirements.txt` | Python dependencies |
| `.env.example` | Template for the API key file |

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
- Only the first 400 transactions are sent to the AI as a table. Aggregates (requests per host, status codes, slowest/fastest requests) are computed over all transactions to reduce errors on large captures.
- AI answers can still be wrong. Check the "Evidence" frame numbers against the HTTP tab or Wireshark.

## Security notes

- Never commit your API key. `.env`, `venv/` and `__pycache__/` should be listed in `.gitignore`.
- If a key is ever pushed to GitHub, revoke it in AI Studio and create a new one; deleting it from the repository is not enough because it remains in the commit history.
