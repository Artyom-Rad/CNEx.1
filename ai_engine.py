"""ai_engine.py - AI query engine (FR-8..FR-11).

Only extracted structured data (summary + transactions table + precomputed aggregates)
is sent to the AI, never the raw PCAP file. The API key is read from the GEMINI_API_KEY
environment variable (or GOOGLE_API_KEY). AI provider: Google Gemini.
"""
from __future__ import annotations

import json
import os
import time

import pandas as pd
from google import genai
from google.genai import types

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

FALLBACK_MODEL = "gemini-3.5-flash-lite"
MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
MAX_TX_ROWS = 400            # transactions table rows sent to the AI (aggregates cover all rows)
MAX_DETAIL_CHARS = 6000      # max characters of the selected transaction sent to the AI
SLOWEST_COUNT = 5            # how many slowest requests are listed in the aggregates
FASTEST_COUNT = 1            # how many fastest requests are listed in the aggregates
JSON_INDENT = 1

# AI call settings
MAX_AI_ATTEMPTS = 3          # tries per model for temporary errors, before moving on
MAX_OUTPUT_TOKENS = 4096     # on 2.5+ models, "thinking" tokens count toward this limit, so it is high
AI_TEMPERATURE = 0           # 0 = most repeatable answers
BACKOFF_BASE_SEC = 2         # wait BACKOFF_BASE_SEC ** attempt seconds between tries: 1s, 2s, 4s
TRANSIENT_STATUS_CODES = (429, 500, 503)   # rate limit / server error: worth retrying
TRANSIENT_ERROR_MARKERS = ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")

SYSTEM_PROMPT = """You are a network-traffic analysis assistant.
You receive ONLY structured data extracted from a PCAP file: a summary, precomputed
aggregates, an HTTP transactions table, and optionally the full details of one selected transaction.

Rules:
1. Answer ONLY from the provided data. If the data does not contain the answer, say so explicitly.
2. Never guess or invent values. For counting/min/max questions, prefer the PRECOMPUTED AGGREGATES
   section; otherwise compute carefully from the table.
3. EVERY answer must end with an "Evidence" section listing the exact Frame numbers
   (Request Frame / Response Frame) and/or timestamps the answer relies on.
4. A missing Status/Response Time means the request had no matching response in the capture.
5. Answer in the same language as the user's question. Be concise."""


def _aggregates(transactions: pd.DataFrame) -> dict:
    """Compute counts and slowest/fastest requests over ALL transactions.

    These are calculated here, not by the AI, so counting and min/max answers stay exact
    even when the table sent to the AI is cut to MAX_TX_ROWS rows.
    """
    if transactions.empty:
        return {"note": "no HTTP transactions found"}
    aggregates = {
        "requests_per_host": transactions["Host"].fillna("(no Host header)").value_counts().to_dict(),
        "requests_per_method": transactions["Method"].value_counts().to_dict(),
        "status_code_counts": transactions["Status"].dropna().astype(int).value_counts().to_dict(),
        "unanswered_requests": int(transactions["Status"].isna().sum()),
    }
    timed_rows = transactions.dropna(subset=["Response Time (ms)"])
    if not timed_rows.empty:
        detail_columns = ["ID", "Method", "Host", "URI", "Status", "Response Time (ms)",
                          "Request Frame", "Response Frame"]
        aggregates["slowest_5"] = timed_rows.nlargest(
            SLOWEST_COUNT, "Response Time (ms)")[detail_columns].to_dict("records")
        aggregates["fastest_1"] = timed_rows.nsmallest(
            FASTEST_COUNT, "Response Time (ms)")[detail_columns].to_dict("records")
    return aggregates


def build_context(summary: dict, transactions: pd.DataFrame, selected: dict | None = None,
                  selected_id: int | None = None) -> str:
    """Build the text the AI receives: capture summary, aggregates, transactions table and,
    optionally, the details of the transaction selected in the UI (selected / selected_id).

    Returns one string; the raw PCAP file is never part of it.
    """
    summary_for_ai = {key: value for key, value in summary.items()
                      if key not in ("start_epoch", "end_epoch")}   # raw epoch floats add nothing
    parts = [
        "## CAPTURE SUMMARY\n" + json.dumps(summary_for_ai, ensure_ascii=False, default=str, indent=JSON_INDENT),
        "## PRECOMPUTED AGGREGATES (computed over ALL transactions)\n"
        + json.dumps(_aggregates(transactions), ensure_ascii=False, default=str, indent=JSON_INDENT),
    ]
    shown_rows = transactions.head(MAX_TX_ROWS)
    truncation_note = "" if len(transactions) <= MAX_TX_ROWS \
        else f" (first {MAX_TX_ROWS} of {len(transactions)} rows)"
    parts.append(f"## HTTP TRANSACTIONS TABLE{truncation_note}\n" + shown_rows.to_csv(index=False))
    if selected:
        selected_json = json.dumps({"transaction_id": selected_id, **selected},
                                   ensure_ascii=False, indent=JSON_INDENT)
        parts.append("## SELECTED TRANSACTION DETAILS\n" + selected_json[:MAX_DETAIL_CHARS])
    return "\n\n".join(parts)


def _is_transient(error: Exception) -> bool:
    """Return True for temporary errors (rate limit, overload) that may succeed on a retry."""
    code = getattr(error, "code", None)
    text = str(error)
    return code in TRANSIENT_STATUS_CODES or any(marker in text for marker in TRANSIENT_ERROR_MARKERS)


def ask_ai(question: str, context: str) -> str:
    """Ask Gemini a question about the capture and return the answer as text.

    context is the string made by build_context(). Temporary errors are retried with a
    growing wait, and FALLBACK_MODEL is used if MODEL keeps failing. Never raises: every
    problem (missing API key, blocked answer, service error) comes back as a message
    starting with a warning sign.
    """
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        return "⚠️ The GEMINI_API_KEY environment variable is not set. See the README for instructions."
    try:
        client = genai.Client(api_key=api_key)
        config = types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT, temperature=AI_TEMPERATURE,
            max_output_tokens=MAX_OUTPUT_TOKENS)
        contents = f"{context}\n\n## QUESTION\n{question}"

        last_error = None
        models = list(dict.fromkeys([MODEL, FALLBACK_MODEL]))   # main model first, then fallback
        for model_index, model in enumerate(models):
            for attempt in range(MAX_AI_ATTEMPTS):
                try:
                    response = client.models.generate_content(
                        model=model, contents=contents, config=config)
                    if response.text:
                        return response.text
                    return "⚠️ The AI returned no answer (it may have been blocked by safety filters). Try rephrasing."
                except Exception as attempt_error:
                    if not _is_transient(attempt_error):
                        raise
                    last_error = attempt_error
                    is_final_try = model_index == len(models) - 1 and attempt == MAX_AI_ATTEMPTS - 1
                    if not is_final_try:                              # nothing left to retry: do not wait
                        time.sleep(BACKOFF_BASE_SEC ** attempt)
        return ("⚠️ The AI service is busy right now. Please try again in a minute. "
                f"({last_error})")
    except Exception as error:
        return f"⚠️ Error calling the AI: {error}"
