"""app.py - Network traffic analysis dashboard (Streamlit). Run: python -m streamlit run app.py

Version 2 adds the "Flows" tab (assignment 2, sections 11-13). The other tabs keep all
their version 1 features.
"""
import hashlib
import os
import tempfile
from functools import partial

import pandas as pd
import plotly.express as px
import streamlit as st

from ai_engine import ask_ai, build_context
from pcap_analyzer import (CLIENT_RULE_FIRST_PACKET, CLIENT_RULE_LOW_PORT, CLIENT_RULE_SYN,
                           CLIENT_RULE_SYN_ACK, CLIENT_TO_SERVER, FIRST_NON_SYSTEM_PORT,
                           FIRST_PACKETS_COUNT, PADDING_DIRECTION, SERVER_TO_CLIENT, PcapResult,
                           analyze_pcap, features_as_row, flow_features)

MAX_WARNINGS_SHOWN = 10        # more warnings than this are summarized in one line
BODY_DISPLAY_CHARS = 4000      # max characters of a request/response body shown on screen
TIMELINE_BUCKET_COUNT = 60     # the traffic-over-time chart is split into this many time buckets
MIN_BUCKET_WIDTH_SEC = 0.001   # keeps the bucket width above zero for very short captures
TABLE_ROW_HEIGHT_PX = 35       # row height of st.dataframe, used to size a table to its content
TABLE_HEADER_HEIGHT_PX = 38    # header row plus border of st.dataframe
EXAMPLE_BUTTON_COLUMNS = 2     # example questions are laid out in this many columns
FLOW_DETAIL_COLUMNS = 4        # the whole-flow numbers are shown as metrics in this many columns
DIRECTION_LABELS = {CLIENT_TO_SERVER: "Client → Server", SERVER_TO_CLIENT: "Server → Client",
                    PADDING_DIRECTION: "Padding"}
DIRECTION_COLORS = {"Client → Server": "#1f77b4", "Server → Client": "#d62728", "Padding": "#bbbbbb"}

# What each extra feature (section 13) describes and why it can help to classify traffic.
FEATURE_EXPLANATIONS = {
    "direction_changes": (
        "How many times the sender changes between packets that carry data (pure ACKs are skipped).",
        "Request/response protocols switch side after every message; streaming or bulk "
        "downloads send long one-way runs and change rarely."),
    "payload_bytes_ratio_s2c_c2s": (
        "Application bytes sent by the server divided by application bytes sent by the client.",
        "Downloads and web pages are far above 1, uploads are below 1, and small "
        "query/answer protocols stay close to 1."),
    "iat_mean_ms": (
        "Average time between two packets of the flow (whole flow), in ms.",
        "Separates interactive traffic (a person typing, long gaps) from machine-to-machine "
        "traffic (sub-millisecond gaps)."),
    "iat_std_ms": (
        "Standard deviation of the time between packets, in ms.",
        "Steady streams (audio, video) have regular timing; human-driven traffic is bursty."),
    "max_burst_length": (
        "The longest run of consecutive packets sent in the same direction.",
        "Long bursts mean bulk transfer of data; bursts of 1-2 mean short messages with "
        "acknowledgements."),
    "tcp_handshake_complete": (
        "Whether SYN, SYN-ACK and ACK were all seen in the right directions.",
        "A flow without a complete handshake is a failed or blocked connection, or a scan."),
    "tcp_syn_count": ("Number of SYN packets without ACK (connection attempts).",
                      "Several SYNs on one flow mean retries to a server that does not answer."),
    "tcp_rst_count": ("Number of packets with the RST flag.",
                      "RST answers to SYN mean the port is closed (nothing listens there)."),
    "tcp_fin_count": ("Number of packets with the FIN flag.",
                      "Two FINs show a normal, orderly close of the connection."),
    "json_requests_by_mode": (
        "Requests of our JSON protocol, counted by their mode (calc / gpt).",
        "Tells what the client used the service for. Possible only because the traffic is "
        "not encrypted; for HTTPS this feature cannot be computed."),
    "json_repeated_requests": (
        "Requests whose mode and data were already sent earlier in the same flow.",
        "Repeated questions are what a cache can save; many repeats can also mean polling."),
    "json_error_responses": (
        "Answers of our protocol with ok=false.",
        "A burst of errors points to a broken client, a server problem or misuse."),
}

st.set_page_config(page_title="PCAP Dashboard", layout="wide")

# Double-clicking a cell in st.dataframe opens a floating cell viewer: a div whose id starts with
# "gdg-overlay". It stays at a fixed place on the screen while the table scrolls, so it looks like
# a cell is wandering over the page. Hiding that div fixes this for every table in the app.
# Sorting by clicking a column header is not affected.
st.markdown('<style>div[id^="gdg-overlay"] { display: none !important; }</style>',
            unsafe_allow_html=True)

st.title("📡 Network Traffic Analysis Dashboard")


@st.cache_data(show_spinner="Analyzing capture...")
def load(data: bytes, suffix: str, digest: str) -> PcapResult:
    """Analyze an uploaded capture and return the result.

    data is the file content and suffix its extension (.pcap or .pcapng). The result is cached,
    so reruns of the page do not parse the same file again; digest identifies the content.
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as capture_file:
        capture_file.write(data)
        path = capture_file.name
    try:
        return analyze_pcap(path)
    finally:
        os.unlink(path)


def endpoint_text(ip_address: str, port: int) -> str:
    """Return "ip:port", with the IPv6 address in brackets so the port is not mixed with it."""
    return f"[{ip_address}]:{port}" if ":" in ip_address else f"{ip_address}:{port}"


def clock_time(timestamp_text: str) -> str:
    """Return only the clock part of a "YYYY-MM-DD HH:MM:SS.ffffff UTC" timestamp."""
    _, clock, _ = timestamp_text.split(" ")
    return clock


def flows_overview(flows: pd.DataFrame) -> pd.DataFrame:
    """Return a narrower flows table that fits the page: endpoints as IP:port and clock times only.

    Duration and Client Rule come before the frame numbers and the times, so that they are
    visible without scrolling sideways in a narrow window.
    """
    return pd.DataFrame({
        "Flow": flows["Flow"], "Protocol": flows["Protocol"],
        "Client": [endpoint_text(address, port)
                   for address, port in zip(flows["Client IP"], flows["Client Port"])],
        "Server": [endpoint_text(address, port)
                   for address, port in zip(flows["Server IP"], flows["Server Port"])],
        "Client Rule": flows["Client Rule"], "Duration (s)": flows["Duration (s)"],
        "Packets": flows["Packets"], "Bytes": flows["Bytes"],
        "First Frame": flows["First Frame"], "Last Frame": flows["Last Frame"],
        "Start": flows["Start Time"].map(clock_time), "End": flows["End Time"].map(clock_time),
    })


def flow_label(flows: pd.DataFrame, flow_id: int) -> str:
    """Return the text shown in the flow selector, for example '#2 · TCP 127.0.0.1:61937 → 127.0.0.1:5555'."""
    flow_row = flows.loc[flows["Flow"] == flow_id].iloc[0]
    return "#{} · {} {} → {} · {} packets".format(
        flow_row["Flow"], flow_row["Protocol"],
        endpoint_text(flow_row["Client IP"], flow_row["Client Port"]),
        endpoint_text(flow_row["Server IP"], flow_row["Server Port"]), flow_row["Packets"])


@st.cache_data(show_spinner="Computing the features of all flows...")
def all_flow_features_csv(_analysis: PcapResult, digest: str) -> bytes:
    """Return the features of every flow as CSV bytes (one row per flow).

    The leading underscore tells Streamlit not to hash the analysis object; digest (the file
    hash) identifies it instead, so the CSV is computed once per file.
    """
    feature_rows = [features_as_row(flow_row, flow_features(_analysis, int(flow_row["Flow"])))
                    for _, flow_row in _analysis.flows.iterrows()]
    return pd.DataFrame(feature_rows).to_csv(index=False).encode("utf-8")


def transaction_label(transactions: pd.DataFrame, tx_id: int) -> str:
    """Return the text shown in the transaction selector, for example '#3 · GET host/path'."""
    row = transactions.loc[transactions["ID"] == tx_id].iloc[0]
    return "#{} · {} {}{}".format(tx_id, row["Method"], row["Host"] or "", row["URI"] or "")


# ------------------------------------------------------------- FR-1: input
api_key = st.sidebar.text_input("Gemini API Key", type="password",
                                help="Get a free key at https://aistudio.google.com/apikey")
if api_key:
    os.environ["GEMINI_API_KEY"] = api_key

uploaded_file = st.sidebar.file_uploader("Upload a capture file", type=["pcap", "pcapng"])
if not uploaded_file:
    st.info("Upload a .pcap or .pcapng file in the sidebar to get started.")
    st.stop()

raw_bytes = uploaded_file.getvalue()
file_hash = hashlib.md5(raw_bytes).hexdigest()

# Clear the AI chat when a different file is loaded. The content hash is compared (not the file
# name), so a different file with the same name also resets, while a normal rerun of the same
# file (new filter, button click) keeps the chat. This must run before the "question" text box
# is created: Streamlit does not allow changing a widget's value after the widget exists in a run.
if st.session_state.get("file_hash") != file_hash:
    st.session_state["file_hash"] = file_hash
    st.session_state["history"] = []
    st.session_state["question"] = ""
    st.session_state["auto_send"] = False

try:
    analysis = load(raw_bytes, os.path.splitext(uploaded_file.name)[1], file_hash)
except Exception as error:
    st.error(f"Could not analyze the file: {error}")
    st.stop()

for warning in analysis.warnings[:MAX_WARNINGS_SHOWN]:
    st.warning(warning)
if len(analysis.warnings) > MAX_WARNINGS_SHOWN:
    st.warning(f"... and {len(analysis.warnings) - MAX_WARNINGS_SHOWN} more warnings.")

summary, packets, transactions = analysis.summary, analysis.packets, analysis.transactions
tab_overview, tab_http, tab_ai, tab_flows = st.tabs(
    ["📊 Overview", "🌐 HTTP Transactions", "🤖 Ask AI", "🔀 Flows"])

# ------------------------------------------------------------- FR-2..FR-4
with tab_overview:
    packets_col, duration_col, start_col, end_col = st.columns(4)
    packets_col.metric("Total packets", f"{summary['total_packets']:,}")
    duration_col.metric("Duration (seconds)", summary["duration_sec"])
    # Text and not st.metric: a metric cuts a full timestamp with "..." in a narrow window.
    start_col.markdown(f"Start time  \n**{summary['start_time']}**")
    end_col.markdown(f"End time  \n**{summary['end_time']}**")

    left, right = st.columns(2)
    with left:
        st.subheader("Top Talkers")
        top_talkers = pd.DataFrame(summary["top_talkers"], columns=["IP", "Packets"])
        st.dataframe(top_talkers, width="stretch", hide_index=True)
        talkers_chart = px.bar(top_talkers, x="IP", y="Packets", title="Top Talkers")
        st.plotly_chart(talkers_chart, width="stretch")
    with right:
        st.subheader("Protocol distribution")
        protocol_counts = pd.DataFrame(list(summary["protocols"].items()), columns=["Protocol", "Packets"])
        st.plotly_chart(px.pie(protocol_counts, names="Protocol", values="Packets"), width="stretch")

    st.subheader("Traffic volume over time")
    bucket_width_sec = max(summary["duration_sec"] / TIMELINE_BUCKET_COUNT, MIN_BUCKET_WIDTH_SEC)
    bucketed_packets = packets.assign(
        bucket=((packets["time"] - summary["start_epoch"]) // bucket_width_sec) * bucket_width_sec)
    timeline = bucketed_packets.groupby("bucket", as_index=False)["length"].sum()
    timeline.columns = ["Seconds from start", "Bytes"]
    st.plotly_chart(px.line(timeline, x="Seconds from start", y="Bytes"), width="stretch")

# ------------------------------------------------------------- FR-5..FR-7
selected_id = None
with tab_http:
    if transactions.empty:
        st.info("No HTTP transactions were found in the capture (the traffic may be encrypted - HTTPS).")
    else:
        method_col, status_col, search_col = st.columns(3)
        methods = method_col.multiselect("Method", sorted(transactions["Method"].dropna().unique()))
        statuses = status_col.multiselect("Status", sorted(transactions["Status"].dropna().astype(int).unique()))
        search_text = search_col.text_input("Search Host/URI")
        view = transactions
        if methods:
            view = view[view["Method"].isin(methods)]
        if statuses:
            view = view[view["Status"].isin(statuses)]
        if search_text:
            search_mask = view["Host"].fillna("").str.contains(search_text, case=False) | \
                view["URI"].fillna("").str.contains(search_text, case=False)
            view = view[search_mask]
        st.caption(f"{len(view)} of {len(transactions)} transactions · "
                   f"{summary['unanswered_requests']} requests without a response")
        st.dataframe(view, width="stretch", hide_index=True)

        if len(view):
            st.subheader("Transaction details")
            selected_id = st.selectbox(
                "Select a transaction", view["ID"].tolist(),
                format_func=partial(transaction_label, transactions))
            detail = analysis.tx_details[selected_id]
            request_col, response_col = st.columns(2)
            with request_col:
                st.markdown("**Request**")
                st.code(detail["req_head"], language="http")
                if detail["req_body"]:
                    st.code(detail["req_body"][:BODY_DISPLAY_CHARS])
            with response_col:
                st.markdown("**Response**")
                if detail["resp_head"]:
                    st.code(detail["resp_head"], language="http")
                    if detail["resp_body"]:
                        st.code(detail["resp_body"][:BODY_DISPLAY_CHARS])
                else:
                    st.warning("No response was found for this request.")

# ------------------------------------------------------------- FR-8..FR-11
with tab_ai:
    st.caption("The AI receives only the structured data extracted from the capture - not the PCAP file itself.")
    include_selected = st.checkbox("Include the transaction selected in the HTTP tab (for questions about that stream)",
                                   value=True, disabled=selected_id is None)

    # Clickable example questions: clicking one fills the box and sends it immediately.
    st.markdown("**Example questions**")
    examples = [
        "Give me a short summary of this capture.",
        "What is the slowest request?",
        "How many requests were sent to each host?",
        "Which requests have no response?",
        "Which requests returned an error status (4xx or 5xx)?",
        "What are the most common HTTP methods and status codes?",
    ]
    if selected_id is not None and include_selected:
        examples.append("Explain the selected transaction.")

    def _use_example(text: str) -> None:
        """Button callback: put the example text in the question box and ask for auto-send."""
        st.session_state["question"] = text
        st.session_state["auto_send"] = True

    example_cols = st.columns(EXAMPLE_BUTTON_COLUMNS)
    for example_index, example_text in enumerate(examples):
        example_cols[example_index % EXAMPLE_BUTTON_COLUMNS].button(
            example_text, key=f"example_{example_index}", on_click=_use_example,
            args=(example_text,), width="stretch")

    question = st.text_input("Ask a question about the traffic", key="question",
                             placeholder="What is the slowest request? How many requests were sent to example.com?")
    send_clicked = st.button("Send", type="primary")
    auto_send = st.session_state.pop("auto_send", False)
    if (send_clicked or auto_send) and question.strip():
        selected_detail = analysis.tx_details.get(selected_id) if (include_selected and selected_id) else None
        context = build_context(summary, transactions, selected_detail, selected_id)
        with st.spinner("Thinking..."):
            answer = ask_ai(question, context)
        st.session_state.history.insert(0, (question, answer))
    for past_question, past_answer in st.session_state.history:
        st.markdown(f"**❓ {past_question}**")
        st.markdown(past_answer)
        st.divider()

# ------------------------------------------------------------- Version 2: flows (sections 11-13)
with tab_flows:
    flows = analysis.flows
    if flows.empty:
        st.info("No TCP or UDP flows were found in the capture.")
    else:
        st.caption(
            "A flow is identified by its 5-tuple without direction: protocol + both (IP, port) "
            "endpoints. Packets in both directions belong to the same flow.")
        st.caption(
            "Who is the client? The first rule that fits decides, and the 'Client Rule' column shows "
            f"which one it was. {CLIENT_RULE_SYN}: the client sent a SYN without ACK. "
            f"{CLIENT_RULE_SYN_ACK}: no such SYN in the capture, so the side that sent SYN-ACK is the "
            f"server. {CLIENT_RULE_LOW_PORT}: only one side uses a port below {FIRST_NON_SYSTEM_PORT}, "
            f"and it is the server. {CLIENT_RULE_FIRST_PACKET}: otherwise the client is the sender of "
            "the first packet.")
        st.subheader(f"Flows ({len(flows)})")
        st.dataframe(flows_overview(flows), width="stretch", hide_index=True)
        st.caption("Start and End are UTC clock times; the full date is shown in Flow details.")

        selected_flow = st.selectbox(
            "Select a flow", flows["Flow"].tolist(),
            format_func=partial(flow_label, flows))
        flow_row = flows.loc[flows["Flow"] == selected_flow].iloc[0]
        features = flow_features(analysis, int(selected_flow))

        # Section 11: details of the selected flow
        st.subheader("Flow details")
        # A two-column table instead of metric cards, so long IPv6 addresses and full
        # timestamps are shown whole and not cut with "...".
        flow_details = pd.DataFrame({
            "Field": ["Client", "Server", "Protocol", "Packets", "Bytes", "Start time", "End time",
                      "Duration (s)", "Frames", "Client rule"],
            "Value": [endpoint_text(flow_row["Client IP"], flow_row["Client Port"]),
                      endpoint_text(flow_row["Server IP"], flow_row["Server Port"]),
                      flow_row["Protocol"], int(flow_row["Packets"]), int(flow_row["Bytes"]),
                      flow_row["Start Time"], flow_row["End Time"], flow_row["Duration (s)"],
                      f"{flow_row['First Frame']}-{flow_row['Last Frame']}", flow_row["Client Rule"]],
        })
        st.table(flow_details.astype({"Value": str}).set_index("Field"))

        # Section 12: basic features
        st.subheader(f"Basic features: first {FIRST_PACKETS_COUNT} packets")
        st.caption(
            f"Size = full packet length, as in Wireshark. Direction: {CLIENT_TO_SERVER} = client to "
            f"server, {SERVER_TO_CLIENT} = server to client. IAT = time since the previous packet of "
            f"the flow (0 for the first packet). A flow with fewer than {FIRST_PACKETS_COUNT} packets "
            f"is padded with rows of size 0, direction {PADDING_DIRECTION} and IAT 0, so every flow "
            f"has a vector of the same length. This flow has {features.real_packet_count} real "
            f"packet(s) in its first {FIRST_PACKETS_COUNT}.")
        first_packets = features.first_packets
        size_chart = px.bar(
            first_packets.assign(Side=first_packets["Direction"].map(DIRECTION_LABELS)),
            x="Packet", y="Size (bytes)", color="Side", color_discrete_map=DIRECTION_COLORS,
            hover_data=["Frame", "IAT (ms)", "TCP Flags"],
            title=f"Packet size in order (first {FIRST_PACKETS_COUNT} packets)")
        st.plotly_chart(size_chart, width="stretch")
        # Tall enough to show all rows, so the padding rows are visible without inner scrolling.
        first_packets_height = TABLE_HEADER_HEIGHT_PX + TABLE_ROW_HEIGHT_PX * len(first_packets)
        st.dataframe(first_packets, width="stretch", height=first_packets_height, hide_index=True)

        st.markdown("**Whole flow**")
        basic = features.basic
        basic_cols = st.columns(FLOW_DETAIL_COLUMNS)
        basic_cols[0].metric("Packets client → server", basic["packets_client_to_server"])
        basic_cols[1].metric("Packets server → client", basic["packets_server_to_client"])
        basic_cols[2].metric("Bytes client → server", basic["bytes_client_to_server"])
        basic_cols[3].metric("Bytes server → client", basic["bytes_server_to_client"])
        st.metric("Flow duration (seconds)", basic["duration_sec"])

        # Section 13: extra features with their explanation
        st.subheader("Extra features")
        extra_values = pd.DataFrame({"Feature": list(features.extra.keys()),
                                     "Value": ["n/a" if value is None else str(value)
                                               for value in features.extra.values()]})
        st.table(extra_values.set_index("Feature"))
        st.markdown("**What each feature describes and why it helps to classify traffic**")
        st.markdown("\n".join(f"- `{name}`: {what} *Why:* {why}"
                               for name, (what, why) in FEATURE_EXPLANATIONS.items()))

        flow_csv = pd.DataFrame([features_as_row(flow_row, features)]).to_csv(index=False)
        download_col, download_all_col = st.columns(2)
        download_col.download_button("Download features of this flow (CSV)", flow_csv,
                                      file_name=f"flow_{selected_flow}_features.csv",
                                      mime="text/csv", width="stretch")
        download_all_col.download_button("Download features of all flows (CSV)",
                                         all_flow_features_csv(analysis, file_hash),
                                         file_name="all_flow_features.csv", mime="text/csv",
                                         width="stretch")
