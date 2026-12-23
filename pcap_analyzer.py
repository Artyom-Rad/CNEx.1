"""pcap_analyzer.py - Extracts data and HTTP transactions from PCAP / PCAPNG files (FR-1..FR-7).

Version 2 adds flows: every TCP/UDP packet gets a flow number, and flow_features() computes
the features of one flow (assignment 2, sections 11-13).

Note: HTTP analysis relies on simple TCP segment reassembly (no chunked/gzip decoding, no HTTPS decryption).
"""
from __future__ import annotations

import json
import statistics
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

import pandas as pd
from scapy.all import ARP, DNS, ICMP, IP, TCP, UDP, Ether, IPv6, Packet, PcapReader, Raw

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
HTTP_HEADER_END = b"\r\n\r\n"   # blank line that separates HTTP headers from the body
BODY_LIMIT = 4000               # max number of body bytes stored per message
TOP_TALKERS_COUNT = 10          # how many IP addresses are listed as top talkers
MS_PER_SECOND = 1000
RESPONSE_TIME_DECIMALS = 3      # response time is stored in ms, rounded to microseconds
DURATION_DECIMALS = 6           # capture duration is stored in seconds, rounded to microseconds

# Heuristics used by _text() to decide whether a body is text or binary
TEXT_SAMPLE_BYTES = 1024        # only the first bytes are inspected
HEX_PREVIEW_BYTES = 64          # how many bytes are shown for binary bodies
BINARY_RATIO_THRESHOLD = 0.05   # more than 5% control characters => binary
NUL_BYTE = b"\x00"
TAB_BYTE = 9                    # bytes 9..13 are whitespace (tab, LF, VT, FF, CR) and count as text
LAST_WHITESPACE_BYTE = 13
FIRST_PRINTABLE_BYTE = 32       # bytes below this (except whitespace) are control characters

# (source IP, source port, destination IP, destination port): one direction of a TCP connection
DirectionKey = tuple[str, int, str, int]

# ---- Flows (version 2)
# A flow is identified by its 5-tuple without direction: transport protocol + both (IP, port)
# endpoints, sorted, so that packets in both directions land in the same flow.
FlowKey = tuple[str, str, int, str, int]
Endpoint = tuple[str, int]                  # (IP, port)
FIRST_PACKETS_COUNT = 30                    # the basic features look at the first 30 packets of a flow
CLIENT_TO_SERVER = 1                        # direction values used in the features
SERVER_TO_CLIENT = -1
PADDING_DIRECTION = 0                       # direction of a padding row (flow had fewer packets)
PADDING_VALUE = 0                           # size and IAT of a padding row
# How the client of a flow was found. The rules are tried in this order.
CLIENT_RULE_SYN = "SYN"                     # client = side that sent SYN without ACK
CLIENT_RULE_SYN_ACK = "SYN-ACK"             # server = side that sent SYN with ACK
CLIENT_RULE_LOW_PORT = "Low port"           # server = the only side with a port below 1024
CLIENT_RULE_FIRST_PACKET = "First packet"   # none of the above: client = sender of the first packet
FIRST_NON_SYSTEM_PORT = 1024                # ports below this are reserved for well-known services
FEATURE_DECIMALS = 3                        # rounding of ms values and ratios in the features
JSON_LINE_SEPARATOR = b"\n"                 # our assignment-2 protocol: one JSON message per line
# TCP flag bits, in the order Wireshark prints them ("SYN, ACK", "FIN, ACK", "RST, ACK")
TCP_FLAG_NAMES = (("FIN", 0x01), ("SYN", 0x02), ("RST", 0x04), ("PSH", 0x08),
                  ("ACK", 0x10), ("URG", 0x20), ("ECE", 0x40), ("CWR", 0x80))
UDP_HEADER_BYTES = 8
IPV4_HEADER_WORD_BYTES = 4                  # IHL and TCP data offset are counted in 4-byte words


@dataclass
class PcapResult:
    """Everything extracted from one capture file, returned by analyze_pcap()."""
    packets: pd.DataFrame     # one row per packet: frame, time, length, src, dst, sport, dport, protocol
    transactions: pd.DataFrame  # one row per HTTP request (with its response, if one was found)
    tx_details: dict          # tx_id -> dict with headers and full content
    summary: dict             # totals, start/end time, duration, top talkers, protocol counts
    warnings: list = field(default_factory=list)  # human-readable problems found while reading
    flows: pd.DataFrame = field(default_factory=pd.DataFrame)  # one row per TCP/UDP flow (version 2)
    payloads: dict = field(default_factory=dict)  # frame -> (TCP seq or None, payload bytes), for app features


@dataclass
class FlowFeatures:
    """Features of one flow, returned by flow_features()."""
    first_packets: pd.DataFrame   # FIRST_PACKETS_COUNT rows: size, direction, IAT (padded if needed)
    real_packet_count: int        # how many of those rows are real packets (the rest is padding)
    basic: dict                   # packets / bytes per direction and duration of the whole flow
    extra: dict                   # our additional features (section 13)


# ---------------------------------------------------------------- HTTP state
class _HttpState:
    """Rebuilds HTTP requests/responses from TCP payloads and pairs them into transactions.

    Packets are fed one by one, in capture order, through feed(). Call flush() after the
    last packet so that a message still being assembled is not lost.
    """

    def __init__(self) -> None:
        """Create empty reassembly buffers and an empty transaction list."""
        self.buffers = {}       # direction_key -> {"frame","time","data"} message being assembled
        self.last_msg = {}      # direction_key -> (transaction, field_name) message that gets the body continuation
        self.pending = {}       # direction_key of the request -> deque of requests still waiting for a response
        self.txs = []           # all transactions, in the order their request was seen
        self.unmatched_responses = 0
        self.seen = set()       # (direction_key, seq) - filters out retransmissions

    def feed(self, frame: int, timestamp: float, src: str, sport: int, dst: str,
             dport: int, seq: int, payload: bytes) -> bool:
        """Add one TCP payload to the HTTP reassembly.

        Takes the frame number, capture time, endpoints, TCP sequence number and payload.
        Returns True if the payload belongs to an HTTP message that is being assembled
        (so the packet can be labelled "HTTP"), otherwise False.
        """
        direction_key = (src, sport, dst, dport)
        # A retransmitted segment has the same sequence number as the original. Skipping it
        # avoids appending the same bytes twice (or creating a duplicate request).
        if (direction_key, seq) in self.seen:
            return False
        self.seen.add((direction_key, seq))

        starts_new = payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/")
        buffer = self.buffers.get(direction_key)
        if starts_new:
            if buffer:
                # The previous message in this direction never got its blank line; close it first
                self._finalize(direction_key, buffer)
            buffer = {"frame": frame, "time": timestamp, "data": payload}
            self.buffers[direction_key] = buffer
        elif buffer:
            # Headers are split over several TCP segments: keep appending until the blank line
            buffer["data"] += payload
        else:
            last_message = self.last_msg.get(direction_key)       # continuation of a previous message body
            if last_message:
                transaction, field_name = last_message
                room = BODY_LIMIT - len(transaction[field_name])
                if room > 0:
                    transaction[field_name] += payload[:room]
            return False

        if HTTP_HEADER_END in buffer["data"]:
            self._finalize(direction_key, buffer)
        return True

    def flush(self) -> None:
        """Finish every message that is still being assembled (call after the last packet)."""
        for direction_key, buffer in list(self.buffers.items()):
            self._finalize(direction_key, buffer)

    def _finalize(self, direction_key: DirectionKey, buffer: dict) -> None:
        """Parse one fully received message head (and the start of its body).

        A request becomes a new transaction. A response is attached to the oldest request
        of the opposite direction that is still waiting for an answer.
        """
        self.buffers.pop(direction_key, None)
        head_bytes, _separator, body_bytes = buffer["data"].partition(HTTP_HEADER_END)
        lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
        start_line = lines[0].strip()
        if not start_line:
            return
        headers = {}
        for header_line in lines[1:]:
            if ":" in header_line:
                name, value = header_line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        head_text = "\r\n".join(lines)
        body_bytes = body_bytes[:BODY_LIMIT]
        src, sport, dst, dport = direction_key

        if start_line.startswith("HTTP/"):
            parts = start_line.split(" ", 2)
            try:
                status = int(parts[1])
            except (IndexError, ValueError):
                status = None
            reason = parts[2] if len(parts) > 2 else ""
            # A response travels in the opposite direction of its request, so look up the
            # reversed endpoints. HTTP/1.x answers requests in order, hence the FIFO queue.
            queue = self.pending.get((dst, dport, src, sport))
            if not queue:
                self.unmatched_responses += 1
                return
            transaction = queue.popleft()
            transaction.update(
                resp_frame=buffer["frame"], resp_time=buffer["time"], status=status,
                reason=reason, resp_head=head_text, resp_body=body_bytes,
                response_time_ms=round((buffer["time"] - transaction["req_time"]) * MS_PER_SECOND,
                                       RESPONSE_TIME_DECIMALS))
            self.last_msg[direction_key] = (transaction, "resp_body")
        else:
            parts = start_line.split(" ")
            transaction = dict(
                id=len(self.txs) + 1, method=parts[0],
                uri=parts[1] if len(parts) > 1 else None,
                host=headers.get("host"),
                src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport,
                req_frame=buffer["frame"], req_time=buffer["time"],
                req_head=head_text, req_body=body_bytes,
                resp_frame=None, resp_time=None, status=None, reason=None,
                resp_head=None, resp_body=b"", response_time_ms=None)
            self.txs.append(transaction)
            self.pending.setdefault(direction_key, deque()).append(transaction)
            self.last_msg[direction_key] = (transaction, "req_body")


# ---------------------------------------------------------------- flows (version 2)
class _FlowTracker:
    """Gives every TCP/UDP packet a flow number and remembers who started each flow.

    Packets are fed in capture order through assign(). Flow numbers start at 1, in the
    order in which each flow was first seen.
    """

    def __init__(self) -> None:
        """Start with no flows."""
        self.flow_ids: dict[FlowKey, int] = {}
        self.flows: list[dict] = []     # index flow_id - 1 -> protocol, first packet, SYN, SYN-ACK

    def assign(self, transport: str, src: str, sport: int, dst: str, dport: int,
               flags: str) -> int:
        """Return the flow number of a packet, creating a new flow for an unseen 5-tuple."""
        lower_endpoint, higher_endpoint = sorted([(src, sport), (dst, dport)])
        flow_key = (transport, *lower_endpoint, *higher_endpoint)
        flow_id = self.flow_ids.get(flow_key)
        if flow_id is None:
            flow_id = len(self.flows) + 1
            self.flow_ids[flow_key] = flow_id
            self.flows.append(dict(protocol=transport, first_src=(src, sport),
                                   first_dst=(dst, dport), syn_src=None, syn_dst=None,
                                   syn_ack_src=None, syn_ack_dst=None))
        flow = self.flows[flow_id - 1]
        flag_names = flags.split(", ")
        # The first SYN without ACK is the connection request, so its sender is the client.
        if flow["syn_src"] is None and "SYN" in flag_names and "ACK" not in flag_names:
            flow["syn_src"], flow["syn_dst"] = (src, sport), (dst, dport)
        # Only a server answers with SYN-ACK. It is used if the SYN itself was not captured.
        if flow["syn_ack_src"] is None and "SYN" in flag_names and "ACK" in flag_names:
            flow["syn_ack_src"], flow["syn_ack_dst"] = (src, sport), (dst, dport)
        return flow_id

    def client_and_server(self, flow_id: int) -> tuple[Endpoint, Endpoint, str]:
        """Return (client endpoint, server endpoint, rule used) for one flow.

        The rules go from the most to the least certain; the first one that fits decides.
        """
        flow = self.flows[flow_id - 1]
        if flow["syn_src"] is not None:
            return flow["syn_src"], flow["syn_dst"], CLIENT_RULE_SYN
        if flow["syn_ack_src"] is not None:
            return flow["syn_ack_dst"], flow["syn_ack_src"], CLIENT_RULE_SYN_ACK

        first_src, first_dst = flow["first_src"], flow["first_dst"]
        src_has_low_port = first_src[1] < FIRST_NON_SYSTEM_PORT
        dst_has_low_port = first_dst[1] < FIRST_NON_SYSTEM_PORT
        if src_has_low_port != dst_has_low_port:
            client, server = (first_dst, first_src) if src_has_low_port else (first_src, first_dst)
            return client, server, CLIENT_RULE_LOW_PORT
        return first_src, first_dst, CLIENT_RULE_FIRST_PACKET


def _tcp_flags(tcp_layer: TCP) -> str:
    """Return the TCP flags of a packet as Wireshark shows them, for example "SYN, ACK"."""
    flag_bits = int(tcp_layer.flags)
    return ", ".join(name for name, bit in TCP_FLAG_NAMES if flag_bits & bit)


def _payload_length(packet: Packet) -> int:
    """Return the number of application bytes carried by a TCP/UDP packet.

    For IPv4 it is computed from the length fields of the headers, so Ethernet padding
    (zeros added to very short frames) is not counted as data.
    """
    if packet.haslayer(TCP):
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            return max(ip_layer.len - ip_layer.ihl * IPV4_HEADER_WORD_BYTES
                       - packet[TCP].dataofs * IPV4_HEADER_WORD_BYTES, 0)
        return len(packet[Raw].load) if packet.haslayer(Raw) else 0
    if packet.haslayer(UDP):
        return max(packet[UDP].len - UDP_HEADER_BYTES, 0)
    return 0


# ---------------------------------------------------------------- packets
def _addrs(packet: Packet) -> tuple[str, str]:
    """Return (source, destination) of a packet: IPv4, IPv6, ARP or MAC addresses, in that order of preference."""
    if packet.haslayer(IP):
        return packet[IP].src, packet[IP].dst
    if packet.haslayer(IPv6):
        return packet[IPv6].src, packet[IPv6].dst
    if packet.haslayer(ARP):
        return packet[ARP].psrc, packet[ARP].pdst
    if packet.haslayer(Ether):
        return packet[Ether].src, packet[Ether].dst
    return "N/A", "N/A"


def _process_packet(idx: int, packet: Packet, http_state: _HttpState,
                    flow_tracker: _FlowTracker, payloads: dict) -> dict:
    """Turn one scapy packet into a row for the packets table.

    idx is the 1-based frame number. TCP payloads are also fed to http_state, and a packet
    that carries part of an HTTP message gets the protocol label "HTTP". TCP/UDP packets get
    a flow number from flow_tracker, and their payload is kept in payloads for the
    application-layer features.
    """
    timestamp = float(packet.time)
    src, dst = _addrs(packet)
    sport = dport = None
    protocol = "Other"
    tcp_flags, flow_id = "", None
    payload_length = _payload_length(packet)
    if packet.haslayer(TCP):
        sport, dport, protocol = packet[TCP].sport, packet[TCP].dport, "TCP"
        tcp_flags = _tcp_flags(packet[TCP])
        flow_id = flow_tracker.assign("TCP", src, sport, dst, dport, tcp_flags)
        if packet.haslayer(Raw):
            payload = bytes(packet[Raw].load)[:payload_length]
            if payload:
                payloads[idx] = (packet[TCP].seq, payload)
            if payload and http_state.feed(idx, timestamp, src, sport, dst, dport, packet[TCP].seq, payload):
                protocol = "HTTP"
    elif packet.haslayer(UDP):
        sport, dport = packet[UDP].sport, packet[UDP].dport
        protocol = "DNS" if packet.haslayer(DNS) else "UDP"
        flow_id = flow_tracker.assign("UDP", src, sport, dst, dport, tcp_flags)
        payload = bytes(packet[UDP].payload)[:payload_length]
        if payload:
            payloads[idx] = (None, payload)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    elif packet.haslayer(ARP):
        protocol = "ARP"
    else:
        protocol = packet.lastlayer().name or "Other"
    return dict(frame=idx, time=timestamp, length=len(packet), src=src, dst=dst,
                sport=sport, dport=dport, protocol=protocol,
                tcp_flags=tcp_flags, payload_length=payload_length, flow_id=flow_id)


def _fmt(epoch_seconds: float) -> str:
    """Format a Unix timestamp as a UTC string with microseconds."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")


def _text(raw_bytes: bytes) -> str:
    """Return a body as displayable text.

    Binary content (images, archives, ...) is replaced by a short note and a hex preview,
    because decoding it would show unreadable characters.
    """
    if not raw_bytes:
        return ""
    sample = raw_bytes[:TEXT_SAMPLE_BYTES]
    # Binary if it contains NUL bytes, or many non-printable control characters
    non_text = sum(1 for byte in sample
                   if byte < TAB_BYTE or (LAST_WHITESPACE_BYTE < byte < FIRST_PRINTABLE_BYTE))
    if NUL_BYTE in sample or non_text / len(sample) > BINARY_RATIO_THRESHOLD:
        hex_preview = " ".join(f"{byte:02x}" for byte in raw_bytes[:HEX_PREVIEW_BYTES])
        return (f"[Binary content, {len(raw_bytes)} bytes stored - not displayed as text]\n"
                f"First {HEX_PREVIEW_BYTES} bytes (hex): {hex_preview}")
    return raw_bytes.decode("utf-8", errors="replace")


# ---------------------------------------------------------------- public API
def analyze_pcap(path: str) -> PcapResult:
    """Read a PCAP/PCAPNG file and return its statistics and HTTP transactions.

    A corrupt packet is skipped and a truncated file is read as far as possible; both add a
    message to PcapResult.warnings. Raises ValueError if no packet could be read at all.
    """
    rows, warnings = [], []
    http_state = _HttpState()
    flow_tracker = _FlowTracker()
    payloads = {}
    try:
        with PcapReader(path) as reader:
            for idx, packet in enumerate(reader, start=1):
                try:
                    rows.append(_process_packet(idx, packet, http_state, flow_tracker, payloads))
                except Exception as error:  # a single corrupt packet - keep going
                    warnings.append(f"Packet {idx} skipped: {error}")
    except Exception as error:  # corrupt / truncated file - use what was read
        warnings.append(f"Error reading the file (it may be corrupt or truncated): {error}")
    http_state.flush()

    if not rows:
        raise ValueError("No packets could be read from the file. Make sure it is a valid PCAP/PCAPNG file.")

    packets = pd.DataFrame(rows)
    packets["flow_id"] = packets["flow_id"].astype("Int64")   # nullable: non-TCP/UDP packets have no flow
    start, end = packets["time"].min(), packets["time"].max()

    # Every packet counts for both of its endpoints
    talkers = Counter()
    for src_ip, dst_ip in zip(packets["src"], packets["dst"]):
        talkers[src_ip] += 1
        talkers[dst_ip] += 1
    summary = dict(
        total_packets=len(packets), total_bytes=int(packets["length"].sum()),
        start_time=_fmt(start), end_time=_fmt(end),
        start_epoch=start, end_epoch=end, duration_sec=round(end - start, DURATION_DECIMALS),
        top_talkers=talkers.most_common(TOP_TALKERS_COUNT),
        protocols=packets["protocol"].value_counts().to_dict(),
    )

    if http_state.unmatched_responses:
        warnings.append(f"{http_state.unmatched_responses} HTTP responses had no matching request in the capture.")

    transaction_rows, details = [], {}
    for transaction in http_state.txs:
        transaction_rows.append({
            "ID": transaction["id"], "Method": transaction["method"],
            "Host": transaction["host"], "URI": transaction["uri"],
            "Src IP": transaction["src_ip"], "Src Port": transaction["src_port"],
            "Dst IP": transaction["dst_ip"], "Dst Port": transaction["dst_port"],
            "Status": transaction["status"], "Response Time (ms)": transaction["response_time_ms"],
            "Request Frame": transaction["req_frame"], "Response Frame": transaction["resp_frame"],
            "Request Time": _fmt(transaction["req_time"]),
        })
        details[transaction["id"]] = dict(
            req_head=transaction["req_head"], req_body=_text(transaction["req_body"]),
            resp_head=transaction["resp_head"], resp_body=_text(transaction["resp_body"]))
    transactions_df = pd.DataFrame(transaction_rows)
    summary["http_transactions"] = len(transactions_df)
    summary["unanswered_requests"] = int(transactions_df["Status"].isna().sum()) if len(transactions_df) else 0

    flows = _build_flows_table(packets, flow_tracker, start)
    return PcapResult(packets, transactions_df, details, summary, warnings, flows, payloads)


# ---------------------------------------------------------------- flows: table and features
def _build_flows_table(packets: pd.DataFrame, flow_tracker: _FlowTracker,
                       capture_start: float) -> pd.DataFrame:
    """Return one row per flow: client, server, protocol, times, packet count and the client rule."""
    flow_rows = []
    for flow_id, flow_packets in packets.dropna(subset=["flow_id"]).groupby("flow_id"):
        (client_ip, client_port), (server_ip, server_port), rule = \
            flow_tracker.client_and_server(int(flow_id))
        first_time, last_time = flow_packets["time"].min(), flow_packets["time"].max()
        flow_rows.append({
            "Flow": int(flow_id), "Protocol": flow_tracker.flows[int(flow_id) - 1]["protocol"],
            "Client IP": client_ip, "Client Port": int(client_port),
            "Server IP": server_ip, "Server Port": int(server_port),
            "Packets": len(flow_packets), "Bytes": int(flow_packets["length"].sum()),
            "First Frame": int(flow_packets["frame"].min()), "Last Frame": int(flow_packets["frame"].max()),
            "Start Time": _fmt(first_time), "End Time": _fmt(last_time),
            "Rel. Start (s)": round(first_time - capture_start, DURATION_DECIMALS),
            "Duration (s)": round(last_time - first_time, DURATION_DECIMALS),
            "Client Rule": rule,
        })
    return pd.DataFrame(flow_rows)


def _directions(flow_packets: pd.DataFrame, client: Endpoint) -> pd.Series:
    """Return CLIENT_TO_SERVER or SERVER_TO_CLIENT for every packet of a flow."""
    client_ip, client_port = client
    from_client = (flow_packets["src"] == client_ip) & (flow_packets["sport"] == client_port)
    return from_client.map({True: CLIENT_TO_SERVER, False: SERVER_TO_CLIENT})


def _first_packets_table(flow_packets: pd.DataFrame, directions: pd.Series) -> pd.DataFrame:
    """Return size, direction and IAT of the first FIRST_PACKETS_COUNT packets.

    A shorter flow is padded up to FIRST_PACKETS_COUNT rows with size 0, direction 0 and
    IAT 0, so every flow gives a feature vector of the same length.
    """
    first = flow_packets.head(FIRST_PACKETS_COUNT)
    # IAT = time since the previous packet of the same flow; the first packet has no previous one
    iat_ms = (first["time"].diff().fillna(0) * MS_PER_SECOND).round(FEATURE_DECIMALS)
    table = pd.DataFrame({
        "Packet": range(1, len(first) + 1), "Frame": first["frame"].astype("Int64").to_numpy(),
        "Size (bytes)": first["length"].to_numpy(),
        "Direction": directions.head(FIRST_PACKETS_COUNT).to_numpy(),
        "IAT (ms)": iat_ms.to_numpy(), "TCP Flags": first["tcp_flags"].to_numpy(),
        "Real Packet": True,
    })
    padding_rows = FIRST_PACKETS_COUNT - len(first)
    if padding_rows > 0:
        padding = pd.DataFrame({
            "Packet": range(len(first) + 1, FIRST_PACKETS_COUNT + 1),
            "Frame": pd.array([None] * padding_rows, dtype="Int64"),
            "Size (bytes)": PADDING_VALUE, "Direction": PADDING_DIRECTION,
            "IAT (ms)": float(PADDING_VALUE), "TCP Flags": "", "Real Packet": False,
        })
        table = pd.concat([table, padding], ignore_index=True)
    return table


def _longest_burst(directions: pd.Series) -> int:
    """Return the largest number of consecutive packets sent in the same direction."""
    longest = current = 0
    previous = None
    for direction in directions:
        current = current + 1 if direction == previous else 1
        longest = max(longest, current)
        previous = direction
    return longest


def _json_messages(flow_packets: pd.DataFrame, directions: pd.Series, payloads: dict,
                   wanted_direction: int) -> list | None:
    """Parse the payload of one direction as newline-separated JSON messages.

    Returns the list of parsed messages, or None if the bytes are not such JSON (for example
    HTTP or encrypted traffic). TCP retransmissions (same sequence number) are counted once.
    """
    stream, seen_sequences = b"", set()
    for frame, direction in zip(flow_packets["frame"], directions):
        if direction != wanted_direction or frame not in payloads:
            continue
        sequence, payload = payloads[frame]
        if sequence is not None:
            if sequence in seen_sequences:
                continue
            seen_sequences.add(sequence)
        stream += payload
    messages = []
    for line in stream.split(JSON_LINE_SEPARATOR):
        if not line.strip():
            continue
        try:
            messages.append(json.loads(line.decode("utf-8")))
        except (UnicodeDecodeError, ValueError):
            return None
    return messages


def _application_features(flow_packets: pd.DataFrame, directions: pd.Series,
                          payloads: dict) -> dict:
    """Count requests per mode, repeated requests and error answers of our JSON protocol.

    This only works because the traffic is not encrypted: the JSON text is visible in the
    capture. For any other traffic the features are reported as not applicable.
    """
    requests = _json_messages(flow_packets, directions, payloads, CLIENT_TO_SERVER)
    responses = _json_messages(flow_packets, directions, payloads, SERVER_TO_CLIENT)
    if requests is None or responses is None:
        reason = "n/a (payload is not newline-separated JSON)"
    elif not requests and not responses:
        reason = "n/a (no application data in this flow)"
    else:
        reason = None
    if reason:
        return {"json_requests_by_mode": reason, "json_repeated_requests": "n/a",
                "json_error_responses": "n/a"}
    requests = [message for message in requests if isinstance(message, dict)]
    responses = [message for message in responses if isinstance(message, dict)]
    modes = Counter(str(message.get("mode")) for message in requests)
    # Same mode and data = the same question asked again (options do not change the answer)
    request_keys = [json.dumps([message.get("mode"), message.get("data")], sort_keys=True)
                    for message in requests]
    return {"json_requests_by_mode": dict(modes),
            "json_repeated_requests": len(request_keys) - len(set(request_keys)),
            "json_error_responses": sum(1 for message in responses if message.get("ok") is False)}


def flow_features(result: PcapResult, flow_id: int) -> FlowFeatures:
    """Compute the basic features (section 12) and our extra features (section 13) of one flow."""
    flow_row = result.flows.loc[result.flows["Flow"] == flow_id].iloc[0]
    flow_packets = result.packets[result.packets["flow_id"] == flow_id].sort_values("frame")
    directions = _directions(flow_packets, (flow_row["Client IP"], flow_row["Client Port"]))
    from_client = directions == CLIENT_TO_SERVER
    first_packets = _first_packets_table(flow_packets, directions)

    basic = {
        "packets_client_to_server": int(from_client.sum()),
        "packets_server_to_client": int((~from_client).sum()),
        "bytes_client_to_server": int(flow_packets.loc[from_client, "length"].sum()),
        "bytes_server_to_client": int(flow_packets.loc[~from_client, "length"].sum()),
        "duration_sec": float(flow_row["Duration (s)"]),
    }

    # Direction changes are counted between packets that carry data: pure ACKs would add
    # changes that say nothing about the request/response pattern of the application.
    data_directions = directions[flow_packets["payload_length"] > 0]
    direction_changes = int((data_directions != data_directions.shift()).sum() - 1) \
        if len(data_directions) else 0
    payload_client = int(flow_packets.loc[from_client, "payload_length"].sum())
    payload_server = int(flow_packets.loc[~from_client, "payload_length"].sum())
    all_iat_ms = (flow_packets["time"].diff().dropna() * MS_PER_SECOND).tolist()
    flag_lists = [flags.split(", ") for flags in flow_packets["tcp_flags"]]
    extra = {
        "direction_changes": direction_changes,
        "payload_bytes_ratio_s2c_c2s": round(payload_server / payload_client, FEATURE_DECIMALS)
        if payload_client else None,
        "iat_mean_ms": round(statistics.mean(all_iat_ms), FEATURE_DECIMALS) if all_iat_ms else 0.0,
        "iat_std_ms": round(statistics.pstdev(all_iat_ms), FEATURE_DECIMALS) if all_iat_ms else 0.0,
        "max_burst_length": _longest_burst(directions),
    }
    if flow_row["Protocol"] == "TCP":
        extra.update(_tcp_flag_features(flag_lists, directions.tolist()))
    extra.update(_application_features(flow_packets, directions, result.payloads))
    return FlowFeatures(first_packets, min(len(flow_packets), FIRST_PACKETS_COUNT), basic, extra)


def _tcp_flag_features(flag_lists: list, directions: list) -> dict:
    """Return whether a full three-way handshake was seen, and how many SYN, RST and FIN packets."""
    handshake_steps = [(CLIENT_TO_SERVER, {"SYN"}), (SERVER_TO_CLIENT, {"SYN", "ACK"}),
                       (CLIENT_TO_SERVER, {"ACK"})]
    step = 0
    for flags, direction in zip(flag_lists, directions):
        expected_direction, expected_flags = handshake_steps[step]
        if direction == expected_direction and set(flags) == expected_flags:
            step += 1
            if step == len(handshake_steps):
                break
    return {"tcp_handshake_complete": step == len(handshake_steps),
            "tcp_syn_count": sum("SYN" in flags and "ACK" not in flags for flags in flag_lists),
            "tcp_rst_count": sum("RST" in flags for flags in flag_lists),
            "tcp_fin_count": sum("FIN" in flags for flags in flag_lists)}


def features_as_row(flow_row: pd.Series, features: FlowFeatures) -> dict:
    """Flatten the features of one flow into one CSV row (size_1..size_30, dir_1.., iat_1.., ...)."""
    row = {"flow": int(flow_row["Flow"]), "protocol": flow_row["Protocol"],
           "client_ip": flow_row["Client IP"], "client_port": int(flow_row["Client Port"]),
           "server_ip": flow_row["Server IP"], "server_port": int(flow_row["Server Port"]),
           f"real_packets_in_first_{FIRST_PACKETS_COUNT}": features.real_packet_count}
    for column, prefix in (("Size (bytes)", "size"), ("Direction", "dir"), ("IAT (ms)", "iat_ms")):
        for position, value in enumerate(features.first_packets[column], start=1):
            row[f"{prefix}_{position}"] = value
    row.update(features.basic)
    row.update({name: json.dumps(value) if isinstance(value, dict) else value
                for name, value in features.extra.items()})
    return row
