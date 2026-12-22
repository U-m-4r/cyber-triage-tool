"""
PCAP / network-flow parser -> network artifacts.

Strategies, in order:
  1. Offline Scapy raw capture reader (guarded import). IPv4 packets are grouped
     by directed address pair. These summaries are not five-tuple CICFlowMeter
     flows and must not enter the frozen network ML detector.
  2. Flow CSV exports (tshark `-T fields`, CICFlowMeter, Zeek conn.log as CSV).
     Parsed with pandas and mapped to the schema.

Native captures receive network heuristic rules only. Compatible flow CSVs are
validated separately before model inference; missing features are not invented.

Flow feature definitions follow the CICFlowMeter methodology used to build
CICIDS2017 (Sharafaldin et al., 2018). See FORMULAS.md#flow-features.
"""

import os
import csv
from collections import defaultdict

from .base import ArtifactSchema, ParserError, optional_import, register_parser

# tshark / CICFlowMeter field name -> our schema column.
_CSV_ALIASES = {
    "flow duration": "Flow Duration",
    "total fwd packets": "Total Fwd Packets",
    "total length of fwd packets": "Total Length of Fwd Packets",
    "total backward packets": "Total Backward Packets",
    "fwd packet length max": "Fwd Packet Length Max",
    "fwd packet length min": "Fwd Packet Length Min",
    "fwd packet length mean": "Fwd Packet Length Mean",
    "bwd packet length max": "Bwd Packet Length Max",
    "bwd packet length min": "Bwd Packet Length Min",
    "flow bytes/s": "Flow Bytes/s",
    "flow packets/s": "Flow Packets/s",
    "packet length mean": "Packet Length Mean",
}


def _blank_flow(source):
    row = {"artifact_type": "network", "source_file": os.path.basename(source),
           "observed_at": ""}
    for col in ArtifactSchema.NETWORK:
        row[col] = 0
    return row


def _num(v):
    try:
        return float(v)
    except (ValueError, TypeError):
        return float('nan')


def _parse_csv(path):
    """Map a flow-export CSV to the network schema by column-name aliasing."""
    rows = []
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader = csv.DictReader(fh)
        header_map = {}
        for col in (reader.fieldnames or []):
            key = col.strip().lower()
            if key in _CSV_ALIASES:
                if _CSV_ALIASES[key] in header_map.values():
                    raise ParserError('Duplicate network feature columns after alias normalization.')
                header_map[col] = _CSV_ALIASES[key]
        if not header_map:
            raise ParserError(
                "Flow CSV has no recognizable columns. Expected CICIDS2017 / "
                "CICFlowMeter / tshark flow fields (e.g. 'Flow Duration')."
            )
        for r in reader:
            # Missing features must remain missing so inference can reject the
            # schema. Filling absent columns with zero fabricates evidence.
            flow = {"artifact_type": "network", "source_file": os.path.basename(path),
                    "observed_at": ""}
            for src_col, dst_col in header_map.items():
                flow[dst_col] = _num(r.get(src_col))
            ts = r.get("Timestamp") or r.get("frame.time") or ""
            flow["observed_at"] = ts
            rows.append(flow)
    return rows


def _flows_from_packets(packet_iter, source):
    """Aggregate (ts, src, dst, proto, length, is_fwd) tuples into 5-tuple flows.

    Feature definitions follow CICFlowMeter (Sharafaldin et al., 2018):
    Flow Duration = last_ts - first_ts; Flow Bytes/s and Flow Packets/s are totals
    divided by duration; packet-length min/max/mean are per-direction aggregates.
    """
    flows = defaultdict(lambda: {
        "first": None, "last": None, "fwd_lens": [], "bwd_lens": [],
    })
    for ts, src, dst, length, is_fwd in packet_iter:
        key = (src, dst) if is_fwd else (dst, src)
        f = flows[key]
        if f["first"] is None:
            f["first"] = ts
        f["last"] = ts
        (f["fwd_lens"] if is_fwd else f["bwd_lens"]).append(length)

    rows = []
    for (src, dst), f in flows.items():
        # Flow Duration in microseconds to match the CICIDS2017 unit convention.
        duration_us = max(0.0, (f["last"] - f["first"]) * 1_000_000) if f["first"] is not None else 0.0
        fwd, bwd = f["fwd_lens"], f["bwd_lens"]
        all_lens = fwd + bwd
        total_pkts = len(all_lens)
        total_bytes = sum(all_lens)
        dur_s = duration_us / 1_000_000
        row = _blank_flow(source)
        row.update({
            "Flow Duration": round(duration_us, 2),
            "Total Fwd Packets": len(fwd),
            "Total Length of Fwd Packets": sum(fwd),
            "Total Backward Packets": len(bwd),
            "Fwd Packet Length Max": max(fwd) if fwd else 0,
            "Fwd Packet Length Min": min(fwd) if fwd else 0,
            "Fwd Packet Length Mean": round(sum(fwd) / len(fwd), 2) if fwd else 0,
            "Bwd Packet Length Max": max(bwd) if bwd else 0,
            "Bwd Packet Length Min": min(bwd) if bwd else 0,
            "Packet Length Mean": round(total_bytes / total_pkts, 2) if total_pkts else 0,
            'Source IP':src, 'Destination IP':dst,
        })
        if dur_s > 0:
            row['Flow Bytes/s'] = round(total_bytes / dur_s, 2)
            row['Flow Packets/s'] = round(total_pkts / dur_s, 2)
        else:
            row.pop('Flow Bytes/s', None); row.pop('Flow Packets/s', None)
            row['measurement_warning'] = 'Rates unavailable: no elapsed capture duration'
        rows.append(row)
    return rows


class CaptureRecords(list):
    """Records with packet exclusions; compatible with historical list callers."""


def _parse_native_pcap(path, max_packets=100000):
    """Native .pcap via scapy, if installed. Returns None when unavailable."""
    # Offline reader only. scapy.all initializes live Windows/Npcap adapters and
    # can block before a file is even opened; capture ingestion needs none of it.
    scapy = optional_import("scapy.utils")
    if scapy is None:
        return None
    counts = {'packets_read':0, 'non_ipv4_skipped':0, 'truncated':False}
    with scapy.RawPcapReader(path) as packets:
        def gen():
            for index, (raw, metadata) in enumerate(packets):
                if index >= max_packets:
                    counts['truncated'] = True
                    break
                counts['packets_read'] += 1
                linktype = getattr(metadata, 'linktype', getattr(packets, 'linktype', None))
                offset = 0
                if linktype == 1:  # Ethernet, including stacked 802.1Q tags
                    if len(raw) < 14:
                        counts['non_ipv4_skipped'] += 1
                        continue
                    kind = int.from_bytes(raw[12:14], 'big'); offset = 14
                    while kind in (0x8100, 0x88a8) and offset + 4 <= len(raw):
                        kind = int.from_bytes(raw[offset+2:offset+4], 'big'); offset += 4
                    if kind != 0x0800:
                        counts['non_ipv4_skipped'] += 1
                        continue
                elif linktype not in (12, 101, 228):  # raw IPv4
                    counts['non_ipv4_skipped'] += 1
                    continue
                ip = raw[offset:]
                if len(ip) < 20 or ip[0] >> 4 != 4 or (ip[0] & 15) < 5 or len(ip) < (ip[0] & 15)*4:
                    counts['non_ipv4_skipped'] += 1
                    continue
                if hasattr(metadata, 'sec'):
                    timestamp = metadata.sec + metadata.usec / (1e9 if packets.nano else 1e6)
                elif metadata.tshigh is not None and metadata.tslow is not None:
                    timestamp = ((metadata.tshigh << 32) | metadata.tslow) / metadata.tsresol
                else:
                    counts['non_ipv4_skipped'] += 1  # no invented timestamp
                    continue
                src = '.'.join(str(v) for v in ip[12:16])
                dst = '.'.join(str(v) for v in ip[16:20])
                yield timestamp, src, dst, len(raw), True
        rows = CaptureRecords(_flows_from_packets(gen(), path))
    rows.parsing = {'status':'PARTIAL' if counts['truncated'] or counts['non_ipv4_skipped'] else 'COMPLETED',
        'skipped':counts['non_ipv4_skipped'], 'enumeration_complete':not counts['truncated'],
        'skipped_count_exact':not counts['truncated'], **counts,
        'reason':'Offline Ethernet/raw IPv4 address-pair summaries, not verified CICFlowMeter flows; unsupported links, non-IPv4, malformed or untimestamped packets excluded; remaining count unknown when truncated'}
    return rows


def parse(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".csv":
        return _parse_csv(path)
    native = _parse_native_pcap(path)
    if native is not None:
        return native
    raise ParserError(
        "Native .pcap parsing needs the optional 'scapy' offline reader. "
        "Export flows to CSV (tshark -T fields / CICFlowMeter) and re-upload."
    )


register_parser("pcap", (".pcap", ".pcapng"), parse)

