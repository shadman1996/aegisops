from __future__ import annotations

import ipaddress
import re
import socket
import struct
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from app.aws_layer.service import aws_service
from app.config import PCAP_DIR
from app.tools.siem_kibana import log_event

PCAPS_TABLE = "aegis_pcaps"
PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAPNG_SHB_MAGIC = 0x0A0D0D0A
PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D


# ----------------------------------------------------------------------
# Binary libpcap packet crafting helpers (real Wireshark-compatible files)
# ----------------------------------------------------------------------
def _mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def _build_eth_ipv4(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    src_mac: str = "02:42:ac:11:00:02",
    dst_mac: str = "02:42:ac:11:00:0a",
) -> bytes:
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + struct.pack("!H", 0x0800)
    total_len = 20 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + payload


def _build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int = 0x18,
    seq: int = 1000,
    ack: int = 1,
    payload: bytes = b"",
) -> bytes:
    tcp_hdr = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)
    return _build_eth_ipv4(src_ip, dst_ip, 6, tcp_hdr + payload)


def _build_udp_packet(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    length = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, length, 0)
    return _build_eth_ipv4(src_ip, dst_ip, 17, udp_hdr + payload)


def _build_icmp_echo(src_ip: str, dst_ip: str, payload: bytes = b"aegis-ping") -> bytes:
    icmp_hdr = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
    return _build_eth_ipv4(src_ip, dst_ip, 1, icmp_hdr + payload)


def _build_dns_query(domain: str, tx_id: int = 0xABCD) -> bytes:
    hdr = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".") if p) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return hdr + question


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> None:
    global_hdr = struct.pack("<IHHiIII", PCAP_MAGIC_LE, 2, 4, 0, 0, 65535, 1)
    chunks = [global_hdr]
    for ts, frame in packets:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def _tcp_flags_str(flags: int) -> str:
    names = []
    if flags & 0x02:
        names.append("SYN")
    if flags & 0x10:
        names.append("ACK")
    if flags & 0x01:
        names.append("FIN")
    if flags & 0x04:
        names.append("RST")
    if flags & 0x08:
        names.append("PSH")
    if flags & 0x20:
        names.append("URG")
    return ",".join(names) if names else "NONE"


def _parse_dns_name(data: bytes, offset: int = 12) -> str:
    labels: list[str] = []
    i = offset
    while i < len(data):
        ln = data[i]
        if ln == 0:
            break
        if ln & 0xC0:
            break
        i += 1
        if i + ln > len(data):
            break
        labels.append(data[i : i + ln].decode("ascii", errors="replace"))
        i += ln
    return ".".join(labels)


def _hex_dump(raw: bytes, max_bytes: int = 256) -> list[str]:
    sliced = raw[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(sliced), 16):
        chunk = sliced[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  {asc_part}")
    return lines


def _dissect_frame(pkt_no: int, ts: float, base_ts: float, orig_len: int, frame: bytes) -> dict[str, Any]:
    rel_ts = round(ts - base_ts, 6)
    src_mac = dst_mac = "00:00:00:00:00:00"
    src_ip = dst_ip = "N/A"
    src_port = dst_port = None
    proto_name = "RAW"
    tcp_flags = ""
    info = f"Frame len={orig_len}"
    app_payload = b""
    layers: list[dict[str, Any]] = []

    if len(frame) >= 14:
        dst_mac = ":".join(f"{b:02x}" for b in frame[0:6])
        src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
        ethertype = struct.unpack("!H", frame[12:14])[0]
        layers.append(
            {
                "name": "Ethernet II",
                "fields": {"src_mac": src_mac, "dst_mac": dst_mac, "ethertype": f"0x{ethertype:04x}"},
            }
        )
        if ethertype == 0x0800 and len(frame) >= 34:
            ip_start = 14
            ihl = (frame[ip_start] & 0x0F) * 4
            ttl = frame[ip_start + 8]
            ip_proto = frame[ip_start + 9]
            src_ip = socket.inet_ntoa(frame[ip_start + 12 : ip_start + 16])
            dst_ip = socket.inet_ntoa(frame[ip_start + 16 : ip_start + 20])
            layers.append(
                {
                    "name": "Internet Protocol v4 (IPv4)",
                    "fields": {"src_ip": src_ip, "dst_ip": dst_ip, "ttl": ttl, "protocol_num": ip_proto, "ihl": ihl},
                }
            )
            l4_start = ip_start + ihl
            if ip_proto == 6 and len(frame) >= l4_start + 20:
                sport, dport, seq, ack_num, off_res, flags = struct.unpack(
                    "!HHLLBB", frame[l4_start : l4_start + 14]
                )
                src_port, dst_port = sport, dport
                tcp_hdr_len = ((off_res >> 4) & 0x0F) * 4
                tcp_flags = _tcp_flags_str(flags)
                app_payload = frame[l4_start + tcp_hdr_len :]
                proto_name = "TCP"
                layers.append(
                    {
                        "name": "Transmission Control Protocol (TCP)",
                        "fields": {"src_port": sport, "dst_port": dport, "flags": tcp_flags, "seq": seq, "ack": ack_num},
                    }
                )
                info = f"{sport} → {dport} [{tcp_flags}] Seq={seq} Len={len(app_payload)}"
                if app_payload:
                    text_preview = app_payload.decode("latin-1", errors="replace")
                    if any(k in text_preview for k in ("GET ", "POST ", "HTTP/1.", "PUT ")):
                        proto_name = "HTTP"
                        first_line = text_preview.splitlines()[0][:100]
                        info = first_line
                        layers.append({"name": "Hypertext Transfer Protocol (HTTP)", "fields": {"payload": text_preview[:400]}})
                    elif sport == 22 or dport == 22:
                        proto_name = "SSH"
                        info = f"SSH {sport} → {dport} ({text_preview.strip()[:60]})"
                        layers.append({"name": "SSH Protocol", "fields": {"banner": text_preview.strip()[:120]}})
                    elif sport in (443, 8443) or dport in (443, 8443):
                        proto_name = "TLSv1.3"
                        info = f"TLS Application Data {sport} → {dport} Len={len(app_payload)}"
                        layers.append({"name": "Transport Layer Security", "fields": {"record_len": len(app_payload)}})
                    else:
                        layers.append({"name": "Data Payload", "fields": {"preview": text_preview[:240]}})
            elif ip_proto == 17 and len(frame) >= l4_start + 8:
                sport, dport, ulen = struct.unpack("!HHH", frame[l4_start : l4_start + 6])
                src_port, dst_port = sport, dport
                app_payload = frame[l4_start + 8 :]
                proto_name = "UDP"
                layers.append(
                    {"name": "User Datagram Protocol (UDP)", "fields": {"src_port": sport, "dst_port": dport, "length": ulen}}
                )
                info = f"{sport} → {dport} Len={len(app_payload)}"
                if sport == 53 or dport == 53:
                    proto_name = "DNS"
                    qname = _parse_dns_name(app_payload) if len(app_payload) > 12 else ""
                    info = f"Standard query A {qname}"
                    layers.append({"name": "Domain Name System (DNS)", "fields": {"query_name": qname}})
            elif ip_proto == 1 and len(frame) >= l4_start + 8:
                icmp_type, icmp_code = struct.unpack("!BB", frame[l4_start : l4_start + 2])
                app_payload = frame[l4_start + 8 :]
                proto_name = "ICMP"
                info = f"Echo request type={icmp_type} code={icmp_code}"
                layers.append({"name": "ICMP", "fields": {"type": icmp_type, "code": icmp_code}})

    return {
        "no": pkt_no,
        "timestamp": round(ts, 6),
        "relative_time": rel_ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto_name,
        "tcp_flags": tcp_flags,
        "length": orig_len,
        "info": info,
        "payload_text": app_payload.decode("latin-1", errors="replace"),
        "layers": layers,
        "hex_dump": _hex_dump(frame),
    }


def _parse_pcapng_bytes(data: bytes, max_packets: int = 500) -> list[dict[str, Any]]:
    """Pure-Python parser for modern Wireshark .pcapng (SHB + IDB + EPB blocks)."""
    pos = 0
    endian = "<"
    pkt_no = 0
    base_ts: float | None = None
    packets: list[dict[str, Any]] = []
    if_tsresol: dict[int, float] = {}
    if_count = 0

    while pos + 12 <= len(data) and pkt_no < max_packets:
        block_type_le = struct.unpack("<I", data[pos : pos + 4])[0]
        if block_type_le == PCAPNG_SHB_MAGIC:
            if pos + 28 > len(data):
                break
            bom_le = struct.unpack("<I", data[pos + 8 : pos + 12])[0]
            endian = "<" if bom_le == PCAPNG_BYTE_ORDER_MAGIC else ">"
            block_len = struct.unpack(f"{endian}I", data[pos + 4 : pos + 8])[0]
            if block_len < 28 or pos + block_len > len(data):
                break
            if_tsresol = {}
            if_count = 0
            pos += block_len
            continue

        block_type = struct.unpack(f"{endian}I", data[pos : pos + 4])[0]
        block_len = struct.unpack(f"{endian}I", data[pos + 4 : pos + 8])[0]
        if block_len < 12 or pos + block_len > len(data):
            break
        body = data[pos + 8 : pos + block_len - 4]
        pos += block_len

        if block_type == 0x00000001 and len(body) >= 8:
            # Interface Description Block (IDB) — check option 9 (if_tsresol)
            resol = 1e-6
            opt_pos = 8
            while opt_pos + 4 <= len(body):
                opt_code, opt_len = struct.unpack(f"{endian}HH", body[opt_pos : opt_pos + 4])
                opt_pos += 4
                if opt_code == 0:
                    break
                if opt_code == 9 and opt_len >= 1 and opt_pos + 1 <= len(body):
                    val = body[opt_pos]
                    resol = 2.0 ** -(val & 0x7F) if (val & 0x80) else 10.0 ** -val
                opt_pos += (opt_len + 3) & ~3
            if_tsresol[if_count] = resol
            if_count += 1
        elif block_type == 0x00000006 and len(body) >= 20:
            # Enhanced Packet Block (EPB)
            if_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(f"{endian}IIIII", body[:20])
            frame = body[20 : 20 + cap_len]
            if len(frame) < cap_len:
                continue
            ts = ((ts_high << 32) | ts_low) * if_tsresol.get(if_id, 1e-6)
            if base_ts is None:
                base_ts = ts
            pkt_no += 1
            packets.append(_dissect_frame(pkt_no, ts, base_ts, orig_len, frame))

    return packets


def parse_pcap_file(path: Path, max_packets: int = 500) -> list[dict[str, Any]]:
    data = path.read_bytes()
    if len(data) < 24:
        raise HTTPException(status_code=400, detail="PCAP file too short or corrupted.")
    magic = struct.unpack("<I", data[:4])[0]
    if magic == PCAPNG_SHB_MAGIC:
        return _parse_pcapng_bytes(data, max_packets=max_packets)
    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == PCAP_MAGIC_BE:
        endian = ">"
    else:
        raise HTTPException(status_code=400, detail="Unsupported capture format. Expected .pcap or .pcapng.")

    pos = 24
    pkt_no = 0
    base_ts: float | None = None
    packets: list[dict[str, Any]] = []

    while pos + 16 <= len(data) and pkt_no < max_packets:
        sec, usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if pos + incl_len > len(data):
            break
        frame = data[pos : pos + incl_len]
        pos += incl_len
        pkt_no += 1
        ts = sec + (usec / 1_000_000.0)
        if base_ts is None:
            base_ts = ts
        packets.append(_dissect_frame(pkt_no, ts, base_ts, orig_len, frame))
    return packets


def filter_packets(packets: list[dict[str, Any]], display_filter: str = "") -> list[dict[str, Any]]:
    flt = (display_filter or "").strip().lower()
    if not flt:
        return packets

    out: list[dict[str, Any]] = []
    clauses = [c.strip() for c in re.split(r"\s+and\s+|\s*&&\s*", flt) if c.strip()]
    for p in packets:
        ok = True
        for c in clauses:
            if "==" in c:
                k, v = [x.strip() for x in c.split("==", 1)]
                if k in ("ip", "ip.addr"):
                    if v not in (p["src_ip"].lower(), p["dst_ip"].lower()):
                        ok = False
                elif k == "ip.src":
                    if p["src_ip"].lower() != v:
                        ok = False
                elif k == "ip.dst":
                    if p["dst_ip"].lower() != v:
                        ok = False
                elif k in ("port", "tcp.port", "udp.port"):
                    if str(p.get("src_port")) != v and str(p.get("dst_port")) != v:
                        ok = False
                elif k == "proto":
                    if p["protocol"].lower() != v:
                        ok = False
            elif c in ("tcp", "udp", "icmp", "dns", "http", "ssh", "tlsv1.3", "tls"):
                if c == "tls":
                    if "tls" not in p["protocol"].lower():
                        ok = False
                elif c == "tcp":
                    if p["protocol"].lower() not in ("tcp", "http", "ssh", "tlsv1.3"):
                        ok = False
                elif c == "udp":
                    if p["protocol"].lower() not in ("udp", "dns"):
                        ok = False
                elif p["protocol"].lower() != c:
                    ok = False
            else:
                haystack = f"{p['src_ip']} {p['dst_ip']} {p['protocol']} {p['info']} {p['payload_text']}".lower()
                if c not in haystack:
                    ok = False
        if ok:
            out.append(p)
    return out


# ----------------------------------------------------------------------
# Scenario Generators
# ----------------------------------------------------------------------
def generate_scenario_pcap(scenario: str, name: str | None = None, actor: str = "system") -> dict[str, Any]:
    now = time.time()
    frames: list[tuple[float, bytes]] = []
    sc = scenario.lower().strip()

    if sc == "http_sqli_attack":
        frames.extend(
            [
                (now + 0.01, _build_tcp_packet("10.10.0.99", "10.10.0.10", 51422, 80, flags=0x02, seq=100)),
                (now + 0.02, _build_tcp_packet("10.10.0.10", "10.10.0.99", 80, 51422, flags=0x12, seq=200, ack=101)),
                (now + 0.03, _build_tcp_packet("10.10.0.99", "10.10.0.10", 51422, 80, flags=0x10, seq=101, ack=201)),
                (
                    now + 0.05,
                    _build_tcp_packet(
                        "10.10.0.99",
                        "10.10.0.10",
                        51422,
                        80,
                        flags=0x18,
                        seq=101,
                        ack=201,
                        payload=b"GET /login?user=admin' UNION SELECT password FROM users-- HTTP/1.1\r\nHost: web-prod-01\r\nUser-Agent: sqlmap/1.8\r\n\r\n",
                    ),
                ),
                (
                    now + 0.09,
                    _build_tcp_packet(
                        "10.10.0.10",
                        "10.10.0.99",
                        80,
                        51422,
                        flags=0x18,
                        seq=201,
                        ack=210,
                        payload=b"HTTP/1.1 403 Forbidden\r\nServer: nginx/1.24.0\r\nContent-Length: 18\r\n\r\nWAF Blocked SQLi\r\n",
                    ),
                ),
                (
                    now + 0.14,
                    _build_tcp_packet(
                        "10.10.0.99",
                        "10.10.0.20",
                        52001,
                        8080,
                        flags=0x18,
                        seq=300,
                        ack=1,
                        payload=b"GET /api/admin HTTP/1.1\r\nHost: api-app-01\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQxMjM=\r\n\r\n",
                    ),
                ),
                (
                    now + 0.22,
                    _build_tcp_packet(
                        "10.10.0.10",
                        "10.10.0.99",
                        4444,
                        53312,
                        flags=0x18,
                        seq=500,
                        ack=1,
                        payload=b"METERPRETER stdapi_sys_config_getuid shell_bind",
                    ),
                ),
                (now + 0.30, _build_udp_packet("10.10.0.10", "10.10.0.5", 53112, 53, _build_dns_query("a8f9c2e1b7d409283746554433221100.exfil.example.local"))),
                (now + 0.38, _build_icmp_echo("10.10.0.99", "10.10.0.10", b"recon-icmp")),
            ]
        )
        desc = "Mixed attack capture: SQLi probe, cleartext HTTP Basic Auth, Meterpreter signature, and DNS tunneling."
    elif sc == "port_scan_syn":
        for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 5432, 8080, 9200]):
            frames.append((now + i * 0.02, _build_tcp_packet("10.10.0.99", "10.10.0.20", 40000 + i, port, flags=0x02, seq=100 + i)))
            if port in (22, 8080):
                frames.append((now + i * 0.02 + 0.005, _build_tcp_packet("10.10.0.20", "10.10.0.99", port, 40000 + i, flags=0x12, seq=900 + i, ack=101 + i)))
        desc = "High-rate Nmap SYN stealth sweep across 14 service ports against api-app-01."
    elif sc == "dns_tunneling":
        subdomains = [
            "4a6f686e446f655365637265744b6579.c2.example.local",
            "6177735f7365637265745f746f6b656e.c2.example.local",
            "64625f70617373776f72645f64756d70.c2.example.local",
            "657866696c5f706361705f6368756e6b.c2.example.local",
        ]
        for i, sub in enumerate(subdomains):
            frames.append((now + i * 0.15, _build_udp_packet("10.10.0.20", "10.10.0.5", 54100 + i, 53, _build_dns_query(sub, 0x1000 + i))))
        desc = "High-entropy hex-encoded DNS exfiltration queries indicative of DNS tunneling."
    elif sc == "ssh_bruteforce":
        for i in range(8):
            frames.append(
                (
                    now + i * 0.12,
                    _build_tcp_packet(
                        "10.10.0.88",
                        "10.10.0.10",
                        49000 + i,
                        22,
                        flags=0x18,
                        seq=100 + i * 20,
                        payload=b"SSH-2.0-OpenSSH_8.9p1 AUTH_FAIL root\r\n",
                    ),
                )
            )
        desc = "Repeated SSH authentication attempts from 10.10.0.88 against web-prod-01."
    elif sc == "tls_normal_traffic":
        frames.extend(
            [
                (now + 0.01, _build_tcp_packet("10.10.0.10", "10.10.0.20", 55001, 8443, flags=0x02, seq=1)),
                (now + 0.02, _build_tcp_packet("10.10.0.20", "10.10.0.10", 8443, 55001, flags=0x12, seq=10, ack=2)),
                (now + 0.03, _build_tcp_packet("10.10.0.10", "10.10.0.20", 55001, 8443, flags=0x10, seq=2, ack=11)),
                (now + 0.05, _build_tcp_packet("10.10.0.10", "10.10.0.20", 55001, 8443, flags=0x18, seq=2, ack=11, payload=b"\x17\x03\x03\x00\x20encrypted_tls13_record_data_01")),
                (now + 0.08, _build_udp_packet("10.10.0.10", "10.10.0.5", 51223, 53, _build_dns_query("api.internal.local"))),
            ]
        )
        desc = "Baseline benign TLSv1.3 internal microservice and DNS traffic."
    else:
        raise HTTPException(status_code=400, detail=f"Unknown PCAP scenario: {scenario}")

    pcap_id = f"pcap-{uuid.uuid4().hex[:10]}"
    label = (name or f"{sc}_{pcap_id[-4:]}.pcap").replace(" ", "_")
    if not label.endswith(".pcap"):
        label += ".pcap"
    file_path = PCAP_DIR / f"{pcap_id}.pcap"
    _write_pcap(file_path, frames)
    parsed = parse_pcap_file(file_path)

    record = {
        "pcap_id": pcap_id,
        "filename": label,
        "scenario": sc,
        "description": desc,
        "packet_count": len(parsed),
        "size_bytes": file_path.stat().st_size,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "created_by": actor,
        "s3_key": None,
    }
    aws_service.ddb_put(PCAPS_TABLE, pcap_id, record)

    log_event(
        source="wireshark",
        event_type="pcap_generated",
        severity="INFO",
        message=f"Generated PCAP '{label}' ({len(parsed)} packets, {record['size_bytes']} bytes)",
        actor=actor,
        metadata={"pcap_id": pcap_id, "scenario": sc},
    )
    return record


def save_uploaded_pcap(filename: str, content: bytes, actor: str = "system") -> dict[str, Any]:
    if len(content) < 24:
        raise HTTPException(status_code=400, detail="Uploaded file is not a valid .pcap or .pcapng capture.")
    magic = struct.unpack("<I", content[:4])[0]
    if magic not in (PCAP_MAGIC_LE, PCAP_MAGIC_BE, PCAPNG_SHB_MAGIC):
        raise HTTPException(status_code=400, detail="Only classic libpcap (.pcap) and pcapng (.pcapng) headers are supported.")
    is_pcapng = magic == PCAPNG_SHB_MAGIC
    pcap_id = f"pcap-{uuid.uuid4().hex[:10]}"
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", filename or ("upload.pcapng" if is_pcapng else "upload.pcap"))
    if is_pcapng and not safe_name.endswith(".pcapng"):
        safe_name += ".pcapng"
    elif not is_pcapng and not safe_name.endswith(".pcap"):
        safe_name += ".pcap"
    ext = ".pcapng" if is_pcapng else ".pcap"
    file_path = PCAP_DIR / f"{pcap_id}{ext}"
    file_path.write_bytes(content)
    parsed = parse_pcap_file(file_path)
    record = {
        "pcap_id": pcap_id,
        "filename": safe_name,
        "format": "pcapng" if is_pcapng else "pcap",
        "scenario": "uploaded",
        "description": f"User-uploaded {'PCAPNG' if is_pcapng else 'libpcap'} capture file.",
        "packet_count": len(parsed),
        "size_bytes": len(content),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "created_by": actor,
        "s3_key": None,
    }
    aws_service.ddb_put(PCAPS_TABLE, pcap_id, record)
    log_event(
        source="wireshark",
        event_type="pcap_uploaded",
        severity="INFO",
        message=f"Uploaded {'PCAPNG' if is_pcapng else 'PCAP'} '{safe_name}' ({len(parsed)} packets)",
        actor=actor,
        metadata={"pcap_id": pcap_id, "format": record["format"]},
    )
    return record


def get_pcap_path(pcap_id: str) -> tuple[Path, dict[str, Any]]:
    rec = aws_service.ddb_get(PCAPS_TABLE, pcap_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"PCAP '{pcap_id}' not found.")
    ext = ".pcapng" if rec.get("format") == "pcapng" else ".pcap"
    path = PCAP_DIR / f"{pcap_id}{ext}"
    if not path.exists():
        alt = PCAP_DIR / f"{pcap_id}.pcap"
        if alt.exists():
            return alt, rec
        raise HTTPException(status_code=404, detail="PCAP binary missing on disk.")
    return path, rec


def list_pcaps() -> list[dict[str, Any]]:
    return aws_service.ddb_scan(PCAPS_TABLE, limit=100, ascending=False)


def archive_pcap_to_s3(pcap_id: str, actor: str = "system") -> dict[str, Any]:
    path, rec = get_pcap_path(pcap_id)
    if rec.get("s3_key"):
        existing = aws_service.s3_get_object(rec["s3_key"])
        if existing:
            _, existing_meta = existing
            return {**existing_meta, "already_archived": True}
    object_key = f"pcaps/{pcap_id}_{rec['filename']}"
    s3_meta = aws_service.s3_put_object(
        object_key=object_key,
        content=path.read_bytes(),
        content_type="application/vnd.tcpdump.pcap",
        metadata={"pcap_id": pcap_id, "scenario": rec["scenario"], "archived_by": actor},
        worm_lock=True,
    )
    rec["s3_key"] = object_key
    aws_service.ddb_put(PCAPS_TABLE, pcap_id, rec)
    log_event(
        source="aws_soar",
        event_type="s3_pcap_archived",
        severity="INFO",
        message=f"Archived encrypted PCAP to S3 WORM locker: s3://{s3_meta['bucket']}/{object_key}",
        actor=actor,
        metadata={"sha256": s3_meta["sha256"], "pcap_id": pcap_id},
    )
    return s3_meta
