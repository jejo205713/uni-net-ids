import time
import logging
from scapy.all import IP, TCP, UDP, ICMP

logger = logging.getLogger(__name__)

PROTOCOL_MAP = {1: 0, 6: 1, 17: 2}  # ICMP, TCP, UDP
_last_packet_time: float = 0.0


def extract_features(pkt) -> dict | None:
    """
    Extract IDS features from a Scapy packet.

    Returns a dict with keys:
      packet_length, protocol_type, src_port, dst_port,
      inter_arrival_time, src_ip, dst_ip, proto_raw

    Returns None if the packet has no IP layer.
    """
    global _last_packet_time

    if not pkt.haslayer(IP):
        logger.debug("[FEATURES] Packet has no IP layer — skipped")
        return None

    ip = pkt[IP]
    now = time.time()
    inter_arrival = now - _last_packet_time if _last_packet_time else 0.0
    _last_packet_time = now

    proto_raw = ip.proto
    proto_encoded = PROTOCOL_MAP.get(proto_raw, 3)  # 3 = other

    src_port = 0
    dst_port = 0

    if pkt.haslayer(TCP):
        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        # ICMP has type/code instead of ports — leave as 0
        pass

    packet_length = len(pkt)

    features = {
        "packet_length": packet_length,
        "protocol_type": proto_encoded,
        "src_port": int(src_port),
        "dst_port": int(dst_port),
        "inter_arrival_time": round(inter_arrival, 6),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "proto_raw": proto_raw,
    }

    logger.debug(
        "[FEATURES] Extracted: len=%d proto=%d src=%s:%d dst=%s:%d iat=%.6f",
        packet_length, proto_raw, ip.src, src_port, ip.dst, dst_port, inter_arrival,
    )

    return features
