"""Header parsing of mirrored frames (no payload is ever kept).

Only the fields the behavioural features need are extracted: addresses,
protocol, ports, TCP flags/sequence, ICMP type/id/seq, IP identification and
total length. Payload bytes are never stored or logged (spec: SSH content is
never read; the same holds for every protocol).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

ETH_P_IP = 0x0800
VLAN_TPIDS = (0x8100, 0x88A8)
TCP, UDP, ICMP = 6, 17, 1
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass(slots=True)
class Packet:
    ts: float
    iface: str
    vlan: int | None
    src_mac: bytes
    src: str
    dst: str
    proto: int
    ip_id: int
    length: int  # IP total length
    sport: int = 0
    dport: int = 0
    flags: int = 0  # TCP flags
    seq: int = 0
    payload: int = 0  # L4 payload length (TCP/UDP), never the bytes themselves
    icmp_type: int = -1
    icmp_id: int = 0
    icmp_seq: int = 0

    @property
    def syn(self) -> bool:
        return self.proto == TCP and self.flags & SYN and not self.flags & ACK

    @property
    def synack(self) -> bool:
        return self.proto == TCP and self.flags & SYN and self.flags & ACK

    @property
    def rst(self) -> bool:
        return self.proto == TCP and bool(self.flags & RST)

    def dedup_key(self) -> tuple:
        """Identity of one packet across its mirrored copies (TTL and MACs change)."""
        if self.proto == TCP:
            l4 = (self.sport, self.dport, self.seq, self.flags, self.payload)
        elif self.proto == UDP:
            l4 = (self.sport, self.dport, self.payload)
        elif self.proto == ICMP:
            l4 = (self.icmp_type, self.icmp_id, self.icmp_seq)
        else:
            l4 = ()
        return (self.src, self.dst, self.proto, self.ip_id, self.length, *l4)


def parse(frame: bytes, ts: float, iface: str, aux_vlan: int | None = None) -> Packet | None:
    """Ethernet (+ optional 802.1Q) + IPv4 + TCP/UDP/ICMP headers, else None."""
    if len(frame) < 34:
        return None
    vlan = aux_vlan
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    off = 14
    while ethertype in VLAN_TPIDS and len(frame) >= off + 4:
        tci, ethertype = struct.unpack_from("!HH", frame, off)
        vlan = tci & 0x0FFF
        off += 4
    if ethertype != ETH_P_IP or len(frame) < off + 20:
        return None
    ver_ihl = frame[off]
    if ver_ihl >> 4 != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    total, ip_id, frag = struct.unpack_from("!HHH", frame, off + 2)
    proto = frame[off + 9]
    pkt = Packet(
        ts=ts,
        iface=iface,
        vlan=vlan,
        src_mac=frame[6:12],
        src=str(ipaddress.IPv4Address(frame[off + 12 : off + 16])),
        dst=str(ipaddress.IPv4Address(frame[off + 16 : off + 20])),
        proto=proto,
        ip_id=ip_id,
        length=total,
    )
    l4 = off + ihl
    if frag & 0x1FFF:  # non-first fragment: no L4 header
        return pkt
    if proto == TCP and len(frame) >= l4 + 14:
        pkt.sport, pkt.dport, pkt.seq = struct.unpack_from("!HHI", frame, l4)
        data_off = (frame[l4 + 12] >> 4) * 4
        pkt.flags = frame[l4 + 13]
        pkt.payload = max(0, total - ihl - data_off)
    elif proto == UDP and len(frame) >= l4 + 8:
        pkt.sport, pkt.dport, ulen = struct.unpack_from("!HHH", frame, l4)
        pkt.payload = max(0, ulen - 8)
    elif proto == ICMP and len(frame) >= l4 + 8:
        pkt.icmp_type = frame[l4]
        pkt.icmp_id, pkt.icmp_seq = struct.unpack_from("!HH", frame, l4 + 4)
    return pkt
