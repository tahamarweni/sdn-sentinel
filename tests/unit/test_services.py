import struct

from sentinel.config import load_lab_config
from sentinel.lab.services import dns_answer


def query(name: str, qtype: int = 1) -> bytes:
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return q + struct.pack("!HH", qtype, 1)


def test_dns_resolves_inventory_hosts():
    lab = load_lab_config()
    r = dns_answer(query("web1.lab"), lab)
    tid, flags, qd, an = struct.unpack("!HHHH", r[:8])
    assert (tid, flags & 0xF, qd, an) == (0x1234, 0, 1, 1)
    assert r[-4:] == bytes([10, 10, 30, 10])


def test_dns_nxdomain_for_unknown_names():
    r = dns_answer(query("example.com"), load_lab_config())
    assert struct.unpack("!H", r[2:4])[0] & 0xF == 3


def test_dns_ignores_garbage():
    assert dns_answer(b"\x00\x01", load_lab_config()) is None
