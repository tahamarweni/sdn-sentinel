"""One bounded reachability check, run inside a host namespace.

  python -m sentinel.lab.netcheck tcp 10.10.30.10 80
  python -m sentinel.lab.netcheck udp 10.10.30.53 53      (DNS query)
  python -m sentinel.lab.netcheck icmp 10.10.20.10

Prints one JSON object. The outcome distinguishes a firewall drop (timeout)
from a closed port (refused), as required by spec section 9.3.
"""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import time

TIMEOUT_S = 1.5


def check(proto: str, ip: str, port: int | None) -> dict:
    t0 = time.monotonic()
    outcome = "timeout"
    detail = ""
    if proto == "tcp":
        try:
            with socket.create_connection((ip, port), timeout=TIMEOUT_S):
                outcome = "open"
        except ConnectionRefusedError:
            outcome = "refused"
        except (TimeoutError, OSError) as exc:
            detail = type(exc).__name__
    elif proto == "udp":
        query = struct.pack("!HHHHHH", 0x5E57, 0x0100, 1, 0, 0, 0)
        query += b"".join(bytes([len(p)]) + p.encode() for p in ("dns1", "lab")) + b"\x00"
        query += struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(TIMEOUT_S)
            try:
                s.sendto(query, (ip, port))
                data, _ = s.recvfrom(512)
                outcome = "reply" if data[:2] == query[:2] else "garbled"
            except ConnectionRefusedError:
                outcome = "refused"  # ICMP port unreachable
            except (TimeoutError, OSError) as exc:
                detail = type(exc).__name__
    elif proto == "icmp":
        r = subprocess.run(  # noqa: S603
            ["/usr/bin/ping", "-n", "-c", "1", "-W", str(int(TIMEOUT_S + 0.5)), ip],
            capture_output=True,
            text=True,
            check=False,
        )
        outcome = "reply" if r.returncode == 0 else "timeout"
    else:
        raise SystemExit(f"unknown protocol {proto}")
    return {
        "proto": proto,
        "ip": ip,
        "port": port,
        "outcome": outcome,
        "reachable": outcome in ("open", "reply", "refused"),
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        "detail": detail,
    }


def main() -> None:
    proto, ip = sys.argv[1], sys.argv[2]
    port = int(sys.argv[3]) if len(sys.argv) > 3 else None
    print(json.dumps(check(proto, ip, port)))


if __name__ == "__main__":
    main()
