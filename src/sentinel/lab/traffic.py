"""Bounded traffic generators run *inside* a lab host's namespace (VM1).

Invoked by the lab agent as ``mnexec -a <pid> python -m sentinel.lab.traffic
'<json spec>'``; prints one JSON summary. Only a closed set of kinds exists,
every one paced and bounded (rate, count, duration, targets) by the scenario
limits, and only towards inventory hosts (the agent resolves names; this
module never accepts a hostname). Everything is real traffic: TCP kinds open
real connections, ICMP kinds send real echo requests, so what the sensors see
is what such a client would send.

Kinds:
  tcp_scan      one connection attempt per (target, port), reset on success (A01/A02)
  lateral       same, across several targets (A06)
  syn_burst     many connection attempts to one service (A04/A08)
  ssh_attempts  short SSH sessions: banner exchange then disconnect (A07)
  http_get      complete HTTP requests, graceful close (NORMAL, N03 burst)
  ssh_session   one long SSH session per attempt, optional bulk upload (NORMAL admin/backup)
  icmp_echo     ICMP echo requests (NORMAL ping at low rate, A03 at high rate)
  udp_flood     UDP datagrams with an opaque payload (A05)
  dns_queries   valid DNS queries for inventory names (NORMAL)
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import os
import random
import socket
import struct
import sys
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_RATE = 2000
MAX_PORTS = 100
MAX_TARGETS = 8
MAX_DURATION_S = 180
MAX_HOLD_S = 60
MAX_BYTES_PER_S = 2_000_000
CONNECT_TIMEOUT_S = 1.0
IO_TIMEOUT_S = 3.0
MAX_IN_FLIGHT = 512

Kind = Literal[
    "tcp_scan",
    "lateral",
    "syn_burst",
    "ssh_attempts",
    "http_get",
    "ssh_session",
    "icmp_echo",
    "udp_flood",
    "dns_queries",
]
TCP_KINDS = {"tcp_scan", "lateral", "syn_burst", "ssh_attempts", "http_get", "ssh_session"}
RESET_KINDS = {"tcp_scan", "lateral", "syn_burst"}
CLIENT_BANNER = b"SSH-2.0-SentinelLabClient_1.0\r\n"


class TrafficSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Kind
    dst_ip: str
    dst_ips: list[str] = Field(default_factory=list, max_length=MAX_TARGETS - 1)
    ports: list[int] = Field(default_factory=lambda: [0], min_length=1, max_length=MAX_PORTS)
    count: int = Field(ge=1, le=MAX_RATE * MAX_DURATION_S)
    rate_pps: float = Field(gt=0, le=MAX_RATE)
    payload_bytes: int = Field(default=0, ge=0, le=1400)
    hold_s: float = Field(default=0, ge=0, le=MAX_HOLD_S)
    bytes_per_s: int = Field(default=0, ge=0, le=MAX_BYTES_PER_S)
    seed: int = 0
    names: list[str] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def bounded(self) -> TrafficSpec:
        uses_ports = self.kind in TCP_KINDS or self.kind in ("udp_flood", "dns_queries")
        if uses_ports and any(not 1 <= p <= 65535 for p in self.ports):
            raise ValueError("port out of range")
        if self.count / self.rate_pps > MAX_DURATION_S:
            raise ValueError(f"run would exceed {MAX_DURATION_S} s")
        if self.kind != "lateral" and self.dst_ips:
            raise ValueError("several targets are only allowed for 'lateral'")
        if self.kind != "ssh_session" and (self.hold_s or self.bytes_per_s):
            raise ValueError("hold_s and bytes_per_s only apply to 'ssh_session'")
        return self

    @property
    def targets(self) -> list[str]:
        return [self.dst_ip, *self.dst_ips]

    @property
    def max_duration_s(self) -> float:
        return self.count / self.rate_pps + self.hold_s


async def _pace(spec: TrafficSpec, start: float, i: int) -> None:
    """Sleep until attempt i is due (catches up without sleeping when late)."""
    due = start + i / spec.rate_pps
    delay = due - time.monotonic()
    if delay > 0:
        await asyncio.sleep(delay)


# ------------------------------------------------------------------ TCP
async def _tcp_attempt(spec: TrafficSpec, ip: str, port: int, out: dict[str, Any]) -> None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=CONNECT_TIMEOUT_S
        )
    except TimeoutError:
        out["timeout"] += 1
        return
    except ConnectionRefusedError:
        out["refused"] += 1
        return
    except OSError as exc:
        out["refused" if exc.errno == errno.ECONNREFUSED else "error"] += 1
        return
    out["open"] += 1
    out["open_ports"].add(port)
    sock = writer.get_extra_info("socket")
    try:
        if spec.kind in RESET_KINDS:
            # A scanner tears the connection down with a reset.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif spec.kind == "ssh_attempts":
            with contextlib.suppress(TimeoutError, OSError):
                await asyncio.wait_for(reader.readline(), timeout=IO_TIMEOUT_S)
            writer.write(CLIENT_BANNER + os.urandom(64))
            await writer.drain()
        elif spec.kind == "http_get":
            writer.write(f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            body = await asyncio.wait_for(reader.read(65536), timeout=IO_TIMEOUT_S)
            out["bytes_received"] += len(body)
            out["completed"] += int(body.startswith(b"HTTP/1.1 200"))
        elif spec.kind == "ssh_session":
            await asyncio.wait_for(reader.readline(), timeout=IO_TIMEOUT_S)
            writer.write(CLIENT_BANNER)
            await writer.drain()
            end = time.monotonic() + spec.hold_s
            while time.monotonic() < end:
                chunk = max(64, spec.bytes_per_s) if spec.bytes_per_s else 64
                writer.write(os.urandom(min(chunk, 65536)) * max(1, chunk // 65536))
                await writer.drain()
                out["bytes_sent"] += chunk
                await asyncio.sleep(1.0)
            out["completed"] += 1
    except (TimeoutError, OSError, asyncio.IncompleteReadError):
        out["error"] += 1
    finally:
        writer.close()
        with contextlib.suppress(OSError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout=1)


async def _run_tcp(spec: TrafficSpec, out: dict[str, Any]) -> None:
    pairs = [(ip, p) for ip in spec.targets for p in spec.ports]
    sem = asyncio.Semaphore(MAX_IN_FLIGHT)
    tasks: set[asyncio.Task] = set()
    start = time.monotonic()

    async def one(ip: str, port: int) -> None:
        try:
            await _tcp_attempt(spec, ip, port, out)
        finally:
            sem.release()

    for i in range(spec.count):
        await _pace(spec, start, i)
        await sem.acquire()
        ip, port = pairs[i % len(pairs)]
        out["attempts"] += 1
        t = asyncio.create_task(one(ip, port))
        tasks.add(t)
        t.add_done_callback(tasks.discard)
    if tasks:
        await asyncio.wait(tasks, timeout=spec.hold_s + IO_TIMEOUT_S + CONNECT_TIMEOUT_S + 5)


# ------------------------------------------------------------------ ICMP
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def echo_request(ident: int, seq: int, payload: bytes) -> bytes:
    header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, _checksum(header + payload), ident, seq) + payload


async def _run_icmp(spec: TrafficSpec, out: dict[str, Any]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.setblocking(False)
    ident = os.getpid() & 0xFFFF
    payload = (b"sentinel" * 200)[: max(spec.payload_bytes, 8)]
    # per-second [sent, replies]: measures loss while a mitigation is active (A03)
    timeline: dict[int, list[int]] = out.setdefault("timeline", {})

    def drain() -> None:
        while True:
            try:
                data = sock.recv(4096)
            except BlockingIOError:
                return
            ihl = (data[0] & 0x0F) * 4
            reply = len(data) >= ihl + 8 and data[ihl] == 0
            if reply and struct.unpack("!H", data[ihl + 4 : ihl + 6])[0] == ident:
                out["replies"] += 1
                timeline.setdefault(int(time.time()), [0, 0])[1] += 1

    start = time.monotonic()
    try:
        for i in range(spec.count):
            await _pace(spec, start, i)
            with contextlib.suppress(BlockingIOError, OSError):
                sock.sendto(echo_request(ident, i & 0xFFFF, payload), (spec.dst_ip, 0))
                out["attempts"] += 1
                timeline.setdefault(int(time.time()), [0, 0])[0] += 1
            drain()
        await asyncio.sleep(1.0)
        drain()
    finally:
        sock.close()


# ------------------------------------------------------------------ UDP / DNS
def dns_query(name: str, qid: int) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


async def _run_udp(spec: TrafficSpec, out: dict[str, Any]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    rnd = random.Random(spec.seed)  # noqa: S311 (test payloads, not crypto)
    names = spec.names or ["lab"]

    def drain() -> None:
        while True:
            try:
                sock.recv(4096)
            except (BlockingIOError, ConnectionRefusedError):
                return
            out["replies"] += 1

    start = time.monotonic()
    try:
        for i in range(spec.count):
            await _pace(spec, start, i)
            port = spec.ports[i % len(spec.ports)]
            if spec.kind == "dns_queries":
                data = dns_query(rnd.choice(names), rnd.getrandbits(16))
            else:
                data = rnd.randbytes(max(spec.payload_bytes, 16))
            with contextlib.suppress(BlockingIOError, OSError):
                sock.sendto(data, (spec.dst_ip, port))
                out["attempts"] += 1
                out["bytes_sent"] += len(data)
            drain()
        await asyncio.sleep(0.5)
        drain()
    finally:
        sock.close()


# ------------------------------------------------------------------ entry
def run(spec: TrafficSpec) -> dict[str, Any]:
    out: dict[str, Any] = {
        "attempts": 0,
        "open": 0,
        "refused": 0,
        "timeout": 0,
        "error": 0,
        "completed": 0,
        "replies": 0,
        "bytes_sent": 0,
        "bytes_received": 0,
        "open_ports": set(),
    }
    started = time.time()
    if spec.kind in TCP_KINDS:
        runner = _run_tcp
    elif spec.kind == "icmp_echo":
        runner = _run_icmp
    else:
        runner = _run_udp
    asyncio.run(asyncio.wait_for(runner(spec, out), timeout=spec.max_duration_s + 20))
    return {
        "kind": spec.kind,
        "dst_ip": spec.dst_ip,
        "targets": spec.targets,
        "ports": len(set(spec.ports)),
        **out,
        "open_ports": sorted(out["open_ports"]),
        **(
            {"timeline": sorted([t, *v] for t, v in out["timeline"].items())}
            if "timeline" in out
            else {}
        ),
        "started_at": round(started, 3),
        "ended_at": round(time.time(), 3),
    }


def main() -> None:
    spec = TrafficSpec.model_validate_json(sys.argv[1])
    print(json.dumps(run(spec)))


if __name__ == "__main__":
    main()
