"""Lab application services, run inside each host's namespace.

Every service declared for the host in config/lab.yaml really listens, so a
firewall DROP (timeout) can always be told apart from a closed port (RST):

  http / https   minimal HTTP/1.1 server (https uses a self-signed certificate)
  ssh            protocol banner, then reads the client greeting and closes
  dns (udp)      authoritative for <host>.lab A records, NXDOMAIN otherwise
  dns (tcp)      same resolver over TCP (length-prefixed)
  anything else  accepts and closes (port open)

Usage: python -m sentinel.lab.services <host>
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import ssl
import struct
import subprocess
import sys
from pathlib import Path

from sentinel.config import load_lab_config
from sentinel.config.schema import SERVICE_RE, LabConfig

LOG = logging.getLogger("sentinel.lab.services")
RUNTIME = Path(os.environ.get("SENTINEL_LAB_RUNTIME", "/run/sentinel-lab"))


# ---------------------------------------------------------------------- DNS
def dns_answer(query: bytes, lab: LabConfig) -> bytes | None:
    """Answer a single-question A query for <host>.lab from the inventory."""
    if len(query) < 12:
        return None
    tid, _flags, qd = struct.unpack("!HHH", query[:6])
    if qd != 1:
        return None
    labels, i = [], 12
    while i < len(query) and query[i] != 0:
        n = query[i]
        labels.append(query[i + 1 : i + 1 + n].decode(errors="replace").lower())
        i += 1 + n
    question = query[12 : i + 5]
    if len(question) < (i - 12) + 5:
        return None
    qtype, _qclass = struct.unpack("!HH", query[i + 1 : i + 5])
    name = ".".join(labels)
    host = lab.host_by_name.get(name[:-4]) if name.endswith(".lab") else None
    if host is None or qtype != 1:
        rcode = 3 if host is None else 0
        return struct.pack("!HHHHHH", tid, 0x8400 | rcode, 1, 0, 0, 0) + question
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + host.ip.packed
    return struct.pack("!HHHHHH", tid, 0x8400, 1, 1, 0, 0) + question + answer


class DnsUdp(asyncio.DatagramProtocol):
    def __init__(self, lab: LabConfig) -> None:
        self.lab = lab

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        reply = dns_answer(data, self.lab)
        if reply:
            self.transport.sendto(reply, addr)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------- TCP handlers
def make_handler(kind: str, host: str, lab: LabConfig):
    async def http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(
            asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError
        ):
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
        body = f"{host}: SDN Sentinel lab service\n".encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"
            + f"Content-Length: {len(body)}\r\nServer: sentinel-lab\r\n\r\n".encode()
            + body
        )

    async def ssh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"SSH-2.0-OpenSSH_9.6 SentinelLab\r\n")
        await writer.drain()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(reader.readline(), timeout=5)
            # Keep the session while the client talks (admin session, backup
            # upload); a client that disconnects right after the banner looks
            # like a failed login.
            while await asyncio.wait_for(reader.read(65536), timeout=30):
                pass

    async def dns_tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=5))[0]
            reply = dns_answer(await reader.readexactly(size), lab)
            if reply:
                writer.write(struct.pack("!H", len(reply)) + reply)
        except (asyncio.IncompleteReadError, TimeoutError, struct.error):
            pass

    async def plain(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        return None

    body = {"http": http, "https": http, "ssh": ssh, "dns": dns_tcp}.get(kind, plain)

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await body(reader, writer)
            await writer.drain()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    return handler


def tls_context(host: str) -> ssl.SSLContext | None:
    """Self-signed certificate for the lab's HTTPS service (openssl CLI)."""
    RUNTIME.mkdir(parents=True, exist_ok=True)
    cert, key = RUNTIME / f"{host}.crt", RUNTIME / f"{host}.key"
    if not cert.exists():
        try:
            subprocess.run(  # noqa: S603
                [
                    "/usr/bin/openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "365",
                    "-subj",
                    f"/CN={host}.lab",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                ],
                check=True,
                capture_output=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            LOG.warning("openssl unavailable: https served without TLS")
            return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


async def serve(host_name: str) -> None:
    lab = load_lab_config()
    host = lab.host_by_name[host_name]
    loop = asyncio.get_running_loop()
    for svc in host.services:
        m = SERVICE_RE.match(svc)
        assert m is not None
        name, port, proto = m["name"], int(m["port"]), m["proto"] or "tcp"
        if proto == "udp":
            if name == "dns":
                await loop.create_datagram_endpoint(
                    lambda: DnsUdp(lab),
                    local_addr=("0.0.0.0", port),  # noqa: S104 (inside the lab namespace)
                )
            continue
        ctx = tls_context(host_name) if name == "https" else None
        await asyncio.start_server(make_handler(name, host_name, lab), "0.0.0.0", port, ssl=ctx)  # noqa: S104
        LOG.info("%s listening on %s/%d", host_name, proto, port)
    await asyncio.Event().wait()


def main() -> None:
    logging.basicConfig(level="INFO", format="%(asctime)s %(name)s %(message)s")
    asyncio.run(serve(sys.argv[1]))


if __name__ == "__main__":
    main()
