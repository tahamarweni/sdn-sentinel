"""Continuous reachability probe (t1 -> t2 across the core) at 5 Hz.

One long-lived `ping -D -O` runs inside the probe host's namespace; every
reply or "no answer yet" line becomes a sample, so a failover shows up as a
precise run of lost sequence numbers with real timestamps.
"""

from __future__ import annotations

import logging
import re
import subprocess
import threading
import time
from collections import deque
from typing import Any

LOG = logging.getLogger("sentinel.lab.probe")
REPLY = re.compile(r"^\[(?P<ts>[\d.]+)\] .* icmp_seq=(?P<seq>\d+) .*time=(?P<rtt>[\d.]+) ms")
MISS = re.compile(r"^\[(?P<ts>[\d.]+)\] no answer yet for icmp_seq=(?P<seq>\d+)")
INTERVAL_S = 0.2


class Probe:
    def __init__(self, name: str, src: str, dst: str, dst_ip: str, pid_of) -> None:
        self.name, self.src, self.dst, self.dst_ip = name, src, dst, dst_ip
        self.pid_of = pid_of
        self.samples: deque[tuple[float, int, float | None]] = deque(maxlen=3000)  # 10 min
        self.lock = threading.Lock()
        self.proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        threading.Thread(target=self._run, name=f"probe-{self.name}", daemon=True).start()

    def _run(self) -> None:
        while True:
            try:
                self.proc = subprocess.Popen(  # noqa: S603
                    [
                        "/usr/bin/mnexec",
                        "-a",
                        str(self.pid_of(self.src)),
                        "ping",
                        "-n",
                        "-D",
                        "-O",
                        "-i",
                        str(INTERVAL_S),
                        "-W",
                        "1",
                        self.dst_ip,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
                for line in self.proc.stdout:  # type: ignore[union-attr]
                    if m := REPLY.match(line):
                        self._add(float(m["ts"]), int(m["seq"]), float(m["rtt"]))
                    elif m := MISS.match(line):
                        self._add(float(m["ts"]), int(m["seq"]), None)
            except Exception:
                LOG.exception("probe %s crashed; restarting", self.name)
            time.sleep(1)

    def _add(self, ts: float, seq: int, rtt: float | None) -> None:
        with self.lock:
            # A late reply for a sequence already counted as missing wins.
            if rtt is not None and self.samples and self.samples[-1][1] == seq:
                self.samples.pop()
            self.samples.append((ts, seq, rtt))

    def series(self, seconds: int = 120) -> list[list[float | None]]:
        cutoff = time.time() - seconds
        with self.lock:
            return [[round(ts, 3), rtt] for ts, _, rtt in self.samples if ts >= cutoff]

    def summary(self) -> dict[str, Any]:
        with self.lock:
            recent = [s for s in self.samples if s[0] >= time.time() - 30]
            last = self.samples[-1] if self.samples else None
        ok = [s for s in recent if s[2] is not None]
        return {
            "name": self.name,
            "src": self.src,
            "dst": self.dst,
            "interval_s": INTERVAL_S,
            "reachable": bool(last and last[2] is not None and last[0] > time.time() - 2),
            "last_rtt_ms": last[2] if last else None,
            "loss_30s_pct": round(100 * (1 - len(ok) / len(recent)), 1) if recent else None,
            "avg_rtt_30s_ms": round(sum(s[2] for s in ok) / len(ok), 3) if ok else None,
        }

    def outage(self, since: float, until: float | None = None) -> dict[str, Any]:
        """Loss and recovery measured from a fault time t0 (spec 5.4)."""
        with self.lock:
            window = [s for s in self.samples if s[0] >= since and (until is None or s[0] <= until)]
        lost = [s for s in window if s[2] is None]
        first_loss = lost[0][0] if lost else None
        recovered = None
        if first_loss is not None:
            after = [s for s in window if s[0] > first_loss and s[2] is not None]
            recovered = after[0][0] if after else None
        return {
            "probe": self.name,
            "lost": len(lost),
            "sent": len(window),
            "t_first_loss_ms": round((first_loss - since) * 1000) if first_loss else None,
            "t_first_success_ms": round((recovered - since) * 1000) if recovered else None,
            "outage_ms": len(lost) * INTERVAL_S * 1000,
        }

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
