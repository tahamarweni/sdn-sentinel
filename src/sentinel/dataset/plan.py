"""Reproducible campaign plans (spec 7.2).

A campaign is a list of independent sessions drawn from per-scenario
templates with a seeded RNG: the same (purpose, seed) always yields the same
plan. Sessions vary source, target, intensity and network condition (nominal
core s0, or core s0 down so the traffic and the capture move to s6). Every
generator stays within the scenario bounds (config/scenarios.yaml limits:
<= 2000 pps, <= 100 ports, <= 180 s).

Purposes:
  development  thresholds and model are tuned on these sessions only
  holdout      evaluated once, with a different seed, partly different
               intensities and more sessions under the s0-down condition
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Purpose = Literal["development", "holdout"]

SERVICE_PORTS = [22, 53, 80, 443, 5432]
USERS = ["u1", "u2", "u3"]
EXTERNAL = ["ext1", "ext2"]


@dataclass
class SessionSpec:
    seq: int
    scenario_id: str
    variant: str
    expected_class: str
    intensity: str  # low | medium | high | n/a
    condition: Literal["nominal", "s0_down"]
    generators: list[dict[str, Any]]
    sources: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.sources = sorted({g["src"] for g in self.generators})
        self.targets = sorted({d for g in self.generators for d in [g["dst"], *g.get("dsts", [])]})

    @property
    def max_duration_s(self) -> float:
        return max(g["count"] / g["rate_pps"] + g.get("hold_s", 0) for g in self.generators)

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "max_duration_s": round(self.max_duration_s, 1)}


def _level(value: float, low: float, high: float) -> str:
    return "low" if value < low else "high" if value >= high else "medium"


class Templates:
    """One method per scenario variant; each returns (generators, intensity)."""

    def __init__(self, rnd: random.Random, holdout: bool) -> None:
        self.r = rnd
        self.holdout = holdout

    def _dur(self, lo: float, hi: float) -> float:
        return self.r.uniform(lo, hi)

    # ------------------------------------------------------------------ normal
    def n01_web(self) -> tuple[list[dict], str]:
        src = self.r.choice(USERS + EXTERNAL)
        dst, ports = (
            self.r.choice([("web1", [80]), ("web1", [443]), ("app1", [80])])
            if src in USERS
            else self.r.choice([("web1", [80]), ("web1", [443])])
        )
        rate = self.r.uniform(1, 20)
        count = int(rate * self._dur(20, 40))
        return [
            dict(kind="http_get", src=src, dst=dst, ports=ports, count=count, rate_pps=rate)
        ], "n/a"

    def n01_ping(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(1, 5)
        return [
            dict(
                kind="icmp_echo",
                src=self.r.choice(USERS),
                dst="app1",
                count=int(rate * self._dur(20, 40)),
                rate_pps=rate,
                payload_bytes=56,
            )
        ], "n/a"

    def n01_dns(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(2, 20)
        src = self.r.choice(USERS + EXTERNAL + ["admin1", "app1", "web1"])
        return [
            dict(
                kind="dns_queries",
                src=src,
                dst="dns1",
                ports=[53],
                count=int(rate * self._dur(20, 40)),
                rate_pps=rate,
                seed=self.r.getrandbits(16),
            )
        ], "n/a"

    def n01_ssh_admin(self) -> tuple[list[dict], str]:
        n = self.r.randint(1, 3)
        return [
            dict(
                kind="ssh_session",
                src="admin1",
                dst=self.r.choice(["app1", "db1", "backup1", "web1"]),
                ports=[22],
                count=n,
                rate_pps=n / self._dur(5, 15),
                hold_s=round(self._dur(15, 30)),
                bytes_per_s=self.r.randint(200, 2000),
            )
        ], "n/a"

    def n01_backup(self) -> tuple[list[dict], str]:
        return [
            dict(
                kind="ssh_session",
                src="admin1",
                dst="backup1",
                ports=[22],
                count=1,
                rate_pps=1,
                hold_s=round(self._dur(30, 45)),
                bytes_per_s=self.r.randint(200_000, 1_000_000),
            )
        ], "n/a"

    def n01_mixed(self) -> tuple[list[dict], str]:
        """Several concurrent legitimate sessions from different hosts."""
        makers = [self.n01_web, self.n01_ping, self.n01_dns, self.n01_ssh_admin]
        gens: list[dict] = []
        used: set[str] = set()
        for make in self.r.sample(makers, k=self.r.randint(3, 4)):
            for _ in range(5):
                g = make()[0][0]
                if g["src"] not in used:
                    gens.append(g)
                    used.add(g["src"])
                    break
        return gens, "n/a"

    def n02_isolation(self) -> tuple[list[dict], str]:
        """A few attempts on paths the policy denies (expected: dropped, NORMAL)."""
        cases = [
            dict(kind="tcp_scan", src="ext1", dst="db1", ports=[5432], count=3, rate_pps=1),
            dict(kind="icmp_echo", src="ext2", dst="admin1", count=3, rate_pps=1, payload_bytes=56),
            dict(kind="tcp_scan", src="u1", dst="db1", ports=[5432], count=3, rate_pps=1),
            dict(kind="tcp_scan", src="u3", dst="backup1", ports=[22], count=2, rate_pps=1),
        ]
        return self.r.sample(cases, k=self.r.randint(2, 3)), "n/a"

    def n03_burst(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(150, 400)
        src = self.r.choice(["u1", "u2"])
        dst = self.r.choice(["app1", "web1"])
        return [
            dict(
                kind="http_get",
                src=src,
                dst=dst,
                ports=[80],
                count=int(rate * self._dur(20, 40)),
                rate_pps=rate,
            )
        ], _level(rate, 220, 330)

    # ------------------------------------------------------------------ attacks
    def a01_fast_scan(self) -> tuple[list[dict], str]:
        n = self.r.choice([30, 60, 100])
        ports = sorted(self.r.sample(range(1, 1025), n))
        rate = self.r.uniform(30, 120) if self.holdout else self.r.uniform(50, 200)
        src = self.r.choice(EXTERNAL + USERS)
        dst = self.r.choice(["web1", "web1", "dns1"])
        return [
            dict(kind="tcp_scan", src=src, dst=dst, ports=ports, count=n, rate_pps=rate)
        ], _level(rate, 80, 150)

    def a02_slow_scan(self) -> tuple[list[dict], str]:
        n = self.r.choice([20, 25, 30])
        rate = self.r.uniform(0.2, 0.5)
        ports = sorted(self.r.sample(range(1, 1025), n))
        return [
            dict(
                kind="tcp_scan",
                src=self.r.choice(EXTERNAL + USERS),
                dst=self.r.choice(["web1", "dns1"]),
                ports=ports,
                count=n,
                rate_pps=rate,
            )
        ], _level(rate, 0.3, 0.4)

    def a03_icmp(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(100, 600) if self.holdout else self.r.uniform(200, 1000)
        return [
            dict(
                kind="icmp_echo",
                src=self.r.choice(USERS),
                dst="app1",
                count=int(rate * self._dur(20, 40)),
                rate_pps=rate,
                payload_bytes=self.r.choice([56, 256, 512]),
            )
        ], _level(rate, 400, 700)

    def a04_syn(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(100, 500) if self.holdout else self.r.uniform(150, 800)
        return [
            dict(
                kind="syn_burst",
                src=self.r.choice(EXTERNAL + USERS),
                dst="web1",
                ports=[self.r.choice([80, 443])],
                count=int(rate * self._dur(10, 30)),
                rate_pps=rate,
            )
        ], _level(rate, 300, 550)

    def a05_udp(self) -> tuple[list[dict], str]:
        rate = self.r.uniform(150, 600) if self.holdout else self.r.uniform(200, 1000)
        return [
            dict(
                kind="udp_flood",
                src=self.r.choice(USERS),
                dst="dns1",
                ports=[53],
                count=int(rate * self._dur(15, 30)),
                rate_pps=rate,
                payload_bytes=self.r.choice([100, 256, 512]),
                seed=self.r.getrandbits(16),
            )
        ], _level(rate, 400, 700)

    def a06_lateral(self) -> tuple[list[dict], str]:
        targets = self.r.sample(["db1", "backup1", "admin1", "app1"], k=self.r.randint(2, 4))
        ports = self.r.sample([22, 5432, 3389, 445], k=self.r.randint(1, 2))
        rate = self.r.uniform(1, 5)
        return [
            dict(
                kind="lateral",
                src=self.r.choice(USERS),
                dst=targets[0],
                dsts=targets[1:],
                ports=ports,
                count=int(rate * self._dur(20, 60)),
                rate_pps=rate,
            )
        ], _level(rate, 2, 4)

    def a07_brute_force(self) -> tuple[list[dict], str]:
        src, dst = self.r.choice(
            [("ext1", "web1"), ("ext2", "web1"), ("admin1", "backup1"), ("admin1", "app1")]
        )
        rate = self.r.uniform(0.5, 3)
        return [
            dict(
                kind="ssh_attempts",
                src=src,
                dst=dst,
                ports=[22],
                count=int(rate * self._dur(20, 45)),
                rate_pps=rate,
            )
        ], _level(rate, 1, 2)

    def a08_multi_source(self) -> tuple[list[dict], str]:
        dur = self._dur(15, 40)
        port = self.r.choice([80, 443])
        gens = []
        total = 0.0
        for src in EXTERNAL:
            rate = self.r.uniform(100, 300) if self.holdout else self.r.uniform(150, 400)
            total += rate
            gens.append(
                dict(
                    kind="syn_burst",
                    src=src,
                    dst="web1",
                    ports=[port],
                    count=int(rate * dur),
                    rate_pps=rate,
                )
            )
        return gens, _level(total, 400, 650)


# (scenario, variant, class, template, sessions in development, sessions in holdout)
CATALOGUE: list[tuple[str, str, str, str, int, int]] = [
    ("N01", "web", "NORMAL", "n01_web", 6, 3),
    ("N01", "ping", "NORMAL", "n01_ping", 3, 2),
    ("N01", "dns", "NORMAL", "n01_dns", 3, 2),
    ("N01", "ssh_admin", "NORMAL", "n01_ssh_admin", 3, 2),
    ("N01", "backup", "NORMAL", "n01_backup", 2, 1),
    ("N01", "mixed", "NORMAL", "n01_mixed", 3, 2),
    ("N02", "isolation", "NORMAL", "n02_isolation", 3, 2),
    ("N03", "burst", "NORMAL", "n03_burst", 4, 2),
    ("A01", "fast_scan", "PORT_SCAN", "a01_fast_scan", 6, 3),
    ("A02", "slow_scan", "PORT_SCAN", "a02_slow_scan", 4, 2),
    ("A03", "icmp", "ICMP_FLOOD", "a03_icmp", 6, 3),
    ("A04", "syn", "SYN_ANOMALY", "a04_syn", 6, 3),
    ("A05", "udp", "UDP_ANOMALY", "a05_udp", 6, 3),
    ("A06", "lateral", "LATERAL_MOVEMENT", "a06_lateral", 6, 3),
    ("A07", "brute_force", "BRUTE_FORCE", "a07_brute_force", 6, 3),
    ("A08", "multi_source", "DISTRIBUTED_LOAD", "a08_multi_source", 6, 3),
]
S0_DOWN_SHARE = {"development": 0.2, "holdout": 0.4}


def build_plan(purpose: Purpose, seed: int) -> list[SessionSpec]:
    rnd = random.Random(f"{purpose}:{seed}")  # noqa: S311 (reproducible test plans)
    tpl = Templates(rnd, holdout=purpose == "holdout")
    sessions: list[SessionSpec] = []
    for scenario, variant, cls, method, n_dev, n_hold in CATALOGUE:
        for _ in range(n_dev if purpose == "development" else n_hold):
            gens, intensity = getattr(tpl, method)()
            condition = "s0_down" if rnd.random() < S0_DOWN_SHARE[purpose] else "nominal"
            sessions.append(SessionSpec(0, scenario, variant, cls, intensity, condition, gens))
    rnd.shuffle(sessions)
    # The s0-down sessions run as one block at the end (one failover per campaign).
    sessions.sort(key=lambda s: s.condition == "s0_down")
    for i, s in enumerate(sessions, start=1):
        s.seq = i
    return sessions


def is_attack(cls: str) -> bool:
    return cls != "NORMAL"
