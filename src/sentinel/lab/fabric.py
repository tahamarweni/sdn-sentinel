"""The emulated enterprise fabric (VM1), built only from config/lab.yaml.

Mininet is imported lazily so the rest of the package stays importable on
machines without it (CI, VM2). Every switch gets its inventory DPID, speaks
OpenFlow 1.3 only, runs in fail-mode secure (no forwarding without the
controller) and has each port pinned to its inventory number.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinel.config.policies import PolicyConfig
from sentinel.config.schema import LabConfig
from sentinel.lab import mirrors
from sentinel.lab.firewall import TABLE, parse_counters, render_ruleset, router_commands

LOG = logging.getLogger("sentinel.lab")


class BusyError(RuntimeError):
    """A manual change was requested while an experiment owns the fabric."""


@dataclass
class FaultRecord:
    id: int
    kind: str  # link_down | switch_down | sensor_down
    target: str
    method: str
    actor: str
    started_at: float
    restored_at: float | None = None


@dataclass
class Fabric:
    lab: LabConfig
    policy: PolicyConfig
    net: Any = None
    started_at: float | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    link_admin: dict[str, bool] = field(default_factory=dict)
    switch_admin: dict[str, bool] = field(default_factory=dict)
    faults: list[FaultRecord] = field(default_factory=list)
    services: list[Any] = field(default_factory=list)
    conformance: dict[str, Any] | None = None
    ruleset_loaded_at: float | None = None
    experiment_running: str | None = None
    sensor_admin: dict[str, bool] = field(default_factory=dict)

    # ------------------------------------------------------------------ lifecycle
    def build(self) -> None:
        from mininet.clean import cleanup
        from mininet.net import Mininet
        from mininet.node import OVSSwitch, RemoteController

        cleanup()  # remove leftovers of a previous run (we own this host)
        ctl = self.lab.management.controller
        net = Mininet(
            controller=None,
            switch=OVSSwitch,
            autoSetMacs=False,
            autoStaticArp=False,
            build=False,
            waitConnected=False,
        )
        net.addController("c0", controller=RemoteController, ip=str(ctl.host), port=ctl.port)
        for s in self.lab.switches:
            net.addSwitch(s.name, dpid=s.dpid, protocols="OpenFlow13", failMode="secure")
        for h in self.lab.hosts:
            zone = self.lab.zone_by_name[h.zone]
            net.addHost(
                h.name,
                ip=f"{h.ip}/{zone.subnet.prefixlen}",
                mac=h.mac_address,
                defaultRoute=None,
            )
        r = self.lab.router
        net.addHost(r.name, ip=None, mac=r.mac)
        for link in self.lab.links:
            net.addLink(link.a.switch, link.b.switch, port1=link.a.port, port2=link.b.port)
        for h in self.lab.hosts:
            net.addLink(h.name, h.switch, port1=0, port2=h.port)
        net.addLink(r.name, r.switch, port1=0, port2=r.port)
        net.build()
        net.start()
        self.net = net
        for h in [*self.lab.hosts, r]:
            node = net.get(h.name)
            # Keep the lab deterministic: no IPv6 autoconf chatter, no stray routes.
            node.cmd("sysctl -qw net.ipv6.conf.all.disable_ipv6=1")
            node.cmd("sysctl -qw net.ipv6.conf.default.disable_ipv6=1")
        # Routed zones get their gateway (r1 sub-interface); TEST stays unrouted.
        for h in self.lab.hosts:
            zone = self.lab.zone_by_name[h.zone]
            if zone.gateway is not None:
                net.get(h.name).cmd(f"ip route replace default via {zone.gateway}")
        self._configure_router()
        self._start_services()
        self.link_admin = {lk.id: True for lk in self.lab.links}
        self.switch_admin = {s.name: True for s in self.lab.switches}
        for lk in self.lab.links:
            if not lk.enabled:
                self._set_link(lk.id, up=False)
        self._configure_mirrors()
        self.started_at = time.time()
        LOG.info(
            "fabric started: %d switches, %d hosts", len(self.lab.switches), len(self.lab.hosts)
        )

    # ------------------------------------------------------------------ passive collection
    def _configure_mirrors(self) -> None:
        self.sensor_admin = {}
        for t in self.lab.collection.tunnels:
            if t.enabled:
                mirrors.enable(self.lab, t)
                self.sensor_admin[t.vm2_iface] = True
                LOG.info("mirror %s -> %s key %s", t.switch, t.vm2_iface, t.key)

    def _tunnel(self, iface: str) -> Any:
        t = next(
            (t for t in self.lab.collection.tunnels if t.vm2_iface == iface and t.enabled), None
        )
        if t is None:
            raise KeyError(iface)
        return t

    def set_sensor(
        self, iface: str, up: bool, actor: str, force: bool = False
    ) -> FaultRecord | None:
        """Sensor fault (F04): detach/re-attach the core's mirror; the tunnel stays."""
        self._guard(force)
        with self.lock:
            t = self._tunnel(iface)
            if self.sensor_admin.get(iface, True) == up:
                return None
            if up:
                mirrors.enable(self.lab, t)
            else:
                mirrors.disable(t)
            self.sensor_admin[iface] = up
            return self._record("sensor", iface, up, f"OVS mirror on {t.switch} detached", actor)

    def sensors(self) -> list[dict[str, Any]]:
        out = []
        for t in self.lab.collection.tunnels:
            if t.enabled:
                st = mirrors.status(self.lab, t)
                st["admin"] = self.sensor_admin.get(t.vm2_iface, True)
                st["switch_alive"] = self.switch_admin.get(t.switch, True)
                out.append(st)
        return out

    # ------------------------------------------------------------------ router / firewall
    def _router_cmd(self, cmd: str) -> str:
        return self.net.get(self.lab.router.name).cmd(cmd)

    def _configure_router(self) -> None:
        # Log denies from inside the lab namespaces too (policy detector input).
        subprocess.run(  # noqa: S603
            ["/usr/sbin/sysctl", "-qw", "net.netfilter.nf_log_all_netns=1"], check=False
        )
        for cmd in router_commands(self.lab):
            out = self._router_cmd(cmd)
            if out.strip():
                LOG.warning("r1: %s -> %s", cmd, out.strip())
        self.load_ruleset()

    def load_ruleset(self) -> None:
        path = Path("/run/sentinel-lab/r1.nft")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_ruleset(self.lab, self.policy))
        out = self._router_cmd(f"nft -f {path} && echo NFT_OK")
        if "NFT_OK" not in out:
            raise RuntimeError(f"nftables ruleset rejected: {out.strip()}")
        self.ruleset_loaded_at = time.time()
        LOG.info("r1 ruleset loaded (%d rules)", len(self.policy.firewall.rules))

    def firewall_status(self) -> dict[str, Any]:
        with self.lock:
            raw = self._router_cmd(f"nft -j list table inet {TABLE}")
            ifaces = self._router_cmd("ip -j -4 addr show")
        try:
            counters = parse_counters(json.loads(raw))
        except ValueError:
            counters = {}
        try:
            addrs = [
                {
                    "name": i["ifname"],
                    "state": i.get("operstate"),
                    "addresses": [f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", [])],
                }
                for i in json.loads(ifaces)
                if i["ifname"] != "lo"
            ]
        except ValueError:
            addrs = []
        forwarding = self._router_cmd("sysctl -n net.ipv4.ip_forward").strip() == "1"
        return {
            "router": self.lab.router.name,
            "ip_forward": forwarding,
            "ruleset_loaded_at": self.ruleset_loaded_at,
            "interfaces": addrs,
            "counters": counters,
        }

    # ------------------------------------------------------------------ services
    def _start_services(self) -> None:
        for h in self.lab.hosts:
            if not h.services:
                continue
            node = self.net.get(h.name)
            proc = node.popen(
                [sys.executable, "-m", "sentinel.lab.services", h.name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.services.append(proc)
        LOG.info("started %d host service processes", len(self.services))

    # ------------------------------------------------------------------ conformance
    def _netcheck(self, src: str, proto: str, ip: str, port: int | None) -> dict[str, Any]:
        args = [
            "/usr/bin/mnexec",
            "-a",
            str(self._host_pid(src)),
            sys.executable,
            "-m",
            "sentinel.lab.netcheck",
            proto,
            ip,
        ]
        if port is not None:
            args.append(str(port))
        r = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)  # noqa: S603
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"outcome": "error", "reachable": False, "detail": (r.stderr or "")[-200:]}

    def run_conformance(self, actor: str = "system") -> dict[str, Any]:
        """Execute every policy probe and compare the observed verdict (spec 9.3)."""
        started = time.time()

        def one(probe: Any) -> dict[str, Any]:
            dst = self.lab.host_by_name[probe.dst]
            res = self._netcheck(probe.src, probe.proto, str(dst.ip), probe.port)
            observed = "allow" if res.get("reachable") else "deny"
            # Allowed by policy but nothing listening would hide a broken test.
            passed = observed == probe.expect and res.get("outcome") != "refused"
            return {
                "rule": probe.rule,
                "src": probe.src,
                "dst": probe.dst,
                "proto": probe.proto,
                "port": probe.port,
                "expect": probe.expect,
                "observed": observed,
                "outcome": res.get("outcome"),
                "elapsed_ms": res.get("elapsed_ms"),
                "passed": passed,
            }

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(one, self.policy.firewall.probes))
        report = {
            "started_at": started,
            "finished_at": time.time(),
            "actor": actor,
            "passed": sum(r["passed"] for r in results),
            "total": len(results),
            "results": results,
        }
        with self.lock:
            self.conformance = report
        Path("/var/lib/sentinel-lab").mkdir(parents=True, exist_ok=True)
        Path("/var/lib/sentinel-lab/conformance.json").write_text(json.dumps(report, indent=1))
        LOG.info("conformance %d/%d passed", report["passed"], report["total"])
        return report

    def stop(self) -> None:
        for proc in self.services:
            proc.terminate()
        if self.net is not None:
            self.net.stop()
            self.net = None

    # ------------------------------------------------------------------ helpers
    def _intf(self, switch: str, port: int) -> Any:
        return self.net.get(switch).intfs[port]

    def _set_intf(self, switch: str, port: int, up: bool) -> None:
        intf = self._intf(switch, port)
        subprocess.run(  # noqa: S603
            ["/usr/sbin/ip", "link", "set", intf.name, "up" if up else "down"], check=True
        )

    def _set_link(self, link_id: str, up: bool) -> None:
        lk = next(lk for lk in self.lab.links if lk.id == link_id)
        for end in (lk.a, lk.b):
            # Never resurrect a port of a switch that is itself failed.
            if up and not self.switch_admin.get(end.switch, True):
                continue
            self._set_intf(end.switch, end.port, up)
        self.link_admin[link_id] = up

    def _host_pid(self, name: str) -> int:
        return self.net.get(name).pid

    # ------------------------------------------------------------------ fault injection
    def _guard(self, force: bool) -> None:
        if self.experiment_running and not force:
            raise BusyError(f"experiment '{self.experiment_running}' in progress")

    def restore_all(self, actor: str) -> list[str]:
        """Rollback: every failed switch, cut link and detached sensor back (non-destructive)."""
        done = []
        with self.lock:
            for name, up in list(self.switch_admin.items()):
                if not up:
                    self.set_switch(name, True, actor, force=True)
                    done.append(f"switch {name} up")
            for lk in self.lab.links:
                if lk.enabled and not self.link_admin.get(lk.id, True):
                    self.set_link(lk.id, True, actor, force=True)
                    done.append(f"link {lk.id} up")
            for iface, up in list(self.sensor_admin.items()):
                if not up:
                    self.set_sensor(iface, True, actor, force=True)
                    done.append(f"sensor {iface} up")
        return done

    def set_link(
        self, link_id: str, up: bool, actor: str, force: bool = False
    ) -> FaultRecord | None:
        self._guard(force)
        with self.lock:
            lk = next((lk for lk in self.lab.links if lk.id == link_id), None)
            if lk is None:
                raise KeyError(link_id)
            if not lk.enabled:
                raise ValueError(f"{link_id} is disabled in the inventory")
            if self.link_admin[link_id] == up:
                return None
            self._set_link(link_id, up)
            return self._record(
                "link", link_id, up, "both veth ends set administratively down", actor
            )

    def set_switch(
        self, name: str, up: bool, actor: str, force: bool = False
    ) -> FaultRecord | None:
        """Fail a switch for real: it stops forwarding *and* loses the controller.

        Non-destructive (spec 9.1 step 3): the bridge and its flows are kept,
        every port goes down and the controller target is removed. Restoring
        brings the ports back and re-attaches the controller, which then
        rebuilds the pipeline from scratch.
        """
        self._guard(force)
        with self.lock:
            if name not in self.switch_admin:
                raise KeyError(name)
            if self.switch_admin[name] == up:
                return None
            sw = self.net.get(name)
            ctl = self.lab.management.controller
            ports = [p for p in sw.intfs if p > 0]
            if not up:
                self.switch_admin[name] = False
                sw.cmd(f"ovs-vsctl del-controller {name}")
                for p in ports:
                    self._set_intf(name, p, False)
            else:
                self.switch_admin[name] = True
                for p in ports:
                    peer = self.lab.neighbour(name, p)
                    link = self._link_of(name, p)
                    if link is not None and not self.link_admin.get(link, True):
                        continue
                    if peer is not None and not self.switch_admin.get(peer[0], True):
                        continue
                    self._set_intf(name, p, True)
                    if peer is not None:
                        self._set_intf(peer[0], peer[1], True)
                sw.cmd(f"ovs-vsctl set-controller {name} tcp:{ctl.host}:{ctl.port}")
            return self._record(
                "switch",
                name,
                up,
                "all ports down and controller detached (bridge and flows preserved)",
                actor,
            )

    def _link_of(self, switch: str, port: int) -> str | None:
        for lk in self.lab.links:
            if (switch, port) in ((lk.a.switch, lk.a.port), (lk.b.switch, lk.b.port)):
                return lk.id
        return None

    def _record(self, kind: str, target: str, up: bool, method: str, actor: str) -> FaultRecord:
        now = time.time()
        if not up:
            rec = FaultRecord(len(self.faults) + 1, f"{kind}_down", target, method, actor, now)
            self.faults.append(rec)
            return rec
        for rec in reversed(self.faults):
            if rec.target == target and rec.restored_at is None:
                rec.restored_at = now
                return rec
        rec = FaultRecord(len(self.faults) + 1, f"{kind}_down", target, method, actor, now, now)
        self.faults.append(rec)
        return rec

    # ------------------------------------------------------------------ probes
    def ping(self, src: str, dst: str, count: int) -> dict[str, Any]:
        """Bounded ping between two lab hosts (count <= 10, 1 s timeout each)."""
        h_src, h_dst = self.lab.host_by_name[src], self.lab.host_by_name[dst]
        proc = subprocess.run(  # noqa: S603
            [
                "/usr/bin/mnexec",
                "-a",
                str(self._host_pid(h_src.name)),
                "ping",
                "-n",
                "-q",
                "-c",
                str(count),
                "-i",
                "0.2",
                "-W",
                "1",
                str(h_dst.ip),
            ],
            capture_output=True,
            text=True,
            timeout=count * 1.5 + 5,
            check=False,
        )
        out = proc.stdout
        sent = recv = 0
        rtt = None
        for line in out.splitlines():
            if "packets transmitted" in line:
                parts = line.split(",")
                sent = int(parts[0].split()[0])
                recv = int(parts[1].split()[0])
            if line.startswith(("rtt", "round-trip")):
                rtt = float(line.split("=")[1].split("/")[1])
        return {"src": src, "dst": dst, "sent": sent, "received": recv, "avg_rtt_ms": rtt}

    def status(self) -> dict[str, Any]:
        with self.lock:
            return {
                "running": self.net is not None,
                "started_at": self.started_at,
                "switches": dict(self.switch_admin),
                "links": dict(self.link_admin),
                "sensors": dict(self.sensor_admin),
                "faults": [vars(f) for f in self.faults[-20:]],
                "experiment_running": self.experiment_running,
                "conformance": (
                    {k: self.conformance[k] for k in ("finished_at", "passed", "total", "actor")}
                    if self.conformance
                    else None
                ),
            }
