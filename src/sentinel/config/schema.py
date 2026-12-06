"""Strict schema for config/lab.yaml.

Every cross-reference is checked (switch names, ports, zones, subnets, VLANs),
so an inconsistent lab definition fails fast, before any switch or controller
starts. Unknown keys are rejected everywhere.
"""

from __future__ import annotations

import ipaddress
import os
import re
from functools import cached_property
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def config_dir() -> Path:
    """Directory holding the YAML files: $SENTINEL_CONFIG_DIR, else the repo's config/."""
    env = os.environ.get("SENTINEL_CONFIG_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[3] / "config"


HOST_PORT_MIN = 11
SERVICE_RE = re.compile(r"^(?P<name>[a-z][a-z0-9-]*):(?P<port>\d{1,5})(?:/(?P<proto>tcp|udp))?$")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LabInfo(Strict):
    name: str
    profile: Literal["full", "lite"] = "full"


class PlatformInfo(Strict):
    provider: Literal["aws", "virtualbox"]
    region: str | None = None
    time_source: str


class VmInfo(Strict):
    name: str
    mgmt_ip: ipaddress.IPv4Address


class Endpoint(Strict):
    host: ipaddress.IPv4Address
    port: int = Field(ge=1, le=65535)
    allowed_from: list[ipaddress.IPv4Address] = Field(default_factory=list)


class SocEndpoint(Strict):
    bind: ipaddress.IPv4Address
    port: int = Field(ge=1, le=65535)

    @field_validator("bind")
    @classmethod
    def loopback_only(cls, v: ipaddress.IPv4Address) -> ipaddress.IPv4Address:
        if not v.is_loopback:
            raise ValueError(
                "the SOC application must bind to loopback (exposed via the auth proxy)"
            )
        return v


class Management(Strict):
    cidr: ipaddress.IPv4Network
    vm1: VmInfo
    vm2: VmInfo
    controller: Endpoint
    soc: SocEndpoint
    lab_agent: Endpoint

    @model_validator(mode="after")
    def addresses_in_cidr(self) -> Management:
        for label, ip in [
            ("vm1", self.vm1.mgmt_ip),
            ("vm2", self.vm2.mgmt_ip),
            ("controller", self.controller.host),
            ("lab_agent", self.lab_agent.host),
            *[("controller.allowed_from", a) for a in self.controller.allowed_from],
            *[("lab_agent.allowed_from", a) for a in self.lab_agent.allowed_from],
        ]:
            if ip not in self.cidr:
                raise ValueError(f"{label} {ip} is outside management cidr {self.cidr}")
        return self


class OpenFlow(Strict):
    version: Literal["1.3"]
    stats_interval_s: int = Field(ge=1, le=60)
    default_link_cost: int = Field(ge=1)


class Switch(Strict):
    name: str = Field(pattern=r"^s\d+$")
    dpid: str = Field(pattern=r"^[0-9a-f]{16}$")
    role: Literal["core", "access"]
    description: str = ""

    @property
    def dpid_int(self) -> int:
        return int(self.dpid, 16)


class PortRef(Strict):
    switch: str
    port: int = Field(ge=1, le=0xFFFFFF00)


class Link(Strict):
    id: str
    a: PortRef
    b: PortRef
    cost: int = Field(ge=1)
    enabled: bool = True


class Zone(Strict):
    name: str = Field(pattern=r"^[A-Z][A-Z0-9_]*$")
    vlan: int = Field(ge=2, le=4094)
    subnet: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address | None
    access_switch: str | None
    simulated: bool = False
    diagnostic: bool = False

    @model_validator(mode="after")
    def gateway_in_subnet(self) -> Zone:
        if self.gateway is not None and self.gateway not in self.subnet:
            raise ValueError(f"zone {self.name}: gateway {self.gateway} not in {self.subnet}")
        if self.access_switch is None and not self.diagnostic:
            raise ValueError(f"zone {self.name}: only diagnostic zones may span switches")
        return self


class Host(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9]*$")
    zone: str
    ip: ipaddress.IPv4Address
    switch: str
    port: int = Field(ge=HOST_PORT_MIN, le=0xFFFFFF00)
    role: str
    mac: str | None = Field(default=None, pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    services: list[str] = Field(default_factory=list)

    @property
    def mac_address(self) -> str:
        """Explicit MAC, or locally administered 02:00:<ipv4 bytes>."""
        if self.mac:
            return self.mac
        return "02:00:" + ":".join(f"{b:02x}" for b in self.ip.packed)

    @field_validator("services")
    @classmethod
    def service_format(cls, v: list[str]) -> list[str]:
        for s in v:
            if not SERVICE_RE.match(s) or not 1 <= int(SERVICE_RE.match(s)["port"]) <= 65535:
                raise ValueError(f"service '{s}' must look like name:port[/tcp|/udp]")
        return v

    @property
    def listening(self) -> set[tuple[str, int]]:
        """(protocol, port) pairs this host serves; the protocol defaults to tcp."""
        out = set()
        for s in self.services:
            m = SERVICE_RE.match(s)
            out.add((m["proto"] or "tcp", int(m["port"])))
        return out


class Router(Strict):
    name: str
    switch: str
    port: int = Field(ge=1)
    mac: str = Field(pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
    trunk_vlans: list[int]


class Tunnel(Strict):
    switch: str
    key: int = Field(ge=1, le=2**24 - 1)
    vm2_iface: str = Field(pattern=r"^[a-z0-9-]{1,15}$")
    enabled: bool = True


class Collection(Strict):
    transport: Literal["vxlan", "gre"]
    udp_port: int = 4789  # VXLAN only
    # OpenFlow port number of the mirror tunnel on each mirrored bridge. It is an
    # output-only port: nothing is ever forwarded to or admitted from it.
    mirror_port: int = Field(default=99, ge=1, le=65279)
    tunnels: list[Tunnel]

    def tunnel_for(self, switch: str) -> Tunnel | None:
        return next((t for t in self.tunnels if t.switch == switch and t.enabled), None)


class LabConfig(Strict):
    model_config = ConfigDict(extra="forbid", frozen=True, ignored_types=(cached_property,))

    schema_version: Literal[1]
    lab: LabInfo
    platform: PlatformInfo
    management: Management
    openflow: OpenFlow
    switches: list[Switch]
    links: list[Link]
    zones: list[Zone]
    hosts: list[Host]
    router: Router
    collection: Collection

    # ------------------------------------------------------------------ lookups
    @cached_property
    def switch_by_name(self) -> dict[str, Switch]:
        return {s.name: s for s in self.switches}

    @cached_property
    def switch_by_dpid(self) -> dict[int, Switch]:
        return {s.dpid_int: s for s in self.switches}

    @cached_property
    def zone_by_name(self) -> dict[str, Zone]:
        return {z.name: z for z in self.zones}

    @cached_property
    def host_by_name(self) -> dict[str, Host]:
        return {h.name: h for h in self.hosts}

    @cached_property
    def zone_by_vlan(self) -> dict[int, Zone]:
        return {z.vlan: z for z in self.zones}

    @property
    def enabled_links(self) -> list[Link]:
        return [link for link in self.links if link.enabled]

    def neighbour(self, switch: str, port: int) -> tuple[str, int] | None:
        """The (switch, port) at the other end of an inter-switch port."""
        for link in self.links:
            if (link.a.switch, link.a.port) == (switch, port):
                return link.b.switch, link.b.port
            if (link.b.switch, link.b.port) == (switch, port):
                return link.a.switch, link.a.port
        return None

    # ------------------------------------------------------------------ validation
    @model_validator(mode="after")
    def cross_references(self) -> LabConfig:
        errors: list[str] = []

        def unique(label: str, values: list) -> None:
            seen = set()
            for v in values:
                if v in seen:
                    errors.append(f"duplicate {label}: {v}")
                seen.add(v)

        unique("switch name", [s.name for s in self.switches])
        unique("dpid", [s.dpid for s in self.switches])
        unique("link id", [link.id for link in self.links])
        unique("zone name", [z.name for z in self.zones])
        unique("vlan", [z.vlan for z in self.zones])
        unique("host name", [h.name for h in self.hosts])
        unique("host ip", [str(h.ip) for h in self.hosts])
        unique("mac", [h.mac_address for h in self.hosts] + [self.router.mac])
        unique("tunnel key", [t.key for t in self.collection.tunnels])

        switches = {s.name for s in self.switches}
        zones = {z.name: z for z in self.zones}

        # Every (switch, port) is used by at most one thing.
        used: dict[tuple[str, int], str] = {}

        def claim(sw: str, port: int, owner: str) -> None:
            if sw not in switches:
                errors.append(f"{owner}: unknown switch {sw}")
                return
            if (sw, port) in used:
                errors.append(f"{owner}: port {sw}:{port} already used by {used[(sw, port)]}")
            used[(sw, port)] = owner

        for link in self.links:
            if link.a.switch == link.b.switch:
                errors.append(f"link {link.id}: self-loop")
            claim(link.a.switch, link.a.port, f"link {link.id}")
            claim(link.b.switch, link.b.port, f"link {link.id}")
        for h in self.hosts:
            claim(h.switch, h.port, f"host {h.name}")
        claim(self.router.switch, self.router.port, f"router {self.router.name}")

        # Zones / subnets
        nets = [z.subnet for z in self.zones]
        for i, a in enumerate(nets):
            for b in nets[i + 1 :]:
                if a.overlaps(b):
                    errors.append(f"zone subnets overlap: {a} / {b}")
            if a.overlaps(self.management.cidr):
                errors.append(f"zone subnet {a} overlaps management {self.management.cidr}")
        for z in self.zones:
            if z.access_switch and z.access_switch not in switches:
                errors.append(f"zone {z.name}: unknown access switch {z.access_switch}")

        for h in self.hosts:
            z = zones.get(h.zone)
            if z is None:
                errors.append(f"host {h.name}: unknown zone {h.zone}")
                continue
            if h.ip not in z.subnet:
                errors.append(f"host {h.name}: {h.ip} not in zone {z.name} {z.subnet}")
            if h.ip in (z.subnet.network_address, z.subnet.broadcast_address, z.gateway):
                errors.append(f"host {h.name}: {h.ip} is a reserved address of {z.name}")
            if z.access_switch and h.switch != z.access_switch:
                errors.append(
                    f"host {h.name}: zone {z.name} lives on {z.access_switch}, not {h.switch}"
                )

        routed = {z.vlan for z in self.zones if not z.diagnostic}
        if set(self.router.trunk_vlans) != routed:
            errors.append(
                f"router trunk {sorted(self.router.trunk_vlans)} != routed VLANs {sorted(routed)}"
            )

        cores = [s for s in self.switches if s.role == "core"]
        if len(cores) < 2:
            errors.append("at least two core switches are required for redundancy")
        for s in self.switches:
            if s.role == "access":
                uplinks = [
                    link
                    for link in self.enabled_links
                    if s.name in (link.a.switch, link.b.switch)
                    and {link.a.switch, link.b.switch} - {s.name} <= {c.name for c in cores}
                ]
                if len(uplinks) < 2:
                    errors.append(f"access switch {s.name} must be dual-homed (has {len(uplinks)})")

        for t in self.collection.tunnels:
            if t.switch not in switches:
                errors.append(f"tunnel {t.vm2_iface}: unknown switch {t.switch}")

        if errors:
            raise ValueError("invalid lab configuration:\n  - " + "\n  - ".join(errors))
        return self


def load_lab_config(path: Path | str | None = None) -> LabConfig:
    """Load and validate the lab configuration (env SENTINEL_LAB_CONFIG overrides)."""
    path = Path(path or os.environ.get("SENTINEL_LAB_CONFIG") or config_dir() / "lab.yaml")
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return LabConfig.model_validate(data)
