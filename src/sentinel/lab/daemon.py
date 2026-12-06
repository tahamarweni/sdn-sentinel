"""VM1 lab daemon: start the fabric, the probes and the lab agent."""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from pathlib import Path

import uvicorn

from sentinel.config import load_all
from sentinel.lab.agent import create_agent
from sentinel.lab.fabric import Fabric
from sentinel.lab.probe import Probe

TOKEN_FILE = Path(os.environ.get("SENTINEL_AGENT_TOKEN_FILE", "/etc/sdn-sentinel/lab-agent.token"))


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("SENTINEL_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    if os.geteuid() != 0:
        raise SystemExit("the lab daemon must run as root (network namespaces, OVS)")
    token = TOKEN_FILE.read_text().strip()
    if len(token) < 32:
        raise SystemExit(f"{TOKEN_FILE}: token missing or too short")
    cfg = load_all()
    lab = cfg.lab
    fabric = Fabric(lab, cfg.policy)
    fabric.build()
    t1, t2 = lab.host_by_name["t1"], lab.host_by_name["t2"]
    probes = {"core": Probe("core", t1.name, t2.name, str(t2.ip), lambda n: fabric.net.get(n).pid)}
    for p in probes.values():
        p.start()

    def initial_conformance() -> None:
        # Wait until the controller has programmed the fabric, then prove the policy.
        deadline = time.time() + 120
        while time.time() < deadline and not probes["core"].summary()["reachable"]:
            time.sleep(2)
        time.sleep(5)  # let the remaining switches settle
        fabric.run_conformance("system (startup)")

    threading.Thread(target=initial_conformance, name="conformance", daemon=True).start()
    agent = lab.management.lab_agent
    try:
        uvicorn.run(
            create_agent(fabric, probes, token),
            host=str(agent.host),
            port=agent.port,
            log_level="warning",
            server_header=False,
        )
    finally:
        for p in probes.values():
            p.stop()
        fabric.stop()


if __name__ == "__main__":
    main()
