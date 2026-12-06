"""Controller entry point.

OS-Ken 5 ships no `osken-manager` console script, so the controller starts
its applications directly through the AppManager. The listen address and port
come from config/lab.yaml (management.controller), never from the CLI.
"""

from __future__ import annotations

import logging
import os
import signal
import sys

from sentinel.config import load_lab_config


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("SENTINEL_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    lab = load_lab_config()
    ctl = lab.management.controller

    from os_ken import cfg
    from os_ken.base.app_manager import AppManager
    from os_ken.controller import controller  # noqa: F401  (registers ofp-* options)

    cfg.CONF(
        args=[
            f"--ofp-listen-host={ctl.host}",
            f"--ofp-tcp-listen-port={ctl.port}",
        ],
        project="os_ken",
    )
    # Not CLI options: detect a silent switch within ~3 s even without a TCP reset.
    cfg.CONF.set_override("echo_request_interval", 1.0)
    cfg.CONF.set_override("maximum_unreplied_echo_requests", 3)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    AppManager.run_apps(["os_ken.controller.ofp_handler", "sentinel.controller.app"])


if __name__ == "__main__":
    main()
