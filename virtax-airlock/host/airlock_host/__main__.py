"""Started by a virtax worker with --listen=, --config= and --worker=."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import uvicorn

from airlock_host.app import create_app
from airlock_host.captures import ClusterCaptures
from airlock_host.config import Config
from airlock_host.keys import Keys
from airlock_host.ledger import Ledger
from airlock_host.worker import HostedWorker

NEEDED = ("AIRLOCK_MASTER_KEY", "AIRLOCK_OPERATOR_TOKEN", "AIRLOCK_API_KEY")


async def serve(given: argparse.Namespace) -> None:
    config = Config.model_validate(json.loads(given.config.read_text()))
    variables = dict(os.environ)
    needed = {*NEEDED, *(u.key_variable for u in config.upstreams.values() if u.key_variable)}
    if missing := sorted(v for v in needed if not variables.get(v)):
        sys.exit(f"airlock: these variables must come from a secret store: {', '.join(missing)}")
    if config.api is None:
        sys.exit("airlock: config.api must be the control API's address, to know when a capture is over")

    keys = Keys.from_text(variables["AIRLOCK_MASTER_KEY"])
    host, _, port = given.listen.partition(":")
    app = create_app(
        config=config,
        keys=keys,
        worker=HostedWorker(given.worker),
        captures=ClusterCaptures(config.api, variables["AIRLOCK_API_KEY"]),
        # Beside the config, in the service's own directory: `files` is replaced with the image.
        ledger=Ledger(given.config.parent / "data" / "ledger.jsonl", keys.ledger()),
        variables=variables,
        operator_token=variables["AIRLOCK_OPERATOR_TOKEN"],
    )
    serving = uvicorn.Config(app, host=host, port=int(port or 80), log_level="warning", access_log=False, proxy_headers=False)
    await uvicorn.Server(serving).serve()


def main() -> None:
    parser = argparse.ArgumentParser(prog="airlock-host")
    parser.add_argument("--listen", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--worker", required=True)
    given = parser.parse_args()
    asyncio.run(serve(given))  # one loop for all: gRPC's channels belong to the one they are made in


if __name__ == "__main__":
    main()
