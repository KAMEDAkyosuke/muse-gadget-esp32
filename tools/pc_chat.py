#!/usr/bin/env python3
"""Post one chat message to Muse from a PC, once, with the SDK's Linux client library.

The PC counterpart of tools/esp32_chat.sh, for the tokens pair-linux got: it connects as the
gadget, registers, sends one message and disconnects. Nothing stays running. It uses only the
parts of the SDK's `musegadget` package that its AGENTS.md ("Building a gadget") lists:
`service.Service` fetches the VM, refreshes the device token when the API refuses it (and saves
the new pair in the state directory, as `musegadget run` does), and opens the `LinkSession`;
this script overrides `describe()`, `run_command()` and `serve()`.

Unlike `musegadget run`, it registers no commands and runs none: Muse can't run anything on the
PC through it.

    ~/muse/venv/bin/python tools/pc_chat.py --pairing ~/muse/pc/pairing.json --sdk-token - "Hello from the PC"

--pairing is pair-linux's record, as tools/esp32_chat.sh takes pair-esp32's. The SDK reads and
writes a whole directory (MUSEGADGET_STATE_DIR), and in it only a file named pairing.json: so the
record must be named pairing.json, and the SDK keeps its own files beside it (identity.json, and
.rotation.json while a token rotation is unanswered). The SDK token comes from --sdk-token ("-"
reads it without echo, or from stdin), else from an sdk_token file beside the record, as the SDK
reads it. On macOS, SSL_CERT_FILE defaults to certifi's bundle (README: "Talking from a PC").
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import signal
import sys
from dataclasses import dataclass
from pathlib import Path

CONNECT_TIMEOUT_S = 60   # VM lookup, a refresh, connecting and registering
SEND_TIMEOUT_S = 60      # POST /chat/stream's acknowledgement
TOTAL_TIMEOUT_S = 180


def main() -> int:
    parser = argparse.ArgumentParser(description="Post one chat message to Muse from this PC.")
    parser.add_argument("message", help='the message, or "-" to read it from stdin')
    parser.add_argument("--pairing", type=Path, required=True, metavar="FILE",
                        help="pair-linux's pairing record, named pairing.json (rewritten when the SDK "
                             "refreshes the tokens; the SDK keeps its own files beside it)")
    parser.add_argument("--sdk-token", metavar="TOKEN",
                        help='the SDK token (mgst_...); "-" reads it without echo, or from stdin '
                             "(default: an sdk_token file beside the record)")
    parser.add_argument("--session-id", help="post into this side chat instead of the main chat")
    parser.add_argument("-v", "--verbose", action="store_true", help="show the SDK's log")
    args = parser.parse_args()

    pairing = args.pairing.expanduser()
    if pairing.name != "pairing.json":
        parser.error(f"--pairing must be a file named pairing.json (the only name the SDK reads), not {pairing.name}")
    if not pairing.is_file():
        parser.error(f"no such file: {pairing}")
    # The SDK's state directory is the record's folder (config.state_dir).
    os.environ["MUSEGADGET_STATE_DIR"] = str(pairing.parent.resolve())
    if sys.platform == "darwin" and not os.environ.get("SSL_CERT_FILE"):
        # macOS's store still trusts roots the SDK refuses (README: "Talking from a PC").
        try:
            import certifi
        except ImportError:
            print("on macOS, install certifi (pip install certifi) or set SSL_CERT_FILE", file=sys.stderr)
            return 2
        os.environ["SSL_CERT_FILE"] = certifi.where()
    if args.message == "-" and args.sdk_token == "-":
        parser.error('only one of MESSAGE and --sdk-token can be "-"')
    if args.sdk_token is not None:
        token = args.sdk_token
        if token == "-":
            token = getpass.getpass("SDK token: ") if sys.stdin.isatty() else sys.stdin.readline()
        # The SDK reads MUSEGADGET_SDK_TOKEN before the state directory's file (config.sdk_token).
        os.environ["MUSEGADGET_SDK_TOKEN"] = token.strip()
    message = sys.stdin.read().strip() if args.message == "-" else args.message
    if not message:
        parser.error("empty message")

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="  (sdk) %(levelname)s %(name)s: %(message)s")

    # Imported only now: the SDK reads the environment set above.
    from musegadget import __version__, config, identity, tls
    from musegadget.link_client import DeviceDescription, LinkSession, Outcome, acknowledgement
    from musegadget.service import Service

    @dataclass
    class OneChat(Service):
        """Service, for one message: no commands, and it stops after the send."""

        message: str = ""
        session_id: str | None = None
        result: dict | None = None
        failure: str | None = None

        def describe(self) -> DeviceDescription:
            # No commands, and no device.guide: Muse runs nothing on this PC through it.
            return DeviceDescription(node_id=self.identity.node_id, display_name=self.display_name,
                                     version=__version__, commands={}, model_id=self.model_id,
                                     model_name=self.model_name, guide=None)

        def run_command(self, name: str, params: dict, timeout_ms: int | None = None) -> dict:
            return {"ok": False, "error": "this one-shot client runs no commands"}

        async def serve(self, session: LinkSession, vm: dict, stop: asyncio.Event) -> Outcome:
            print(f"Found VM {vm.get('vm_id')}; connecting")
            running = asyncio.ensure_future(session.run(stop))
            registered = asyncio.ensure_future(session.registered.wait())
            try:
                await asyncio.wait({running, registered}, timeout=CONNECT_TIMEOUT_S,
                                   return_when=asyncio.FIRST_COMPLETED)
                if session.registered_at is None:
                    if running.done():
                        self.failure = f"the session ended before registering ({running.result().value})"
                    else:
                        self.failure = f"not registered within {CONNECT_TIMEOUT_S} s"
                else:
                    print(f"Registered with Muse as {self.identity.node_id}")
                    self.result = await asyncio.wait_for(
                        session.send_chat(self.message, self.session_id), SEND_TIMEOUT_S)
            except Exception as exc:
                self.failure = f"{type(exc).__name__}: {exc}"
            finally:
                registered.cancel()
                stop.set()
                await asyncio.gather(running, registered, return_exceptions=True)
                self.stop()
            return Outcome.STOPPED

    async def run() -> int:
        record = config.load_json(config.PAIRING_FILE)
        problem = config.pairing_problem(record) if record else "not a pairing record"
        if problem:
            print(f"{pairing}: {problem}", file=sys.stderr)
            return 2
        try:
            sdk_token = config.sdk_token()
        except ValueError as exc:
            print(f"SDK token: {exc}", file=sys.stderr)
            return 2
        try:
            tls.client_context()
        except tls.TrustStoreError as exc:
            print(exc, file=sys.stderr)
            return 2
        service = OneChat(identity=identity.load_or_create(), executor=None, sdk_token=sdk_token,
                          message=message, session_id=args.session_id)
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, service.stop)
        try:
            # On a stop, Service gives a token rotation under way its bounded wait to save the pair.
            await asyncio.wait_for(service.run(), TOTAL_TIMEOUT_S)
        except asyncio.TimeoutError:
            service.failure = service.failure or f"gave up after {TOTAL_TIMEOUT_S} s (see -v)"
        if service.result is None:
            print(f"no chat sent: {service.failure or 'stopped'}", file=sys.stderr)
            return 1
        try:
            response = acknowledgement(service.result)
        except Exception as exc:
            print(f"POST /chat/stream refused: {exc} (HTTP {service.result.get('status')})", file=sys.stderr)
            return 1
        print(f"POST /chat/stream from the PC: HTTP {service.result.get('status')}")
        print(json.dumps(response, ensure_ascii=False))
        return 0

    return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
