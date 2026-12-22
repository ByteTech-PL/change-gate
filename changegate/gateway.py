"""Start a real OpenClaw gateway with its own throwaway profile and only our plugin.

No model is configured: the plugin answers every message. All tools are denied.
Your normal OpenClaw profile is not read or changed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

from .lab import FLOW, Lab
from .reviewer import Reviewer, serve

ROOT = Path(__file__).resolve().parents[1]


def find_openclaw(given):
    places = [given] if given else [ROOT / "node_modules/openclaw/openclaw.mjs"]
    for place in places:
        if Path(place).is_file():
            return str(Path(place).resolve())
    raise SystemExit("OpenClaw not found. Run: npm install --no-save openclaw@2026.12.14\n"
                     "or pass --openclaw path/to/openclaw.mjs")


def run(lab_path, openclaw=None):
    entry, node = find_openclaw(openclaw), shutil.which("node")
    if not node:
        raise SystemExit("Node.js not found")
    lab = Lab(lab_path)
    lab.reset()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    home = Path(tempfile.mkdtemp(prefix="change-gate-"))
    for name in ("desk", "inbox", "home", "state", "tmp"):
        (home / name).mkdir()
    origin, key = f"http://127.0.0.1:{port}", secrets.token_urlsafe(24)
    config = dict(
        plugins=dict(allow=["policy-demand"], slots=dict(memory="none"), load=dict(paths=[str(ROOT / "plugin")]),
                     entries={"policy-demand": dict(enabled=True, hooks=dict(allowConversationAccess=True))}),
        tools=dict(deny=["*"], toolSearch=dict(enabled=False)), skills=dict(allowBundled=[]),
        agents=dict(defaults=dict(model=dict(primary="none/offline", fallbacks=[]), workspace=str(home / "desk"),
                                  skipBootstrap=True, thinkingDefault="off", timeoutSeconds=160,
                                  heartbeat=dict(every="0m"))),
        # Port 9 refuses connections: an unexpected model call fails instead of leaving the machine.
        models=dict(mode="replace", providers=dict(none=dict(
            baseUrl="http://127.0.0.1:9/v1", api="openai-completions", apiKey="unused",
            models=[dict(id="offline", name="No model", contextWindow=32000, maxTokens=128)]))),
        gateway=dict(mode="local", bind="loopback", port=port, auth=dict(mode="token"),
                     controlUi=dict(enabled=True, allowedOrigins=[origin])),
        browser=dict(enabled=False), cron=dict(enabled=False), update=dict(checkOnStart=False))
    (home / "state/config.json").write_text(json.dumps(config), encoding="utf8")
    keep = ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "LANG")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(CG_DEMAND_INBOX=str(home / "inbox"), OPENCLAW_HOME=str(home / "home"),
               OPENCLAW_STATE_DIR=str(home / "state"), OPENCLAW_CONFIG_PATH=str(home / "state/config.json"),
               OPENCLAW_GATEWAY_TOKEN=key, OPENCLAW_GATEWAY_PORT=str(port), OPENCLAW_DISABLE_BONJOUR="1",
               OPENCLAW_NO_RESPAWN="1", NO_COLOR="1",
               **{k: str(home / "home") for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")},
               **{k: str(home / "tmp") for k in ("TMP", "TEMP", "TMPDIR")})
    print("Starting OpenClaw. The first start can take a minute.", flush=True)
    log = (home / "gateway.log").open("wb")
    gateway = subprocess.Popen([node, entry, "gateway", "run", "--bind", "loopback", "--port", str(port),
                                "--auth", "token"], env=env, cwd=home / "desk", stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT)
    clean = False
    try:
        for _ in range(180):
            if gateway.poll() is not None:
                raise SystemExit(f"OpenClaw stopped early. See {home / 'gateway.log'}")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise SystemExit(f"OpenClaw did not start. See {home / 'gateway.log'}")
        print(f"\nOpen in a browser (this link works only on this computer, until you stop):\n\n"
              f"  {origin}/chat#token={key}\n\nPress Ctrl+C to stop.\n", flush=True)
        serve(home / "inbox", Reviewer(lab.read, FLOW), lambda: gateway.poll() is None)
        raise SystemExit(f"OpenClaw stopped. See {home / 'gateway.log'}")
    except KeyboardInterrupt:
        clean = True
        print("Stopped.")
    finally:
        if gateway.poll() is None:
            gateway.terminate()
            try:
                gateway.wait(15)
            except subprocess.TimeoutExpired:
                gateway.kill()
        log.close()
        if clean:
            shutil.rmtree(home, ignore_errors=True)
