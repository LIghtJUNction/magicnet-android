#!/usr/bin/env python3
"""Offline real Clash API -> MagicNet store -> restart/rebuild replay regression."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def main():
    core = str(Path(sys.argv[1]).resolve())
    cli = str(Path(sys.argv[2]).resolve())
    with tempfile.TemporaryDirectory(prefix="magicnet-dashboard-selector-") as directory:
        root = Path(directory)
        config = root / ".config/sing-box/config.json"
        config.parent.mkdir(parents=True)
        store = root / ".config/magicnet/selector-selections.json"
        store.parent.mkdir(parents=True)
        store.write_text(json.dumps({"youtube-music-proxy": "auto", "unrelated": "keep"}))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config.write_text(json.dumps({
            "log": {"disabled": True},
            "outbounds": [
                {"type": "direct", "tag": "auto"},
                {"type": "direct", "tag": "node with spaces"},
                {"type": "selector", "tag": "youtube-music-proxy",
                 "outbounds": ["auto", "node with spaces"], "default": "auto"}
            ],
            "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{port}"}}
        }))
        env = dict(os.environ, MODDIR=directory, MAGICNET_SELECTOR_HELPER=cli,
                   MAGICNET_API=f"http://127.0.0.1:{port}")
        # No native cache: a restart can recover only via the MagicNet store.
        path = "/proxies/youtube-music-proxy"

        def api(method, node=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                payload = None if node is None else json.dumps({"name": node})
                conn.request(method, path, payload, {"Content-Type": "application/json"})
                response = conn.getresponse()
                data = response.read()
                return response.status, json.loads(data) if data else None
            finally:
                conn.close()

        def start():
            proc = subprocess.Popen([core, "run", "-c", str(config), "-D", str(config.parent)],
                                    env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(80):
                    if proc.poll() is not None:
                        raise AssertionError(f"fixture core exited: {proc.returncode}")
                    try:
                        if api("GET")[0] == 200:
                            return proc
                    except OSError:
                        pass
                    time.sleep(0.1)
                raise AssertionError("fixture API did not become ready")
            except BaseException:
                stop(proc)
                raise

        def stop(proc):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        process = start()
        try:
            assert api("GET")[1]["now"] == "auto"
            assert api("PUT", "node with spaces")[0] == 204
            assert api("GET")[1]["now"] == "node with spaces"
            persisted = json.loads(store.read_text())
            assert persisted == {"youtube-music-proxy": "node with spaces", "unrelated": "keep"}
            assert api("PUT", "unknown")[0] == 400
            assert json.loads(store.read_text()) == persisted
            # Store failure must not be acknowledged or change the live choice.
            store.write_text("invalid")
            assert api("PUT", "auto")[0] == 503
            assert api("GET")[1]["now"] == "node with spaces"
            assert store.read_text() == "invalid"
            store.write_text(json.dumps(persisted))
        finally:
            stop(process)

        # Rebuild from the unchanged template with default=auto and no cache.
        process = start()
        try:
            assert api("GET")[1]["now"] == "auto"
            subprocess.run([cli, "api", "replay-startup"], env=env, check=True, timeout=15)
            assert api("GET")[1]["now"] == "node with spaces"
            assert json.loads(store.read_text()) == persisted
        finally:
            stop(process)

    print("Dashboard selector persisted, invalid writes rejected, and restart replay verified")


if __name__ == "__main__":
    main()
