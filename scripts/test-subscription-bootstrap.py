#!/usr/bin/env python3
"""Exercise subscription DNS bootstrap with real, verified local HTTPS."""
import http.server
import json
import os
from pathlib import Path
import shlex
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST = "subscription.example.invalid"
BODY = b'{"outbounds":[{"type":"direct","tag":"fixture"}]}'
PUBLIC_A = "1.1.1.1"
PUBLIC_AAAA = "2606:4700:4700::1111"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        from urllib.parse import parse_qs, urlsplit

        url = urlsplit(self.path)
        self.server.requests.append((self.headers.get("Host"), self.path))
        if url.path != "/resolve":
            body, status = BODY, 200
        else:
            query = parse_qs(url.query)
            kind = int(query["type"][0])
            mode = self.server.mode
            question = {"name": query["name"][0] + ".", "type": kind}
            addresses = [PUBLIC_A if kind == 1 else PUBLIC_AAAA]
            if mode == "empty-aaaa" and kind == 28:
                addresses = []
            if mode == "mixed" and kind == 28:
                addresses.append("::1")
            if mode == "fake":
                addresses = ["198.18.0.1"] if kind == 1 else []
            if mode == "wrong-question":
                question["name"] = "different.example.invalid."
            if mode == "wrong-type":
                question["type"] = 5
            payload = {
                "Status": 3 if mode == "nxdomain" else 0,
                "TC": mode == "truncated",
                # AliDNS uses an object; accept the standard array shape too.
                "Question": question if kind == 1 else [question],
                "Answer": [
                    {"name": query["name"][0] + ".", "type": kind, "data": address}
                    for address in addresses
                ],
            }
            if mode == "slow":
                time.sleep(3)
            body = json.dumps(payload).encode()
            if mode == "oversized":
                body += b" " * 65536
            if mode == "multiple-documents":
                body += b"\n{}"
            status = 302 if mode == "redirect" else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass


class BootstrapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for command in ("curl", "openssl", "bash", "jq", "timeout"):
            if not shutil.which(command):
                raise RuntimeError(f"required test dependency missing: {command}")
        cls.tmp = tempfile.TemporaryDirectory(prefix="magicnet-bootstrap-")
        cls.root = Path(cls.tmp.name)
        cls.module = cls.root / "module"
        cls.module.mkdir()
        cls.cert = cls.root / "cert.pem"
        key = cls.root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", str(key), "-out", str(cls.cert), "-subj", "/CN=dns.alidns.com",
            "-addext", f"subjectAltName=DNS:dns.alidns.com,DNS:{HOST}",
        ], check=True, capture_output=True)
        cls.server = Server(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cls.cert, key)
        cls.server.socket = tls.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.log = cls.root / "curl-calls.jsonl"
        cls.bin = cls.root / "bin"
        cls.bin.mkdir()
        # Only socket destinations are redirected in this fixture. The actual
        # curl still verifies the original hostname, certificate and flags.
        wrapper = cls.bin / "curl"
        wrapper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == '-q'\n"
            "assert not any(os.environ.get(k) for k in "
            "['http_proxy','https_proxy','all_proxy','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'])\n"
            f"with open({str(cls.log)!r}, 'a') as log: log.write(json.dumps(args) + '\\n')\n"
            f"args += ['--connect-to', 'dns.alidns.com:443:127.0.0.1:{cls.server.server_port}', "
            f"'--connect-to', '{HOST}:443:127.0.0.1:{cls.server.server_port}']\n"
            f"os.execv({shutil.which('curl')!r}, [{shutil.which('curl')!r}, *args])\n"
        )
        wrapper.chmod(0o755)
        cli = cls.module / "cli"
        cli.write_text("""#!/bin/sh
case "$1:$2" in
sub:resolve-host)
    case "$FIXTURE_SYSTEM_DNS" in
        success) printf '%s\\n' '1.1.1.1' ;;
        fake) printf '%s\\n' '198.18.0.1' ;;
        mixed) printf '%s\\n' '1.1.1.1' '127.0.0.1' ;;
        stall) sleep 30 ;;
        *) exit 1 ;;
    esac ;;
sub:check-source) exit 0 ;;
sub:resolve-source) exit 1 ;;
*) exit 2 ;;
esac
""")
        cli.chmod(0o755)
        (cls.root / ".curlrc").write_text('insecure\nurl = "http://127.0.0.1:1/UNEXPECTED"\n')

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def fetch(self, *, mode="normal", system="fail", success=True, trust=False,
              certificate=True, budget=8, ipv6=False):
        self.server.mode = mode
        self.server.requests = []
        self.log.write_text("")
        target = self.root / "download"
        trust_file = self.module / ".config/sing-box/subscription-trust.list"
        trust_file.parent.mkdir(parents=True, exist_ok=True)
        if trust_file.is_symlink() or trust_file.is_file():
            trust_file.unlink()
        elif trust_file.is_dir():
            trust_file.rmdir()
        if trust == "empty":
            trust_file.write_text("")
        elif trust == "symlink":
            trust_file.symlink_to(self.root / "missing-policy")
        elif trust == "directory":
            trust_file.mkdir()
        elif trust:
            trust_file.write_text(f"https://{HOST} 10.0.0.0/8\n")
        bootstrap = (
            "magicnet_dns_bootstrap_server() { printf '%s\\n' '2400:3200::1'; }"
            if ipv6 else ""
        )
        code = f"""set -eu
. {shlex.quote(str(ROOT / "src/MagicNet/lib/magicnet/singbox_subscribe/fetch.sh"))}
warn() {{ printf '%s\\n' "$*" >&2; }}
{bootstrap}
magicnet_singbox_fetch_response {shlex.quote(f'https://{HOST}/subscription?token=PRIVATE_FIXTURE')} {shlex.quote(str(target))} 2 {budget}
"""
        env = {
            **os.environ, "MODDIR": str(self.module),
            "FIXTURE_SYSTEM_DNS": system, "PATH": f"{self.bin}:{os.environ['PATH']}",
            "HOME": str(self.root), "CURL_HOME": str(self.root),
            "http_proxy": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
            "ALL_PROXY": "http://127.0.0.1:1",
        }
        if certificate:
            env["CURL_CA_BUNDLE"] = str(self.cert)
        else:
            env.pop("CURL_CA_BUNDLE", None)
        started = time.monotonic()
        cp = subprocess.run(["bash", "-c", code], env=env, capture_output=True,
                            text=True, timeout=budget + 3)
        elapsed = time.monotonic() - started
        self.assertEqual(cp.returncode == 0, success, cp.stdout + cp.stderr)
        self.assertNotIn("PRIVATE_FIXTURE", cp.stdout + cp.stderr)
        self.assertFalse(target.with_suffix(".resolve").exists())
        self.assertFalse(target.with_suffix(".stream").exists())
        self.assertFalse(target.with_suffix(".headers").exists())
        if success:
            self.assertEqual(target.read_bytes(), BODY)
        else:
            self.assertFalse(target.exists())
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        dns_calls = [call for call in calls if any("dns.alidns.com/resolve?" in arg for arg in call)]
        for call in dns_calls:
            self.assertIn("--noproxy", call)
            self.assertIn("--max-filesize", call)
            self.assertNotIn("--insecure", call)
            self.assertNotIn("-k", call)
            self.assertIn("dns.alidns.com:443:[2400:3200::1]" if ipv6
                          else "dns.alidns.com:443:223.6.6.6", call)
            self.assertFalse(any("PRIVATE_FIXTURE" in arg for arg in call))
        return calls, dns_calls, elapsed

    def test_system_dns_success_has_no_bootstrap_requests(self):
        calls, dns_calls, _ = self.fetch(system="success")
        self.assertEqual(len(calls), 1)
        self.assertEqual(dns_calls, [])

    def test_failed_fake_or_mixed_system_dns_bootstraps_complete_set(self):
        for system in ("fail", "fake", "mixed"):
            with self.subTest(system=system):
                calls, dns_calls, _ = self.fetch(system=system)
                self.assertEqual(len(dns_calls), 2)
                self.assertIn(f"{HOST}:443:{PUBLIC_A},[{PUBLIC_AAAA}]", calls[-1])
                self.assertEqual(len(self.server.requests), 3)

    def test_stalled_system_dns_leaves_time_for_bootstrap(self):
        _, dns_calls, elapsed = self.fetch(system="stall")
        self.assertEqual(len(dns_calls), 2)
        self.assertLess(elapsed, 8)

    def test_ipv6_bootstrap_and_empty_aaaa_answer(self):
        calls, dns_calls, _ = self.fetch(mode="empty-aaaa", ipv6=True)
        self.assertEqual(len(dns_calls), 2)
        self.assertIn(f"{HOST}:443:{PUBLIC_A}", calls[-1])

    def test_rejects_unusable_or_incomplete_dns_answers_before_subscription(self):
        for mode in ("mixed", "fake", "wrong-question", "wrong-type", "nxdomain",
                     "truncated", "oversized", "multiple-documents", "redirect"):
            with self.subTest(mode=mode):
                calls, dns_calls, _ = self.fetch(mode=mode, success=False)
                self.assertEqual(calls, dns_calls)
                self.assertTrue(dns_calls)

    def test_bootstrap_verifies_tls_even_with_insecure_curlrc(self):
        calls, dns_calls, _ = self.fetch(certificate=False, success=False)
        self.assertEqual(calls, dns_calls)
        self.assertEqual(len(dns_calls), 1)
        self.assertEqual(self.server.requests, [])

    def test_bootstrap_stays_inside_the_fetch_deadline(self):
        calls, dns_calls, elapsed = self.fetch(mode="slow", success=False, budget=1)
        self.assertEqual(calls, dns_calls)
        self.assertLess(elapsed, 2.5)

    def test_cleared_trust_policy_restores_public_dns_bootstrap(self):
        _, dns_calls, _ = self.fetch(trust="empty")
        self.assertEqual(len(dns_calls), 2)

    def test_explicit_or_unsafe_policy_never_uses_public_bootstrap(self):
        for trust in (True, "symlink", "directory"):
            with self.subTest(trust=trust):
                calls, dns_calls, _ = self.fetch(trust=trust, success=False)
                self.assertEqual(calls, [])
                self.assertEqual(dns_calls, [])


if __name__ == "__main__":
    unittest.main()
