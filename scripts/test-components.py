#!/usr/bin/env python3
"""Offline packaging/bootstrap regressions; no Android device or live mirror needed."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import unittest
import warnings
import random
import zlib
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("package_components", ROOT / "scripts/package-components.py")
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class CompressionTests(unittest.TestCase):
    def test_prebuilt_zipinfo_still_uses_maximum_compression(self):
        rng = random.Random(41)
        payload = "".join(rng.choices("ab", k=100000)).encode()
        compressor = zlib.compressobj(9, wbits=-15)
        expected = compressor.compress(payload) + compressor.flush()
        default = zlib.compressobj(6, wbits=-15)
        default_bytes = default.compress(payload) + default.flush()
        self.assertLess(len(expected), len(default_bytes))
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "package.zip"
            package.write_zip(archive, {"payload": package.zip_entry("payload", payload)})
            with zipfile.ZipFile(archive) as output:
                self.assertEqual(output.read("payload"), payload)
                self.assertEqual(output.getinfo("payload").compress_size, len(expected))


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools = tempfile.TemporaryDirectory()
        cls.helper = Path(cls.tools.name) / "helper"
        cls.arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
        env = dict(os.environ, GO111MODULE="off", CGO_ENABLED="0")
        # The surrounding build may export an Android cross-compilation target.
        env.pop("GOOS", None)
        env.pop("GOARCH", None)
        subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(cls.helper),
                        "./installer/components"], cwd=ROOT, env=env, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tools.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.entries = {
            **{name: b"curl package fixture; never executed\n" for name in package.CURL_RUNTIME_FILES},
            "module.prop": b"id=MagicNet\nversion=v1.4.8\nversionCode=123\n",
            "customize.sh": b"# shellcheck shell=ash\nimport rich\n",
            ".config/sing-box/config.json": b'{"inbounds": []}\n',
            "bin/sing-box": b"engine",
            "bin/magicnet-cli": b"cli",
            "bin/yq": b"yq",
            "webroot/index.html": b"<html>webui</html>",
            ".config/sing-box/zashboard/index.html": b"dashboard",
            ".config/sing-box/rules/test.srs": b"rules",
            ".cache/assets/tools/yq.asset": b"duplicate build cache",
            ".cache/assets/zashboard.archive": b"duplicate dashboard cache",
            ".cache/webui-payload/private.json": b"private runtime payload",
            ".tmp/webui-subscription/old.txt": b"legacy private runtime payload",
            ".local/state/old.archive": b"legacy build cache",
            ".state/tools/yq.version": b"pinned-version",
        }

    def build(self, name="out", *, entries=None):
        entries = self.entries if entries is None else entries
        source = self.root / (name + "-source.zip")
        with zipfile.ZipFile(source, "w") as archive:
            for path, data in entries.items():
                info = zipfile.ZipInfo(path, (2026, 1, 2, 3, 4, 6))
                info.external_attr = (stat.S_IFREG | (0o644 if path.startswith("licenses/") else 0o700)) << 16
                archive.writestr(info, data)
            info = zipfile.ZipInfo("cli")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, b"bin/magicnet-cli")
        output = self.root / name
        m = package.split(source, self.helper, output, "LIghtJUNction/MagicNet", self.arch)
        return output, m

    def invoke(self, output, filename, *, previous=None, cache=None, module=None, ok=True):
        module = module or self.root / "module"
        command = [str(self.helper), "--archive", str(output / filename),
                   "--module-dir", str(module), "--previous-dir",
                   str(previous or self.root / "absent"), "--offline"]
        if cache is not None:
            command += ["--cache-dir", str(cache)]
        result = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        self.assertFalse((module / ".components-install").exists())
        self.assertFalse(list(module.parent.glob(".magicnet-components*")))
        return module, result

    def test_core_full_alias_and_manifest(self):
        output, m = self.build()
        with zipfile.ZipFile(output / "MagicNet-core.zip") as core, zipfile.ZipFile(output / "MagicNet-full.zip") as full:
            self.assertNotIn("bin/sing-box", core.namelist())
            self.assertNotIn("bin/curl", core.namelist())
            self.assertNotIn("licenses/curl/build-provenance.json", core.namelist())
            self.assertNotIn("bin/magicnet-mcp-server", full.namelist())
            self.assertIn("bin/magicnet-components", core.namelist())
            self.assertIn("components.json", core.namelist())
            self.assertEqual(full.read("bin/sing-box"), b"engine")
            self.assertEqual(full.read("bin/curl"), self.entries["bin/curl"])
            self.assertEqual(full.read("cli"), b"bin/magicnet-cli")
            self.assertEqual(json.loads(core.read("components.json")), m)
            self.assertEqual(core.read("customize.sh").count(b"# Component bootstrap:"), 1)
        self.assertEqual((output / "MagicNet.zip").read_bytes(), (output / "MagicNet-core.zip").read_bytes())
        for component in m["components"]:
            blob = (output / component["asset"]).read_bytes()
            self.assertEqual(hashlib.sha256(blob).hexdigest(), component["sha256"])
            self.assertEqual(len(blob), component["size"])
        subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=output, check=True, stdout=subprocess.DEVNULL)
        curl = next(component for component in m["components"] if component["id"] == "bin-curl")
        self.assertEqual({entry["path"] for entry in curl["files"]}, set(package.CURL_RUNTIME_FILES))

    def test_unchanged_components_stable_across_module_versions(self):
        first, a = self.build("first")
        entries = dict(reversed(list(self.entries.items())))
        entries["module.prop"] = b"id=MagicNet\nversion=v1.4.9\nversionCode=124\n"
        second, b = self.build("second", entries=entries)
        self.assertEqual(a["components"], b["components"])
        for c in a["components"]:
            self.assertEqual((first / c["asset"]).read_bytes(), (second / c["asset"]).read_bytes())

    def test_change_only_changes_affected_component(self):
        _, a = self.build("first")
        self.entries["webroot/index.html"] = b"changed webui"
        _, b = self.build("second")
        changed = [x["id"] for x, y in zip(a["components"], b["components"]) if x != y]
        self.assertEqual(changed, ["webui"])

    def test_build_caches_removed_but_provenance_preserved(self):
        output, _ = self.build()
        report = json.loads((output / "package-sizes.json").read_text())
        self.assertGreater(report["removed_build_cache_bytes"], 0)
        for filename in ("MagicNet-core.zip", "MagicNet-full.zip"):
            with zipfile.ZipFile(output / filename) as z:
                self.assertFalse(any(name.startswith((".cache/", ".tmp/", ".local/state/")) for name in z.namelist()))
                self.assertIn(".state/tools/yq.version", z.namelist())

    def test_rejects_unsafe_or_incomplete_source(self):
        for bad in ("../escape", "/absolute", "webroot/../../escape", "bad\\path", ".git/config"):
            with self.subTest(path=bad):
                entries = dict(self.entries, **{bad: b"bad"})
                with self.assertRaises(ValueError):
                    self.build(entries=entries)
        for required in ("customize.sh", "bin/sing-box", "bin/magicnet-cli", "module.prop",
                         *package.CURL_RUNTIME_FILES):
            entries = dict(self.entries)
            del entries[required]
            with self.assertRaises(ValueError):
                self.build(entries=entries)
        retired = dict(self.entries)
        retired["bin/magicnet-mcp-server"] = b"retired"
        with self.assertRaisesRegex(ValueError, "Retired standalone MCP component"):
            self.build(entries=retired)
        for path in ("bin/ecapture", "ecapture.version"):
            with self.subTest(retired=path), self.assertRaisesRegex(ValueError, "Retired eCapture"):
                self.build(entries=self.entries | {path: b"retired"})
        with self.assertRaisesRegex(ValueError, "Unexpected curl"):
            self.build(entries=self.entries | {"licenses/curl/unexpected.txt": b"unreviewed payload"})

    def test_rejects_duplicate_entries_and_double_split(self):
        output, _ = self.build()
        with self.assertRaises(ValueError):
            package.split(output / "MagicNet-full.zip", self.helper, self.root / "twice", "a/b", self.arch)
        source = self.root / "out-source.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(source, "a") as z:
                z.writestr("bin/sing-box", b"duplicate")
        with self.assertRaises(ValueError):
            package.split(source, self.helper, self.root / "duplicate", "a/b", self.arch)

    def test_full_offline_install_and_executable_modes(self):
        output, m = self.build()
        module, result = self.invoke(output, "MagicNet-full.zip")
        self.assertNotIn("[download]", result.stdout)
        for c in m["components"]:
            for f in c["files"]:
                self.assertEqual((module / f["path"]).read_bytes(), self.entries[f["path"]])
        self.assertEqual((module / "bin/sing-box").stat().st_mode & 0o777, 0o755)
        self.assertEqual((module / "bin/curl").stat().st_mode & 0o777, 0o755)
        self.assertEqual((module / "licenses/curl/build-provenance.json").stat().st_mode & 0o777, 0o644)
        self.assertEqual(json.loads((module / "components.installed.json").read_text()), m)

    def test_curl_and_license_provenance_update_as_one_component(self):
        original, before = self.build("before-curl")
        old, _ = self.invoke(original, "MagicNet-full.zip", module=self.root / "previous-curl")
        self.entries["licenses/curl/build-provenance.json"] = b"updated curl source provenance\n"
        output, after = self.build("after-curl")
        changed = [a["id"] for a, b in zip(before["components"], after["components"]) if a != b]
        self.assertEqual(changed, ["bin-curl"])
        # Identical binary bytes alone cannot reuse stale provenance/notices.
        _, failed = self.invoke(output, "MagicNet-core.zip", previous=old, ok=False)
        self.assertIn("bin-curl", failed.stderr)
        installed, _ = self.invoke(output, "MagicNet-full.zip", previous=old)
        self.assertEqual((installed / "bin/curl").read_bytes(), self.entries["bin/curl"])
        self.assertEqual((installed / "licenses/curl/build-provenance.json").read_bytes(),
                         self.entries["licenses/curl/build-provenance.json"])

    def test_core_upgrade_reuses_monolithic_install(self):
        output, _ = self.build()
        old, _ = self.invoke(output, "MagicNet-full.zip", module=self.root / "old")
        (old / "components.installed.json").unlink()  # Pre-component releases have no manifest.
        module, result = self.invoke(output, "MagicNet-core.zip", previous=old)
        self.assertIn("[reuse]", result.stdout)
        self.assertNotIn("[download]", result.stdout)
        self.assertEqual((module / "bin/sing-box").read_bytes(), b"engine")

    def test_core_uses_only_verified_component_cache(self):
        output, m = self.build()
        cache = self.root / "cache"
        cache.mkdir()
        for c in m["components"]:
            shutil.copyfile(output / c["asset"], cache / (c["sha256"] + ".zip"))
        (cache / "unrelated.txt").write_text("keep")
        before = {p.name: p.read_bytes() for p in cache.iterdir()}
        _, result = self.invoke(output, "MagicNet-core.zip", cache=cache)
        self.assertIn("[cache]", result.stdout)
        self.assertNotIn("[download]", result.stdout)
        self.assertEqual({p.name: p.read_bytes() for p in cache.iterdir()}, before)

    def test_repeated_upgrades_leave_no_old_assets_or_archives(self):
        module = self.root / "module"
        (module / ".config").mkdir(parents=True)
        (module / ".config" / "subscription.url").write_text("private fixture")
        for version in range(3):
            entries = dict(self.entries)
            entries["module.prop"] = f"id=MagicNet\nversion=v1.4.{8 + version}\nversionCode={123 + version}\n".encode()
            entries[f"webroot/version-{version}/index.js"] = f"webui {version}".encode()
            output, _ = self.build(f"upgrade-{version}", entries=entries)
            self.invoke(output, "MagicNet-full.zip", module=module)
            self.assertEqual(sorted(p.name for p in module.glob("webroot/version-*")),
                             [f"version-{version}"])
            self.assertEqual((module / ".config/subscription.url").read_text(), "private fixture")
            self.assertFalse(list(module.rglob("*.zip")))

    def test_incomplete_offline_core_does_not_install(self):
        output, _ = self.build()
        module, _ = self.invoke(output, "MagicNet-core.zip", ok=False)
        self.assertFalse((module / "components.installed.json").exists())
        self.assertFalse((module / "bin/sing-box").exists())

    def test_generated_shell_bootstrap_installs_full_payload(self):
        output, _ = self.build()
        module = self.root / "bootstrap-module"
        module.mkdir()
        with zipfile.ZipFile(output / "MagicNet-full.zip") as z:
            script = z.read("customize.sh").decode()
        harness = 'import() { :; }; abort() { printf "%s\\n" "$*" >&2; exit 1; };\n' + script
        result = subprocess.run(["sh", "-c", harness], env=dict(os.environ, MODPATH=str(module),
                                ZIPFILE=str(output / "MagicNet-full.zip")), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((module / "bin/sing-box").read_bytes(), b"engine")
        self.assertTrue((module / "components.installed.json").exists())

    def test_final_assets_checksummed_after_transformation(self):
        output, _ = self.build()
        command = ["bash", str(ROOT / "scripts/checksum-release-assets.sh"), str(output)]
        subprocess.run(command, check=True, capture_output=True)
        manifest = (output / "SHA256SUMS").read_bytes()
        names = [line.split("  ", 1)[1] for line in manifest.decode().splitlines()]
        self.assertEqual(names, sorted(p.name for p in output.iterdir() if p.name != "SHA256SUMS"))
        self.assertFalse(any(p.suffix == ".sig" for p in output.iterdir()))
        subprocess.run(command, check=True, capture_output=True)
        self.assertEqual((output / "SHA256SUMS").read_bytes(), manifest)
        subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=output, check=True, capture_output=True)
        (output / "MagicNet-core.zip").write_bytes(b"tampered")
        result = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=output, capture_output=True)
        self.assertNotEqual(result.returncode, 0)


class GateTests(unittest.TestCase):
    def test_reusable_artifact_requires_same_checkout_quality_success(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/exec.yml").read_text())
        self.assertEqual(set(workflow["jobs"]), {"build", "checks", "browser", "release-gate"})
        steps = workflow["jobs"]["build"]["steps"]
        gate = next(s for s in steps if s.get("id") == "release_quality")
        artifact = next(s for s in steps if s.get("id") == "artifact")
        checksums = next(s for s in steps if s.get("name") == "Generate release checksums")
        self.assertLess(steps.index(gate), steps.index(checksums))
        self.assertLess(steps.index(checksums), steps.index(artifact))
        self.assertNotIn("if", artifact)
        self.assertEqual(gate["if"], "${{ inputs.release_quality == true }}")
        self.assertNotIn("continue-on-error", gate)
        self.assertIn("bash scripts/quality-gate.sh webui-check", gate["run"])
        self.assertIn("diff -u", gate["run"])
        self.assertIn("scripts/stamp-release.py", gate["run"])
        self.assertIn("--verify", gate["run"])
        self.assertFalse(any("gh release" in step.get("run", "") for step in steps))

    def test_standalone_and_release_use_identical_quality_groups(self):
        quality = (ROOT / ".github/workflows/quality.yml").read_text()
        gate = (ROOT / "scripts/quality-gate.sh").read_text()
        for group in ("rust", "shell", "components", "webui-check", "webui-browser"):
            self.assertIn("bash scripts/quality-gate.sh " + group, quality)
            self.assertIn(group, gate)
        self.assertNotIn("update-submodules.sh", gate)

    def test_failed_quality_command_stops_gate_before_next_checks(self):
        # Execute the actual shared gate in an isolated tree. A failing format
        # check must stop it, rather than being concealed by a later success.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "bin").mkdir()
            shutil.copyfile(ROOT / "scripts/quality-gate.sh", root / "scripts/quality-gate.sh")
            log = root / "commands"
            cargo = root / "bin/cargo"
            cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >>"$COMMAND_LOG"\nexit 17\n')
            cargo.chmod(0o755)
            result = subprocess.run(["bash", str(root / "scripts/quality-gate.sh"), "all"],
                                    env=dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}",
                                             COMMAND_LOG=str(log)), capture_output=True)
            self.assertEqual(result.returncode, 17)
            self.assertEqual(log.read_text().splitlines(), ["fmt --all -- --check"])


if __name__ == "__main__":
    unittest.main()
