#!/usr/bin/env python3
"""Select immutable, verified dependency releases. Never change app version or create a release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

RULE_REPO = "LIghtJUNction/MagicNetRules"
CORE_REPO = "LIghtJUNction/sing-box"
UPSTREAM = "https://github.com/SagerNet/sing-box.git"
RULE_PATTERN = r"rules-[0-9]{8}-[0-9a-f]{16}"
SHA = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
VERSION = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(alpha|beta|rc)\.([0-9]+))?")


def require(value, message):
    if not value:
        raise ValueError(message)


def run(*args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def api(path):
    return json.loads(run("gh", "api", path))


def version_key(value):
    match = VERSION.fullmatch(value)
    require(match is not None, "Unsupported upstream core version")
    major, minor, patch, phase, build = match.groups()
    return int(major), int(minor), int(patch), {None: 3, "rc": 2, "beta": 1, "alpha": 0}[phase], int(build or 0)


def gitlink(root, path):
    entry = run("git", "ls-tree", "HEAD", "--", path, cwd=root).split()
    require(len(entry) == 4 and entry[:2] == ["160000", "commit"] and re.fullmatch(SHA, entry[2]),
            f"Invalid gitlink {path}")
    return entry[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def select_release(latest, old, recipe):
    require(not latest["draft"] and not latest["prerelease"], "Rules release must be stable")
    tag = latest["tag_name"]
    require(re.fullmatch(RULE_PATTERN, tag), "Unexpected rules tag")
    require(re.fullmatch(SHA, latest["target_commitish"]), "Rules release must pin a recipe commit")
    require(re.fullmatch(SHA, recipe), "Invalid existing recipe gitlink")
    require(old["recipe_commit"] == recipe and old["schema"] == 1 and
            re.fullmatch(RULE_PATTERN, old["tag"]) and re.fullmatch(DIGEST, old["manifest_sha256"]),
            "Existing rule pin is inconsistent")
    require(tag[:14] >= old["tag"][:14], "Rules release date would regress")
    return tag


def verify_assets(release, directory):
    assets = {}
    for asset in release["assets"]:
        name = asset["name"]
        require(name not in assets, "Duplicate release asset")
        assets[name] = asset
    for name in ("magicnet-rules.tar.gz", "SHA256SUMS"):
        asset = assets[name]
        expected = asset["digest"]
        require(isinstance(expected, str) and re.fullmatch("sha256:" + DIGEST, expected), f"No GitHub digest: {name}")
        path = directory / name
        require(path.is_file() and path.stat().st_size == asset["size"] and
                0 < path.stat().st_size <= (64 * 1024 * 1024 if name.endswith(".gz") else 16384)
                and digest(path) == expected[7:], f"Release asset digest mismatch: {name}")
    archive = assets["magicnet-rules.tar.gz"]["digest"][7:]
    require(release["tag_name"].endswith(archive[:16]), "Tag does not identify rule archive")
    checksums = (directory / "SHA256SUMS").read_text().splitlines()
    require(sum(line.split() == [archive, "magicnet-rules.tar.gz"] for line in checksums) == 1,
            "Published archive checksum differs")
    return archive


def core_version(repo, candidate, current_version):
    # Only consume actual tags from SagerNet (not arbitrary fork tag names).
    refs = {}
    for line in run("git", "ls-remote", "--tags", UPSTREAM).splitlines():
        sha, ref = line.split()
        name = ref.removeprefix("refs/tags/")
        if name.endswith("^{}"):
            refs[name[:-3]] = sha
        else:
            refs.setdefault(name, sha)
    reachable = []
    for tag, sha in refs.items():
        if not VERSION.fullmatch(tag) or not re.fullmatch(SHA, sha):
            continue
        result = subprocess.run(["git", "merge-base", "--is-ancestor", sha, candidate], cwd=repo,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            reachable.append(tag)
        elif result.returncode not in (1, 128):
            raise ValueError("Unable to verify upstream tag ancestry")
    require(reachable, "No reachable official upstream version tag")
    version = max(reachable, key=version_key).removeprefix("v")
    require(version_key(version) >= version_key(current_version), "Core version would regress")
    return version


def update(root, directory, dry_run):
    old = json.loads((root / "rules-release.json").read_text())
    old_rule = gitlink(root, "rules")
    old_core = gitlink(root, "sing-box")
    old_version = (root / "sing-box.version").read_text().strip()
    latest = api(f"repos/{RULE_REPO}/releases/latest")
    tag = select_release(latest, old, old_rule)
    rule_sha = old_rule
    rule = old
    if tag != old["tag"]:
        prior = api(f"repos/{RULE_REPO}/releases/tags/{old['tag']}")
        require(latest["published_at"] > prior["published_at"], "Rules release publication would regress")
        rule_sha = latest["target_commitish"]
        tag_ref = run("git", "ls-remote", f"https://github.com/{RULE_REPO}.git",
                      f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
        found = {row.split()[1]: row.split()[0] for row in tag_ref.splitlines()}
        require(found.get(f"refs/tags/{tag}^{{}}", found.get(f"refs/tags/{tag}")) == rule_sha,
                "Rules tag and release target differ")
        rules_checkout = directory / "rules"
        run("git", "init", "-q", str(rules_checkout))
        run("git", "fetch", "--no-tags", "--depth=1", f"https://github.com/{RULE_REPO}.git", old_rule, cwd=rules_checkout)
        run("git", "checkout", "--detach", "FETCH_HEAD", cwd=rules_checkout)
        download = directory / "assets"
        download.mkdir()
        run("gh", "release", "download", tag, "--repo", RULE_REPO, "--dir", str(download),
            "--pattern", "magicnet-rules.tar.gz", "--pattern", "SHA256SUMS")
        archive_digest = verify_assets(latest, download)
        # Use the existing pinned consumer's strict inventory/parser, not newly downloaded executable code.
        clean_env = {key: value for key, value in os.environ.items() if key not in ("GH_TOKEN", "GITHUB_TOKEN")}
        stage = directory / "verified"
        stage.mkdir()
        run("python3", "-c", "from download_release import extract_verified; from pathlib import Path; "
            "import sys; extract_verified(Path(sys.argv[1]).read_bytes(), sys.argv[2], Path(sys.argv[3]))",
            str(download / "magicnet-rules.tar.gz"), archive_digest, str(stage),
            cwd=rules_checkout / "scripts", env=clean_env)
        digest_value = digest(stage / "dist/manifest.json")
        # Required SRS names are checked by the real full release gate.
        rule = {"schema": 1, "tag": tag, "manifest_sha256": digest_value, "recipe_commit": rule_sha}

    # The fork workflow alone writes this status after successful merge and tests.
    core = run("git", "ls-remote", f"https://github.com/{CORE_REPO}.git", "refs/heads/testing").split()[0]
    require(re.fullmatch(SHA, core), "Invalid testing branch revision")
    version = old_version
    if core != old_core:
        status = api(f"repos/{CORE_REPO}/commits/{core}/status")
        verified = next((item for item in status["statuses"] if item["context"] == "magicnet-upstream-sync"), None)
        if verified is None or verified["state"] != "success":
            print("Fork testing has no successful sync gate; retaining previous verified core")
            core = old_core
        else:
            clone = directory / "core"
            run("git", "clone", "--quiet", "--filter=blob:none", "--single-branch", "--branch", "testing",
                "--no-checkout", f"https://github.com/{CORE_REPO}.git", str(clone))
            require(run("git", "rev-parse", "HEAD", cwd=clone) == core,
                    "Fork advanced during selection; retry next time")
            run("git", "merge-base", "--is-ancestor", old_core, core, cwd=clone)
            version = core_version(clone, core, old_version)
    changed = rule != old or core != old_core
    print(json.dumps({"changed": changed, "rules": rule, "core": core, "core_version": version}, indent=2))
    if not changed or dry_run:
        return False
    (root / "rules-release.json").write_text(json.dumps(rule, indent=2) + "\n")
    (root / "sing-box.version").write_text(version + "\n")
    for path, sha in (("rules", rule_sha), ("sing-box", core)):
        run("git", "update-index", "--cacheinfo", f"160000,{sha},{path}", cwd=root)
    run("git", "add", "rules-release.json", "sing-box.version", cwd=root)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    root = Path.cwd()
    require(not run("git", "status", "--porcelain", cwd=root), "Dependency refresh requires clean isolated checkout")
    with tempfile.TemporaryDirectory(prefix="magicnet-dependencies-") as temporary:
        changed = update(root, Path(temporary), args.dry_run)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as stream:
            stream.write(f"changed={str(changed).lower()}\n")


if __name__ == "__main__":
    main()

