#!/usr/bin/env python3
"""Check routing contracts and first matches against the actual upstream assets.

The structural mode needs no network/assets; --assets also executes sing-box's
rule-set matcher. Education defaults use an audited inline suffix policy. The
WeChat DNS projection excludes IP matchers; mixed rule sets remain routing-only.
"""

import functools
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = Path(
    os.environ.get(
        "MAGICNET_ROUTING_CONFIG_DIR", ROOT / "src/MagicNet/.config/sing-box"
    )
)
config = json.loads((CONFIG_DIR / "config.json").read_text())
routes, dns = config["route"]["rules"], config["dns"]["rules"]
definitions = {entry["tag"]: entry for entry in config["route"]["rule_set"]}
assert len(definitions) == len(config["route"]["rule_set"])
outbounds = {entry["tag"]: entry for entry in config["outbounds"]}

# The DNS classifier is built from domain-only Blackmatrix WeChat input;
# the mixed Karing classifier remains routing-only.
WECHAT_ROUTE_TAG = "karing-acl4ssr-wechat"
WECHAT_DNS_TAG = "service-wechat-dns"
CONNECTIVITY_AD_EXCEPTIONS = (
    "conn-service-cn-04.allawntech.com",
    "conn-service-cn-05.allawntech.com",
)
AD_CLASSIFIERS = ("lyc-geosite-ads", "hagezi-light")
CN_DOMAIN_CLASSIFIERS = ("lyc-geosite-cn", "metacubex-geosite-cn", "karing-acl4ssr-china-domain")
EDUCATION_SUFFIXES = {
    "edu.cn", "moe.gov.cn", "chsi.com.cn", "smartedu.cn", "neea.cn", "ncss.cn",
    "icourse163.org", "icourses.cn", "xuetangx.com", "yuketang.cn", "chaoxing.com",
    "zhihuishu.com", "eol.cn", "cnki.net", "wanfangdata.com.cn", "cqvip.com",
}
MDNS_SUFFIXES = {
    "local", "254.169.in-addr.arpa",
    "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
}


def values(value):
    return value if isinstance(value, list) else [value]


def index(tag):
    return next(i for i, rule in enumerate(routes) if tag in rule.get("rule_set", []))


assert all(
    WECHAT_ROUTE_TAG not in values(rule.get("rule_set", [])) for rule in dns
), "the mixed WeChat domain/IP rule set must not be used in DNS"

wechat_dns = [r for r in dns if WECHAT_DNS_TAG in values(r.get("rule_set", []))]
assert len(wechat_dns) == 1, "expected one domain-only WeChat DNS classifier"
assert set(wechat_dns[0]) == {"rule_set", "server"}
assert wechat_dns[0]["server"] == "bootstrap-local-dns"
assert definitions[WECHAT_DNS_TAG] == {
    "type": "local", "tag": WECHAT_DNS_TAG,
    "format": "binary", "path": "rules/service-wechat-dns.srs",
}
for rules, target_key, target in ((routes, "outbound", "cn-direct"),
                                  (dns, "server", "bootstrap-local-dns")):
    education = [r for r in rules if set(r.get("domain_suffix", [])) == EDUCATION_SUFFIXES]
    assert len(education) == 1, "expected one bounded education default per section"
    assert set(education[0]) == {"domain_suffix", target_key}
    assert education[0][target_key] == target
    assert len(education[0]["domain_suffix"]) == len(EDUCATION_SUFFIXES)
assert routes[0] == {"port": 53, "action": "hijack-dns"}
# Protocol-only ICMP policy is checked separately from domain classifiers.
assert {"protocol": "icmp", "outbound": "block"} in routes
assert {"protocol": "icmp", "server": "doh-google"} in dns
for tag in ("lyc-geoip-telegram", "lyc-geoip-cn", "metacubex-geoip-cn", "karing-acl4ssr-china-ip"):
    assert index("metacubex-geosite-geolocation-not-cn") < index(tag)

for rule in routes + dns:
    for tag in rule.get("rule_set", []):
        assert tag in definitions, tag
    assert "domain_keyword" not in rule, (
        "broad hand-maintained keyword routing returned"
    )
    if "domain_suffix" in rule and set(rule["domain_suffix"]) != EDUCATION_SUFFIXES:
        assert set(rule["domain_suffix"]) <= {
            "home.arpa",
            "lan",
            "tailscale.net",
            "ts.net",
            "cn",
            # DNS uses IDNA ASCII labels for these Chinese TLDs.
            "xn--fiqs8s",
            "xn--55qx5d",
            "xn--io0a7i",
            # Explicitly proxy lmm.best and all of its subdomains.
            "lmm.best",
        } | MDNS_SUFFIXES
    if "ip_cidr" in rule:
        assert rule.get("outbound") in ("lan", "block"), (
            "service IP lists belong upstream"
        )
    if rule.get("outbound"):
        assert rule["outbound"] in outbounds

for service in ("google", "youtube", "github", "discord", "netflix", "spotify", "twitter", "whatsapp", "telegram"):
    assert outbounds[service + "-proxy"]["default"] == "proxy"
    assert index("meta-" + service) < index("lyc-geosite-cn")
assert index("meta-google-play") < index("lyc-geosite-ads")

# The explicit probe exception is stable even if a third-party advertising
# snapshot adds or removes these hosts. It is an exact-host rule, not a suffix.
def check_connectivity_exception_structure(rule_list, key, target, ad_target):
    exact = [
        i for i, rule in enumerate(rule_list)
        if rule == {"domain": list(CONNECTIVITY_AD_EXCEPTIONS), key: target}
    ]
    assert len(exact) == 1, (key, "one exact probe exception is required")
    for tag in AD_CLASSIFIERS:
        ad = [
            i for i, rule in enumerate(rule_list)
            if tag in values(rule.get("rule_set", [])) and rule.get(key) == ad_target
        ]
        assert len(ad) == 1 and exact[0] < ad[0], (key, tag, "exact probe must precede ads")
    return exact[0]


check_connectivity_exception_structure(routes, "outbound", "cn-direct", "ad-block")
check_connectivity_exception_structure(dns, "server", "bootstrap-local-dns", "doh-cloudflare")

assert index("meta-google-gemini") < index("meta-google")
assert index("meta-youtube") < index("meta-google")
assert index("meta-discord") < index("meta-category-communication")
assert index("meta-icloud") < index("meta-apple")
assert index("meta-bing") < index("meta-microsoft")
assert index("meta-category-game-platforms-download") < index("meta-category-games-!cn")
assert index("meta-openai") < index("meta-category-ai-!cn")
assert index("meta-category-social-media-!cn") < index("lyc-geoip-cn")
assert not any(
    rule.get("outbound") == "cn-direct" and "package_name" in rule for rule in routes
)
assert outbounds["ad-block"]["default"] == "block"
for tag in (
    "lan",
    "cn-direct",
    "download-direct",
    "icloud",
    "apple-cn",
    "microsoft-cn",
):
    assert outbounds[tag]["default"] == "direct", tag
for tag in (
    "proxy-rule",
    "media-proxy",
    "game-proxy",
    "social-proxy",
    "telegram-proxy",
):
    assert outbounds[tag]["default"] == "proxy", tag
for tag in ("ai-chatgpt", "ai-gemini", "ai-grok", "ai-claude", "ai-proxy"):
    assert outbounds[tag]["default"] != "direct", tag

# Domain classifiers retain their relative order in DNS. The exceptions are
# domain-only WeChat projection and .local, which uses mDNS before public DNS
# modes. Link-local PTR namespaces are DNS-only and have no data route classifier.
expected = []
for rule in routes:
    if "outbound" not in rule or any(
        k in rule
        for k in ("network", "port", "package_name", "ip_cidr", "ip_is_private", "protocol")
    ):
        continue
    if any("geoip" in definitions[t].get("path", "") for t in rule.get("rule_set", [])):
        continue
    expected.append({k: v for k, v in rule.items() if k != "outbound"})


def expand_rule_sets(rules):
    # Adjacent DNS classifiers with the same server may be coalesced. Compare
    # their ordered atomic matches, preserving all other match conditions.
    return [
        dict(rule, rule_set=[tag]) if "rule_set" in rule else rule
        for rule in rules
        for tag in rule.get("rule_set", [None])
    ]


def dns_projection(rule):
    if rule == {"rule_set": [WECHAT_ROUTE_TAG]}:
        return {"rule_set": [WECHAT_DNS_TAG]}
    if rule == {"domain_suffix": ["local", "home.arpa", "lan"]}:
        return {"domain_suffix": ["home.arpa", "lan"]}
    return rule


expected_domains = [dns_projection(rule) for rule in expand_rule_sets(expected)]
assert expected_domains == expand_rule_sets(
    [{k: v for k, v in r.items() if k != "server"} for r in dns
     if "protocol" not in r and r.get("server") != "lan-mdns"]
), "DNS classifiers must retain routing order after the WeChat and mDNS projections"


def inline_dns_target(candidate, domain, mode):
    """First DNS match with no rule-set membership, including the final pipeline."""
    for rule in candidate["dns"]["rules"]:
        unknown = set(rule) - {
            "domain", "domain_suffix", "clash_mode", "server", "rule_set", "protocol",
            "action", "tag", "match_response",
        }
        assert not unknown, f"unsupported DNS matcher: {unknown}"
        if any(field in rule for field in ("protocol", "rule_set", "match_response")):
            continue
        if "clash_mode" in rule and rule["clash_mode"] != mode:
            continue
        if "domain" in rule and domain not in values(rule["domain"]):
            continue
        if "domain_suffix" in rule and not any(
            domain == suffix or domain.endswith("." + suffix)
            for suffix in values(rule["domain_suffix"])
        ):
            continue
        if "server" in rule:
            return rule["server"]
    return candidate["dns"]["final"]


def check_mdns(candidate):
    # An exact native transport has no proxy detour, system resolver, or public
    # fallback. An unanswered multicast query must remain a local DNS failure.
    mdns_servers = [server for server in candidate["dns"]["servers"] if server["tag"] == "lan-mdns"]
    assert mdns_servers == [{"type": "mdns", "tag": "lan-mdns"}], mdns_servers
    mdns_rules = [rule for rule in candidate["dns"]["rules"] if rule.get("server") == "lan-mdns"]
    assert len(mdns_rules) == 1
    assert set(mdns_rules[0]) == {"domain_suffix", "server"}
    assert set(mdns_rules[0]["domain_suffix"]) == MDNS_SUFFIXES
    assert len(mdns_rules[0]["domain_suffix"]) == len(MDNS_SUFFIXES)
    names = list(MDNS_SUFFIXES) + ["printer.local", "_ipp._tcp.local"]
    names += [ipaddress.ip_address(address).reverse_pointer for address in (
        "169.254.0.1", "169.254.255.254", "fe80::1", "fe90::1", "fea0::1", "febf:ffff::1",
    )]
    for mode in ("Rule", "Direct", "Global"):
        for domain in names:
            assert inline_dns_target(candidate, domain, mode) == "lan-mdns", (domain, mode)
        for suffix in MDNS_SUFFIXES:
            for domain in ("not" + suffix, suffix + ".example.invalid"):
                expected = "bootstrap-local-dns" if mode == "Direct" else candidate["dns"]["final"]
                # Global's explicit resolver is intentionally independent of the profile final.
                if mode == "Global":
                    expected = "doh-cloudflare"
                assert inline_dns_target(candidate, domain, mode) == expected, (domain, mode)


check_mdns(config)

# Exercise the real materializers on a synthetic module tree, without a core,
# subscription, network query, TUN or firewall. Profiles must preserve mDNS, and
# Tailscale must still put its more specific MagicDNS rule before generic modes.
with tempfile.TemporaryDirectory(prefix="magicnet-mdns-policy-") as directory:
    module = Path(directory) / "module"
    config_path = module / ".config/sing-box/config.json"
    config_path.parent.mkdir(parents=True)
    (module / "bin").mkdir()
    jq = shutil.which("jq")
    assert jq is not None, "jq is required for DNS materialization contracts"
    (module / "bin/jq").symlink_to(jq)
    for profile in ("default", "cloudflare-doh", "cloudflare-dot", "cloudflare-udp"):
        for tailnet in (False, True):
            fixture = json.loads(json.dumps(config))
            if tailnet:
                fixture["endpoints"] = [{"type": "tailscale", "tag": "fixture-tailnet"}]
            config_path.write_text(json.dumps(fixture))
            environment = dict(os.environ, ROOT=str(ROOT), MODDIR=str(module),
                               MAGICNET_SUB_CONFIG_FILE=str(config_path),
                               MAGICNET_DNS_PROFILE=profile, MAGICNET_IPV6_MODE="prefer_ipv4")
            subprocess.run(["sh", "-c", '''set -eu
. "$ROOT/src/MagicNet/lib/magicnet/primitives.sh"
. "$ROOT/src/MagicNet/lib/magicnet/singbox_subscribe/bootstrap.sh"
. "$ROOT/src/MagicNet/lib/magicnet/dns.sh"
. "$ROOT/src/MagicNet/lib/magicnet/runtime_config.sh"
magicnet_tailscale_apply_unlocked
magicnet_dns_apply_singbox
'''], env=environment, check=True, timeout=15)
            materialized = json.loads(config_path.read_text())
            check_mdns(materialized)
            if tailnet:
                assert materialized["dns"]["rules"][0] == {
                    "domain_suffix": ["ts.net"], "server": "fixture-tailnet-dns",
                }
                for mode in ("Rule", "Direct", "Global"):
                    assert inline_dns_target(materialized, "host.ts.net", mode) == "fixture-tailnet-dns"

if "--assets" not in sys.argv:
    print("Maintained routing structural, mDNS boundary and 8 DNS/Tailnet materialization contracts passed")
    sys.exit(0)


def rule_file_matches(path, rule_format, target):
    if not target:
        return False
    assert path.is_file(), str(path)
    result = subprocess.run(
        [
            "sing-box",
            "rule-set",
            "match",
            "-f",
            rule_format,
            str(path),
            target,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return bool(result.stdout.strip() or result.stderr.strip())


@functools.cache
def set_matches(tag, target):
    definition = definitions[tag]
    return rule_file_matches(CONFIG_DIR / definition["path"], definition["format"], target)


def matches(
    rule,
    domain="",
    address="203.0.113.99",
    network="tcp",
    port=443,
    package="",
    mode="Rule",
    classifier=set_matches,
):
    if "clash_mode" in rule and rule["clash_mode"] != mode:
        return False
    if "protocol" in rule or "action" in rule:
        return False
    if "network" in rule and network not in values(rule["network"]):
        return False
    if "port" in rule and port not in values(rule["port"]):
        return False
    if "package_name" in rule and package not in values(rule["package_name"]):
        return False
    if "domain" in rule and domain not in values(rule["domain"]):
        return False
    if "domain_suffix" in rule and not any(
        domain == s or domain.endswith("." + s) for s in values(rule["domain_suffix"])
    ):
        return False
    if "ip_cidr" in rule and not any(
        ipaddress.ip_address(address) in ipaddress.ip_network(c)
        for c in values(rule["ip_cidr"])
    ):
        return False
    if rule.get("ip_is_private") and not any(
        ipaddress.ip_address(address) in ipaddress.ip_network(c)
        for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    ):
        return False
    if "rule_set" in rule and not any(
        classifier(t, domain) or classifier(t, address) for t in rule["rule_set"]
    ):
        return False
    return True


def first_rule(rules, field, **flow):
    return next((r for r in rules if field in r and matches(r, **flow)), None)


def first(rules, field, fallback, **flow):
    rule = first_rule(rules, field, **flow)
    return rule[field] if rule is not None else fallback


def snapshot_probe_expectation(domain):
    """The synthetic child follows the independently queried, pinned classifiers.

    Hagezi #12769 intentionally unblocked ColorOS connectivity-check hosts in
    December 2026. A previously blocked descendant can consequently fall back
    to the existing CN domain classifier. This is data evolution, not a wider
    explicit connectivity exception. Never accept an arbitrary fallback:
    ad classification takes precedence, otherwise CN classification is required.
    """
    hagezi = set_matches("hagezi-light", domain)
    lyc_ads = set_matches("lyc-geosite-ads", domain)
    files = tuple(CONFIG_DIR / definitions[tag]["path"]
                  for tag in ("hagezi-light", "lyc-geosite-ads"))
    identity = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in files)
    # Both real, previously reviewed snapshots have explicit expected membership.
    # Future verified snapshots still must meet the same independent classifier
    # contract and the separate, invariant overlapping-ad fixture below.
    recorded = {
        (
            "b2135f1f0557c48f26e3d37ea555d26eded0571f053adb9e9206cc9e1de8fc21",
            "1753239f5fd351bdad8cfbf18a7899d0f1286aec56b33a4caeddf9d9a03e6aba",
        ): (True, False),
        (
            "6937568cd3f60ca75ae3e1b3bccf58d14d06ebc674dfa782d6da357cced30fce",
            "54167e32c04064732849132c3e6a4e408d88a1d8f1dd607459e91c5c4098df33",
        ): (False, False),
    }
    if identity in recorded:
        assert (hagezi, lyc_ads) == recorded[identity], (domain, "reviewed ad snapshot membership changed")
    if hagezi or lyc_ads:
        expected = ("ad-block", "doh-cloudflare")
    else:
        assert any(set_matches(tag, domain) for tag in CN_DOMAIN_CLASSIFIERS), (
            domain, "not an ad, but no pinned CN domain classification"
        )
        expected = ("cn-direct", "bootstrap-local-dns")
    expected_tags = AD_CLASSIFIERS if hagezi or lyc_ads else CN_DOMAIN_CLASSIFIERS
    # A rule with the same outbound/server but an accidental direct exception
    # is not the same policy. Require the actual first-match classifier itself
    # to contain a matching independent advertised tag in both planes.
    def check_classification(rule_list, key, target):
        for network in ("tcp", "udp"):
            rule = first_rule(rule_list, key, domain=domain, network=network)
            assert rule is not None and rule[key] == target and any(
                tag in values(rule.get("rule_set", [])) and set_matches(tag, domain)
                for tag in expected_tags
            ), ("snapshot classification must come from the actual rule set", key, domain, network, rule)
    for rule_list, key, target in ((routes, "outbound", expected[0]), (dns, "server", expected[1])):
        check_classification(rule_list, key, target)
        # A synthetic earlier exact rule returning the same target must NOT
        # satisfy this snapshot-specific classification check.
        try:
            check_classification([{"domain": [domain], key: target}] + rule_list, key, target)
        except AssertionError as error:
            assert error.args[0][0] == "snapshot classification must come from the actual rule set", error
        else:
            raise AssertionError((key, "same-target shadow classifier escaped validation"))
    print(f"Verified snapshot-dependent probe descendant: {domain} -> {expected[0]}/{expected[1]} (actual classifier; two same-target shadows rejected)")
    return expected


def check_overlapping_ad_fixture():
    """Compile independent overlapping ads without replacing any bundled assets.

    A deliberately broad synthetic SRS catches accidental widening or movement
    of a precise connectivity exception even if today's public ads no longer
    cover any of these domains. It exists only inside this temporary test.
    """
    exempt = list(CONNECTIVITY_AD_EXCEPTIONS)
    non_exempt = ["allawntech.com", "other.allawntech.com"]
    non_exempt += [name for host in exempt for name in (
        "sub." + host, "deep.sub." + host, "not-" + host
    )]
    with tempfile.TemporaryDirectory(prefix="magicnet-ad-overlap-") as directory:
        fixture = Path(directory) / "fixture.json"
        compiled = Path(directory) / "fixture.srs"
        fixture.write_text(json.dumps({
            "version": 3,
            "rules": [{"domain_suffix": ["allawntech.com"]}],
        }))
        subprocess.run(
            ["sing-box", "rule-set", "compile", "-o", str(compiled), str(fixture)],
            check=True, capture_output=True, text=True, timeout=15,
        )

        @functools.cache
        def overlap_classifier(tag, target):
            if tag == "hagezi-light":
                return rule_file_matches(compiled, "binary", target)
            return set_matches(tag, target)

        # Prove the independent SRS matches the whole test family, including
        # exact hosts (the real route exception must defeat the overlapping ad).
        for domain in exempt + non_exempt:
            assert overlap_classifier("hagezi-light", domain), ("invalid overlapping-ad fixture", domain)
        for domain in ("allawntech.com.example.invalid", "unrelated.invalid", "203.0.113.99"):
            assert not overlap_classifier("hagezi-light", domain), ("fixture overmatched", domain)

        def check_matrix(route_rules, dns_rules):
            for domain in exempt + non_exempt:
                expected = ("cn-direct", "bootstrap-local-dns") if domain in exempt else ("ad-block", "doh-cloudflare")
                for network in ("tcp", "udp"):
                    flow = dict(domain=domain, network=network, classifier=overlap_classifier)
                    actual = (
                        first(route_rules, "outbound", config["route"]["final"], **flow),
                        first(dns_rules, "server", config["dns"]["final"], **flow),
                    )
                    assert actual == expected, ("overlapping-ad precedence/range", domain, network, actual, expected)

        check_matrix(routes, dns)

        # Negative controls for each policy plane: promote the exact exception
        # into a suffix, move it after the ad rule, or remove it. Each real
        # mutation must fail this behavioral matrix; never hide gate failures.
        for original, key, target, ad_target in (
            (routes, "outbound", "cn-direct", "ad-block"),
            (dns, "server", "bootstrap-local-dns", "doh-cloudflare"),
        ):
            i = check_connectivity_exception_structure(original, key, target, ad_target)
            ads = next(j for j, rule in enumerate(original)
                       if "hagezi-light" in values(rule.get("rule_set", [])) and rule.get(key) == ad_target)
            wildcard = list(original)
            wildcard[i] = {"domain_suffix": exempt, key: target}
            late = list(original)
            late[i], late[ads] = late[ads], late[i]
            removed = original[:i] + original[i+1:]
            for label, mutated in (("suffix", wildcard), ("late", late), ("removed", removed)):
                try:
                    check_matrix(mutated if key == "outbound" else routes,
                                 mutated if key == "server" else dns)
                except AssertionError as error:
                    assert error.args[0][0] == "overlapping-ad precedence/range", error
                else:
                    raise AssertionError((key, label, "overlapping-ad fixture accepted broken footprint"))
        print(f"Overlapping ad SRS: {len(exempt + non_exempt) * 2} TCP/UDP + DNS cases; six mutations rejected")


check_overlapping_ad_fixture()
PROBE_DESCENDANT = "sub.conn-service-cn-04.allawntech.com"
PROBE_DESCENDANT_EXPECTED = snapshot_probe_expectation(PROBE_DESCENDANT)


cases = [
    ("conn-service-cn-04.allawntech.com", "cn-direct", "bootstrap-local-dns"),
    ("conn-service-cn-05.allawntech.com", "cn-direct", "bootstrap-local-dns"),
    ("conn1.oppomobile.com", "cn-direct", "bootstrap-local-dns"),
    ("conn2.oppomobile.com", "cn-direct", "bootstrap-local-dns"),
    ("wifi.vivo.com.cn", "cn-direct", "bootstrap-local-dns"),
    ("connectivity.samsung.com.cn", "cn-direct", "bootstrap-local-dns"),
    ("connectivitycheck.platform.hihonorcloud.com", "cn-direct", "bootstrap-local-dns"),
    (PROBE_DESCENDANT, *PROBE_DESCENDANT_EXPECTED),
    ("play.google.com", "google-proxy", "doh-google"),
    ("play.googleapis.com", "google-proxy", "doh-google"),
    ("play-fe.googleapis.com", "google-proxy", "doh-google"),
    ("play-lh.googleusercontent.com", "google-proxy", "doh-google"),
    ("redirector.c.play.google.com", "google-proxy", "doh-google"),
    ("accounts.google.com", "google-proxy", "doh-google"),
    ("android.clients.google.com", "google-proxy", "doh-google"),
    ("oauth2.googleapis.com", "google-proxy", "doh-google"),
    ("mtalk.google.com", "google-proxy", "doh-google"),

    ("printer.local", "lan", "lan-mdns"),
    ("router.lan", "lan", "bootstrap-local-dns"),
    ("host.ts.net", "lan", "bootstrap-local-dns"),
    ("mmbiz.qpic.cn", "cn-direct", "bootstrap-local-dns"),
    ("weixin.qq.com", "cn-direct", "bootstrap-local-dns"),
    ("wechat.com", "cn-direct", "bootstrap-local-dns"),
    ("www.wechat.com", "cn-direct", "bootstrap-local-dns"),
    ("servicewechat.com", "cn-direct", "bootstrap-local-dns"),
    ("baidu.com", "cn-direct", "bootstrap-local-dns"),
    ("doubleclick.net", "ad-block", "doh-cloudflare"),
    ("www.icloud.com", "icloud", "bootstrap-local-dns"),
    ("www.apple.com", "apple-cn", "bootstrap-local-dns"),
    ("www.bing.com", "bing", "doh-google"),
    ("chatgpt.com", "ai-chatgpt", "doh-google"),
    ("api.openai.com", "ai-chatgpt", "doh-google"),
    ("gemini.google.com", "ai-gemini", "doh-google"),
    ("grok.com", "ai-grok", "doh-google"),
    ("claude.ai", "ai-claude", "doh-google"),
    ("github.com", "github-proxy", "doh-google"),
    ("youtube.com", "youtube-proxy", "doh-google"),
    ("steamcommunity.com", "game-proxy", "doh-google"),
    ("cache10-fra1.steamcontent.com", "download-direct", "bootstrap-local-dns"),
    ("discord.com", "discord-proxy", "doh-google"),
    ("www.google.com", "google-proxy", "doh-google"),
    ("mail.google.com", "google-proxy", "doh-google"),
    ("x.com", "twitter-proxy", "doh-google"),
    ("web.whatsapp.com", "whatsapp-proxy", "doh-google"),
    ("netflix.com", "netflix-proxy", "doh-google"),
    ("spotify.com", "spotify-proxy", "doh-google"),
    ("t.me", "telegram-proxy", "doh-google"),
    ("www.speedtest.net", "network-test", "doh-google"),
]
for domain, outbound, server in cases:
    for network in ("tcp", "udp"):
        flow = dict(domain=domain, network=network)
        actual = first(routes, "outbound", config["route"]["final"], **flow)
        resolver = first(dns, "server", config["dns"]["final"], **flow)
        assert (actual, resolver) == (outbound, server), (
            domain,
            network,
            actual,
            resolver,
            outbound,
            server,
        )

# These names must not be captured simply because they contain old keywords.
for domain in (
    "analytics.example.invalid",
    "tracker.example.invalid",
    "mygithub.example.invalid",
):
    assert (
        first(routes, "outbound", config["route"]["final"], domain=domain)
        == config["route"]["final"]
    ), domain
for domain in ("chatgpt.com", "doubleclick.net", "baidu.com"):
    assert first(routes, "outbound", "", domain=domain, mode="Direct") == "direct"
    assert first(routes, "outbound", "", domain=domain, mode="Global") == "select"
# Known foreign services keep their route even on an address classified as CN.
for domain, outbound in [("chatgpt.com", "ai-chatgpt"), ("www.bing.com", "bing")]:
    assert (
        first(routes, "outbound", "", domain=domain, address="114.114.114.114")
        == outbound
    )
# Native client hints do not take priority over an explicit mode choice.
assert (
    first(routes, "outbound", "", domain="", package="com.openai.chatgpt")
    == "ai-chatgpt"
)
assert (
    first(
        routes, "outbound", "", domain="", package="com.openai.chatgpt", mode="Direct"
    )
    == "direct"
)
print(
    f"Maintained routing: {len(cases) * 2} TCP/UDP + DNS cases, mode overrides and keyword negatives passed"
)
