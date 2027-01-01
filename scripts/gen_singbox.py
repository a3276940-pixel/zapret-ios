#!/usr/bin/env python3
"""Generates singbox/zapret-domains.json (remote rule-set) from the upstream
Flowseal lists plus this fork's additions and singbox/profile.json (remote
profile that references it). Mirrors Shared/SingBoxProfile.swift and
Shared/ListStore.swift.

The generated remote profile targets sing-box 1.14+ (it uses `http_clients`);
the app's exported local profile with an inline rule-set stays compatible
with sing-box 1.12+."""
import json
import os
from pathlib import Path
import sys
import urllib.request

UPSTREAM = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/lists/"
LISTS = ["list-general.txt", "list-google.txt"]
EXTRA_LISTS = [Path(__file__).resolve().parent.parent / "Resources/lists/list-extra.txt"]
OWNER, REPO = "a3276940-pixel", "zapret-ios"
# Must match EngineArgs.proxyPorts in Shared/EngineArgs.swift.
PORTS = [10920, 10921, 10922, 10923]
DEFAULT_PORT = PORTS[0]
DEFAULT_DNS_SERVER = "9.9.9.9"
DEFAULT_DNS_PATH = "/dns-query"
# Must match SingBoxProfile.rootDomains. `domain_suffix` already covers every
# subdomain, so subdomains under these roots collapse to the root itself.
ROOT_DOMAINS = (
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "ggpht.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "telegram.org",
    "t.me",
)
RULESET_URL = f"https://raw.githubusercontent.com/{OWNER}/{REPO}/main/singbox/zapret-domains.json"


def clean_domain(raw):
    """Returns a normalised domain or None for malformed entries."""
    line = raw.split("#", 1)[0].strip()
    while line.startswith("^"):
        line = line[1:]
    line = line.strip().lower()
    if not line:
        return None
    if any(ch.isspace() for ch in line):
        return None
    if any(ch in line for ch in "/\\?:"):
        return None
    if line.startswith("*."):
        line = line[2:]
    elif line.startswith("."):
        line = line[1:]
    line = line.rstrip(".")
    if not line or "*" in line:
        return None
    labels = line.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return None
        if not all(ch.isalnum() or ch in "-_" for ch in label):
            return None
    return line


def canonical_domain(domain):
    """Collapses subdomains of the well-known roots to the root itself."""
    for root in ROOT_DOMAINS:
        if domain == root or domain.endswith("." + root):
            return root
    return domain


def entries(text):
    out = []
    seen = set()
    for raw in text.splitlines():
        domain = clean_domain(raw)
        if domain is None:
            continue
        domain = canonical_domain(domain)
        if domain not in seen:
            seen.add(domain)
            out.append(domain)
    return out


def build_profile():
    return {
        "log": {"level": "warn"},
        "http_clients": [{"tag": "http-direct", "detour": "direct"}],
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns-remote",
                    "server": DEFAULT_DNS_SERVER,
                    "path": DEFAULT_DNS_PATH,
                },
                {"type": "local", "tag": "dns-local"},
            ],
            "final": "dns-remote",
            "strategy": "ipv4_only",
            # independent_cache is deprecated in sing-box 1.14 and removed in
            # 1.16; omitting it avoids the deprecation warning.
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30"],
            "mtu": 1400,
            "auto_route": True,
            "strict_route": False,
            "stack": "system",
        }],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {
                "type": "socks",
                "tag": "zapret",
                "server": "127.0.0.1",
                "server_port": DEFAULT_PORT,
                "version": "5",
            },
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                # Default reject method (no `method: drop`): fast TCP RST /
                # ICMP unreachable so clients fall back to TCP immediately
                # instead of waiting for QUIC timeouts.
                {"ip_version": 6, "action": "reject"},
                {"protocol": "quic", "action": "reject"},
                {"network": "udp", "port": 443, "action": "reject"},
                {"ip_is_private": True, "outbound": "direct"},
                {"rule_set": ["zapret-domains"], "outbound": "zapret"},
                {"network": "udp", "port_range": ["50000:50100", "19294:19344"], "outbound": "zapret"},
            ],
            "rule_set": [{
                "type": "remote",
                "tag": "zapret-domains",
                "format": "source",
                "url": RULESET_URL,
                # 1.14+ replacement for the deprecated download_detour field.
                "http_client": "http-direct",
                "update_interval": "24h",
            }],
            "final": "direct",
            "default_domain_resolver": "dns-local",
            "default_http_client": "http-direct",
            "auto_detect_interface": True,
        },
    }


def main(out_dir="singbox", local_lists=None):
    domains = set(ROOT_DOMAINS)
    for name in LISTS:
        if local_lists:
            with open(os.path.join(local_lists, name), encoding="utf-8") as f:
                text = f.read()
        else:
            with urllib.request.urlopen(UPSTREAM + name, timeout=30) as r:
                text = r.read().decode("utf-8")
        items = entries(text)
        if not items:
            print(f"{name}: empty, refusing to continue", file=sys.stderr)
            return 1
        domains.update(items)

    for path in EXTRA_LISTS:
        if path.exists():
            domains.update(entries(path.read_text(encoding="utf-8")))

    os.makedirs(out_dir, exist_ok=True)
    ruleset = {"version": 2, "rules": [{"domain_suffix": sorted(domains)}]}
    profile = build_profile()
    for name, data in (("zapret-domains.json", ruleset), ("profile.json", profile)):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
    print(f"{len(domains)} domains")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
