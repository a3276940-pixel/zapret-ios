#!/usr/bin/env python3
"""Standalone macOS/Linux DPI diagnosis and strategy-refinement harness for
iOS-safe ciadpi (Vendor/byedpi) TCP desync permutations.

What it does
------------
Spawns a local ciadpi SOCKS5 proxy for every candidate recipe, probes one or
more targets through it and ranks the candidates.  The default scenario is the
Pushkino/ISP googlevideo setup:

  * redirector : fixed foreign redirector IPs (default
                 142.251.150.17..142.251.157.17, i.e. .150.17 ... .157.17),
                 SNI/Host redirector.googlevideo.com, HTTPS GET /, accepts
                 200/301/302/303/307/308.  Gating.
  * foreign_media : real googlevideo videoplayback URL (Range bytes=0-...)
                 against fixed foreign media node IPs (74.125.110.138/170/166,
                 173.194.164.82, 173.194.187.198, 80.77.175.44/45), SNI from
                 the URL's *.googlevideo.com hostname.  Gating.
  * local_ggc  : same sustained probe against local GGC IPs
                 188.191.127.12/13 (SNI = media URL hostname, or --local-sni).
                 Diagnostic only; its bytes are never counted as foreign
                 traffic.

A sustained probe requests Range: bytes=0-<request_bytes-1>, streams until at
least --min-bytes (default 3 MiB) arrive, and records TTFB, total bytes,
sustained Mbps after the first 512 KiB, maximum stall, resets and the first
bytes received from the server.  Pass criteria: HTTP 200/206, >= min bytes,
no body gap above --stall-threshold (default 2 s), zero resets and (unless
--min-post512-mbps 0) post-512 KiB throughput >= --min-post512-mbps (default
1.5 Mbps, matching the iOS StrategyTester floor).

If no media URL can be obtained the media targets fail clearly as
``no_media_url``; local/YouTube bytes are never substituted.  Media URLs come
from --media-url, --test-url-file, or the YouTube innertube player API queried
through a baseline engine (optional direct fallback, and, if that fails, up
to --candidate-resolve-attempts candidate engines).

Optional --youtube-check adds a diagnostic www.youtube.com/generate_204 head
probe (not gating).  Built-in targets can be replaced or extended with general
targets (CLI --target or JSON --config) to diagnose any blocked service:
arbitrary host:port, SNI, fixed IPv4 list, optional HTTP path/Host, head or
sustained mode, gating or diagnostic.

Building and running ciadpi (macOS/Linux)
-----------------------------------------
The harness only drives the engine over its local SOCKS5 port; it never builds
it.  Build the vendored engine or supply any compatible binary::

    cd Vendor/byedpi
    make                    # macOS/Linux; produces Vendor/byedpi/ciadpi
    ./ciadpi --version

    cd ../..
    python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --dry-run --quick
    python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
        --port 10950-10960 --quick --output report.json
    python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
        --full --only double_tlsrec,aggressive --limit 80
    python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
        --media-url 'https://rr1---sn-....googlevideo.com/videoplayback?...' --quick

Each candidate is spawned as::

    ciadpi -i 127.0.0.1 -p PORT -c 128 -x 0 <candidate args>

Readiness is checked with a TCP connect.  The child is always terminated and
reaped (SIGTERM process group, then SIGKILL) in a finally block.  The engine
base flags intentionally do not include --auto/--tls-timeout: like the iOS
tester, this benchmark measures the primary recipe only.

Candidate safety (iOS ciadpi subset)
-----------------------------------
Only positional TCP desync flags are generated: --split, --disorder, --tlsrec
(including double --tlsrec) and --mod-http.  ``--fake``, ``--md5sig``,
``--fake-sni``/``--tls-sni``, ``--oob``, ``--disoob``, ``--ttl`` and all other
packet-crafting or fake-related flags are excluded.  ``--ttl`` only affects
fake packets and UDP fakes in Vendor/byedpi/desync.c (send_fake and UDP fake
paths), so it has no effect on these candidates.  Every generated argument
list is checked by validate_candidate_args() before use.

Failure taxonomy (per candidate and per target)
-----------------------------------------------
success, connect_timeout, tcp_refused_reset (label tcp_refused/reset),
clienthello_no_serverhello, reset_after_clienthello,
tls_alert_handshake_error (label tls_alert/handshake_error), http_error,
post_handshake_stall, throttled_low_throughput, plus setup classes
no_media_url, engine_startup_failure, engine_error and config_error.
Every attempt records failure_stage, failure_detail, first_bytes_hex/text/len
and server_bytes_received.  Each candidate gets an IP-specificity diagnosis:
the same SNI/Host/path failing on foreign IPs while succeeding on local GGC
(or another same-SNI target with different IPs) indicates IP-level blocking;
failing identically on all IP paths for that SNI points to SNI/protocol-level
blocking or an ineffective candidate.  The report ends with a failure cause
summary and suggested next strategy family / routing advice.

General targets
---------------
CLI:  --target 'example.com:443;sni=example.com;ips=203.0.113.10|203.0.113.11;path=/generate_204;host_header=example.com;mode=head;gate=1;status=200,204'
JSON: --config targets.json (or --targets-file); see
      scripts/strategy_bench_README.md for the schema.  Custom targets are
      appended to the built-in targets unless --no-default-targets or
      "include_defaults": false is used.  Fixed IPs should be IPv4 literals;
      if omitted, the target host is resolved once locally before any engine
      starts.

Output and exit codes
---------------------
--format txt|json selects the stdout format (default txt; progress goes to
stderr).  --output PATH writes a report to PATH (format inferred from .json /
.txt extension), while --output json or --output txt sets the stdout format.
The JSON report contains full attempt details, first bytes, diagnostics,
failure summary, recommendations and the taxonomy.  Exit status: 0 = at least
one candidate passed the gate (or --dry-run), 1 = benchmark completed with no
passing candidate, 2 = configuration/engine preflight error, 130 = interrupted.

Requirements: Python 3.8+, standard library only.  macOS/Linux.
"""
from __future__ import annotations

import argparse
import errno
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA = "strategy-bench/1"
DEFAULT_ENGINE = "ciadpi"
DEFAULT_UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
              "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 "
              "Mobile/15E148 Safari/604.1")
STREAM_PREFIX_BYTES = 512 * 1024
DEFAULT_MIN_BYTES = 3 * 1024 * 1024
DEFAULT_REQUEST_BYTES = 4 * 1024 * 1024
FIRST_BYTES_CAPTURE = 32

DEFAULT_REDIRECTOR_HOST = "redirector.googlevideo.com"
DEFAULT_REDIRECTOR_IP_SPEC = "142.251.150.17..142.251.157.17"
DEFAULT_MEDIA_IP_SPEC = ("74.125.110.138,74.125.110.170,74.125.110.166,"
                         "173.194.164.82,173.194.187.198,"
                         "80.77.175.44,80.77.175.45")
DEFAULT_LOCAL_GGC_IP_SPEC = "188.191.127.12,188.191.127.13"
DEFAULT_REDIRECTOR_ACCEPT = [200, 301, 302, 303, 307, 308]
DEFAULT_SUSTAINED_ACCEPT = [200, 206]
DEFAULT_VIDEO_IDS = ["dQw4w9WgXcQ", "9bZkp7q19f0", "kJQP7kiw5Fk",
                     "M7lc1UVf-VE", "aqz-KE-bpKQ", "ScMzIvxBSi4"]
CANDIDATE_CAPS = {"quick": 48, "standard": 330, "full": 3000}

# iOS-safe candidate vocabulary.  Values mirror Shared/Strategy.swift and
# Vendor/byedpi/main.c parse_offset(); only these are generated.
SPLIT_VALUES = ["1", "2", "3", "1+s", "2+s", "3+s", "4+s", "5+s", "6+s", "0+s", "-1"]
DISORDER_VALUES = ["1", "2", "3", "1+s", "2+s", "3+s", "4+s", "5+s", "0+s", "1+sm"]
TLSREC_SINGLES = ["1+s", "2+s", "3+s", "4+s", "5+s", "0+s", "0+sm"]
# Each pair is emitted as "--tlsrec A --tlsrec B".  Offsets are ascending so
# the second split in desync.c tamp() does not cancel ("pos < lp").
TLSREC_DOUBLES = [
    ("1+s", "3+s"), ("2+s", "5+s"), ("1+s", "2+s"), ("3+s", "4+s"),
    ("1+s", "4+s"), ("2+s", "3+s"), ("2+s", "4+s"), ("1+s", "5+s"),
    ("3+s", "5+s"), ("4+s", "5+s"), ("0+s", "0+sm"), ("0+s", "2+s"),
]
MOD_HTTP_VARIANTS = ["h,d", "h", "d", None]

# Non-OOB recipes from Shared/Strategy.swift (catalog order preserved: byedpi
# applies --split/--disorder parts in command-line order).
BUILTIN_RECIPES = [
    ("recipe_general", "general", ["--split", "1", "--disorder", "1+s", "--tlsrec", "1+s"]),
    ("recipe_mobile", "mobile", ["--split", "1", "--disorder", "3+s", "--tlsrec", "1+s"]),
    ("recipe_sf", "SIMPLE FAKE (tlsrec 1+s)", ["--tlsrec", "1+s"]),
    ("recipe_alt", "ALT", ["--disorder", "1", "--tlsrec", "1+s"]),
    ("recipe_alt2", "ALT2", ["--split", "2", "--tlsrec", "2+s"]),
    ("recipe_alt3", "ALT3", ["--split", "0+s", "--disorder", "0+sm", "--tlsrec", "0+sm"]),
    ("recipe_alt5", "ALT5", ["--disorder", "1", "--disorder", "1+s"]),
    ("recipe_alt6", "ALT6", ["--split", "1", "--tlsrec", "1+s"]),
    ("recipe_alt7", "ALT7", ["--split", "2", "--split", "1+s", "--tlsrec", "1+s"]),
    ("recipe_alt9", "ALT9", ["--split", "0+s", "--disorder", "0+se"]),
    ("recipe_alt10", "ALT10", ["--disorder", "1"]),
    ("recipe_exp", "EXP", ["--disorder", "1", "--split", "1+sm", "--tlsrec", "1+s"]),
    ("recipe_fta", "FAKE TLS AUTO", ["--disorder", "1", "--disorder", "1+sm", "--tlsrec", "1+s"]),
    ("recipe_fta_alt", "FAKE TLS AUTO ALT", ["--disorder", "1", "--tlsrec", "1+sm"]),
    ("recipe_fta_alt2", "FAKE TLS AUTO ALT2", ["--split", "1", "--tlsrec", "1+sm"]),
    ("recipe_sf_alt2", "SIMPLE FAKE ALT2", ["--disorder", "1+s"]),
]

# Aggressive googlevideo candidates used by --quick (and present in larger
# modes too): split 1/2 + disorder 1+s/2+s + double tlsrec.
AGGRESSIVE_CANDIDATES = [
    ["--split", "1", "--disorder", "1+s", "--tlsrec", "1+s", "--tlsrec", "3+s"],
    ["--split", "1", "--disorder", "2+s", "--tlsrec", "1+s", "--tlsrec", "3+s"],
    ["--split", "2", "--disorder", "1+s", "--tlsrec", "1+s", "--tlsrec", "3+s"],
    ["--split", "2", "--disorder", "2+s", "--tlsrec", "2+s", "--tlsrec", "5+s"],
    ["--split", "1", "--disorder", "1+s", "--tlsrec", "1+s", "--tlsrec", "2+s"],
    ["--split", "2", "--disorder", "1+s", "--tlsrec", "1+s", "--tlsrec", "2+s"],
    ["--split", "1", "--disorder", "1+s", "--tlsrec", "2+s"],
    ["--split", "2", "--disorder", "1+s", "--tlsrec", "1+s"],
    ["--split", "1", "--disorder", "2+s", "--tlsrec", "1+s"],
    ["--split", "1", "--disorder", "1+s", "--tlsrec", "3+s"],
    ["--split", "1", "--disorder", "2+s", "--tlsrec", "2+s"],
    ["--split", "2", "--disorder", "2+s", "--tlsrec", "2+s"],
    ["--tlsrec", "1+s", "--tlsrec", "3+s"],
    ["--tlsrec", "2+s", "--tlsrec", "5+s"],
    ["--tlsrec", "1+s", "--tlsrec", "2+s"],
    ["--tlsrec", "3+s", "--tlsrec", "4+s"],
    ["--tlsrec", "0+s", "--tlsrec", "0+sm"],
]

REP_SPLITS = ["1", "2", "1+s", "0+s"]
REP_DISORDERS = ["1+s", "2+s", "3+s", "0+sm"]
REP_TLSREC = ["1+s", "2+s", "3+s", "0+sm"]
MOD_HTTP_BASES = [
    ["--split", "1", "--disorder", "1+s", "--tlsrec", "1+s"],
    ["--split", "1", "--disorder", "2+s", "--tlsrec", "1+s"],
    ["--split", "2", "--disorder", "1+s", "--tlsrec", "1+s"],
    ["--split", "2", "--disorder", "2+s", "--tlsrec", "1+s"],
]

EXCLUDED_FLAGS = [
    "--fake", "-f", "--md5sig", "-S", "--fake-sni", "-n", "--tls-sni",
    "--oob", "-o", "--disoob", "-q", "--ttl", "-t", "--fake-data", "-l",
    "--fake-offset", "-O", "--fake-tls-mod", "-Q", "--udp-fake", "-a",
]
EXCLUDED_NOTE = (
    "Only --split/--disorder/--tlsrec/--mod-http are generated. --fake, "
    "--md5sig, --fake-sni/--tls-sni, --oob and --disoob are excluded for "
    "iOS-safe ciadpi; --ttl is excluded because Vendor/byedpi/desync.c uses "
    "it only for fake and UDP fake packets (no effect on these candidates)."
)

TAXONOMY = {
    "success": {
        "label": "success",
        "meaning": "Probe met all acceptance criteria.",
    },
    "connect_timeout": {
        "label": "connect_timeout",
        "meaning": "TCP connect to the local engine or SOCKS5 CONNECT/upstream connect did not complete before timeout.",
    },
    "tcp_refused_reset": {
        "label": "tcp_refused/reset",
        "meaning": "TCP connection refused, reset or unreachable during engine/SOCKS connect, before TLS ClientHello.",
    },
    "clienthello_no_serverhello": {
        "label": "clienthello_no_serverhello",
        "meaning": "ClientHello was sent but no TLS ServerHello bytes arrived (timeout/FIN/empty EOF): SNI-based drop or IP-level block.",
    },
    "reset_after_clienthello": {
        "label": "reset_after_clienthello",
        "meaning": "TCP RST after ClientHello/during TLS handshake or before HTTP response: protocol anomaly, active RST injection, or OOB/URG-sensitive middlebox.",
    },
    "tls_alert_handshake_error": {
        "label": "tls_alert/handshake_error",
        "meaning": "TLS alert, certificate verification failure, or malformed/non-TLS server response during handshake: possible MITM/middlebox or SNI rejection.",
    },
    "http_error": {
        "label": "http_error",
        "meaning": "TLS succeeded but the HTTP response was missing, malformed, timed out, or the status was not accepted.",
    },
    "post_handshake_stall": {
        "label": "post_handshake_stall",
        "meaning": "TLS/HTTP succeeded but the stream stalled (gap > stall threshold or timeout), reset or ended (EOF) before the required bytes arrived.",
    },
    "throttled_low_throughput": {
        "label": "throttled_low_throughput",
        "meaning": "Required bytes arrived without stalls/resets, but sustained throughput after the first 512 KiB was below the configured floor.",
    },
    "no_media_url": {
        "label": "no_media_url",
        "meaning": "No googlevideo media URL was available for a sustained media target; supply --media-url/--test-url-file or fix innertube resolution.",
    },
    "engine_startup_failure": {
        "label": "engine_startup_failure",
        "meaning": "ciadpi failed to start for this candidate (invalid args, port conflict, crash or startup timeout).",
    },
    "engine_error": {
        "label": "engine_error",
        "meaning": "Engine/SOCKS protocol error or unexpected OS error after connect.",
    },
    "config_error": {
        "label": "config_error",
        "meaning": "Target configuration or DNS resolution error.",
    },
}

NON_NETWORK_CLASSES = {
    "no_media_url", "config_error", "engine_startup_failure", "engine_error",
}

SOCKS_REP_NAMES = {
    0x01: "general_failure", 0x02: "connection_not_allowed",
    0x03: "network_unreachable", 0x04: "host_unreachable",
    0x05: "connection_refused", 0x06: "ttl_expired",
    0x07: "command_not_supported", 0x08: "address_type_not_supported",
}

TLS_ALERT_NAMES = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    22: "record_overflow", 40: "handshake_failure", 42: "bad_certificate",
    43: "unsupported_certificate", 44: "certificate_revoked",
    45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied",
    50: "decode_error", 51: "decrypt_error", 60: "export_restriction",
    70: "protocol_version", 71: "insufficient_security",
    80: "internal_error", 86: "inappropriate_fallback",
    90: "user_canceled", 100: "no_renegotiation",
    109: "missing_extension", 110: "unsupported_extension",
    112: "unrecognized_name", 113: "bad_certificate_status_response",
    115: "unknown_psk_identity", 116: "certificate_required",
    120: "no_application_protocol",
}

STAGE_PROGRESS = {
    "init": 0, "connect": 1, "socks_connected": 2, "clienthello_sending": 3,
    "tls_handshake_ok": 4, "http_request_sent": 5, "http_headers_ok": 6,
    "streaming": 7, "complete": 8,
}

PLAYER_URL_PATH = ("/youtubei/v1/player?key=AIzaSyA8eiZmM1FaDVjRy-df2KTyQ_vz_yYM39w"
                   "&prettyPrint=false")
PLAYER_CLIENTS = [
    {
        "label": "ANDROID_VR", "name": "ANDROID_VR", "version": "1.61.48",
        "user_agent": "com.google.android.apps.youtube.vr.oculus/1.61.48 (Linux; U; Android 12; GB) gzip",
        "header_client_name": "28", "device_make": "Oculus", "device_model": "Quest 3",
        "android_sdk_version": 32, "os_name": "Android", "os_version": "12",
    },
    {
        "label": "IOS", "name": "IOS", "version": "20.10.4",
        "user_agent": "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_1_0 like Mac OS X;)",
        "header_client_name": "5", "device_make": "Apple", "device_model": "iPhone16,2",
        "android_sdk_version": None, "os_name": "iPhone", "os_version": "18.1.0.22B83",
    },
    {
        "label": "ANDROID", "name": "ANDROID", "version": "20.10.38",
        "user_agent": "com.google.android.youtube/20.10.38 (Linux; U; Android 15; en_US) gzip",
        "header_client_name": "3", "device_make": "Google", "device_model": "Pixel 7",
        "android_sdk_version": 35, "os_name": "Android", "os_version": "15",
    },
]

LOG_QUIET = False


class ConfigError(Exception):
    """Fatal configuration, CLI or engine-preflight error."""


class EngineStartError(Exception):
    """A candidate's ciadpi process failed to start or exited early."""

    def __init__(self, reason: str, detail: str = "", returncode: Optional[int] = None,
                 output: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail
        self.returncode = returncode
        self.output = output


class ProbeTimeout(Exception):
    def __init__(self, kind: str = "deadline") -> None:
        super().__init__(kind)
        self.kind = kind


class SocksError(Exception):
    pass


class SocksReplyError(SocksError):
    def __init__(self, code: int) -> None:
        self.code = code
        self.name = SOCKS_REP_NAMES.get(code, f"rep_{code:#04x}")
        super().__init__(f"socks reply {code:#04x} ({self.name})")


class SocksProtocolError(SocksError):
    pass


class SocksEOF(SocksError):
    pass


class HttpParseError(Exception):
    pass


def log(message: str) -> None:
    if not LOG_QUIET:
        sys.stderr.write(f"[strategy_bench] {message}\n")
        sys.stderr.flush()


def round2(value: float) -> float:
    return round(float(value), 2)


def round3(value: float) -> float:
    return round(float(value), 3)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def unique_ordered(items: Sequence[Any]) -> List[Any]:
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def fmt_num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return f"{float(value):.{digits}f}"
    return str(value)


@dataclass(frozen=True)
class Candidate:
    id: str
    name: str
    group: str
    args: Tuple[str, ...] = ()

    def args_list(self) -> List[str]:
        return list(self.args)

    def args_string(self) -> str:
        return " ".join(self.args)


@dataclass
class MediaInfo:
    url: str
    host: str
    port: int
    path_query: str
    source: str
    content_length: Optional[int] = None
    itag: Optional[int] = None
    mime: Optional[str] = None
    client_name: Optional[str] = None
    user_agent: Optional[str] = None
    video_id: Optional[str] = None
    resolved_via_port: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        url = self.url
        if len(url) > 512:
            url = url[:480] + f"...(len={len(self.url)})"
        return {
            "url": url,
            "host": self.host,
            "port": self.port,
            "path_query": self.path_query[:512],
            "source": self.source,
            "content_length": self.content_length,
            "itag": self.itag,
            "mime": self.mime,
            "client_name": self.client_name,
            "user_agent": self.user_agent,
            "video_id": self.video_id,
            "resolved_via_port": self.resolved_via_port,
        }


@dataclass
class TargetSpec:
    id: str
    label: str
    role: str
    mode: str
    source: str
    gating: bool = True
    use_media_url: bool = False
    host: str = ""
    port: Optional[int] = None
    sni: Optional[str] = None
    host_header: Optional[str] = None
    ips: List[str] = field(default_factory=list)
    path: str = "/"
    headers: Dict[str, str] = field(default_factory=dict)
    accept_status: Optional[List[int]] = None
    attempts: int = 1
    insecure: Optional[bool] = None
    user_agent: Optional[str] = None
    sni_override: Optional[str] = None
    host_header_override: Optional[str] = None
    config_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "role": self.role,
            "mode": self.mode,
            "source": self.source,
            "gating": self.gating,
            "use_media_url": self.use_media_url,
            "host": self.host,
            "port": self.port,
            "sni": self.sni,
            "host_header": self.host_header,
            "ips": list(self.ips),
            "path": self.path,
            "headers": dict(self.headers),
            "accept_status": list(self.accept_status) if self.accept_status is not None else None,
            "attempts": self.attempts,
            "insecure": self.insecure,
            "user_agent": self.user_agent,
            "sni_override": self.sni_override,
            "host_header_override": self.host_header_override,
            "config_error": self.config_error,
        }


@dataclass
class RuntimeTarget:
    target_id: str
    label: str
    role: str
    mode: str
    gating: bool
    sni: Optional[str]
    host_header: str
    port: int
    path_query: str
    ips: List[str]
    attempts: int
    accept_status: Optional[List[int]]
    insecure: bool
    user_agent: str
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class AttemptResult:
    ip: str
    passed: bool = False
    failure_class: str = "success"
    failure_detail: str = ""
    failure_stage: str = "init"
    reasons: List[str] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "passed": self.passed,
            "failure_class": self.failure_class,
            "failure_detail": self.failure_detail,
            "failure_stage": self.failure_stage,
            "reasons": list(self.reasons),
            "metrics": dict(self.metrics),
        }


@dataclass
class ProbeResult:
    target_id: str
    label: str
    role: str
    mode: str
    gating: bool
    sni: str = ""
    host_header: str = ""
    port: int = 443
    path_query: str = ""
    configured_ips: List[str] = field(default_factory=list)
    attempted_ips: List[str] = field(default_factory=list)
    attempts_count: int = 0
    passed: bool = False
    failure_class: str = "success"
    failure_detail: str = ""
    failure_stage: str = ""
    failure_reasons: List[str] = field(default_factory=list)
    ip: str = ""
    attempts: List[AttemptResult] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    accept_status: Optional[List[int]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_id": self.target_id,
            "label": self.label,
            "role": self.role,
            "mode": self.mode,
            "gating": self.gating,
            "passed": self.passed,
            "failure_class": self.failure_class,
            "failure_detail": self.failure_detail,
            "failure_stage": self.failure_stage,
            "failure_reasons": list(self.failure_reasons),
            "sni": self.sni,
            "host_header": self.host_header,
            "port": self.port,
            "path_query": self.path_query,
            "configured_ips": list(self.configured_ips),
            "attempted_ips": list(self.attempted_ips),
            "attempts_count": self.attempts_count,
            "ip": self.ip,
            "accept_status": list(self.accept_status) if self.accept_status is not None else None,
            "metrics": dict(self.metrics),
            "attempts": [a.to_dict() for a in self.attempts],
        }


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def parse_bool(value: Any, context: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on", "gate", "gating"):
        return True
    if text in ("0", "false", "no", "n", "off", "optional", "diag", "diagnostic"):
        return False
    raise ConfigError(f"{context}: expected boolean, got {value!r}")


def coerce_int(value: Any, context: str, minimum: Optional[int] = None) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        raise ConfigError(f"{context}: expected integer, got {value!r}")
    if minimum is not None and result < minimum:
        raise ConfigError(f"{context}: must be >= {minimum}, got {result}")
    return result


def expand_ip_range(start_text: str, end_text: str, context: str) -> List[str]:
    try:
        start = ipaddress.IPv4Address(start_text.strip())
        end = ipaddress.IPv4Address(end_text.strip())
    except ValueError as exc:
        raise ConfigError(f"{context}: invalid IPv4 range {start_text!r}..{end_text!r}: {exc}")
    so = [int(x) for x in str(start).split(".")]
    eo = [int(x) for x in str(end).split(".")]
    diff = [i for i in range(4) if so[i] != eo[i]]
    if not diff:
        return [str(start)]
    if len(diff) == 1 and so[diff[0]] < eo[diff[0]]:
        # Prefix-style range: 142.251.150.17..142.251.157.17 varies only the
        # differing octet (.150.17 ... .157.17), matching the scenario list.
        idx = diff[0]
        out = []
        for value in range(so[idx], eo[idx] + 1):
            octets = list(so)
            octets[idx] = value
            out.append(".".join(str(x) for x in octets))
        return out
    start_i = int(start)
    end_i = int(end)
    if end_i < start_i:
        raise ConfigError(f"{context}: IPv4 range end precedes start: {start_text}..{end_text}")
    if end_i - start_i + 1 > 1024:
        raise ConfigError(f"{context}: IPv4 range {start_text}..{end_text} expands to more than 1024 addresses")
    return [str(ipaddress.IPv4Address(value)) for value in range(start_i, end_i + 1)]


def parse_ip_list(value: Any, context: str) -> List[str]:
    if value is None:
        raise ConfigError(f"{context}: missing IPv4 list")
    if isinstance(value, (list, tuple)):
        text = ",".join("" if item is None else str(item) for item in value)
    else:
        text = str(value)
    tokens = [token for token in re.split(r"[,|\s]+", text.strip()) if token]
    out: List[str] = []
    for token in tokens:
        if ".." in token:
            start, _, end = token.partition("..")
            if not start or not end or ".." in end:
                raise ConfigError(f"{context}: invalid IPv4 range {token!r}")
            expanded = expand_ip_range(start, end, context)
        elif "-" in token:
            start, _, end = token.partition("-")
            if not start or not end or "-" in end:
                raise ConfigError(f"{context}: invalid IPv4 range {token!r}")
            expanded = expand_ip_range(start, end, context)
        else:
            expanded = [token]
        for addr in expanded:
            try:
                ipaddress.IPv4Address(addr)
            except ValueError as exc:
                raise ConfigError(f"{context}: invalid IPv4 address {addr!r}: {exc}")
            if addr not in out:
                out.append(addr)
    if not out:
        raise ConfigError(f"{context}: no IPv4 addresses found in {value!r}")
    return out


def parse_int_list(value: Any, context: str) -> List[int]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    out: List[int] = []
    for item in items:
        if item is None:
            continue
        for token in re.split(r"[,|\s]+", str(item).strip()):
            if not token:
                continue
            try:
                number = int(token)
            except ValueError:
                raise ConfigError(f"{context}: invalid integer {token!r}")
            if number not in out:
                out.append(number)
    return out


def flatten_str_list(value: Any, split_regex: str = r"[,|\s]+") -> List[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    out: List[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if not text:
            continue
        for part in re.split(split_regex, text):
            if part:
                out.append(part)
    return out


def parse_port_spec(spec: str) -> Tuple[int, int]:
    text = str(spec).strip()
    match = re.match(r"^(\d+)(?:-(\d+))?$", text)
    if not match:
        raise ConfigError(f"--port: expected PORT or START-END, got {spec!r}")
    start = int(match.group(1))
    end = int(match.group(2)) if match.group(2) is not None else start
    if not (1 <= start <= 65535 and 1 <= end <= 65535):
        raise ConfigError(f"--port: ports must be in 1..65535, got {spec!r}")
    if start > end:
        raise ConfigError(f"--port: range start exceeds end, got {spec!r}")
    return start, end


def slug_text(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "_", text).strip("_").lower()


# ---------------------------------------------------------------------------
# Candidate generation and validation
# ---------------------------------------------------------------------------

def pos_regex_valid(value: str) -> bool:
    return re.match(r"^-?\d+(?::[1-9]\d*:\d+)?(?:\+[shn][emrs]?)?$", value) is not None


def validate_candidate_args(args: Sequence[str]) -> Tuple[bool, str]:
    """Validate that args use only allowed iOS-safe flags/values."""
    idx = 0
    count = len(args)
    while idx < count:
        token = args[idx]
        if token in ("--split", "--disorder", "--tlsrec", "--mod-http"):
            if idx + 1 >= count:
                return False, f"{token} is missing its value"
            value = args[idx + 1]
            if token == "--mod-http":
                mod_parts = value.split(",") if value else []
                if not mod_parts or any(
                        not part or any(ch not in "hdr" for ch in part) for part in mod_parts):
                    return False, f"invalid --mod-http value {value!r}"
            else:
                if not pos_regex_valid(value):
                    return False, f"invalid position {value!r} for {token}"
                if token == "--tlsrec":
                    if value.startswith("-"):
                        return False, f"negative --tlsrec position {value!r}"
                    base_text = re.split(r"[+:]", value, maxsplit=1)[0]
                    if not base_text.isdigit() or int(base_text) > 0xFFFF:
                        return False, f"invalid --tlsrec position {value!r}"
            idx += 2
        else:
            return False, f"forbidden or unknown candidate arg {token!r}"
    return True, ""


class CandidateBuilder:
    def __init__(self) -> None:
        self.items: List[Candidate] = []
        self._seen: Dict[Tuple[str, ...], str] = {}
        self._ids: set = set()
        self.skipped_duplicates = 0

    def add(self, candidate_id: str, name: str, group: str, args: Sequence[str]) -> bool:
        args_tuple = tuple(str(x) for x in args)
        ok, problem = validate_candidate_args(args_tuple)
        if not ok:
            raise ConfigError(f"internal candidate validation failed for {candidate_id}: {problem}")
        if args_tuple in self._seen:
            self.skipped_duplicates += 1
            return False
        base_id = candidate_id
        suffix = 2
        while candidate_id in self._ids:
            candidate_id = f"{base_id}_{suffix}"
            suffix += 1
        self._ids.add(candidate_id)
        self._seen[args_tuple] = candidate_id
        self.items.append(Candidate(id=candidate_id, name=name, group=group, args=args_tuple))
        return True

    def add_generated(self, group: str, args: Sequence[str]) -> bool:
        args_list = [str(x) for x in args]
        args_text = " ".join(args_list)
        # Keep negative values (-1) distinct from positive ones in ids.
        slug = slug_text(args_text.replace("-1", "neg1"))
        return self.add(f"{group}__{slug}", args_text or "no desync flags", group, args_list)


def generate_candidates(mode: str) -> CandidateBuilder:
    builder = CandidateBuilder()
    builder.add("baseline", "no-desync baseline", "baseline", [])
    for cid, name, args in BUILTIN_RECIPES:
        builder.add(cid, name, "recipe", args)
    builder.add(
        "recipe_general_modhttp",
        "general + --mod-http h,d (production hostlist group)",
        "recipe",
        BUILTIN_RECIPES[0][2] + ["--mod-http", "h,d"],
    )
    for args in AGGRESSIVE_CANDIDATES:
        builder.add_generated("aggressive", args)

    if mode == "quick":
        return builder

    # Singles: every allowed split/disorder/tlsrec value.
    for value in SPLIT_VALUES:
        builder.add_generated("single_split", ["--split", value])
    for value in DISORDER_VALUES:
        builder.add_generated("single_disorder", ["--disorder", value])
    for value in TLSREC_SINGLES:
        builder.add_generated("single_tlsrec", ["--tlsrec", value])

    # All split + disorder pairs.
    for split in SPLIT_VALUES:
        for disorder in DISORDER_VALUES:
            builder.add_generated("pair_split_disorder", ["--split", split, "--disorder", disorder])

    # Representative triples (split + disorder + single tlsrec).
    for split in REP_SPLITS:
        for disorder in REP_DISORDERS:
            for tlsrec in REP_TLSREC:
                builder.add_generated(
                    "triple_representative",
                    ["--split", split, "--disorder", disorder, "--tlsrec", tlsrec],
                )

    # Double-tlsrec-only combinations.
    for first, second in TLSREC_DOUBLES:
        builder.add_generated("double_tlsrec", ["--tlsrec", first, "--tlsrec", second])

    # --mod-http variants (h,d / h / d / omitted; omitted is the base above).
    for base in MOD_HTTP_BASES:
        for variant in MOD_HTTP_VARIANTS:
            if variant is None:
                continue
            builder.add_generated("mod_http", base + ["--mod-http", variant])

    if mode == "standard":
        return builder

    # --full: larger grid.
    for split in SPLIT_VALUES:
        for disorder in DISORDER_VALUES:
            for variant in ("h", "d", "h,d"):
                builder.add_generated(
                    "full_pair_modhttp",
                    ["--split", split, "--disorder", disorder, "--mod-http", variant],
                )
    for split in SPLIT_VALUES:
        for disorder in DISORDER_VALUES:
            for tlsrec in TLSREC_SINGLES:
                builder.add_generated(
                    "full_triple_tlsrec_single",
                    ["--split", split, "--disorder", disorder, "--tlsrec", tlsrec],
                )
            for first, second in TLSREC_DOUBLES:
                builder.add_generated(
                    "full_triple_tlsrec_double",
                    ["--split", split, "--disorder", disorder,
                     "--tlsrec", first, "--tlsrec", second],
                )
    for split in REP_SPLITS:
        for disorder in REP_DISORDERS:
            for tlsrec in ("1+s", "2+s"):
                for variant in ("h", "d", "h,d"):
                    builder.add_generated(
                        "full_triple_modhttp",
                        ["--split", split, "--disorder", disorder,
                         "--tlsrec", tlsrec, "--mod-http", variant],
                    )
    return builder


def filter_candidates(candidates: Sequence[Candidate], only_pattern: Optional[str]) -> List[Candidate]:
    if not only_pattern or not only_pattern.strip():
        return list(candidates)
    patterns = [part.strip() for part in only_pattern.split(",") if part.strip()]
    if not patterns:
        return list(candidates)
    literals = [part.lower() for part in patterns]
    regexes = []
    for part in patterns:
        try:
            regexes.append(re.compile(part, re.IGNORECASE))
        except re.error:
            regexes.append(re.compile(re.escape(part), re.IGNORECASE))
    out = []
    for cand in candidates:
        fields = [cand.id, cand.name, cand.group, " ".join(cand.args)]
        lowered = [item.lower() for item in fields]
        literal_match = any(lit in low for lit in literals for low in lowered)
        regex_match = any(rx.search(item) for rx in regexes for item in fields)
        if literal_match or regex_match:
            out.append(cand)
    return out


# ---------------------------------------------------------------------------
# Config file / target spec parsing
# ---------------------------------------------------------------------------

CONFIG_TOP_KEYS = {
    "include_defaults", "insecure", "media_url", "media_urls",
    "redirector_host", "redirector_ips", "redirector_ip",
    "redirector_attempts", "media_ips", "media_ip", "media_ip_attempts",
    "local_ggc_ips", "local_ggc_ip", "local_attempts", "local_sni",
    "video_ids", "youtube_check", "targets",
}

TEST_FILE_KEYS = {
    "media_url", "media_urls", "url", "redirector_host", "redirector_ips",
    "redirector_ip", "media_ips", "media_ip", "local_ggc_ips",
    "local_ggc_ip", "local_sni", "video_ids", "include_defaults",
    "insecure", "youtube_check", "redirector_attempts",
    "media_ip_attempts", "local_attempts",
}


def load_json_config(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in config {path}: {exc}")
    if not isinstance(data, dict):
        raise ConfigError(f"config {path}: root must be a JSON object")
    unknown = sorted(set(data.keys()) - CONFIG_TOP_KEYS)
    if unknown:
        raise ConfigError(f"config {path}: unknown top-level key(s) {unknown}")
    return data


def parse_test_url_file(path: str) -> Tuple[List[str], Dict[str, Any]]:
    urls: List[str] = []
    cfg: Dict[str, Any] = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ConfigError(f"cannot read --test-url-file {path}: {exc}")
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line and not line.startswith(("http://", "https://")):
            key, value = line.split("=", 1)
            key = key.strip().lower()
            value = value.strip()
            if key in ("media_url", "media_urls", "url"):
                for part in value.split():
                    if part:
                        urls.append(part)
            elif key in TEST_FILE_KEYS:
                cfg[key] = value
            else:
                raise ConfigError(f"{path}:{lineno}: unknown key {key!r}")
        else:
            urls.append(line)
    return urls, cfg


def resolve_ipv4_host(host: str, port: int) -> List[str]:
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConfigError(f"cannot resolve {host!r} to IPv4: {exc}")
    ips: List[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise ConfigError(f"no IPv4 addresses resolved for {host!r}")
    return ips


def parse_target_dict(raw: Dict[str, Any], source: str, default_id: str) -> TargetSpec:
    data = {str(k).lower(): v for k, v in raw.items()}
    allowed = {
        "id", "label", "name", "mode", "host", "port", "sni", "ips", "ip",
        "path", "host_header", "header_host", "http_host", "headers",
        "accept_status", "status", "attempts", "gate", "gating", "optional",
        "insecure", "user_agent", "ua",
    }
    unknown = sorted(set(data.keys()) - allowed)
    if unknown:
        raise ConfigError(f"target ({source}): unknown key(s) {unknown}")

    def get_any(*keys: str) -> Any:
        for key in keys:
            if key in data and data[key] is not None:
                return data[key]
        return None

    tid_value = get_any("id")
    tid = str(tid_value).strip() if tid_value is not None else default_id
    if not tid or not re.match(r"^[A-Za-z0-9_.-]+$", tid):
        raise ConfigError(f"target ({source}): invalid id {tid!r} (use letters, digits, _ . -)")

    port_value = data.get("port")
    if port_value is not None:
        port_int: Optional[int] = coerce_int(port_value, f"target {tid} port", 1)
        if port_int > 65535:
            raise ConfigError(f"target {tid}: port must be <= 65535")
    else:
        port_int = None

    host_value = data.get("host")
    host = "" if host_value is None else str(host_value).strip()
    if host and ":" in host and not host.startswith("["):
        head, _, tail = host.rpartition(":")
        if tail.isdigit():
            if port_int is None:
                port_int = int(tail)
                if not (1 <= port_int <= 65535):
                    raise ConfigError(f"target {tid}: port must be in 1..65535")
            host = head

    if "sni" in data and data["sni"] is not None:
        sni: Optional[str] = str(data["sni"]).strip()
    else:
        sni = None
    host_header_value = get_any("host_header", "header_host", "http_host")
    host_header = None if host_header_value is None else str(host_header_value).strip()

    mode = str(data.get("mode", "head")).strip().lower()
    if mode not in ("head", "sustained"):
        raise ConfigError(f"target {tid}: mode must be 'head' or 'sustained', got {mode!r}")
    if not host:
        if sni:
            host = sni
        elif host_header:
            host = host_header
        else:
            raise ConfigError(f"target {tid}: host is required (host=HOST[:PORT] or sni=HOST)")
    if port_int is None:
        port_int = 443

    path = str(data.get("path", "/") or "/").strip()
    if not path.startswith("/"):
        path = "/" + path

    ips_value = get_any("ips", "ip")
    if ips_value is None or (isinstance(ips_value, (list, tuple)) and len(ips_value) == 0):
        try:
            ipaddress.IPv4Address(host)
            ips = [host]
        except ValueError:
            ips = resolve_ipv4_host(host, port_int)
    else:
        ips = parse_ip_list(ips_value, f"target {tid} ips")

    accept_value = get_any("accept_status", "status")
    accept_status: Optional[List[int]] = None
    if accept_value is not None:
        accept_status = parse_int_list(accept_value, f"target {tid} accept_status")
        for status_code in accept_status:
            if not (100 <= status_code <= 599):
                raise ConfigError(f"target {tid}: accept_status values must be in 100..599")
        if not accept_status:
            accept_status = None

    attempts = coerce_int(data.get("attempts", 0), f"target {tid} attempts", 0)

    if "gate" in data and data["gate"] is not None:
        gating = parse_bool(data["gate"], f"target {tid} gate")
    elif "gating" in data and data["gating"] is not None:
        gating = parse_bool(data["gating"], f"target {tid} gating")
    elif "optional" in data and data["optional"] is not None:
        gating = not parse_bool(data["optional"], f"target {tid} optional")
    else:
        gating = True

    insecure: Optional[bool] = None
    if data.get("insecure") is not None:
        insecure = parse_bool(data["insecure"], f"target {tid} insecure")

    ua_value = get_any("user_agent", "ua")
    user_agent = None if ua_value is None else str(ua_value)

    headers: Dict[str, str] = {}
    header_value = data.get("headers")
    if header_value is not None:
        if not isinstance(header_value, dict):
            raise ConfigError(f"target {tid}: headers must be an object")
        for key, value in header_value.items():
            key_text = str(key)
            value_text = str(value)
            if not key_text or any(ch in key_text for ch in "\r\n:") or any(ch in value_text for ch in "\r\n"):
                raise ConfigError(f"target {tid}: invalid header {key_text!r}")
            headers[key_text] = value_text

    label_value = get_any("label", "name")
    label = str(label_value) if label_value is not None else tid
    return TargetSpec(
        id=tid, label=label or tid, role="custom", mode=mode, source=source,
        gating=gating, use_media_url=False, host=host, port=port_int, sni=sni,
        host_header=host_header, ips=ips, path=path, headers=headers,
        accept_status=accept_status, attempts=attempts, insecure=insecure,
        user_agent=user_agent,
    )


def parse_target_cli(spec_text: str, default_id: str) -> TargetSpec:
    parts = [part.strip() for part in spec_text.split(";") if part.strip()]
    if not parts:
        raise ConfigError("--target: empty spec")
    fields: Dict[str, Any] = {}
    for idx, part in enumerate(parts):
        if "=" in part:
            key, value = part.split("=", 1)
            key = key.strip().lower()
            if not key:
                raise ConfigError(f"--target: empty key in {part!r}")
            if key in fields:
                raise ConfigError(f"--target: duplicate key {key!r}")
            fields[key] = value.strip()
        else:
            if idx != 0 or "host" in fields:
                raise ConfigError(f"--target: unexpected token {part!r} (use ';' between fields)")
            fields["host"] = part
    return parse_target_dict(fields, "cli", default_id)


def build_builtin_targets(opts: argparse.Namespace) -> List[TargetSpec]:
    targets = [
        TargetSpec(
            id="redirector",
            label="redirector.googlevideo.com via fixed foreign redirector IPs",
            role="redirector", mode="head", source="builtin", gating=True,
            host=opts.redirector_host, port=443, sni=opts.redirector_host,
            host_header=opts.redirector_host, ips=list(opts.redirector_ips),
            path="/", accept_status=list(DEFAULT_REDIRECTOR_ACCEPT),
            attempts=opts.redirector_attempts,
        ),
        TargetSpec(
            id="foreign_media",
            label="googlevideo videoplayback via fixed foreign media IPs",
            role="foreign_media", mode="sustained", source="builtin",
            gating=True, use_media_url=True, ips=list(opts.media_ips),
            accept_status=list(DEFAULT_SUSTAINED_ACCEPT),
            attempts=opts.media_ip_attempts,
        ),
        TargetSpec(
            id="local_ggc",
            label="googlevideo videoplayback via local GGC IPs (diagnostic)",
            role="local_ggc", mode="sustained", source="builtin",
            gating=False, use_media_url=True, ips=list(opts.local_ggc_ips),
            accept_status=list(DEFAULT_SUSTAINED_ACCEPT),
            attempts=opts.local_attempts,
            sni_override=(opts.local_sni or None),
            host_header_override=(opts.local_sni or None),
        ),
    ]
    if opts.youtube_check:
        yt_ips: List[str] = []
        yt_error: Optional[str] = None
        try:
            yt_ips = resolve_ipv4_host("www.youtube.com", 443)
        except ConfigError as exc:
            yt_error = str(exc)
        targets.append(TargetSpec(
            id="youtube",
            label="www.youtube.com /generate_204 (diagnostic)",
            role="youtube", mode="head", source="builtin", gating=False,
            host="www.youtube.com", port=443, sni="www.youtube.com",
            host_header="www.youtube.com", ips=yt_ips, path="/generate_204",
            accept_status=[200, 204, 301, 302], attempts=1,
            config_error=yt_error,
        ))
    return targets


def build_targets(opts: argparse.Namespace, config: Dict[str, Any]) -> List[TargetSpec]:
    targets: List[TargetSpec] = []
    if opts.include_defaults:
        targets.extend(build_builtin_targets(opts))

    config_targets = config.get("targets")
    if config_targets is not None:
        if not isinstance(config_targets, list):
            raise ConfigError("config: 'targets' must be a list of objects")
        for idx, entry in enumerate(config_targets):
            if not isinstance(entry, dict):
                raise ConfigError(f"config: targets[{idx}] must be an object")
            targets.append(parse_target_dict(entry, "config", f"custom_{idx + 1}"))

    cli_targets = getattr(opts, "target_strings", None) or []
    for idx, text in enumerate(cli_targets):
        targets.append(parse_target_cli(str(text), f"target_{idx + 1}"))

    if not targets:
        raise ConfigError("no targets configured: remove --no-default-targets or add --target/--config targets")

    seen: Dict[str, str] = {}
    for spec in targets:
        if spec.id in seen:
            raise ConfigError(f"duplicate target id {spec.id!r} (sources: {seen[spec.id]} and {spec.source})")
        seen[spec.id] = spec.source
    return targets


# ---------------------------------------------------------------------------
# TLS / SOCKS / HTTP primitives
# ---------------------------------------------------------------------------

def make_ssl_contexts() -> Dict[str, ssl.SSLContext]:
    verify = ssl.create_default_context()
    verify.check_hostname = True
    verify.verify_mode = ssl.CERT_REQUIRED
    verify_nohost = ssl.create_default_context()
    verify_nohost.check_hostname = False
    verify_nohost.verify_mode = ssl.CERT_REQUIRED
    insecure = ssl.create_default_context()
    insecure.check_hostname = False
    insecure.verify_mode = ssl.CERT_NONE
    return {"verify": verify, "verify_nohost": verify_nohost, "insecure": insecure}


def select_ssl_context(contexts: Dict[str, ssl.SSLContext], insecure: bool,
                       sni: Optional[str]) -> ssl.SSLContext:
    if insecure:
        return contexts["insecure"]
    return contexts["verify"] if sni else contexts["verify_nohost"]


def encode_socks_dest(host: str) -> Tuple[int, bytes]:
    try:
        return 0x01, ipaddress.IPv4Address(host).packed
    except ValueError:
        pass
    try:
        encoded = host.encode("idna") if not host.isascii() else host.encode("ascii")
    except UnicodeError as exc:
        raise SocksProtocolError(f"cannot encode SOCKS domain {host!r}: {exc}")
    if not encoded or len(encoded) > 255:
        raise SocksProtocolError(f"SOCKS domain length invalid for {host!r}")
    return 0x03, bytes([len(encoded)]) + encoded


def recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeTimeout("deadline")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(count - len(buf))
        except socket.timeout:
            raise ProbeTimeout("deadline")
        if not chunk:
            raise SocksEOF(f"connection closed after {len(buf)}/{count} SOCKS bytes")
        buf.extend(chunk)
    return bytes(buf)


def socks5_connect(proxy_host: str, proxy_port: int, dest_host: str, dest_port: int,
                   deadline: float, timings: Optional[Dict[str, Any]] = None) -> socket.socket:
    """Open a SOCKS5 CONNECT tunnel to dest_host:dest_port through the engine."""
    if timings is None:
        timings = {}
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProbeTimeout("deadline")
    started = time.monotonic()
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=remaining)
    except socket.timeout:
        raise ProbeTimeout("deadline")
    timings["connect_ms"] = round2((time.monotonic() - started) * 1000.0)
    timings["tcp_connected"] = True
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    socks_started = time.monotonic()
    try:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        sock.sendall(b"\x05\x01\x00")
        greeting = recv_exact(sock, 2, deadline)
        if greeting[0] != 0x05:
            raise SocksProtocolError(f"bad SOCKS version in greeting reply: {greeting[0]:#x}")
        if greeting[1] != 0x00:
            raise SocksProtocolError(f"SOCKS auth method rejected: {greeting[1]:#x}")
        atyp, addr_bytes = encode_socks_dest(dest_host)
        request = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + struct.pack("!H", int(dest_port))
        sock.sendall(request)
        head = recv_exact(sock, 4, deadline)
        if head[0] != 0x05:
            raise SocksProtocolError(f"bad SOCKS version in CONNECT reply: {head[0]:#x}")
        if head[1] != 0x00:
            raise SocksReplyError(head[1])
        atyp_reply = head[3]
        if atyp_reply == 0x01:
            recv_exact(sock, 4 + 2, deadline)
        elif atyp_reply == 0x04:
            recv_exact(sock, 16 + 2, deadline)
        elif atyp_reply == 0x03:
            length_byte = recv_exact(sock, 1, deadline)[0]
            recv_exact(sock, length_byte + 2, deadline)
        else:
            raise SocksProtocolError(f"bad ATYP {atyp_reply:#x} in CONNECT reply")
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise
    timings["socks_ms"] = round2((time.monotonic() - socks_started) * 1000.0)
    return sock


class TLSTunnel:
    """TLS client over an existing socket using MemoryBIO.

    Unlike ssl.wrap_socket this exposes raw bytes received from the server
    before/while the handshake completes, which lets the harness log first
    bytes and distinguish "no ServerHello" (zero bytes) from RST/alert cases.
    """

    def __init__(self, raw: socket.socket, context: ssl.SSLContext,
                 server_hostname: Optional[str]) -> None:
        self.raw = raw
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.sslobj = context.wrap_bio(
            self.incoming, self.outgoing, server_side=False,
            server_hostname=server_hostname,
        )
        self.first_bytes = b""
        self.raw_bytes_received = 0
        self.tls_version: Optional[str] = None
        self.cipher: Optional[Tuple[Any, ...]] = None
        self._raw_eof = False

    def _feed_eof(self) -> None:
        if self._raw_eof:
            raise ssl.SSLEOFError("server EOF already delivered")
        self._raw_eof = True
        self.incoming.write_eof()

    def cipher_name(self) -> str:
        if isinstance(self.cipher, tuple) and self.cipher:
            return str(self.cipher[0])
        return ""

    def _flush(self, deadline: float) -> None:
        while True:
            data = self.outgoing.read()
            if not data:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeTimeout("deadline")
            self.raw.settimeout(remaining)
            try:
                self.raw.sendall(data)
            except socket.timeout:
                raise ProbeTimeout("deadline")

    def _recv_raw(self, deadline: float, timeout_cap: Optional[float] = None) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeTimeout("deadline")
        kind = "deadline"
        timeout = remaining
        if timeout_cap is not None and timeout_cap > 0 and timeout_cap < remaining:
            timeout = timeout_cap
            kind = "stall"
        if timeout <= 0:
            raise ProbeTimeout(kind)
        self.raw.settimeout(timeout)
        try:
            data = self.raw.recv(65536)
        except socket.timeout:
            raise ProbeTimeout(kind)
        if data:
            self.raw_bytes_received += len(data)
            if len(self.first_bytes) < FIRST_BYTES_CAPTURE:
                self.first_bytes += data[:FIRST_BYTES_CAPTURE - len(self.first_bytes)]
        return data

    def handshake(self, deadline: float) -> None:
        while True:
            try:
                self.sslobj.do_handshake()
                self._flush(deadline)
                break
            except ssl.SSLWantReadError:
                self._flush(deadline)
                data = self._recv_raw(deadline)
                if data:
                    self.incoming.write(data)
                else:
                    self._feed_eof()
            except ssl.SSLWantWriteError:
                self._flush(deadline)
        self.tls_version = self.sslobj.version()
        self.cipher = self.sslobj.cipher()

    def write_all(self, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            try:
                written = self.sslobj.write(view)
                self._flush(deadline)
                if not written or written <= 0:
                    raise ssl.SSLError("ssl write returned no progress")
                view = view[written:]
            except ssl.SSLWantWriteError:
                self._flush(deadline)
            except ssl.SSLWantReadError:
                self._flush(deadline)
                raw = self._recv_raw(deadline)
                if raw:
                    self.incoming.write(raw)
                else:
                    self._feed_eof()

    def read_some(self, deadline: float, timeout_cap: Optional[float] = None) -> bytes:
        while True:
            try:
                data = self.sslobj.read(65536)
                return data if data else b""
            except ssl.SSLWantReadError:
                raw = self._recv_raw(deadline, timeout_cap=timeout_cap)
                if raw:
                    self.incoming.write(raw)
                else:
                    self._feed_eof()
            except ssl.SSLZeroReturnError:
                return b""

    def close(self) -> None:
        try:
            self.raw.close()
        except OSError:
            pass


class PlainReader:
    """Buffered plaintext reader on top of TLSTunnel (HTTP head/body)."""

    def __init__(self, tls: TLSTunnel) -> None:
        self.tls = tls
        self.buf = bytearray()
        self.first_byte_time: Optional[float] = None

    def take_buffer(self) -> bytes:
        if not self.buf:
            return b""
        out = bytes(self.buf)
        self.buf.clear()
        return out

    def read_some(self, deadline: float, timeout_cap: Optional[float] = None) -> bytes:
        if self.buf:
            out = bytes(self.buf)
            self.buf.clear()
            return out
        data = self.tls.read_some(deadline, timeout_cap=timeout_cap)
        if data and self.first_byte_time is None:
            self.first_byte_time = time.monotonic()
        return data

    def read_until(self, marker: bytes, max_bytes: int, deadline: float,
                   timeout_cap: Optional[float] = None) -> bytes:
        while True:
            idx = self.buf.find(marker)
            if idx != -1:
                end = idx + len(marker)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > max_bytes:
                raise HttpParseError(f"HTTP response headers exceed {max_bytes} bytes")
            data = self.tls.read_some(deadline, timeout_cap=timeout_cap)
            if data and self.first_byte_time is None:
                self.first_byte_time = time.monotonic()
            if not data:
                raise EOFError("connection closed before HTTP headers completed")
            self.buf.extend(data)


def parse_http_head(raw: bytes) -> Tuple[int, str, Dict[str, str]]:
    text = raw.decode("latin-1", "replace")
    lines = text.split("\r\n")
    if not lines:
        raise HttpParseError("empty HTTP response")
    status_line = lines[0].strip()
    match = re.match(r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})(?:\s+(.*))?$", status_line)
    if not match:
        raise HttpParseError(f"bad status line {status_line[:80]!r}")
    status = int(match.group(1))
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key:
            headers[key] = value.strip()
    return status, status_line, headers


def sanitize_bytes(data: bytes, limit: int = 160) -> str:
    text = data[:limit].decode("latin-1", "replace")
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "." for ch in text)
    return cleaned.replace("\r", "\\r").replace("\n", "\\n")


def find_tls_alert(data: bytes) -> Tuple[Optional[int], Optional[int]]:
    """Return (level, description) if a plaintext TLS alert record is present."""
    length = len(data)
    for idx in range(0, max(0, length - 6)):
        if (data[idx] == 0x15 and data[idx + 1] == 0x03 and
                data[idx + 2] in (1, 2, 3, 4) and
                data[idx + 3] == 0x00 and data[idx + 4] == 0x02):
            return data[idx + 5], data[idx + 6]
    return None, None


def describe_tls_alert(data: bytes) -> str:
    level, description = find_tls_alert(data)
    if description is None:
        return "no TLS alert record in first bytes"
    name = TLS_ALERT_NAMES.get(description, f"alert_{description}")
    return f"TLS alert level={level} description={description} ({name})"


def classify_ssl_error(exc: BaseException, tls: Optional[TLSTunnel]) -> Tuple[str, str, str]:
    raw_bytes = tls.raw_bytes_received if tls is not None else 0
    first_bytes = tls.first_bytes if tls is not None else b""
    reason = getattr(exc, "reason", None) or str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        verify_message = getattr(exc, "verify_message", "") or reason
        return (
            "tls_alert_handshake_error",
            f"certificate_verify_failed: {verify_message}",
            "tls",
        )
    if raw_bytes == 0:
        return (
            "clienthello_no_serverhello",
            f"tls_error_without_server_bytes: {reason}",
            "tls",
        )
    if find_tls_alert(first_bytes)[1] is not None:
        return (
            "tls_alert_handshake_error",
            f"{describe_tls_alert(first_bytes)} ({reason})",
            "tls",
        )
    if isinstance(exc, ssl.SSLEOFError):
        return (
            "tls_alert_handshake_error",
            f"eof_after_{raw_bytes}_server_bytes_before_handshake_complete: {reason}",
            "tls",
        )
    return ("tls_alert_handshake_error", f"tls_handshake_error: {reason}", "tls")


def build_http_request(rt: RuntimeTarget, opts: argparse.Namespace) -> bytes:
    headers: List[Tuple[str, str]] = [
        ("Host", rt.host_header),
        ("User-Agent", rt.user_agent),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
        ("Connection", "close"),
    ]
    if rt.mode == "sustained":
        headers.append(("Range", f"bytes=0-{opts.request_bytes - 1}"))
    existing = {key.lower() for key, _ in headers}
    for key, value in (rt.headers or {}).items():
        if key.lower() in existing:
            continue
        headers.append((key, value))
        existing.add(key.lower())
    path = rt.path_query or "/"
    lines = [f"GET {path} HTTP/1.1"] + [f"{key}: {value}" for key, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")


def http_status_accepted(rt: RuntimeTarget, status: int) -> bool:
    if rt.accept_status is not None:
        return status in rt.accept_status
    if rt.mode == "head":
        return 200 <= status < 400
    return status in (200, 206)


# ---------------------------------------------------------------------------
# Probe implementation
# ---------------------------------------------------------------------------

def update_progress(att: AttemptResult, stage: str, extra_bytes: int = 0) -> None:
    base = STAGE_PROGRESS.get(stage, 0) * 1_000_000_000
    extra = min(max(0, int(extra_bytes)), 999_999_999)
    score = base + extra
    if score > int(att.metrics.get("progress_score", 0) or 0):
        att.metrics["progress_score"] = score


def fail_attempt(att: AttemptResult, failure_class: str, detail: str, stage: str,
                 reasons: Optional[List[str]] = None) -> AttemptResult:
    att.passed = False
    att.failure_class = failure_class
    att.failure_detail = detail
    att.failure_stage = stage
    att.reasons = list(reasons) if reasons else [f"{failure_class}: {detail}"]
    return att


def copy_timings(att: AttemptResult, timings: Dict[str, Any]) -> None:
    for key in ("connect_ms", "socks_ms"):
        if key in timings and timings[key] is not None:
            att.metrics[key] = timings[key]


def capture_tunnel_metrics(att: AttemptResult, tls: TLSTunnel) -> None:
    first_bytes = tls.first_bytes[:FIRST_BYTES_CAPTURE]
    att.metrics["first_bytes_len"] = len(first_bytes)
    att.metrics["first_bytes_hex"] = " ".join(f"{byte:02x}" for byte in first_bytes)
    att.metrics["first_bytes_text"] = "".join(
        chr(byte) if 32 <= byte < 127 else "." for byte in first_bytes
    )
    att.metrics["server_bytes_received"] = int(tls.raw_bytes_received)
    if tls.tls_version:
        att.metrics["tls_version"] = tls.tls_version
    cipher_name = tls.cipher_name()
    if cipher_name:
        att.metrics["cipher"] = cipher_name


def try_read_snippet(reader: PlainReader, deadline: float, max_bytes: int = 200) -> bytes:
    try:
        chunk = reader.read_some(deadline, timeout_cap=0.25)
        if chunk:
            return chunk[:max_bytes]
        return bytes(reader.buf[:max_bytes])
    except Exception:
        try:
            return bytes(reader.buf[:max_bytes])
        except Exception:
            return b""


def probe_attempt(rt: RuntimeTarget, ip: str, proxy_host: str, proxy_port: int,
                  opts: argparse.Namespace,
                  contexts: Dict[str, ssl.SSLContext]) -> AttemptResult:
    res = AttemptResult(ip=ip)
    res.metrics.update({
        "ip": ip, "progress_score": 0, "first_bytes_len": 0,
        "first_bytes_hex": "", "first_bytes_text": "",
        "server_bytes_received": 0,
    })
    started = time.monotonic()
    if rt.mode == "sustained":
        timeout = opts.test_timeout
    else:
        timeout = min(opts.test_timeout, opts.head_timeout) if opts.head_timeout > 0 else opts.test_timeout
    deadline = started + timeout
    raw_sock: Optional[socket.socket] = None
    tls: Optional[TLSTunnel] = None
    try:
        # --- SOCKS5 / TCP connect through the local engine ---
        res.failure_stage = "socks"
        update_progress(res, "init")
        timings: Dict[str, Any] = {}
        try:
            raw_sock = socks5_connect(proxy_host, proxy_port, ip, rt.port, deadline, timings)
        except ProbeTimeout as exc:
            copy_timings(res, timings)
            stage = "socks" if timings.get("tcp_connected") else "connect"
            return fail_attempt(res, "connect_timeout", f"socks_or_tcp_timeout_{exc.kind} ({stage})", stage)
        except SocksReplyError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"socks_rep_{exc.code:#04x}_{exc.name}", "socks")
        except SocksProtocolError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "engine_error", f"socks_protocol_error: {exc}", "socks")
        except SocksEOF as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"socks_eof: {exc}", "socks")
        except ConnectionRefusedError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"engine_tcp_connect_refused: {exc}", "connect")
        except ConnectionResetError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"tcp_reset_during_socks: {exc}", "socks")
        except BrokenPipeError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"broken_pipe_during_socks: {exc}", "socks")
        except socket.timeout as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "connect_timeout", f"engine_tcp_connect_timeout: {exc}", "connect")
        except OSError as exc:
            copy_timings(res, timings)
            return fail_attempt(res, "tcp_refused_reset", f"os_error_during_connect: {exc}", "connect")
        copy_timings(res, timings)
        update_progress(res, "socks_connected")

        # --- TLS handshake (MemoryBIO for raw first-byte visibility) ---
        res.failure_stage = "tls"
        update_progress(res, "clienthello_sending")
        tls_started = time.monotonic()
        try:
            context = select_ssl_context(contexts, rt.insecure, rt.sni)
            tls = TLSTunnel(raw_sock, context, rt.sni or None)
            tls.handshake(deadline)
            res.metrics["tls_ms"] = round2((time.monotonic() - tls_started) * 1000.0)
            if tls.tls_version:
                res.metrics["tls_version"] = tls.tls_version
            cipher_name = tls.cipher_name()
            if cipher_name:
                res.metrics["cipher"] = cipher_name
            update_progress(res, "tls_handshake_ok")
        except ProbeTimeout as exc:
            raw_count = tls.raw_bytes_received if tls is not None else 0
            first = tls.first_bytes if tls is not None else b""
            if raw_count == 0:
                return fail_attempt(res, "clienthello_no_serverhello",
                                    f"timeout_{exc.kind}_before_serverhello", "tls")
            if find_tls_alert(first)[1] is not None:
                return fail_attempt(res, "tls_alert_handshake_error",
                                    f"{describe_tls_alert(first)} (handshake timeout_{exc.kind})", "tls")
            return fail_attempt(res, "tls_alert_handshake_error",
                                f"handshake_timeout_after_{raw_count}_server_bytes", "tls")
        except (ConnectionResetError, BrokenPipeError) as exc:
            return fail_attempt(res, "reset_after_clienthello",
                                f"tcp_reset_during_tls_handshake: {exc}", "tls")
        except ssl.SSLCertVerificationError as exc:
            cls, detail, stage = classify_ssl_error(exc, tls)
            return fail_attempt(res, cls, detail, stage)
        except ssl.SSLError as exc:
            cls, detail, stage = classify_ssl_error(exc, tls)
            return fail_attempt(res, cls, detail, stage)
        except OSError as exc:
            if getattr(exc, "errno", None) in (errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED):
                return fail_attempt(res, "reset_after_clienthello",
                                    f"os_error_during_tls_handshake: {exc}", "tls")
            return fail_attempt(res, "tls_alert_handshake_error",
                                f"os_error_during_tls_handshake: {exc}", "tls")

        # --- HTTP request ---
        res.failure_stage = "http"
        request = build_http_request(rt, opts)
        res.metrics["request_bytes"] = len(request)
        stall_class = "post_handshake_stall" if rt.mode == "sustained" else "http_error"
        try:
            request_write_started = time.monotonic()
            tls.write_all(request, deadline)
            request_sent_at = time.monotonic()
            res.metrics["request_write_ms"] = round2((request_sent_at - request_write_started) * 1000.0)
            update_progress(res, "http_request_sent")
        except ProbeTimeout as exc:
            return fail_attempt(res, stall_class, f"timeout_sending_http_request_{exc.kind}", "http")
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError) as exc:
            return fail_attempt(res, "reset_after_clienthello", f"reset_sending_http_request: {exc}", "http")
        except ssl.SSLError as exc:
            return fail_attempt(res, "http_error", f"tls_error_sending_http_request: {exc}", "http")
        except OSError as exc:
            if getattr(exc, "errno", None) in (errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED):
                return fail_attempt(res, "reset_after_clienthello", f"reset_sending_http_request: {exc}", "http")
            return fail_attempt(res, "http_error", f"os_error_sending_http_request: {exc}", "http")

        # --- HTTP response head ---
        reader = PlainReader(tls)
        try:
            head_raw = reader.read_until(b"\r\n\r\n", 65536, deadline)
        except ProbeTimeout as exc:
            res.metrics["http_snippet"] = sanitize_bytes(bytes(reader.buf[:160]))
            return fail_attempt(res, "http_error", f"timeout_waiting_http_headers_{exc.kind}", "http")
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError) as exc:
            return fail_attempt(res, "reset_after_clienthello", f"reset_before_http_response: {exc}", "http")
        except EOFError:
            res.metrics["http_snippet"] = sanitize_bytes(bytes(reader.buf[:160]))
            return fail_attempt(res, "http_error",
                                f"eof_before_http_response (server_bytes={tls.raw_bytes_received})", "http")
        except ssl.SSLError as exc:
            return fail_attempt(res, "http_error", f"tls_error_waiting_for_http_response: {exc}", "http")
        except OSError as exc:
            if getattr(exc, "errno", None) in (errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED):
                return fail_attempt(res, "reset_after_clienthello", f"reset_before_http_response: {exc}", "http")
            return fail_attempt(res, "http_error", f"os_error_waiting_for_http_response: {exc}", "http")

        now_head = time.monotonic()
        res.metrics["headers_ms"] = round2((now_head - request_sent_at) * 1000.0)
        if reader.first_byte_time is not None:
            res.metrics["ttfb_ms"] = round2((reader.first_byte_time - request_sent_at) * 1000.0)
        else:
            res.metrics["ttfb_ms"] = res.metrics["headers_ms"]
        try:
            status, status_line, headers = parse_http_head(head_raw)
        except HttpParseError as exc:
            res.metrics["http_snippet"] = sanitize_bytes(head_raw[:160])
            return fail_attempt(res, "http_error", f"malformed_http_response: {exc}", "http")
        res.metrics["status"] = status
        res.metrics["status_line"] = status_line[:120]
        for header_name in ("location", "content-range", "content-length", "content-type", "server"):
            if header_name in headers:
                res.metrics[header_name.replace("-", "_")] = headers[header_name]
        update_progress(res, "http_headers_ok")

        if not http_status_accepted(rt, status):
            snippet = try_read_snippet(reader, deadline, 200)
            if snippet:
                res.metrics["http_snippet"] = sanitize_bytes(snippet)
            return fail_attempt(res, "http_error", f"unexpected_status_{status}", "http")

        if rt.mode == "head":
            update_progress(res, "complete")
            res.passed = True
            res.failure_class = "success"
            res.failure_detail = ""
            res.failure_stage = "complete"
            res.reasons = ["http_status_accepted"]
            return res

        # --- Sustained body streaming ---
        min_bytes = opts.min_bytes
        res.metrics.update({
            "min_bytes": min_bytes, "bytes": 0, "stalls": 0, "resets": 0,
            "max_stall_ms": 0.0, "post512_mbps": None, "overall_mbps": None,
        })
        body_bytes = 0
        t_first_body: Optional[float] = None
        t_512: Optional[float] = None
        last_data_time: Optional[float] = None
        max_stall = 0.0
        stalls = 0
        resets = 0
        failure_class: Optional[str] = None
        failure_detail = ""
        stall_threshold = opts.stall_threshold if opts.stall_threshold and opts.stall_threshold > 0 else None

        def process_chunk(chunk: bytes, now: float) -> None:
            nonlocal body_bytes, t_first_body, t_512, last_data_time, max_stall
            if not chunk:
                return
            if t_first_body is None:
                t_first_body = now
                res.metrics["body_ttfb_ms"] = round2((t_first_body - request_sent_at) * 1000.0)
            elif last_data_time is not None:
                gap = now - last_data_time
                if gap > max_stall:
                    max_stall = gap
            body_bytes += len(chunk)
            last_data_time = now
            if t_512 is None and body_bytes >= STREAM_PREFIX_BYTES:
                t_512 = now
            res.metrics["bytes"] = body_bytes
            update_progress(res, "streaming", body_bytes)

        buffered = reader.take_buffer()
        if buffered:
            process_chunk(buffered, time.monotonic())

        while body_bytes < min_bytes:
            now = time.monotonic()
            if now >= deadline:
                failure_class = "post_handshake_stall"
                failure_detail = f"timeout_before_{min_bytes}_bytes_got_{body_bytes}"
                break
            cap = stall_threshold if t_first_body is not None else None
            try:
                chunk = reader.read_some(deadline, timeout_cap=cap)
            except ProbeTimeout as exc:
                now2 = time.monotonic()
                if t_first_body is not None and last_data_time is not None:
                    gap = max(0.0, now2 - last_data_time)
                    if gap > max_stall:
                        max_stall = gap
                    if exc.kind == "stall":
                        stalls += 1
                        failure_detail = f"stall_exceeded_after_{body_bytes}_bytes_gap_{gap:.2f}s"
                    else:
                        failure_detail = f"timeout_after_{body_bytes}_bytes_last_gap_{gap:.2f}s"
                else:
                    failure_detail = f"no_body_data_timeout_{exc.kind}_got_{body_bytes}"
                failure_class = "post_handshake_stall"
                break
            except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError) as exc:
                resets += 1
                failure_class = "post_handshake_stall"
                failure_detail = f"reset_after_{body_bytes}_bytes: {exc}"
                break
            except ssl.SSLError as exc:
                failure_class = "post_handshake_stall"
                failure_detail = f"tls_error_after_{body_bytes}_bytes: {exc}"
                break
            except OSError as exc:
                if getattr(exc, "errno", None) in (errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED):
                    resets += 1
                    failure_detail = f"reset_after_{body_bytes}_bytes: {exc}"
                else:
                    failure_detail = f"os_error_after_{body_bytes}_bytes: {exc}"
                failure_class = "post_handshake_stall"
                break
            if not chunk:
                failure_class = "post_handshake_stall"
                failure_detail = f"eof_after_{body_bytes}_bytes_before_{min_bytes}"
                break
            process_chunk(chunk, time.monotonic())

        end_time = time.monotonic()
        res.metrics["bytes"] = body_bytes
        res.metrics["max_stall_ms"] = round2(max_stall * 1000.0)
        res.metrics["stalls"] = stalls
        res.metrics["resets"] = resets
        if t_first_body is not None:
            res.metrics["stream_ms"] = round2((end_time - t_first_body) * 1000.0)
            if body_bytes > 0:
                res.metrics["overall_mbps"] = round3(
                    body_bytes * 8.0 / max(end_time - t_first_body, 1e-6) / 1_000_000.0
                )
        if t_512 is not None and body_bytes > STREAM_PREFIX_BYTES:
            res.metrics["post512_mbps"] = round3(
                (body_bytes - STREAM_PREFIX_BYTES) * 8.0 / max(end_time - t_512, 1e-6) / 1_000_000.0
            )

        if failure_class is not None:
            return fail_attempt(res, failure_class, failure_detail, "stream")
        if body_bytes < min_bytes:
            return fail_attempt(res, "post_handshake_stall",
                                f"short_body_{body_bytes}_of_{min_bytes}", "stream")
        if stall_threshold is not None and max_stall > stall_threshold:
            return fail_attempt(res, "post_handshake_stall",
                                f"max_stall_{max_stall:.2f}s_exceeds_{stall_threshold:.2f}s", "stream")
        if resets > 0:
            return fail_attempt(res, "post_handshake_stall",
                                f"resets_{resets}_before_completion", "stream")
        if opts.min_post512_mbps and opts.min_post512_mbps > 0:
            mbps = res.metrics.get("post512_mbps")
            if mbps is not None and mbps < opts.min_post512_mbps:
                return fail_attempt(
                    res, "throttled_low_throughput",
                    f"post512_{mbps:.3f}_mbps_below_{opts.min_post512_mbps:.3f}", "stream",
                )
        update_progress(res, "complete", body_bytes)
        res.passed = True
        res.failure_class = "success"
        res.failure_detail = ""
        res.failure_stage = "complete"
        res.reasons = ["sustained_stream_ok"]
        return res
    except Exception as exc:  # unexpected probe bug: fail this attempt, not the run
        return fail_attempt(res, "engine_error",
                            f"unexpected_probe_error: {type(exc).__name__}: {exc}",
                            res.failure_stage or "probe")
    finally:
        res.metrics["ip"] = ip
        res.metrics["total_ms"] = round2((time.monotonic() - started) * 1000.0)
        if tls is not None:
            capture_tunnel_metrics(res, tls)
            tls.close()
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def probe_target(rt: RuntimeTarget, proxy_host: str, proxy_port: int,
                 opts: argparse.Namespace,
                 contexts: Dict[str, ssl.SSLContext]) -> ProbeResult:
    attempted_ips = rt.ips[:rt.attempts]
    attempts: List[AttemptResult] = []
    chosen: Optional[AttemptResult] = None
    for ip in attempted_ips:
        attempt = probe_attempt(rt, ip, proxy_host, proxy_port, opts, contexts)
        attempts.append(attempt)
        if attempt.passed:
            chosen = attempt
            break
    if chosen is None and attempts:
        chosen = attempts[0]
        for attempt in attempts[1:]:
            if int(attempt.metrics.get("progress_score", 0) or 0) > int(chosen.metrics.get("progress_score", 0) or 0):
                chosen = attempt
    if chosen is None:
        return ProbeResult(
            target_id=rt.target_id, label=rt.label, role=rt.role, mode=rt.mode,
            gating=rt.gating, sni=rt.sni or "", host_header=rt.host_header,
            port=rt.port, path_query=rt.path_query, configured_ips=list(rt.ips),
            attempted_ips=[], attempts_count=0, passed=False,
            failure_class="config_error", failure_detail="no IPv4 addresses available for target",
            failure_stage="setup", failure_reasons=["config_error: no IPv4 addresses"],
            ip="", attempts=[], metrics={"progress_score": 0}, accept_status=rt.accept_status,
        )
    reasons = []
    for attempt in attempts:
        text = f"{attempt.ip}: {attempt.failure_class}"
        if attempt.failure_detail:
            text += f" ({attempt.failure_detail})"
        reasons.append(text)
    return ProbeResult(
        target_id=rt.target_id, label=rt.label, role=rt.role, mode=rt.mode,
        gating=rt.gating, sni=rt.sni or "", host_header=rt.host_header,
        port=rt.port, path_query=rt.path_query, configured_ips=list(rt.ips),
        attempted_ips=[attempt.ip for attempt in attempts],
        attempts_count=len(attempts), passed=chosen.passed,
        failure_class="success" if chosen.passed else chosen.failure_class,
        failure_detail="" if chosen.passed else chosen.failure_detail,
        failure_stage=chosen.failure_stage, failure_reasons=reasons,
        ip=chosen.ip, attempts=attempts, metrics=dict(chosen.metrics),
        accept_status=rt.accept_status,
    )


def resolve_runtime_target(spec: TargetSpec, opts: argparse.Namespace,
                           media_info: Optional[MediaInfo]) -> Tuple[Optional[RuntimeTarget], Optional[str], Optional[str]]:
    if spec.config_error:
        return None, "config_error", spec.config_error
    if spec.use_media_url and media_info is None:
        return None, "no_media_url", (
            "no googlevideo media URL available (supply --media-url or --test-url-file, "
            "or allow innertube resolution)"
        )
    if spec.use_media_url:
        assert media_info is not None
        sni = spec.sni_override or media_info.host
        host_header = spec.host_header_override or spec.sni_override or media_info.host
        port = spec.port or media_info.port or 443
        explicit_host = bool(spec.host_header_override or spec.sni_override)
        if not explicit_host and port != 443 and ":" not in host_header:
            host_header = f"{host_header}:{port}"
        path_query = media_info.path_query
        user_agent = spec.user_agent or media_info.user_agent or DEFAULT_UA
    else:
        if not spec.host and not (spec.sni is not None and spec.sni):
            return None, "config_error", f"target {spec.id}: host is empty"
        port = spec.port if spec.port else 443
        sni = spec.host if spec.sni is None else spec.sni
        if spec.host_header is not None:
            host_header = spec.host_header
        else:
            host_header = spec.host or spec.sni or ""
            if port != 443 and ":" not in host_header:
                host_header = f"{host_header}:{port}"
        path_query = spec.path or "/"
        if not path_query.startswith("/"):
            path_query = "/" + path_query
        user_agent = spec.user_agent or DEFAULT_UA
    ips = list(spec.ips)
    if not ips:
        return None, "config_error", f"target {spec.id}: no fixed IPv4 addresses configured"
    attempts = spec.attempts if spec.attempts and spec.attempts > 0 else len(ips)
    attempts = max(1, min(attempts, len(ips)))
    runtime = RuntimeTarget(
        target_id=spec.id, label=spec.label, role=spec.role, mode=spec.mode,
        gating=spec.gating, sni=(sni if sni else None), host_header=host_header,
        port=port, path_query=path_query, ips=ips, attempts=attempts,
        accept_status=(list(spec.accept_status) if spec.accept_status is not None else None),
        insecure=(spec.insecure if spec.insecure is not None else opts.insecure),
        user_agent=user_agent, headers=dict(spec.headers or {}),
    )
    return runtime, None, None


def make_skipped_probe_dict(spec: TargetSpec, failure_class: str, failure_detail: str,
                            opts: argparse.Namespace) -> Dict[str, Any]:
    sni = spec.sni_override or (spec.host if spec.sni is None else spec.sni) or ""
    host_header = spec.host_header_override or spec.host_header or spec.sni_override or spec.host or ""
    port = spec.port or 443
    metrics: Dict[str, Any] = {
        "ip": "", "total_ms": 0.0, "progress_score": 0, "first_bytes_len": 0,
        "first_bytes_hex": "", "first_bytes_text": "", "server_bytes_received": 0,
        "resets": 0, "max_stall_ms": 0.0, "stalls": 0,
    }
    if spec.mode == "sustained":
        metrics.update({"bytes": 0, "min_bytes": opts.min_bytes})
    return {
        "target_id": spec.id, "label": spec.label, "role": spec.role,
        "mode": spec.mode, "gating": spec.gating, "passed": False,
        "failure_class": failure_class, "failure_detail": failure_detail,
        "failure_stage": "setup",
        "failure_reasons": [f"{failure_class}: {failure_detail}"],
        "sni": sni, "host_header": host_header, "port": port,
        "path_query": spec.path or "/", "configured_ips": list(spec.ips),
        "attempted_ips": [], "attempts_count": 0, "ip": "",
        "accept_status": list(spec.accept_status) if spec.accept_status is not None else None,
        "metrics": metrics, "attempts": [],
    }


# ---------------------------------------------------------------------------
# Engine process management
# ---------------------------------------------------------------------------

def resolve_engine_path(path: str, dry_run: bool = False) -> str:
    if not path:
        raise ConfigError("--engine path is empty")
    if os.path.sep in path or (os.path.altsep and os.path.altsep in path):
        candidate = os.path.abspath(path)
        if os.path.isfile(candidate):
            return candidate
        if dry_run:
            return path
        raise ConfigError(f"engine binary not found: {path}")
    found = shutil.which(path)
    if found:
        return found
    if os.path.isfile(path):
        return os.path.abspath(path)
    if dry_run:
        return path
    raise ConfigError(
        f"engine binary not found in PATH: {path!r} "
        "(build Vendor/byedpi with `make` or pass --engine /path/to/ciadpi)"
    )


def engine_exists(path: str) -> bool:
    if os.path.sep in path or (os.path.altsep and os.path.altsep in path):
        return os.path.isfile(os.path.abspath(path))
    return shutil.which(path) is not None or os.path.isfile(path)


def tcp_port_open(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def stop_process(proc: Optional[subprocess.Popen], grace: float = 1.5) -> Optional[int]:
    if proc is None:
        return None
    rc = proc.poll()
    if rc is not None:
        return rc
    try:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            proc.terminate()
    except OSError:
        pass
    try:
        return proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
        except OSError:
            pass
        try:
            return proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                return proc.wait()
            except Exception:
                return proc.poll()


def read_temp_log(log_file: Any, limit: int = 8192) -> str:
    try:
        log_file.flush()
        log_file.seek(0)
        data = log_file.read(limit)
    except Exception:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def looks_like_port_conflict(output: str) -> bool:
    low = output.lower()
    return any(marker in low for marker in (
        "address already in use", "eaddrinuse", "bind", "failed to listen",
        "cannot listen", "listen:",
    ))


class EngineSession:
    def __init__(self, candidate: Candidate, port: int, proc: subprocess.Popen,
                 log_file: Any, startup_ms: float, cmd: List[str]) -> None:
        self.candidate = candidate
        self.port = port
        self.proc = proc
        self.log_file = log_file
        self.startup_ms = startup_ms
        self.cmd = list(cmd)
        self.output = ""
        self._stopped = False
        self._returncode: Optional[int] = None

    def poll(self) -> Optional[int]:
        return self.proc.poll()

    def stop(self) -> Optional[int]:
        if self._stopped:
            return self._returncode
        self._returncode = stop_process(self.proc)
        self.output = read_temp_log(self.log_file)
        try:
            self.log_file.close()
        except Exception:
            pass
        self._stopped = True
        return self._returncode


class EngineRunner:
    base_args = ["-i", "127.0.0.1", "-p", "<port>", "-c", "128", "-x", "0"]

    def __init__(self, opts: argparse.Namespace, engine_exe: str) -> None:
        self.opts = opts
        self.engine_exe = engine_exe
        self.ports = list(range(opts.port_start, opts.port_end + 1))
        self.next_index = 0
        self.spawned = 0

    def base_cmd(self, port: int, candidate: Candidate) -> List[str]:
        return [
            self.engine_exe, "-i", "127.0.0.1", "-p", str(port),
            "-c", "128", "-x", "0",
        ] + list(candidate.args)

    def _ordered_ports(self) -> List[int]:
        count = len(self.ports)
        return [self.ports[(self.next_index + offset) % count] for offset in range(count)]

    def start(self, candidate: Candidate) -> EngineSession:
        ports = self._ordered_ports()
        last_error: Optional[EngineStartError] = None
        for offset, port in enumerate(ports):
            if tcp_port_open("127.0.0.1", port, timeout=0.1):
                last_error = EngineStartError("port_in_use", f"port {port} already has a listener before engine start")
                if offset + 1 < len(ports):
                    continue
            cmd = self.base_cmd(port, candidate)
            log_file = tempfile.TemporaryFile(mode="w+b")
            started = time.monotonic()
            try:
                proc = subprocess.Popen(
                    cmd, stdin=subprocess.DEVNULL, stdout=log_file,
                    stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
                )
            except OSError as exc:
                log_file.close()
                raise EngineStartError("spawn_failed", f"failed to spawn {cmd[0]!r}: {exc}")
            deadline = started + self.opts.startup_timeout
            ready = False
            early_rc: Optional[int] = None
            while True:
                rc = proc.poll()
                if rc is not None:
                    early_rc = rc
                    break
                now = time.monotonic()
                if now >= deadline:
                    break
                if tcp_port_open("127.0.0.1", port, timeout=min(0.2, max(0.05, deadline - now))):
                    time.sleep(0.05)
                    rc2 = proc.poll()
                    if rc2 is None:
                        ready = True
                        break
                    early_rc = rc2
                    break
                time.sleep(0.03)
            if ready:
                startup_ms = round2((time.monotonic() - started) * 1000.0)
                self.next_index = (self.next_index + offset + 1) % len(self.ports)
                self.spawned += 1
                return EngineSession(candidate, port, proc, log_file, startup_ms, cmd)
            if early_rc is not None:
                stop_process(proc)
                output = read_temp_log(log_file)
                log_file.close()
                last_error = EngineStartError(
                    "exited_early",
                    f"engine exited early rc={early_rc} on port {port}: {sanitize_bytes(output.encode('utf-8', 'replace'), 400)}",
                    returncode=early_rc, output=output,
                )
                if looks_like_port_conflict(output) and offset + 1 < len(ports):
                    continue
                raise last_error
            stop_process(proc)
            output = read_temp_log(log_file)
            log_file.close()
            last_error = EngineStartError(
                "startup_timeout",
                f"engine did not listen on 127.0.0.1:{port} within {self.opts.startup_timeout}s: "
                f"{sanitize_bytes(output.encode('utf-8', 'replace'), 400)}",
                output=output,
            )
            # A listen timeout is rarely port-specific; try at most one more
            # port to bound worst-case delay when the engine hangs.
            if offset + 1 < len(ports) and offset < 1:
                continue
            raise last_error
        raise last_error or EngineStartError("startup_failed", "no usable port in range")


# ---------------------------------------------------------------------------
# Media URL resolution (innertube player API)
# ---------------------------------------------------------------------------

def validate_media_url(url: str, context: str) -> Tuple[Any, str, int, str]:
    text = str(url).strip()
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise ConfigError(f"{context}: invalid media URL: {exc}")
    if parsed.scheme.lower() != "https":
        raise ConfigError(f"{context}: media URL must use https: {text[:120]!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ConfigError(f"{context}: media URL has no hostname: {text[:120]!r}")
    if not (host == "googlevideo.com" or host.endswith(".googlevideo.com")):
        raise ConfigError(
            f"{context}: media URL host must be googlevideo.com or *.googlevideo.com, got {host!r}"
        )
    try:
        port = parsed.port or 443
    except ValueError:
        raise ConfigError(f"{context}: media URL has invalid port: {text[:120]!r}")
    if not (1 <= port <= 65535):
        raise ConfigError(f"{context}: media URL port out of range: {port}")
    path_query = parsed.path or "/"
    if parsed.query:
        path_query += "?" + parsed.query
    return parsed, host, port, path_query


def media_info_from_url(url: str, source: str, context: str) -> MediaInfo:
    _parsed, host, port, path_query = validate_media_url(url, context)
    if "videoplayback" not in path_query:
        log(f"warning: media URL from {context} does not contain 'videoplayback' in path")
    return MediaInfo(
        url=str(url).strip(), host=host, port=port, path_query=path_query,
        source=source, user_agent=DEFAULT_UA,
    )


def build_player_request(video_id: str, client: Dict[str, Any]) -> bytes:
    client_context: Dict[str, Any] = {
        "clientName": client["name"],
        "clientVersion": client["version"],
        "osName": client["os_name"],
        "osVersion": client["os_version"],
        "userAgent": client["user_agent"],
        "hl": "en",
        "gl": "US",
        "utcOffsetMinutes": 0,
    }
    if client.get("device_make"):
        client_context["deviceMake"] = client["device_make"]
    if client.get("device_model"):
        client_context["deviceModel"] = client["device_model"]
    if client.get("android_sdk_version") is not None:
        client_context["androidSdkVersion"] = client["android_sdk_version"]
    body_obj = {
        "context": {"client": client_context},
        "videoId": video_id,
        "contentCheckOk": True,
        "racyCheckOk": True,
    }
    body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
    headers = [
        ("Host", "www.youtube.com"),
        ("User-Agent", client["user_agent"]),
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("X-YouTube-Client-Name", client["header_client_name"]),
        ("X-YouTube-Client-Version", client["version"]),
        ("Origin", "https://www.youtube.com"),
        ("Referer", f"https://www.youtube.com/watch?v={video_id}"),
        ("Accept", "application/json"),
        ("Accept-Encoding", "identity"),
        ("Connection", "close"),
    ]
    head = f"POST {PLAYER_URL_PATH} HTTP/1.1\r\n"
    head += "".join(f"{key}: {value}\r\n" for key, value in headers)
    head += "\r\n"
    return head.encode("utf-8") + body


def int64_value(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def parse_player_response(body: bytes, video_id: str, client: Dict[str, Any],
                          opts: argparse.Namespace) -> Tuple[Optional[MediaInfo], Optional[str]]:
    try:
        root = json.loads(body.decode("utf-8", "replace"))
    except Exception as exc:
        return None, f"invalid JSON ({len(body)} bytes): {exc}"
    if not isinstance(root, dict):
        return None, "JSON root is not an object"
    streaming = root.get("streamingData")
    if not isinstance(streaming, dict):
        playability = root.get("playabilityStatus")
        if isinstance(playability, dict) and playability.get("status"):
            reason = playability.get("reason")
            suffix = f": {reason}" if reason else ""
            return None, f"playability={playability.get('status')}{suffix}"
        return None, "no streamingData"
    formats: List[Dict[str, Any]] = []
    for key in ("adaptiveFormats", "formats"):
        value = streaming.get(key)
        if isinstance(value, list):
            formats.extend(item for item in value if isinstance(item, dict))
    minimum = opts.min_bytes
    candidates: List[Dict[str, Any]] = []
    saw_cipher = False
    saw_short = False
    for fmt in formats:
        if fmt.get("signatureCipher") is not None or fmt.get("cipher") is not None:
            saw_cipher = True
        url = fmt.get("url")
        if not isinstance(url, str):
            continue
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        if parsed.scheme.lower() != "https" or not host:
            continue
        if not (host == "googlevideo.com" or host.endswith(".googlevideo.com")):
            continue
        path = parsed.path or ""
        if "videoplayback" not in path:
            continue
        length = int64_value(fmt.get("contentLength"))
        if length is None or length < minimum:
            saw_short = True
            continue
        try:
            port = parsed.port or 443
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        path_query = path or "/"
        if parsed.query:
            path_query += "?" + parsed.query
        itag_value = fmt.get("itag")
        candidates.append({
            "url": url, "host": host, "port": port, "path_query": path_query,
            "content_length": length, "mime": str(fmt.get("mimeType") or ""),
            "itag": itag_value if isinstance(itag_value, int) else None,
        })
    if not candidates:
        if saw_cipher and not saw_short:
            return None, "formats only use signatureCipher/cipher (no direct URL)"
        if saw_short:
            return None, f"no direct googlevideo URL >= {minimum} bytes"
        return None, "no direct googlevideo URL"
    video_candidates = [c for c in candidates if c["mime"].lower().startswith("video/")]
    pool = video_candidates or candidates
    chosen: Optional[Dict[str, Any]] = None
    for floor in (8 * 1024 * 1024, 6 * 1024 * 1024, 4 * 1024 * 1024, minimum):
        matching = [c for c in pool if c["content_length"] >= floor]
        if matching:
            chosen = sorted(matching, key=lambda c: c["content_length"])[0]
            break
    if chosen is None:
        return None, "no suitable media format"
    return MediaInfo(
        url=chosen["url"], host=chosen["host"], port=chosen["port"],
        path_query=chosen["path_query"], source="innertube",
        content_length=chosen["content_length"], itag=chosen["itag"],
        mime=chosen["mime"], client_name=client["name"],
        user_agent=client["user_agent"], video_id=video_id,
    ), None


def read_http_body(reader: PlainReader, deadline: float, max_bytes: int,
                   content_length: Optional[int] = None) -> bytes:
    out = bytearray()
    chunk = reader.take_buffer()
    if chunk:
        out.extend(chunk)
    while len(out) < max_bytes:
        if content_length is not None and len(out) >= content_length:
            break
        try:
            chunk = reader.read_some(deadline)
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
            break
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out[:max_bytes])


def resolve_media_one(opts: argparse.Namespace, contexts: Dict[str, ssl.SSLContext],
                      proxy_port: Optional[int], video_id: str, client: Dict[str, Any],
                      deadline: float) -> Tuple[Optional[MediaInfo], Optional[str]]:
    if time.monotonic() >= deadline:
        return None, "attempt deadline exceeded"
    raw: Optional[socket.socket] = None
    tls: Optional[TLSTunnel] = None
    try:
        if proxy_port is not None:
            raw = socks5_connect("127.0.0.1", proxy_port, "www.youtube.com", 443, deadline, {})
        else:
            remaining = max(0.05, deadline - time.monotonic())
            raw = socket.create_connection(("www.youtube.com", 443), timeout=remaining)
            try:
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        context = select_ssl_context(contexts, opts.insecure, "www.youtube.com")
        tls = TLSTunnel(raw, context, "www.youtube.com")
        tls.handshake(deadline)
        request = build_player_request(video_id, client)
        reader = PlainReader(tls)
        tls.write_all(request, deadline)
        head_raw = reader.read_until(b"\r\n\r\n", 65536, deadline)
        status, _status_line, headers = parse_http_head(head_raw)
        if status != 200:
            snippet = b""
            try:
                snippet = reader.read_some(deadline, timeout_cap=0.3)[:200]
            except Exception:
                snippet = bytes(reader.buf[:200])
            return None, f"HTTP {status}: {sanitize_bytes(snippet)}"
        content_length: Optional[int] = None
        if "content-length" in headers:
            try:
                content_length = int(headers["content-length"])
            except ValueError:
                content_length = None
        body = read_http_body(reader, deadline, 4 * 1024 * 1024, content_length)
        return parse_player_response(body, video_id, client, opts)
    except ProbeTimeout as exc:
        return None, f"timeout_{exc.kind}"
    except SocksReplyError as exc:
        return None, f"socks_reply_{exc.name}"
    except (SocksError, ssl.SSLError, OSError, HttpParseError, EOFError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        return None, f"unexpected {type(exc).__name__}: {exc}"
    finally:
        if tls is not None:
            tls.close()
        elif raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def resolve_media_route(opts: argparse.Namespace, contexts: Dict[str, ssl.SSLContext],
                        proxy_port: Optional[int], deadline_seconds: float,
                        route_label: str) -> Tuple[Optional[MediaInfo], Optional[str], List[Dict[str, Any]]]:
    logs: List[Dict[str, Any]] = []
    overall_deadline = time.monotonic() + deadline_seconds
    last_problem = "no resolver attempts made"
    for client in PLAYER_CLIENTS:
        for video_id in opts.video_ids:
            if time.monotonic() >= overall_deadline:
                last_problem = "resolver deadline exceeded"
                logs.append({"route": route_label, "result": "deadline", "problem": last_problem})
                return None, last_problem, logs
            attempt_deadline = min(overall_deadline, time.monotonic() + opts.resolver_timeout)
            started = time.monotonic()
            media, problem = resolve_media_one(
                opts, contexts, proxy_port, video_id, client, attempt_deadline,
            )
            elapsed_ms = round2((time.monotonic() - started) * 1000.0)
            entry: Dict[str, Any] = {
                "route": route_label, "client": client["label"],
                "video_id": video_id, "elapsed_ms": elapsed_ms,
            }
            if media is not None:
                media.source = "innertube-proxy" if proxy_port is not None else "innertube-direct"
                media.resolved_via_port = proxy_port
                entry["result"] = "ok"
                entry["itag"] = media.itag
                entry["content_length"] = media.content_length
                logs.append(entry)
                return media, None, logs
            last_problem = f"{client['label']}/{video_id}: {problem}"
            entry["result"] = "fail"
            entry["problem"] = problem
            logs.append(entry)
    return None, last_problem, logs


def resolve_media_initial(opts: argparse.Namespace, contexts: Dict[str, ssl.SSLContext],
                          proxy_port: int) -> Tuple[Optional[MediaInfo], Optional[str], List[Dict[str, Any]]]:
    errors: List[str] = []
    all_logs: List[Dict[str, Any]] = []
    media, error, logs = resolve_media_route(
        opts, contexts, proxy_port, opts.resolver_deadline, "engine-proxy",
    )
    all_logs.extend(logs)
    if media is not None:
        return media, None, all_logs
    errors.append(f"engine-proxy: {error}")
    if not opts.no_direct_resolve:
        media2, error2, logs2 = resolve_media_route(
            opts, contexts, None, opts.direct_resolver_deadline, "direct",
        )
        all_logs.extend(logs2)
        if media2 is not None:
            return media2, None, all_logs
        errors.append(f"direct: {error2}")
    return None, "; ".join(errors), all_logs


# ---------------------------------------------------------------------------
# Result aggregation, diagnosis and recommendations
# ---------------------------------------------------------------------------

def aggregate_candidate_metrics(probe_dicts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    gating = [p for p in probe_dicts if p["gating"]]
    sustained = [p for p in gating if p["mode"] == "sustained"]
    post512_values = []
    for probe in sustained:
        value = probe["metrics"].get("post512_mbps")
        if isinstance(value, (int, float)):
            post512_values.append(float(value))
    ttfb_values = []
    for probe in gating:
        value = probe["metrics"].get("ttfb_ms")
        if isinstance(value, (int, float)):
            ttfb_values.append(float(value))
    stall_values = []
    bytes_values = []
    reset_values = []
    progress_values = []
    for probe in gating:
        metrics = probe["metrics"]
        stall = metrics.get("max_stall_ms")
        stall_values.append(float(stall) if isinstance(stall, (int, float)) else 0.0)
        byte_count = metrics.get("bytes")
        bytes_values.append(int(byte_count) if isinstance(byte_count, (int, float)) else 0)
        reset_count = metrics.get("resets")
        reset_values.append(int(reset_count) if isinstance(reset_count, (int, float)) else 0)
        progress_values.append(int(metrics.get("progress_score", 0) or 0))
    local = [p for p in probe_dicts if p["role"] == "local_ggc"]
    return {
        "gating_targets": len(gating),
        "gating_targets_passed": sum(1 for p in gating if p["passed"]),
        "gating_post512_mbps_min": round3(min(post512_values)) if post512_values else None,
        "gating_max_ttfb_ms": round2(max(ttfb_values)) if ttfb_values else None,
        "gating_max_stall_ms": round2(max(stall_values)) if stall_values else 0.0,
        "gating_bytes_total": int(sum(bytes_values)),
        "gating_resets_total": int(sum(reset_values)),
        "gating_progress_score_total": int(sum(progress_values)),
        "local_ggc_pass": (bool(local[0]["passed"]) if local else None),
    }


def build_candidate_diagnosis(probe_dicts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_role: Dict[str, List[Dict[str, Any]]] = {}
    for probe in probe_dicts:
        by_role.setdefault(probe["role"], []).append(probe)
    redirector = by_role.get("redirector", [None])[0]
    foreign = by_role.get("foreign_media", [None])[0]
    local = by_role.get("local_ggc", [None])[0]
    comparisons: List[Dict[str, Any]] = []
    notes: List[str] = []
    ip_specific: Optional[bool] = None

    def usable(probe: Optional[Dict[str, Any]]) -> bool:
        return (probe is not None and bool(probe.get("attempted_ips"))
                and probe["failure_class"] not in NON_NETWORK_CLASSES)

    # Built-in foreign media vs local GGC: same SNI/Host/path, different IPs.
    if foreign is not None and local is not None and usable(foreign) and usable(local):
        same_sni = (foreign.get("sni") or "").lower() == (local.get("sni") or "").lower()
        comparisons.append({
            "kind": "foreign_media_vs_local_ggc",
            "same_sni": same_sni,
            "foreign_passed": foreign["passed"], "foreign_class": foreign["failure_class"],
            "local_passed": local["passed"], "local_class": local["failure_class"],
            "foreign_ips": list(foreign["attempted_ips"]),
            "local_ips": list(local["attempted_ips"]),
        })
        if not foreign["passed"] and local["passed"]:
            ip_specific = True
            notes.append(
                f"IP-specific failure: same SNI/Host/path fails on foreign media IP(s) with "
                f"'{foreign['failure_class']}' but succeeds on local GGC IP(s) {local['attempted_ips']}; "
                "the candidate works for the local path while foreign media IPs are blocked/throttled differently."
            )
        elif foreign["passed"] and not local["passed"]:
            notes.append(
                f"Foreign media path passes, while local GGC diagnostic fails with "
                f"'{local['failure_class']}'; this does not reduce the candidate pass (local GGC is "
                "diagnostic only) and points to a local GGC node/route/SNI mismatch."
            )
        elif not foreign["passed"] and not local["passed"]:
            if foreign["failure_class"] == local["failure_class"]:
                if ip_specific is None:
                    ip_specific = False
                notes.append(
                    f"Same SNI/path fails on both foreign and local IPs with identical class "
                    f"'{foreign['failure_class']}'; failure is not foreign-IP-specific — likely "
                    "SNI/protocol-level blocking or an ineffective candidate."
                )
            else:
                notes.append(
                    f"Foreign media fails with '{foreign['failure_class']}', local GGC fails with "
                    f"'{local['failure_class']}'; mixed evidence (not clearly IP-specific)."
                )
        else:
            notes.append("Sustained media flow passes on both foreign media IPs and local GGC IPs.")

    # Redirector SNI vs media SNI on foreign IPs.
    if redirector is not None and foreign is not None and usable(redirector) and usable(foreign):
        comparisons.append({
            "kind": "redirector_vs_foreign_media",
            "redirector_passed": redirector["passed"],
            "redirector_class": redirector["failure_class"],
            "foreign_passed": foreign["passed"],
            "foreign_class": foreign["failure_class"],
        })
        if redirector["passed"] and not foreign["passed"]:
            notes.append(
                f"Redirector probe passes while foreign media fails with '{foreign['failure_class']}': "
                "foreign redirector IPs and redirector SNI work; failure is specific to the media IP "
                "set, the media SNI, or the media path."
            )
        elif not redirector["passed"] and foreign["passed"]:
            notes.append(
                f"Foreign media sustained passes while redirector probe fails with "
                f"'{redirector['failure_class']}': redirector IP/SNI/status issue only; override "
                "--redirector-ip or use --no-default-targets with custom targets if this probe is not relevant."
            )
        elif not redirector["passed"] and not foreign["passed"]:
            notes.append(
                f"Both foreign redirector ('{redirector['failure_class']}') and foreign media "
                f"('{foreign['failure_class']}') fail."
            )

    # Generic same-SNI comparison across targets with different IPs (custom targets).
    evaluated = [p for p in probe_dicts if usable(p)]
    for idx in range(len(evaluated)):
        for jdx in range(idx + 1, len(evaluated)):
            a = evaluated[idx]
            b = evaluated[jdx]
            if a["target_id"] == b["target_id"]:
                continue
            sni_a = (a.get("sni") or "").lower()
            sni_b = (b.get("sni") or "").lower()
            if not sni_a or sni_a != sni_b:
                continue
            roles = {a["role"], b["role"]}
            if roles == {"foreign_media", "local_ggc"} or roles == {"redirector", "foreign_media"}:
                continue  # already handled above
            comparisons.append({
                "kind": "same_sni_pair", "sni": a.get("sni"),
                "a_target": a["target_id"], "a_passed": a["passed"],
                "a_class": a["failure_class"],
                "b_target": b["target_id"], "b_passed": b["passed"],
                "b_class": b["failure_class"],
            })
            a_gate_fail = a["gating"] and not a["passed"]
            b_gate_fail = b["gating"] and not b["passed"]
            if (a_gate_fail and b["passed"]) or (b_gate_fail and a["passed"]):
                failing = a if a_gate_fail else b
                passing = b if failing is a else a
                ip_specific = True
                notes.append(
                    f"Same SNI '{a.get('sni')}' fails on {failing['target_id']} "
                    f"(IPs {failing['attempted_ips'][:3]}, '{failing['failure_class']}') but succeeds on "
                    f"{passing['target_id']} (IPs {passing['attempted_ips'][:3]}): IP-specific failure."
                )
            elif a["gating"] and not a["passed"] and b["gating"] and not b["passed"]:
                if a["failure_class"] == b["failure_class"]:
                    if ip_specific is None:
                        ip_specific = False
                    notes.append(
                        f"Same SNI '{a.get('sni')}' fails identically on {a['target_id']} and "
                        f"{b['target_id']} ('{a['failure_class']}'): not IP-specific, likely "
                        "SNI/protocol-level blocking or candidate ineffectiveness."
                    )
                else:
                    notes.append(
                        f"Same SNI '{a.get('sni')}' fails differently on {a['target_id']} "
                        f"('{a['failure_class']}') vs {b['target_id']} ('{b['failure_class']}')."
                    )

    if ip_specific is True:
        summary = "IP-specific failure pattern: same SNI succeeds on another IP path while this path fails."
    elif ip_specific is False:
        summary = "Failure reproduces across IP paths for the same SNI (not IP-specific)."
    else:
        summary = "IP-specificity inconclusive from available targets."
    return {
        "ip_specific": ip_specific,
        "summary": summary,
        "notes": notes,
        "comparisons": comparisons,
    }


def build_candidate_result(cand: Candidate, engine_cmd: Sequence[str], startup_ok: bool,
                           startup_ms: Optional[float], startup_error: Optional[str],
                           probe_dicts: Sequence[Dict[str, Any]], duration_ms: float,
                           engine_rc: Optional[int], engine_issue: bool) -> Dict[str, Any]:
    gating = [p for p in probe_dicts if p["gating"]]
    optional = [p for p in probe_dicts if not p["gating"]]
    if gating:
        overall_pass = all(p["passed"] for p in gating)
    else:
        overall_pass = bool(probe_dicts) and all(p["passed"] for p in probe_dicts)
    foreign_probes = [p for p in gating if p["role"] in ("redirector", "foreign_media")]
    foreign_gate_pass = all(p["passed"] for p in foreign_probes) if foreign_probes else overall_pass
    gating_classes = unique_ordered([p["failure_class"] for p in gating if not p["passed"]])
    optional_classes = unique_ordered([p["failure_class"] for p in optional if not p["passed"]])
    failure_classes = unique_ordered(list(gating_classes) + list(optional_classes))
    if overall_pass and not failure_classes:
        failure_classes = ["success"]
    if overall_pass:
        primary = "success"
    elif gating_classes:
        primary = gating_classes[0]
    elif failure_classes:
        primary = failure_classes[0]
    else:
        primary = "config_error"
    gating_failures = [
        {"target_id": p["target_id"], "failure_class": p["failure_class"],
         "failure_detail": p["failure_detail"]}
        for p in gating if not p["passed"]
    ]
    optional_failures = [
        {"target_id": p["target_id"], "failure_class": p["failure_class"],
         "failure_detail": p["failure_detail"]}
        for p in optional if not p["passed"]
    ]
    probe_list = list(probe_dicts)
    return {
        "rank": 0,
        "id": cand.id,
        "name": cand.name,
        "group": cand.group,
        "args": list(cand.args),
        "args_string": cand.args_string(),
        "engine_cmd": list(engine_cmd),
        "startup_ok": bool(startup_ok),
        "startup_ms": startup_ms,
        "startup_error": startup_error,
        "duration_ms": round2(duration_ms),
        "engine_issue": bool(engine_issue),
        "engine_returncode": engine_rc,
        "overall_pass": bool(overall_pass),
        "foreign_gate_pass": bool(foreign_gate_pass),
        "gating_failure_classes": list(gating_classes),
        "optional_failure_classes": list(optional_classes),
        "failure_classes": list(failure_classes),
        "primary_failure": primary,
        "gating_failures": gating_failures,
        "optional_failures": optional_failures,
        "diagnosis": build_candidate_diagnosis(probe_list),
        "probes": probe_list,
        "metrics": aggregate_candidate_metrics(probe_list),
    }


def compute_rank_key(result: Dict[str, Any]) -> Tuple[Any, ...]:
    metrics = result["metrics"]
    post512 = metrics.get("gating_post512_mbps_min")
    post512_key = -float(post512) if isinstance(post512, (int, float)) else 1.0
    ttfb = metrics.get("gating_max_ttfb_ms")
    ttfb_key = float(ttfb) if isinstance(ttfb, (int, float)) else 1e12
    stall = metrics.get("gating_max_stall_ms")
    stall_key = float(stall) if isinstance(stall, (int, float)) else 1e12
    progress = int(metrics.get("gating_progress_score_total", 0) or 0)
    passed_count = int(metrics.get("gating_targets_passed", 0) or 0)
    bytes_total = int(metrics.get("gating_bytes_total", 0) or 0)
    resets = int(metrics.get("gating_resets_total", 0) or 0)
    local_pass = metrics.get("local_ggc_pass")
    local_key = 0 if local_pass is True else 1
    return (
        0 if result["overall_pass"] else 1,
        1 if result.get("engine_issue") else 0,
        -passed_count,
        -progress,
        post512_key,
        ttfb_key,
        stall_key,
        resets,
        -bytes_total,
        local_key,
        result["id"],
    )


def build_failure_summary(results: Sequence[Dict[str, Any]],
                          target_dicts: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_class_gating: Counter = Counter()
    by_class_optional: Counter = Counter()
    by_class_all: Counter = Counter()
    primary_counter: Counter = Counter()
    ip_counts = {"true": 0, "false": 0, "null": 0}
    comparison_patterns: Counter = Counter()
    by_target: Dict[str, Dict[str, Any]] = {}
    for target in target_dicts:
        by_target[target["id"]] = {
            "label": target.get("label", target["id"]),
            "role": target.get("role", "custom"),
            "mode": target.get("mode", "head"),
            "gating": bool(target.get("gating", True)),
            "passed": 0, "failed": 0, "classes": {},
        }
    for result in results:
        primary_counter[result["primary_failure"]] += 1
        ip_value = result["diagnosis"].get("ip_specific")
        if ip_value is True:
            ip_counts["true"] += 1
        elif ip_value is False:
            ip_counts["false"] += 1
        else:
            ip_counts["null"] += 1
        for comp in result["diagnosis"].get("comparisons", []):
            kind = comp.get("kind")
            if kind == "foreign_media_vs_local_ggc":
                key = "foreign_{}__local_{}".format(
                    "pass" if comp.get("foreign_passed") else comp.get("foreign_class"),
                    "pass" if comp.get("local_passed") else comp.get("local_class"),
                )
            elif kind == "redirector_vs_foreign_media":
                key = "redirector_{}__foreign_{}".format(
                    "pass" if comp.get("redirector_passed") else comp.get("redirector_class"),
                    "pass" if comp.get("foreign_passed") else comp.get("foreign_class"),
                )
            else:
                key = "{}:{}__{}={}".format(
                    kind, comp.get("a_target", "?"),
                    comp.get("b_target", "?"),
                    "pass" if comp.get("b_passed") else comp.get("b_class"),
                )
            comparison_patterns[key] += 1
        for probe in result["probes"]:
            entry = by_target.setdefault(probe["target_id"], {
                "label": probe.get("label", probe["target_id"]),
                "role": probe.get("role", "custom"), "mode": probe.get("mode", "head"),
                "gating": bool(probe.get("gating", True)),
                "passed": 0, "failed": 0, "classes": {},
            })
            if probe["passed"]:
                entry["passed"] += 1
            else:
                entry["failed"] += 1
                cls = probe["failure_class"]
                entry["classes"][cls] = entry["classes"].get(cls, 0) + 1
                by_class_all[cls] += 1
                if probe["gating"]:
                    by_class_gating[cls] += 1
                else:
                    by_class_optional[cls] += 1

    def ordered(counter: Counter) -> Dict[str, int]:
        return {key: value for key, value in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))}

    for entry in by_target.values():
        entry["classes"] = ordered(Counter(entry["classes"]))
    return {
        "candidates_total": len(results),
        "candidates_passed": sum(1 for r in results if r["overall_pass"]),
        "candidates_failed": sum(1 for r in results if not r["overall_pass"]),
        "primary_failure_by_candidate": ordered(primary_counter),
        "by_class_gating": ordered(by_class_gating),
        "by_class_optional": ordered(by_class_optional),
        "by_class_all": ordered(by_class_all),
        "by_target": by_target,
        "ip_specificity": ip_counts,
        "comparison_patterns": ordered(comparison_patterns),
    }


def build_recommendations(report: Dict[str, Any]) -> List[str]:
    recs: List[str] = []
    results = report.get("results", [])
    fs = report.get("failure_summary", {})
    gating_counts = fs.get("by_class_gating", {})
    optional_counts = fs.get("by_class_optional", {})
    ip_counts = fs.get("ip_specificity", {})
    ip_true = int(ip_counts.get("true", 0) or 0)
    ip_false = int(ip_counts.get("false", 0) or 0)
    passing = [r for r in results if r.get("overall_pass")]
    baseline = next((r for r in results if r["id"] == "baseline"), None)

    if passing:
        top = passing[0]
        top_metrics = top["metrics"]
        recs.append(
            "Best candidate: {} [{}] — deploy exact args: {}. Gate passed with {}/{} gating targets; "
            "post512_min={} Mbps, max_ttfb={} ms, max_stall={} ms.".format(
                top["id"], top["group"], top["args_string"] or "(no desync args)",
                top_metrics.get("gating_targets_passed"), top_metrics.get("gating_targets"),
                fmt_num(top_metrics.get("gating_post512_mbps_min"), 3),
                fmt_num(top_metrics.get("gating_max_ttfb_ms"), 1),
                fmt_num(top_metrics.get("gating_max_stall_ms"), 1),
            )
        )
        families = Counter(r["group"] for r in passing)
        family_text = ", ".join(
            f"{name}:{count}" for name, count in sorted(families.items(), key=lambda kv: (-kv[1], kv[0]))
        )
        recs.append(
            f"Passing strategy families: {family_text}. Prefer the top-ranked family and keep the exact arg string above for production hostlist groups."
        )
    elif results:
        top = results[0]
        top_metrics = top["metrics"]
        recs.append(
            "No candidate passed all gating targets. Closest candidate: {} [{}] args: {} "
            "(primary_failure={}, gating targets passed={}/{}).".format(
                top["id"], top["group"], top["args_string"] or "(no desync args)",
                top["primary_failure"], top_metrics.get("gating_targets_passed"),
                top_metrics.get("gating_targets"),
            )
        )
    if baseline is not None:
        parts = []
        for probe in baseline["probes"]:
            parts.append("{}={}".format(probe["target_id"], "pass" if probe["passed"] else probe["failure_class"]))
        recs.append("No-desync baseline result: " + ", ".join(parts) + ". Compare candidates against this to see whether desync helped.")

    media_available = bool((report.get("media") or {}).get("available"))
    if gating_counts.get("no_media_url", 0) or optional_counts.get("no_media_url", 0) or fs.get("by_class_all", {}).get("no_media_url", 0):
        media_error = (report.get("media") or {}).get("error")
        if media_available:
            late = (report.get("media") or {}).get("resolved_late_candidate")
            recs.append(
                "Some early candidates failed as no_media_url before a googlevideo media URL was resolved "
                f"(resolved late via candidate {late}); rerun --only on those candidates or pass --media-url/--test-url-file "
                "to evaluate them fairly. Local/YouTube bytes are never counted as foreign media."
            )
        else:
            recs.append(
                "No googlevideo media URL could be obtained; sustained media gates failed as no_media_url "
                f"({media_error or 'no resolver detail'}). Supply --media-url URL or --test-url-file FILE with a fresh "
                "Range-capable videoplayback URL, or allow innertube resolution. Local/YouTube bytes are never counted as foreign media."
            )
    if gating_counts.get("engine_startup_failure", 0) or gating_counts.get("engine_error", 0) or optional_counts.get("engine_startup_failure", 0):
        recs.append(
            "Engine startup/SOCKS errors observed: verify --engine PATH (build Vendor/byedpi with `make` on macOS/Linux), "
            "ensure candidate args are accepted and the port range is free; inspect startup_error/failure_detail. "
            "Engine startup failures are not DPI results."
        )
    engine_issues = [r for r in results if r.get("engine_issue")]
    if engine_issues:
        issue_ids = ", ".join(r["id"] for r in engine_issues[:5])
        if len(engine_issues) > 5:
            issue_ids += ", ..."
        recs.append(
            f"Engine exited unexpectedly during probes for {len(engine_issues)} candidate(s) ({issue_ids}); "
            "treat those results as engine errors rather than DPI evidence and verify ciadpi stability/args."
        )

    patterns = fs.get("comparison_patterns", {})
    foreign_fail_local_pass = sum(
        value for key, value in patterns.items()
        if key.startswith("foreign_") and not key.startswith("foreign_pass__") and key.endswith("__local_pass")
    )
    redirector_pass_media_fail = sum(
        value for key, value in patterns.items()
        if key.startswith("redirector_pass__foreign_") and key != "redirector_pass__foreign_pass"
    )

    if gating_counts.get("post_handshake_stall", 0):
        count = gating_counts["post_handshake_stall"]
        if ip_true > 0 and ip_true >= ip_false:
            recs.append(
                f"post_handshake_stall ({count} gating failures) is IP-specific for {ip_true} candidate(s): same SNI/path "
                "succeeds on local GGC while foreign media IPs stall/reset before required bytes. Recommend hybrid/partitioned "
                "routing: send foreign googlevideo IP ranges via external proxy/VPN/sing-box outbound and keep local GGC/direct; "
                "pure in-engine split/disorder/tlsrec families did not restore foreign sustained flow. If any candidates did pass, prefer their exact args."
            )
        else:
            recs.append(
                f"post_handshake_stall ({count} gating failures): TLS/HTTP succeeds but flow stalls/resets before required bytes. "
                "Next strategy family to try: tlsrec + split + disorder combinations and double-tlsrec aggressive candidates; "
                "run --full --limit N (optionally --only double_tlsrec,aggressive,triple) for the larger grid. If stalls occur only "
                "on foreign IPs while local GGC succeeds, recommend hybrid external proxy routing for those foreign IPs."
            )
    if gating_counts.get("reset_after_clienthello", 0):
        count = gating_counts["reset_after_clienthello"]
        extra = ""
        if ip_true > 0:
            extra = (" When resets occur only on foreign IPs while local GGC succeeds, treat as IP-level RST injection → "
                     "recommend external proxy/hybrid routing for those foreign IPs.")
        recs.append(
            f"reset_after_clienthello ({count} gating failures): TCP resets right after ClientHello indicate a protocol anomaly "
            "or active RST injection (OOB/URG or malformed segments often trigger this). OOB/disoob flags are excluded in this harness; "
            "if production recipes include --oob/--disoob, remove them and prefer tlsrec/split/disorder-only families." + extra
        )
    if gating_counts.get("clienthello_no_serverhello", 0):
        count = gating_counts["clienthello_no_serverhello"]
        if ip_true > 0 or foreign_fail_local_pass > 0:
            recs.append(
                f"clienthello_no_serverhello ({count} gating failures) with IP-specific evidence: same SNI/path gets no ServerHello "
                "on foreign IPs but succeeds on local GGC → SNI is acceptable and foreign media IPs are blocked/dropped. "
                "Recommend hybrid/external proxy routing for foreign googlevideo IPs instead of more in-engine TCP desync permutations."
            )
        elif redirector_pass_media_fail > 0:
            recs.append(
                f"clienthello_no_serverhello ({count} gating failures): redirector SNI works on foreign redirector IPs while the media "
                "hostname receives no ServerHello → SNI-specific blocking of the media hostname or its IP set. iOS-safe ciadpi flags "
                "cannot rotate SNI; recommend routing media via external proxy/hybrid or using a different front/endpoint."
            )
        else:
            recs.append(
                f"clienthello_no_serverhello ({count} gating failures): ClientHello gets no ServerHello (SNI drop or IP block). "
                "Compare redirector vs media SNI and foreign vs local GGC: if all foreign targets fail while local succeeds, expect "
                "IP-level blocking → hybrid/external proxy for foreign IPs; if everything including local fails, check baseline/network "
                "and try tlsrec-only or split families."
            )
    if gating_counts.get("throttled_low_throughput", 0):
        recs.append(
            f"throttled_low_throughput ({gating_counts['throttled_low_throughput']} gating failures): transfers reach the required bytes "
            "but post-512 KiB throughput is below --min-post512-mbps. This indicates shaping/throttling; prefer candidates with the highest "
            "gating_post512_mbps_min, try double_tlsrec/triple families via --full, and if all remain throttled recommend external "
            "proxy/alternate route. Use --min-post512-mbps 0 only for diagnosis."
        )
    if gating_counts.get("tls_alert_handshake_error", 0):
        recs.append(
            f"tls_alert_handshake_error ({gating_counts['tls_alert_handshake_error']} gating failures): TLS alert/certificate/handshake "
            "errors. Inspect first_bytes_hex and failure_detail (alert name, cert verify failure, non-TLS block page). --insecure is "
            "diagnostic only; if a middlebox substitutes certificates or returns alerts for all candidates, recommend external proxy."
        )
    if gating_counts.get("http_error", 0):
        recs.append(
            f"http_error ({gating_counts['http_error']} gating failures): TCP/TLS worked but the HTTP response was missing, malformed or "
            "the status was rejected. Check target config (path/Host/SNI/accept_status), the redirector status rule, or expiry/geo "
            "rejection of the media URL (retry with a fresh --media-url); inspect http_snippet."
        )
    if gating_counts.get("connect_timeout", 0) or gating_counts.get("tcp_refused_reset", 0):
        count = gating_counts.get("connect_timeout", 0) + gating_counts.get("tcp_refused_reset", 0)
        if ip_true > 0:
            recs.append(
                f"connect_timeout/tcp_refused_reset ({count} gating failures) with IP-specific evidence: TCP/SOCKS connect fails on "
                "foreign IPs while local GGC succeeds → IP-level blocking/unreachable route to foreign googlevideo ranges; "
                "recommend hybrid/external proxy routing for foreign IPs."
            )
        else:
            recs.append(
                f"connect_timeout/tcp_refused_reset ({count} gating failures): connect through engine/SOCKS failed. Verify the engine "
                "is listening, target fixed IPs are reachable and the port range is free; if failures are foreign-only while local "
                "succeeds, treat as IP-level block → external proxy/hybrid routing."
            )
    if gating_counts.get("config_error", 0):
        recs.append(
            f"config_error ({gating_counts['config_error']} gating failures): a target could not be resolved/configured; fix --target/--config "
            "fields (host, ips, sni, path, mode, accept_status)."
        )

    failing = [r for r in results if not r.get("overall_pass")]
    if failing:
        families_stats: Dict[str, Dict[str, Any]] = {}
        for result in failing:
            stats = families_stats.setdefault(result["group"], {
                "count": 0, "redirector_pass": 0, "tls_ok": 0,
                "max_bytes": 0, "max_post512": 0.0,
            })
            stats["count"] += 1
            for probe in result["probes"]:
                metrics = probe["metrics"]
                if probe["role"] == "redirector" and probe["passed"]:
                    stats["redirector_pass"] += 1
                if metrics.get("tls_version"):
                    stats["tls_ok"] += 1
                byte_count = metrics.get("bytes")
                if isinstance(byte_count, (int, float)):
                    stats["max_bytes"] = max(stats["max_bytes"], int(byte_count))
                mbps = metrics.get("post512_mbps")
                if isinstance(mbps, (int, float)):
                    stats["max_post512"] = max(stats["max_post512"], float(mbps))
        ranked_families = sorted(
            families_stats.items(),
            key=lambda kv: (-kv[1]["redirector_pass"], -kv[1]["tls_ok"], -kv[1]["max_bytes"],
                            -kv[1]["max_post512"], kv[0]),
        )
        if ranked_families:
            best_group, stats = ranked_families[0]
            recs.append(
                "Next strategy family to try (by partial progress among failing families): '{}' "
                "(redirector passes={}, TLS handshakes={}, max bytes={}, best post512={:.3f} Mbps). "
                "Run --full for the larger split/disorder/tlsrec/mod-http grid (cap with --limit) and --only to focus on a family.".format(
                    best_group, stats["redirector_pass"], stats["tls_ok"],
                    stats["max_bytes"], stats["max_post512"],
                )
            )
    if not passing:
        recs.append(
            "General family guidance when no candidate passes: (a) tlsrec-only and split+disorder+single-tlsrec families first; "
            "(b) double_tlsrec aggressive triples; (c) --full grid. OOB/disoob/fake/md5sig/tls-sni/ttl remain excluded for iOS ciadpi "
            "safety; do not reintroduce them based on resets. If the failure is IP-specific on foreign IPs only, in-engine TCP desync "
            "cannot fix an IP-level block — recommend external proxy/hybrid routing for those foreign IPs."
        )
    unique: List[str] = []
    for rec in recs:
        if rec not in unique:
            unique.append(rec)
    return unique


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def settings_dict(opts: argparse.Namespace) -> Dict[str, Any]:
    return {
        "test_timeout": opts.test_timeout,
        "head_timeout": opts.head_timeout,
        "startup_timeout": opts.startup_timeout,
        "stall_threshold": opts.stall_threshold,
        "min_bytes": opts.min_bytes,
        "request_bytes": opts.request_bytes,
        "min_post512_mbps": opts.min_post512_mbps,
        "insecure": bool(opts.insecure),
        "no_direct_resolve": bool(opts.no_direct_resolve),
        "resolver_timeout": opts.resolver_timeout,
        "resolver_deadline": opts.resolver_deadline,
        "direct_resolver_deadline": opts.direct_resolver_deadline,
        "candidate_resolve_attempts": opts.candidate_resolve_attempts,
        "redirector_host": opts.redirector_host,
        "redirector_attempts": opts.redirector_attempts,
        "media_ip_attempts": opts.media_ip_attempts,
        "local_attempts": opts.local_attempts,
        "local_sni": opts.local_sni,
        "video_ids": list(opts.video_ids),
        "youtube_check": bool(opts.youtube_check),
        "include_defaults": bool(opts.include_defaults),
    }


def build_dry_run_report(opts: argparse.Namespace, mode: str, counts: Dict[str, Any],
                         selected: Sequence[Candidate], targets: Sequence[TargetSpec],
                         exists: bool) -> Dict[str, Any]:
    sample_count = opts.sample if opts.sample is not None else 12
    samples = []
    for cand in selected[:sample_count]:
        samples.append({
            "id": cand.id, "name": cand.name, "group": cand.group,
            "args": list(cand.args), "args_string": cand.args_string(),
        })
    return {
        "dry_run": True,
        "schema": SCHEMA,
        "generated_at": utc_now_iso(),
        "mode": mode,
        "engine": {"path": opts.engine, "exists": bool(exists)},
        "ports": {"spec": opts.port, "range": [opts.port_start, opts.port_end]},
        "settings": settings_dict(opts),
        "candidate_counts": counts,
        "targets": [spec.to_dict() for spec in targets],
        "samples": samples,
        "excluded_flags": EXCLUDED_FLAGS,
        "excluded_note": EXCLUDED_NOTE,
        "note": "dry-run: no engine spawned and no network probes executed",
    }


def render_dry_run_text(dry: Dict[str, Any]) -> str:
    lines = [
        "=" * 78,
        "strategy_bench.py — DRY RUN (no engine spawned, no network probes executed)",
        "=" * 78,
    ]
    eng = dry.get("engine") or {}
    counts = dry.get("candidate_counts") or {}
    lines.append("mode: {}  engine: {} (found: {})".format(
        dry.get("mode"), eng.get("path"), eng.get("exists")))
    lines.append("ports: {} (range {})".format(
        (dry.get("ports") or {}).get("spec"), (dry.get("ports") or {}).get("range")))
    lines.append(
        "candidates: generated={} unique (skipped_duplicates={}) after_only={} after_cap={} selected={} cap={} limit={}".format(
            counts.get("generated"), counts.get("skipped_duplicates"), counts.get("after_only"),
            counts.get("after_cap"), counts.get("selected"), counts.get("cap"),
            counts.get("limit") or "none",
        )
    )
    groups = counts.get("groups_selected") or {}
    lines.append("selected groups: " + (", ".join(f"{k}={v}" for k, v in groups.items()) or "(none)"))
    lines.append("")
    lines.append("TARGETS")
    lines.append("-------")
    for target in dry.get("targets", []):
        role_txt = "GATING" if target.get("gating") else "diagnostic"
        use_media = " (host/SNI/path from media URL)" if target.get("use_media_url") else ""
        lines.append("- {} [{}/{}/{}]: sni={!r} host_header={!r} port={} path={!r} ips={} attempts={} accept={}{}".format(
            target.get("id"), target.get("role"), target.get("mode"), role_txt,
            target.get("sni"), target.get("host_header"), target.get("port"),
            target.get("path"), target.get("ips"), target.get("attempts"),
            target.get("accept_status") or "default", use_media,
        ))
        if target.get("config_error"):
            lines.append("    config_error: {}".format(target.get("config_error")))
    lines.append("")
    lines.append("SAMPLE CANDIDATES (first {} of {})".format(len(dry.get("samples", [])), counts.get("selected")))
    lines.append("--------------------------------------------------")
    for idx, sample in enumerate(dry.get("samples", []), 1):
        args_text = sample.get("args_string") or "(no desync args)"
        lines.append("{:>3}. [{}] {} ({})".format(idx, sample.get("group"), args_text, sample.get("id")))
    lines.append("")
    lines.append("Excluded candidate flags: " + ", ".join(dry.get("excluded_flags", [])))
    lines.append(dry.get("excluded_note", ""))
    lines.append("")
    return "\n".join(lines)


def render_text(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("=" * 78)
    lines.append("strategy_bench.py — iOS-safe ciadpi DPI strategy benchmark / diagnosis harness")
    lines.append("=" * 78)
    eng = report.get("engine") or {}
    lines.append("generated: {}  mode: {}  schema: {}".format(
        report.get("generated_at"), report.get("mode"), report.get("schema")))
    lines.append("engine: {}  resolved: {}  base_cmd: {} <candidate args>".format(
        eng.get("path"), eng.get("resolved_path") or "n/a",
        " ".join(eng.get("base_args") or [])))
    ports = report.get("ports") or {}
    lines.append("ports: {}  range: {}".format(ports.get("spec"), ports.get("range")))
    counts = report.get("candidate_counts") or {}
    lines.append(
        "candidates: generated={} after_only={} after_cap={} selected={} executed={} cap={} limit={} skipped_duplicates={}".format(
            counts.get("generated"), counts.get("after_only"), counts.get("after_cap"),
            counts.get("selected"), counts.get("executed"), counts.get("cap"),
            counts.get("limit") or "none", counts.get("skipped_duplicates")))
    settings = report.get("settings") or {}
    lines.append(
        "probe settings: min_bytes={} request_bytes={} stall_threshold={}s min_post512_mbps={} test_timeout={}s head_timeout={}s insecure={} youtube_check={}".format(
            settings.get("min_bytes"), settings.get("request_bytes"),
            settings.get("stall_threshold"), settings.get("min_post512_mbps"),
            settings.get("test_timeout"), settings.get("head_timeout"),
            settings.get("insecure"), settings.get("youtube_check")))
    lines.append("")

    lines.append("MEDIA SOURCE")
    lines.append("------------")
    media = report.get("media") or {}
    if media.get("available"):
        lines.append(
            "source={} host={} port={} video_id={} itag={} mime={} content_length={} client={} resolved_via_port={}".format(
                media.get("source"), media.get("host"), media.get("port"),
                media.get("video_id"), media.get("itag"), media.get("mime"),
                media.get("content_length"), media.get("client_name"),
                media.get("resolved_via_port")))
        url = media.get("url") or ""
        lines.append("url: {}".format(url[:240] + ("..." if len(url) > 240 else "")))
    else:
        lines.append("unavailable: {}".format(media.get("error") or "no media URL resolved"))
    if media.get("resolution_log"):
        lines.append("resolution attempts: {} (full log in JSON)".format(len(media["resolution_log"])))
    lines.append("")

    lines.append("TARGETS")
    lines.append("-------")
    for target in report.get("targets", []):
        role_txt = "GATING" if target.get("gating") else "diagnostic"
        ips = target.get("ips") or []
        ips_txt = ",".join(str(ip) for ip in ips[:4])
        if len(ips) > 4:
            ips_txt += ",...(+{})".format(len(ips) - 4)
        lines.append(
            "- {} [{}/{}/{}]: sni={!r} host_header={!r} port={} path={!r} ips=[{}] attempts={} accept={} source={}".format(
                target.get("id"), target.get("role"), target.get("mode"), role_txt,
                target.get("sni"), target.get("host_header"), target.get("port"),
                target.get("path"), ips_txt, target.get("attempts"),
                target.get("accept_status") or "default", target.get("source")))
        if target.get("use_media_url"):
            lines.append("    (host/SNI/path/port are taken from the resolved media URL at probe time)")
        if target.get("config_error"):
            lines.append("    config_error: {}".format(target.get("config_error")))
    lines.append("")

    lines.append("RANKED RESULTS")
    lines.append("==============")
    for result in report.get("results", []):
        status = "PASS" if result.get("overall_pass") else "FAIL"
        args_text = result.get("args_string") or "(no desync args)"
        lines.append("#{} {}  args: {}   [{} | group={}]".format(
            result.get("rank"), status, args_text, result.get("id"), result.get("group")))
        lines.append(
            "    duration={}ms startup={}ms gate={} foreign_gate={} primary_failure={}".format(
                fmt_num(result.get("duration_ms"), 1), fmt_num(result.get("startup_ms"), 1),
                "PASS" if result.get("overall_pass") else "FAIL",
                "PASS" if result.get("foreign_gate_pass") else "FAIL",
                result.get("primary_failure")))
        if result.get("startup_error"):
            lines.append("    startup_error: {}".format(result.get("startup_error")))
        if result.get("engine_issue"):
            lines.append("    engine_issue: engine exited during probes rc={}".format(result.get("engine_returncode")))
        for probe in result.get("probes", []):
            tid = str(probe.get("target_id", ""))
            pstat = "PASS" if probe.get("passed") else "FAIL"
            metrics = probe.get("metrics") or {}
            if not probe.get("attempts") and probe.get("failure_class") in (
                    "no_media_url", "config_error", "engine_startup_failure"):
                lines.append("    {:<14} {} class={} detail={}".format(
                    tid, pstat, probe.get("failure_class"), probe.get("failure_detail")))
                continue
            bits = ["class={}".format(probe.get("failure_class"))]
            if metrics.get("status") is not None:
                bits.append("status={}".format(metrics.get("status")))
            if metrics.get("tls_version"):
                bits.append("tls={}".format(metrics.get("tls_version")))
            bits.append("ip={}".format(probe.get("ip") or "n/a"))
            bits.append("tried={}".format(probe.get("attempts_count")))
            if metrics.get("ttfb_ms") is not None:
                bits.append("ttfb={}ms".format(fmt_num(metrics.get("ttfb_ms"), 1)))
            if metrics.get("body_ttfb_ms") is not None:
                bits.append("body_ttfb={}ms".format(fmt_num(metrics.get("body_ttfb_ms"), 1)))
            if probe.get("mode") == "sustained":
                bits.append("bytes={}/{}".format(
                    metrics.get("bytes", 0), metrics.get("min_bytes", settings.get("min_bytes"))))
                if metrics.get("post512_mbps") is not None:
                    bits.append("post512={}Mbps".format(fmt_num(metrics.get("post512_mbps"), 3)))
                bits.append("max_stall={}ms".format(fmt_num(metrics.get("max_stall_ms", 0.0), 1)))
                bits.append("resets={}".format(metrics.get("resets", 0)))
            bits.append("total={}ms".format(fmt_num(metrics.get("total_ms"), 1)))
            first_hex_tokens = (metrics.get("first_bytes_hex") or "").split()
            if first_hex_tokens:
                first_short = " ".join(first_hex_tokens[:12])
                if len(first_hex_tokens) > 12:
                    first_short += " ..."
            else:
                first_short = "(none)"
            bits.append("first_bytes=[{}]".format(first_short))
            lines.append("    {:<14} {} {}".format(tid, pstat, " ".join(bits)))
            if not probe.get("passed") and probe.get("failure_detail"):
                lines.append("        detail: {}".format(probe.get("failure_detail")))
            if metrics.get("http_snippet"):
                lines.append("        http_snippet: {}".format(str(metrics.get("http_snippet"))[:160]))
            if int(probe.get("attempts_count", 0) or 0) > 1:
                attempt_bits = []
                for attempt in probe.get("attempts", []):
                    attempt_bits.append("{}={}".format(attempt.get("ip"), attempt.get("failure_class")))
                lines.append("        attempts: " + "; ".join(attempt_bits))
        diagnosis = result.get("diagnosis") or {}
        lines.append("    diagnosis: ip_specific={} — {}".format(
            diagnosis.get("ip_specific"), diagnosis.get("summary")))
        for note in diagnosis.get("notes", []):
            lines.append("      note: {}".format(note))
        if not result.get("overall_pass") and result.get("gating_failures"):
            fail_bits = []
            for item in result["gating_failures"]:
                fail_bits.append("{}={} ({})".format(
                    item.get("target_id"), item.get("failure_class"), item.get("failure_detail")))
            lines.append("    gating_failures: " + "; ".join(fail_bits))
        lines.append("")

    lines.append("BEST")
    lines.append("====")
    best = report.get("best")
    if best:
        lines.append("id: {}  group: {}  overall_pass={}  primary_failure={}".format(
            best.get("id"), best.get("group"), best.get("overall_pass"), best.get("primary_failure")))
        exact = best.get("args_string") or ""
        lines.append("best exact custom string: {}".format(
            exact if exact else "(empty: no desync flags, baseline)"))
    else:
        lines.append("(no results)")
    lines.append("")

    lines.append("FAILURE CAUSE SUMMARY")
    lines.append("=====================")
    fs = report.get("failure_summary") or {}
    lines.append("candidates: total={} passed={} failed={}".format(
        fs.get("candidates_total"), fs.get("candidates_passed"), fs.get("candidates_failed")))
    primary = fs.get("primary_failure_by_candidate") or {}
    lines.append("primary failure per candidate: " + (", ".join(f"{k}={v}" for k, v in primary.items()) or "(none)"))
    gating_classes = fs.get("by_class_gating") or {}
    lines.append("gating failure classes: " + (", ".join(f"{k}={v}" for k, v in gating_classes.items()) or "(none)"))
    optional_classes = fs.get("by_class_optional") or {}
    lines.append("diagnostic failure classes: " + (", ".join(f"{k}={v}" for k, v in optional_classes.items()) or "(none)"))
    ip_counts = fs.get("ip_specificity") or {}
    lines.append("IP-specificity counts (true/false/null): " + ", ".join(f"{k}={v}" for k, v in ip_counts.items()))
    patterns = fs.get("comparison_patterns") or {}
    if patterns:
        lines.append("same-SNI/IP comparison patterns: " + ", ".join(f"{k}={v}" for k, v in patterns.items()))
    lines.append("by target:")
    for tid, info in (fs.get("by_target") or {}).items():
        role_txt = "gating" if info.get("gating") else "diagnostic"
        class_text = ", ".join(f"{k}={v}" for k, v in (info.get("classes") or {}).items()) or "(none)"
        lines.append("  - {} [{}/{}/{}]: passed={} failed={} classes: {}".format(
            tid, info.get("role"), info.get("mode"), role_txt,
            info.get("passed"), info.get("failed"), class_text))
    lines.append("")

    lines.append("SUGGESTED NEXT STRATEGY FAMILY / DIAGNOSIS")
    lines.append("===========================================")
    for rec in report.get("recommendations", []):
        lines.append("- " + rec)
    lines.append("")

    lines.append("TAXONOMY (failure_class labels)")
    lines.append("--------------------------------")
    for cls, info in (report.get("taxonomy") or {}).items():
        lines.append("  {} ({}): {}".format(cls, info.get("label"), info.get("meaning")))
    lines.append("")
    lines.append("Excluded candidate flags (iOS-safe by design): " + ", ".join(report.get("excluded_flags", [])))
    lines.append(report.get("excluded_note", ""))
    lines.append("")
    return "\n".join(lines)


def compute_output_plan(args: argparse.Namespace) -> Tuple[str, Optional[str], str]:
    stdout_fmt = args.format or "txt"
    out_path: Optional[str] = None
    file_fmt: Optional[str] = None
    if args.output:
        value = args.output.strip()
        low = value.lower()
        if low in ("json", "txt", "text"):
            stdout_fmt = "json" if low == "json" else "txt"
        else:
            out_path = value
            if low.endswith(".json"):
                file_fmt = "json"
            elif low.endswith((".txt", ".text", ".log")):
                file_fmt = "txt"
            else:
                file_fmt = stdout_fmt
    if file_fmt is None:
        file_fmt = stdout_fmt
    return stdout_fmt, out_path, file_fmt


def emit_reports(stdout_fmt: str, out_path: Optional[str], file_fmt: str,
                 text_report: str, json_report: Dict[str, Any]) -> None:
    if not text_report.endswith("\n"):
        text_report += "\n"
    if stdout_fmt == "json":
        sys.stdout.write(json.dumps(json_report, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(text_report)
    sys.stdout.flush()
    if out_path:
        if file_fmt == "json":
            content = json.dumps(json_report, indent=2, ensure_ascii=False) + "\n"
        else:
            content = text_report
        try:
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write(content)
        except OSError as exc:
            raise ConfigError(f"cannot write --output {out_path}: {exc}")
        log(f"wrote {file_fmt} report to {out_path}")


# ---------------------------------------------------------------------------
# CLI and main run loop
# ---------------------------------------------------------------------------

EPILOG_TEXT = """\
examples:
  python3 scripts/strategy_bench.py --dry-run --quick
  python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --port 10950-10960 --quick --output report.json
  python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --full --only double_tlsrec,aggressive --limit 80
  python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --media-url 'https://rr1---sn-....googlevideo.com/videoplayback?...' --quick
  python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --youtube-check --quick --format json
  python3 scripts/strategy_bench.py --no-default-targets --target 'example.com:443;sni=example.com;ips=203.0.113.10;path=/generate_204;mode=head;gate=1;status=200,204'
  python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --config targets.json --no-default-targets --output JSON

target spec (--target): fields separated by ';', first field may be host[:port]:
  host=HOST[:PORT]; id=NAME; sni=HOST (sni= disables SNI); ips=IP1|IP2|IPRANGE;
  path=/...; host_header=HOST; mode=head|sustained; gate=1|0; attempts=N;
  accept_status=200,204; insecure=0|1; headers via JSON config only.

The report ranks candidates, lists per-target failure classes with first server
bytes, diagnoses whether failures are IP-specific (same SNI vs foreign/local
IPs), summarizes failure causes and suggests the next strategy family/routing.
Exit codes: 0 = at least one candidate passed (or --dry-run), 1 = completed
with no passing candidate, 2 = config/engine preflight error, 130 = interrupted.
"""


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="strategy_bench.py",
        description=("Standalone macOS/Linux DPI diagnosis/refinement harness for iOS-safe "
                     "ciadpi (byedpi) TCP strategies: googlevideo redirector, foreign sustained "
                     "media, local GGC diagnostics and arbitrary custom targets."),
        epilog=EPILOG_TEXT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    eng = parser.add_argument_group("engine and run control")
    eng.add_argument("--engine", default=DEFAULT_ENGINE, metavar="PATH",
                     help="ciadpi binary (default: ciadpi from PATH; build Vendor/byedpi with `make`)")
    eng.add_argument("--port", default="1080", metavar="PORT[-PORT]",
                     help="local SOCKS port or inclusive range (default: 1080)")
    eng.add_argument("--startup-timeout", type=float, default=5.0, metavar="SEC",
                     help="engine listen readiness timeout (default: 5)")
    eng.add_argument("--test-timeout", type=float, default=35.0, metavar="SEC",
                     help="per-attempt timeout for sustained probes (default: 35)")
    eng.add_argument("--head-timeout", type=float, default=8.0, metavar="SEC",
                     help="per-attempt timeout for head probes (default: 8; 0 = use --test-timeout)")
    eng.add_argument("--dry-run", action="store_true",
                     help="print candidate counts, groups, targets and sample args without spawning the engine")
    eng.add_argument("--output", metavar="PATH|json|txt",
                     help="write the report to PATH (format from extension) or set stdout format with literal json/txt")
    eng.add_argument("--format", choices=("txt", "json"), default=None,
                     help="stdout report format (default: txt; progress logs go to stderr)")
    eng.add_argument("--quiet", action="store_true", help="suppress progress logs on stderr")

    cand = parser.add_argument_group("candidate selection")
    mode_group = cand.add_mutually_exclusive_group()
    mode_group.add_argument("--quick", action="store_true",
                            help="curated built-in recipes + aggressive googlevideo candidates (fast)")
    mode_group.add_argument("--full", action="store_true",
                            help="larger split/disorder/tlsrec/mod-http grid (use --limit/--only)")
    cand.add_argument("--only", metavar="PAT[,PAT...]",
                      help="filter candidates by case-insensitive substring or regex over id/name/group/args")
    cand.add_argument("--limit", type=int, default=0, metavar="N",
                      help="execute at most N selected candidates (0 = no limit)")
    cand.add_argument("--max-candidates", type=int, default=None, metavar="N",
                      help="cap generated candidates after --only (defaults: quick=48, standard=330, full=3000)")
    cand.add_argument("--sample", type=int, default=12, metavar="N",
                      help="number of sample candidates to print in --dry-run (default: 12)")

    probe = parser.add_argument_group("probe settings")
    probe.add_argument("--request-bytes", type=int, default=DEFAULT_REQUEST_BYTES, metavar="N",
                       help="Range request size for sustained probes (default: 4194304)")
    probe.add_argument("--min-bytes", type=int, default=DEFAULT_MIN_BYTES, metavar="N",
                       help="minimum bytes required for a sustained pass (default: 3145728 = 3 MiB)")
    probe.add_argument("--stall-threshold", type=float, default=2.0, metavar="SEC",
                       help="max gap between body chunks before post_handshake_stall; 0 disables (default: 2)")
    probe.add_argument("--min-post512-mbps", type=float, default=1.5, metavar="MBPS",
                       help="minimum sustained Mbps after the first 512 KiB; 0 disables (default: 1.5)")
    probe.add_argument("--insecure", action="store_true",
                       help="disable TLS certificate verification for all targets (diagnosis only)")
    probe.add_argument("--youtube-check", action="store_true",
                       help="add optional www.youtube.com/generate_204 head probe (diagnostic, non-gating)")

    media = parser.add_argument_group("media URL resolution (googlevideo sustained probes)")
    media.add_argument("--media-url", action="append", default=None, metavar="URL",
                       help="explicit https googlevideo videoplayback URL (repeatable; first is used)")
    media.add_argument("--test-url-file", default=None, metavar="FILE",
                       help="file with media URLs (one per line, # comments) and optional key=value overrides")
    media.add_argument("--video-id", action="append", default=None, metavar="ID",
                       help="YouTube video ID(s) for the innertube resolver (repeatable/comma-separated)")
    media.add_argument("--no-direct-resolve", action="store_true",
                       help="do not fall back to direct innertube resolution if engine-proxy resolution fails")
    media.add_argument("--resolver-timeout", type=float, default=8.0, metavar="SEC",
                       help="per-attempt innertube resolver timeout (default: 8)")
    media.add_argument("--resolver-deadline", type=float, default=20.0, metavar="SEC",
                       help="overall engine-proxy resolver deadline (default: 20)")
    media.add_argument("--direct-resolver-deadline", type=float, default=8.0, metavar="SEC",
                       help="overall direct resolver deadline (default: 8)")
    media.add_argument("--candidate-resolve-attempts", type=int, default=5, metavar="N",
                       help="if initial URL resolution fails, try via up to N candidate engines (0 disables; default: 5)")

    ep = parser.add_argument_group("built-in endpoint defaults (Pushkino googlevideo + local GGC scenario)")
    ep.add_argument("--redirector-ip", action="append", default=None, metavar="IPS",
                    help="redirector probe fixed IPv4 list/ranges (default: 142.251.150.17..142.251.157.17)")
    ep.add_argument("--media-ip", action="append", default=None, metavar="IPS",
                    help="foreign media fixed IPv4 list (default: 74.125.110.138/170/166, 173.194.164.82, 173.194.187.198, 80.77.175.44/45)")
    ep.add_argument("--local-ggc-ip", action="append", default=None, metavar="IPS",
                    help="local GGC fixed IPv4 list (default: 188.191.127.12,188.191.127.13)")
    ep.add_argument("--redirector-host", default=None, metavar="HOST",
                    help="SNI/Host for redirector probe (default: redirector.googlevideo.com)")
    ep.add_argument("--local-sni", default=None, metavar="HOST",
                    help="override SNI/Host for local GGC probe (default: resolved media URL hostname)")
    ep.add_argument("--redirector-attempts", type=int, default=None, metavar="N",
                    help="redirector IPs tried until pass; 0=all (default: 3)")
    ep.add_argument("--media-ip-attempts", type=int, default=None, metavar="N",
                    help="foreign media IPs tried until pass; 0=all (default: 2)")
    ep.add_argument("--local-attempts", type=int, default=None, metavar="N",
                    help="local GGC IPs tried until pass; 0=all (default: 0=all)")

    tg = parser.add_argument_group("general targets / JSON config")
    tg.add_argument("--config", "--targets-file", dest="config", default=None, metavar="JSON",
                    help="JSON config with targets and optional endpoint/media overrides")
    tg.add_argument("--target", dest="target_strings", action="append", default=None, metavar="SPEC",
                    help="custom target spec separated by ';' (see epilog)")
    tg.add_argument("--no-default-targets", action="store_true",
                    help="disable built-in redirector/foreign_media/local_ggc targets (use with --target/--config)")
    return parser.parse_args(argv)


def first_nonempty(*values: Any) -> Any:
    for value in values:
        if value is None:
            continue
        if isinstance(value, (str, list, tuple, dict)) and len(value) == 0:
            continue
        return value
    return None


def cfg_any(config: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in config and config[key] is not None:
            return config[key]
    return None


def first_bool(cli_value: bool, cfg_value: Any, tf_value: Any, name: str) -> bool:
    if cli_value:
        return True
    if cfg_value is not None:
        return parse_bool(cfg_value, f"config {name}")
    if tf_value is not None:
        return parse_bool(tf_value, f"test-url-file {name}")
    return False


def flatten_urls(value: Any) -> List[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple)) else [value]
    out: List[str] = []
    for item in items:
        if item is None:
            continue
        text = str(item).strip()
        if not text:
            continue
        for part in text.split():
            if part:
                out.append(part)
    return out


def run(args: argparse.Namespace) -> int:
    mode = "quick" if args.quick else ("full" if args.full else "standard")

    if args.startup_timeout <= 0:
        raise ConfigError("--startup-timeout must be > 0")
    if args.test_timeout <= 0:
        raise ConfigError("--test-timeout must be > 0")
    if args.head_timeout < 0:
        raise ConfigError("--head-timeout must be >= 0")
    if args.resolver_timeout <= 0 or args.resolver_deadline <= 0 or args.direct_resolver_deadline <= 0:
        raise ConfigError("resolver timeouts/deadlines must be > 0")
    if args.request_bytes < 1 or args.min_bytes < 1:
        raise ConfigError("--request-bytes and --min-bytes must be positive")
    if args.request_bytes < args.min_bytes:
        raise ConfigError("--request-bytes must be >= --min-bytes")
    if args.min_bytes <= STREAM_PREFIX_BYTES and args.min_post512_mbps > 0:
        raise ConfigError(
            "--min-bytes must exceed 524288 when --min-post512-mbps > 0 "
            "(needed to measure throughput after the first 512 KiB)"
        )
    if args.stall_threshold < 0:
        raise ConfigError("--stall-threshold must be >= 0")
    if args.min_post512_mbps < 0:
        raise ConfigError("--min-post512-mbps must be >= 0")
    if args.limit < 0:
        raise ConfigError("--limit must be >= 0")
    if args.max_candidates is not None and args.max_candidates <= 0:
        raise ConfigError("--max-candidates must be > 0")
    if args.sample < 0:
        raise ConfigError("--sample must be >= 0")
    if args.candidate_resolve_attempts < 0:
        raise ConfigError("--candidate-resolve-attempts must be >= 0")
    port_start, port_end = parse_port_spec(args.port)

    config = load_json_config(args.config) if args.config else {}
    if args.test_url_file:
        test_urls, test_cfg = parse_test_url_file(args.test_url_file)
    else:
        test_urls, test_cfg = [], {}

    opts = args
    opts.port_start = port_start
    opts.port_end = port_end
    opts.mode = mode

    opts.redirector_host = str(first_nonempty(
        args.redirector_host, config.get("redirector_host"),
        test_cfg.get("redirector_host"), DEFAULT_REDIRECTOR_HOST,
    ))
    opts.redirector_ips = parse_ip_list(first_nonempty(
        args.redirector_ip, cfg_any(config, "redirector_ips", "redirector_ip"),
        test_cfg.get("redirector_ips") or test_cfg.get("redirector_ip"),
        DEFAULT_REDIRECTOR_IP_SPEC,
    ), "redirector IPs")
    opts.media_ips = parse_ip_list(first_nonempty(
        args.media_ip, cfg_any(config, "media_ips", "media_ip"),
        test_cfg.get("media_ips") or test_cfg.get("media_ip"),
        DEFAULT_MEDIA_IP_SPEC,
    ), "foreign media IPs")
    opts.local_ggc_ips = parse_ip_list(first_nonempty(
        args.local_ggc_ip, cfg_any(config, "local_ggc_ips", "local_ggc_ip"),
        test_cfg.get("local_ggc_ips") or test_cfg.get("local_ggc_ip"),
        DEFAULT_LOCAL_GGC_IP_SPEC,
    ), "local GGC IPs")
    local_sni = first_nonempty(args.local_sni, config.get("local_sni"), test_cfg.get("local_sni"))
    opts.local_sni = str(local_sni).strip() if local_sni is not None else None
    if opts.local_sni == "":
        opts.local_sni = None

    opts.redirector_attempts = coerce_int(first_nonempty(
        args.redirector_attempts, config.get("redirector_attempts"),
        test_cfg.get("redirector_attempts"), 3,
    ), "--redirector-attempts", 0)
    opts.media_ip_attempts = coerce_int(first_nonempty(
        args.media_ip_attempts, config.get("media_ip_attempts"),
        test_cfg.get("media_ip_attempts"), 2,
    ), "--media-ip-attempts", 0)
    opts.local_attempts = coerce_int(first_nonempty(
        args.local_attempts, config.get("local_attempts"),
        test_cfg.get("local_attempts"), 0,
    ), "--local-attempts", 0)
    opts.youtube_check = first_bool(args.youtube_check, config.get("youtube_check"),
                                    test_cfg.get("youtube_check"), "youtube_check")
    opts.insecure = first_bool(args.insecure, config.get("insecure"),
                               test_cfg.get("insecure"), "insecure")

    if args.no_default_targets:
        opts.include_defaults = False
    elif config.get("include_defaults") is not None:
        opts.include_defaults = parse_bool(config["include_defaults"], "config include_defaults")
    elif test_cfg.get("include_defaults") is not None:
        opts.include_defaults = parse_bool(test_cfg["include_defaults"], "test-url-file include_defaults")
    else:
        opts.include_defaults = True

    raw_video_ids = args.video_id
    if raw_video_ids is None:
        raw_video_ids = cfg_any(config, "video_ids")
    if raw_video_ids is None:
        raw_video_ids = test_cfg.get("video_ids")
    video_ids = flatten_str_list(raw_video_ids) if raw_video_ids is not None else []
    if not video_ids:
        video_ids = list(DEFAULT_VIDEO_IDS)
    for video_id in video_ids:
        if not re.match(r"^[A-Za-z0-9_-]{3,}$", video_id):
            raise ConfigError(f"invalid YouTube video id {video_id!r}")
    opts.video_ids = video_ids

    media_source: Optional[str] = None
    raw_media_urls: List[str] = []
    if args.media_url:
        raw_media_urls = flatten_urls(args.media_url)
        media_source = "--media-url"
    elif test_urls:
        raw_media_urls = flatten_urls(test_urls)
        media_source = "--test-url-file"
    else:
        cfg_urls = cfg_any(config, "media_urls", "media_url")
        if cfg_urls is not None:
            raw_media_urls = flatten_urls(cfg_urls)
            media_source = "config"
    opts.media_url_pre = None
    opts.media_source = media_source
    if raw_media_urls:
        for url_text in raw_media_urls:
            validate_media_url(url_text, media_source or "media URL")
        if len(raw_media_urls) > 1:
            log(f"using first of {len(raw_media_urls)} media URLs from {media_source}")
        opts.media_url_pre = raw_media_urls[0]

    stdout_fmt, out_path, file_fmt = compute_output_plan(args)

    opts.target_strings = args.target_strings or []
    targets = build_targets(opts, config)

    builder = generate_candidates(mode)
    all_candidates = builder.items
    only_filtered = filter_candidates(all_candidates, args.only)
    cap = args.max_candidates if args.max_candidates is not None else CANDIDATE_CAPS[mode]
    capped = only_filtered[:cap]
    limit = args.limit if args.limit is not None else 0
    selected = capped[:limit] if limit > 0 else capped
    if not selected:
        raise ConfigError("no candidates selected after --only/--limit/--max-candidates")
    counts: Dict[str, Any] = {
        "generated": len(all_candidates),
        "skipped_duplicates": builder.skipped_duplicates,
        "after_only": len(only_filtered),
        "cap": cap,
        "after_cap": len(capped),
        "limit": limit,
        "selected": len(selected),
        "executed": 0,
        "groups_generated": dict(sorted(Counter(c.group for c in all_candidates).items())),
        "groups_selected": dict(sorted(Counter(c.group for c in selected).items())),
    }
    log("candidates: generated={} (unique; skipped_duplicates={}) after_only={} after_cap={} (mode={}, cap={}) selected={}".format(
        counts["generated"], counts["skipped_duplicates"], counts["after_only"],
        counts["after_cap"], mode, cap, counts["selected"]) + (f" limit={limit}" if limit else ""))
    if len(only_filtered) < len(all_candidates):
        log(f"--only filter: {len(all_candidates)} -> {len(only_filtered)}")
    if len(capped) < len(only_filtered):
        log(f"candidate cap applied: {len(only_filtered)} -> {len(capped)} (raise --max-candidates to generate more)")
    if limit and len(selected) < len(capped):
        log(f"--limit applied: {len(capped)} -> {len(selected)}")

    if args.dry_run:
        dry = build_dry_run_report(opts, mode, counts, selected, targets, engine_exists(args.engine))
        emit_reports(stdout_fmt, out_path, file_fmt, render_dry_run_text(dry), dry)
        return 0

    engine_exe = resolve_engine_path(args.engine, dry_run=False)
    if not os.access(engine_exe, os.X_OK):
        raise ConfigError(f"engine is not executable: {engine_exe}")

    contexts = make_ssl_contexts()
    media_info: Optional[MediaInfo] = None
    media_error: Optional[str] = None
    media_log: List[Dict[str, Any]] = []
    resolved_late_candidate: Optional[str] = None
    if opts.media_url_pre:
        media_info = media_info_from_url(
            opts.media_url_pre, opts.media_source or "media-url", opts.media_source or "media URL")
    need_media = any(spec.use_media_url for spec in targets)
    log(f"engine: {engine_exe}; targets: {', '.join(spec.id for spec in targets)}; need_media={need_media}")

    runner = EngineRunner(opts, engine_exe)
    preflight_candidate = Candidate(id="_preflight", name="engine preflight", group="preflight", args=())
    try:
        preflight = runner.start(preflight_candidate)
    except EngineStartError as exc:
        raise ConfigError(f"engine preflight failed ({exc.reason}): {exc.detail}")
    try:
        if need_media and media_info is None:
            log("resolving googlevideo media URL via baseline engine proxy "
                f"(direct fallback={'off' if opts.no_direct_resolve else 'on'})...")
            media_info, media_error, media_log = resolve_media_initial(opts, contexts, preflight.port)
            if media_info is not None:
                log(f"media URL resolved: host={media_info.host} itag={media_info.itag} source={media_info.source}")
            else:
                log(f"media URL resolution failed: {media_error}")
    finally:
        preflight.stop()

    results: List[Dict[str, Any]] = []
    executed = 0
    candidate_resolve_attempts_done = 0
    target_total = len(selected)
    for index, cand in enumerate(selected, 1):
        cand_started = time.monotonic()
        session: Optional[EngineSession] = None
        startup_ms: Optional[float] = None
        startup_error: Optional[str] = None
        probe_dicts: List[Dict[str, Any]] = []
        engine_cmd = runner.base_cmd(runner.ports[runner.next_index % len(runner.ports)], cand)
        engine_rc: Optional[int] = None
        engine_issue = False
        try:
            try:
                session = runner.start(cand)
            except EngineStartError as exc:
                startup_error = f"{exc.reason}: {exc.detail}"
                for spec in targets:
                    probe_dicts.append(make_skipped_probe_dict(spec, "engine_startup_failure", startup_error, opts))
                log(f"[{index}/{target_total}] {cand.id}: engine startup failed ({exc.reason})")
            else:
                startup_ms = session.startup_ms
                engine_cmd = session.cmd
                if (media_info is None and need_media and
                        candidate_resolve_attempts_done < opts.candidate_resolve_attempts and
                        cand.id != "baseline"):
                    candidate_resolve_attempts_done += 1
                    log(f"media URL unavailable; trying innertube resolution through candidate port {session.port} "
                        f"({candidate_resolve_attempts_done}/{opts.candidate_resolve_attempts})")
                    media_try, media_try_error, media_try_log = resolve_media_route(
                        opts, contexts, session.port, opts.resolver_deadline, f"candidate:{cand.id}")
                    media_log.extend(media_try_log)
                    if media_try is not None:
                        media_try.source = "innertube-candidate"
                        media_info = media_try
                        media_error = None
                        resolved_late_candidate = cand.id
                        log(f"media URL resolved via candidate {cand.id}: host={media_try.host} itag={media_try.itag}")
                    else:
                        media_error = f"{media_error or 'no media URL'}; via candidate {cand.id}: {media_try_error}"
                for spec in targets:
                    if spec.config_error:
                        probe_dicts.append(make_skipped_probe_dict(spec, "config_error", spec.config_error, opts))
                        continue
                    runtime, fail_class, fail_detail = resolve_runtime_target(spec, opts, media_info)
                    if runtime is None:
                        detail = fail_detail or "target resolution failed"
                        if fail_class == "no_media_url" and media_error:
                            detail = f"{detail}; resolver: {media_error}"
                        probe_dicts.append(make_skipped_probe_dict(
                            spec, fail_class or "config_error", detail, opts))
                        continue
                    probe_result = probe_target(runtime, "127.0.0.1", session.port, opts, contexts)
                    probe_dicts.append(probe_result.to_dict())
                rc_before_stop = session.poll()
                if rc_before_stop is not None:
                    engine_rc = rc_before_stop
                    engine_issue = True
        finally:
            if session is not None:
                session.stop()
        duration_ms = round2((time.monotonic() - cand_started) * 1000.0)
        result = build_candidate_result(
            cand, engine_cmd, startup_error is None, startup_ms, startup_error,
            probe_dicts, duration_ms, engine_rc, engine_issue)
        results.append(result)
        executed += 1
        status_text = "PASS" if result["overall_pass"] else "FAIL"
        log(f"[{index}/{target_total}] {cand.id}: {status_text} primary={result['primary_failure']} "
            f"args={cand.args_string() or '(no desync args)'}")

    counts["executed"] = executed
    ranked_base = sorted(results, key=compute_rank_key)
    ranked: List[Dict[str, Any]] = []
    for rank, item in enumerate(ranked_base, 1):
        ranked.append({"rank": rank, **{key: value for key, value in item.items() if key != "rank"}})
    results = ranked

    target_dicts = [spec.to_dict() for spec in targets]
    failure_summary = build_failure_summary(results, target_dicts)
    if media_info is not None:
        media_dict: Dict[str, Any] = media_info.to_dict()
        media_dict["available"] = True
        media_dict["error"] = None
        media_dict["resolution_log"] = media_log
        media_dict["resolved_late_candidate"] = resolved_late_candidate
    else:
        if not need_media:
            default_error = "not needed: no target uses a media URL"
        else:
            default_error = "no media URL resolved"
        media_dict = {
            "available": False, "source": "none", "host": None, "port": None,
            "path_query": None, "url": None,
            "error": media_error or default_error,
            "resolution_log": media_log,
            "resolved_late_candidate": resolved_late_candidate,
        }
    best: Optional[Dict[str, Any]] = None
    if results:
        top = results[0]
        best = {
            "id": top["id"], "group": top["group"], "args": list(top["args"]),
            "args_string": top["args_string"], "overall_pass": top["overall_pass"],
            "foreign_gate_pass": top["foreign_gate_pass"],
            "primary_failure": top["primary_failure"],
            "metrics": dict(top["metrics"]), "diagnosis": top["diagnosis"],
        }
    report: Dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": utc_now_iso(),
        "mode": mode,
        "engine": {
            "path": args.engine,
            "resolved_path": engine_exe,
            "base_args": ["-i", "127.0.0.1", "-p", "<port>", "-c", "128", "-x", "0"],
            "exists": True,
        },
        "ports": {"spec": args.port, "range": [port_start, port_end]},
        "settings": settings_dict(opts),
        "candidate_counts": counts,
        "media": media_dict,
        "targets": target_dicts,
        "results": results,
        "best": best,
        "failure_summary": failure_summary,
        "recommendations": [],
        "taxonomy": TAXONOMY,
        "excluded_flags": EXCLUDED_FLAGS,
        "excluded_note": EXCLUDED_NOTE,
    }
    report["recommendations"] = build_recommendations(report)
    emit_reports(stdout_fmt, out_path, file_fmt, render_text(report), report)
    return 0 if any(item["overall_pass"] for item in results) else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    global LOG_QUIET
    args = parse_args(argv)
    LOG_QUIET = bool(args.quiet)
    try:
        return run(args)
    except ConfigError as exc:
        print(f"strategy_bench: error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nstrategy_bench: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())



