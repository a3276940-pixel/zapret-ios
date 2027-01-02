# strategy_bench.py — iOS-safe ciadpi DPI diagnosis & strategy benchmark

`scripts/strategy_bench.py` is a standalone macOS/Linux Python 3 CLI harness
(stdlib only, Python 3.8+). It spawns a local `ciadpi` (Vendor/byedpi) SOCKS5
proxy for every candidate recipe, probes the target through it and ranks the
candidates with per-target failure classification, IP-specificity diagnosis and
next-strategy suggestions.

The default scenario is the Pushkino googlevideo setup: a redirector probe on
foreign redirector IPs, a sustained 3 MiB googlevideo media probe on fixed
foreign media IPs (gating), and the same sustained probe on local GGC IPs
(diagnostic only). Arbitrary services can be tested by adding general targets
via CLI or JSON config; defaults can be disabled.

## Requirements and building ciadpi

```sh
cd Vendor/byedpi
make                  # macOS/Linux; produces Vendor/byedpi/ciadpi
./ciadpi --version

cd ../..
python3 -m py_compile scripts/strategy_bench.py
python3 scripts/strategy_bench.py --help
python3 scripts/strategy_bench.py --dry-run --quick
```

The harness never builds ciadpi; it spawns the engine as:

```
ciadpi -i 127.0.0.1 -p PORT -c 128 -x 0 <candidate args>
```

Port readiness is checked with a TCP connect. The child is terminated (SIGTERM
process group, then SIGKILL) and reaped in a `finally` block for every
candidate and on Ctrl-C. `--auto` / `--tls-timeout` are deliberately not added:
like the iOS `StrategyTester`, only the primary recipe is measured.

## Quick usage

```sh
# Candidate list preview: no engine spawned, no probes
python3 scripts/strategy_bench.py --dry-run --quick

# Curated benchmark, JSON file output (txt to stdout)
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
    --port 10950-10960 --quick --output report.json

# Explicit media URL (skips innertube resolution)
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
    --media-url 'https://rr1---sn-xxxx.googlevideo.com/videoplayback?...' --quick

# Larger grid, limited subset
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
    --full --only double_tlsrec,aggressive --limit 80 --output JSON

# Optional www.youtube.com/generate_204 diagnostic probe
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi --youtube-check --quick

# Any custom service, no built-in targets
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
    --no-default-targets \
    --target 'example.com:443;sni=example.com;ips=203.0.113.10|203.0.113.11;path=/generate_204;mode=head;gate=1;status=200,204' \
    --quick

# JSON config (targets + optional endpoint overrides)
python3 scripts/strategy_bench.py --engine Vendor/byedpi/ciadpi \
    --config targets.json --no-default-targets
```

`--output PATH` writes a report to `PATH` (format inferred from `.json` vs
`.txt`/`.log`, otherwise from `--format`). `--output json` or `--output txt`
is shorthand for `--format json|txt` on stdout. Progress logs always go to
stderr, so `--format json --quiet` is safe for piping. Default stdout format
is `txt`.

Exit codes: `0` = at least one candidate passed the gate (or `--dry-run`), `1`
= benchmark completed with no passing candidate, `2` = configuration or engine
preflight error, `130` = interrupted.

## Default targets and probes

| id | mode | gate | target |
| --- | --- | --- | --- |
| `redirector` | head | yes | fixed foreign redirector IPs (default `142.251.150.17..142.251.157.17` = `.150.17` ... `.157.17`), SNI/Host `redirector.googlevideo.com`, `GET /`, accepts 200/301/302/303/307/308 |
| `foreign_media` | sustained | yes | fixed foreign media IPs `74.125.110.138`, `.170`, `.166`, `173.194.164.82`, `173.194.187.198`, `80.77.175.44`, `.45`; SNI/Host from resolved `*.googlevideo.com` media URL |
| `local_ggc` | sustained | no (diagnostic) | local GGC `188.191.127.12`, `.13`; SNI/Host = media URL host (override with `--local-sni`) |
| `youtube` | head | no (diagnostic) | added by `--youtube-check`: `www.youtube.com/generate_204`, accept 200/204/301/302 |

All built-in probes connect through the candidate engine's SOCKS5 port with
**ATYP IPv4** to a fixed IP:443. Target IPs are tried in configured order until
one passes (redirector default 3 attempts, foreign media 2, local GGC all; set
`--*-attempts 0` for all).

### Redirector probe

SOCKS5 CONNECT to fixed foreign redirector IP:443 → TLS handshake with
`server_hostname='redirector.googlevideo.com'` → `GET / HTTP/1.1` with
`Host: redirector.googlevideo.com` → accept status 200/301/302/303/307/308.

### Sustained media probe (foreign + local)

1. Obtain a real `googlevideo.com` `videoplayback` URL (see below). The SNI,
   Host header, port and path+query come from this URL.
2. SOCKS5 CONNECT to the fixed target IP (default port 443) → TLS with SNI =
   URL hostname (`*.googlevideo.com` wildcard certificate) → HTTP/1.1 GET with
   `Range: bytes=0-<request_bytes-1>` (default request 4 MiB).
3. Stream until at least `--min-bytes` (default 3 MiB = 3145728 bytes) arrived
   or the per-attempt timeout expires. Record TTFB, total bytes, sustained Mbps
   after the first 512 KiB (`post512_mbps`), max inter-chunk stall, reset
   count, status, HTTP headers and the first raw bytes received from the
   server.
4. Pass requires: status 200/206, bytes >= `--min-bytes`, no body gap above
   `--stall-threshold` (default 2 s), zero resets, and `post512_mbps >=
   --min-post512-mbps` (default 1.5 Mbps, matching the app floor; use `0` to
   disable). During body streaming, a gap reaching the stall threshold aborts
   the attempt immediately as `post_handshake_stall`.

`local_ggc` is diagnostic and its bytes are never counted toward the gate or
foreign metrics. If no media URL can be obtained, both sustained targets fail
clearly with `no_media_url`; local/YouTube bytes are never substituted.

### Media URL resolution

Priority:

1. `--media-url URL` (repeatable; first used; must be https + `googlevideo.com`
   or `*.googlevideo.com`).
2. `--test-url-file FILE` URL lines.
3. JSON config `media_url` / `media_urls`.
4. YouTube innertube `player` API (`ANDROID_VR`, then `IOS`, then `ANDROID`;
   default video IDs `dQw4w9WgXcQ`, `9bZkp7q19f0`, `kJQP7kiw5Fk`,
   `M7lc1UVf-VE`, `aqz-KE-bpKQ`, `ScMzIvxBSi4`; override with `--video-id`).

Innertube resolution first runs through a baseline engine proxy (no desync),
then once direct (unless `--no-direct-resolve`), bounded by
`--resolver-deadline` / `--direct-resolver-deadline`, with
`--resolver-timeout` per request attempt. If that still fails, up to
`--candidate-resolve-attempts` (default 5) candidate engines are tried; a URL
resolved late this way is cached for subsequent candidates (earlier
`no_media_url` results are called out in recommendations). Formats must be
direct `videoplayback` URLs with `contentLength >= --min-bytes`; video mime is
preferred and the smallest format >= 8/6/4 MiB or >= min bytes is chosen.

`--test-url-file` format:

```
# comments and blank lines ignored
https://rr1---sn-xxxx.googlevideo.com/videoplayback?expire=...&...
media_url=https://...
redirector_host=redirector.googlevideo.com
redirector_ips=142.251.150.17..142.251.157.17
media_ips=74.125.110.138,74.125.110.170
local_ggc_ips=188.191.127.12,188.191.127.13
local_sni=redirector.googlevideo.com
video_ids=dQw4w9WgXcQ,9bZkp7q19f0
include_defaults=true
redirector_attempts=3
media_ip_attempts=2
local_attempts=0
youtube_check=false
insecure=false
```

## Candidate generator

Only flags supported by the seeded iOS ciadpi are generated:
`--split`, `--disorder`, `--tlsrec` (including repeated/double tlsrec) and
`--mod-http`. `validate_candidate_args()` checks every args list before use.

- `--split`: `1 2 3 1+s 2+s 3+s 4+s 5+s 6+s 0+s -1`
- `--disorder`: `1 2 3 1+s 2+s 3+s 4+s 5+s 0+s 1+sm`
- `--tlsrec` singles: `1+s 2+s 3+s 4+s 5+s 0+s 0+sm`
- `--tlsrec` doubles (`--tlsrec A --tlsrec B`, ascending offsets so byedpi's
  `tamp()` does not cancel the second split): `(1+s,3+s)`, `(2+s,5+s)`,
  `(1+s,2+s)`, `(3+s,4+s)`, `(1+s,4+s)`, `(2+s,3+s)`, `(2+s,4+s)`,
  `(1+s,5+s)`, `(3+s,5+s)`, `(4+s,5+s)`, `(0+s,0+sm)`, `(0+s,2+s)`
- `--mod-http`: `h,d`, `h`, `d`, or omitted. Note: all built-in probes are
  HTTPS/TLS; `--mod-http` only rewrites plain HTTP requests in byedpi, so these
  variants behave like the omitted variant on the default TLS probes, but they
  are generated because production hostlist groups append `--mod-http h,d`
  (`recipe_general_modhttp`) and custom `head`/`sustained` probes may exercise
  HTTP-only targets.

Excluded: `--fake`, `--md5sig`, `--fake-sni`/`--tls-sni`, `--oob`, `--disoob`,
`--ttl`, `--fake-data`, `--fake-tls-mod`, `--fake-offset`, `--udp-fake`, and
all other packet-crafting/auto/hostlist flags. `--ttl` is omitted because
`Vendor/byedpi/desync.c` uses it only for fake packets and UDP fakes; it does
nothing for these candidates.

Built-in non-OOB recipes from `Shared/Strategy.swift` (catalog order is
preserved because byedpi applies parts in command-line order): `general`,
`mobile`, `sf`/`SIMPLE FAKE`, `alt`, `alt2`, `alt3`, `alt5`, `alt6`, `alt7`,
`alt9`, `alt10`, `exp`, `fta`, `fta_alt`, `fta_alt2`, `sf_alt2`, plus
`recipe_general_modhttp` (`general` + `--mod-http h,d`, production hostlist
group) and the `baseline` candidate (no desync args). OOB recipes (`alt4`,
`alt8`, `alt11`, `alt12`, `alt13`, `fta_alt3`, `sf_alt`) are excluded.

Modes:

- `--quick` (default cap 48): baseline + built-in recipes + 17 curated
  aggressive googlevideo candidates (split 1/2 + disorder 1+s/2+s + single or
  double tlsrec, double-tlsrec-only) → 35 candidates.
- standard (default; cap 330): quick set + all single flags + all 110
  split×disorder pairs + 64 representative triples + double-tlsrec-only +
  `--mod-http` variants of four core triples → ~243 candidates.
- `--full` (cap 3000): standard + full split×disorder×{`h`, `d`, `h,d`}
  mod-http pairs + full split×disorder×single-tlsrec triples + full
  split×disorder×double tlsrec triples + representative triples with mod-http
  variants → ~2678 candidates (use `--limit`/`--only`).

`--only PAT[,PAT...]` filters candidates by case-insensitive literal substring
or regex over `id`, `name`, `group` and args string (e.g. `--only recipe_`,
`--only double_tlsrec,aggressive`, `--only 'split_1.*disorder_1_s'`). The mode
cap is applied after `--only`; `--limit N` then takes the first N selected
candidates. Generated counts are logged to stderr and included in reports.
Use `--max-candidates N` to raise/lower the cap.

## General targets (CLI and JSON)

Custom targets are appended to built-ins unless `--no-default-targets` is used
or the JSON config has `"include_defaults": false`. Built-in targets remain
available for comparison otherwise.

### CLI `--target` (repeatable)

Fields are separated by `;`; the first field may be `host[:port]` or every field
may be `key=value`. Keys: `host`, `port`, `sni` (`sni=` disables SNI), `ips`
(`ip1|ip2|range`; IPv4), `path`, `host_header` (aliases `header_host`,
`http_host`), `mode` (`head` default or `sustained`), `gate` (`1`/`0`, default
1), `attempts` (default 0 = all IPs), `accept_status`/`status`
(comma-separated ints), `insecure`, `id`, `label`/`name`, `user_agent`/`ua`.

```
--target 'example.com:443;sni=example.com;ips=203.0.113.10|203.0.113.11;path=/generate_204;host_header=example.com;mode=head;gate=1;status=200,204'
```

If `ips` is omitted, the target host is resolved once locally (IPv4) before
any engine starts. `head` mode without `accept_status` accepts any 2xx/3xx;
`sustained` mode defaults to 200/206 and applies the same 3 MiB/stall/reset/
throughput criteria as the media probes.

### JSON config (`--config FILE`, alias `--targets-file FILE`)

```json
{
  "include_defaults": false,
  "insecure": false,
  "media_url": "https://rr1---sn-xxxx.googlevideo.com/videoplayback?...",
  "redirector_host": "redirector.googlevideo.com",
  "redirector_ips": ["142.251.150.17", "142.251.151.17"],
  "media_ips": ["74.125.110.138", "74.125.110.170"],
  "local_ggc_ips": ["188.191.127.12", "188.191.127.13"],
  "local_sni": "",
  "video_ids": ["dQw4w9WgXcQ"],
  "youtube_check": false,
  "targets": [
    {
      "id": "example",
      "label": "Example service",
      "mode": "head",
      "host": "example.com:443",
      "sni": "example.com",
      "ips": ["203.0.113.10"],
      "path": "/generate_204",
      "host_header": "example.com",
      "headers": {"Accept": "*/*"},
      "accept_status": [200, 204],
      "attempts": 1,
      "gate": true,
      "insecure": false,
      "user_agent": "optional UA"
    }
  ]
}
```

Top-level keys allowed: `include_defaults`, `insecure`, `media_url`,
`media_urls`, `redirector_host`, `redirector_ips`/`redirector_ip`,
`redirector_attempts`, `media_ips`/`media_ip`, `media_ip_attempts`,
`local_ggc_ips`/`local_ggc_ip`, `local_attempts`, `local_sni`, `video_ids`,
`youtube_check`, `targets`. Unknown keys are rejected with exit code 2.

Precedence for scalar endpoint/attempt settings: CLI flags > JSON config >
`--test-url-file` key=value > built-in defaults. For the media URL:
`--media-url` > URL lines in `--test-url-file` > config `media_url(s)` >
innertube resolver. A gate is passed when all gating targets pass
(`redirector` + `foreign_media` for the default scenario; `local_ggc` and
`youtube` are diagnostic). If no target is gating, all targets must pass.

## Failure taxonomy

Every probe attempt records `failure_class`, `failure_stage`,
`failure_detail`, `first_bytes_len/hex/text` (first raw TLS/server bytes, up to
32 bytes), `server_bytes_received`, timings and transfer metrics. Classes:

| class | label | meaning |
| --- | --- | --- |
| `success` | success | all acceptance criteria met |
| `connect_timeout` | connect_timeout | TCP to engine or SOCKS5 CONNECT/upstream connect timed out |
| `tcp_refused_reset` | tcp_refused/reset | refused/reset/unreachable before TLS ClientHello (SOCKS reply codes recorded in `failure_detail`) |
| `clienthello_no_serverhello` | clienthello_no_serverhello | ClientHello sent, zero server bytes / no ServerHello (timeout, FIN/EOF): SNI drop or IP block |
| `reset_after_clienthello` | reset_after_clienthello | TCP RST after ClientHello, during handshake, or before HTTP response: protocol anomaly/active RST/OOB-sensitive middlebox |
| `tls_alert_handshake_error` | tls_alert/handshake_error | TLS alert (alert description decoded from first bytes), certificate verification failure, malformed/non-TLS response |
| `http_error` | http_error | TLS ok, but HTTP response missing/malformed/timed out or status not accepted |
| `post_handshake_stall` | post_handshake_stall | TLS/HTTP ok but stream stalled (gap > threshold/timeout), reset or EOF before required bytes |
| `throttled_low_throughput` | throttled_low_throughput | required bytes received without stalls/resets, but post-512 KiB Mbps below floor |
| `no_media_url` | no_media_url | no googlevideo media URL available for sustained media target |
| `engine_startup_failure` | engine_startup_failure | ciadpi failed to start for this candidate (args/port/crash/timeout) |
| `engine_error` | engine_error | SOCKS protocol error or unexpected error |
| `config_error` | config_error | target config/DNS error |

## Diagnosis, ranking and recommendations

- Each candidate gets `diagnosis.ip_specific`:
  - `true` when the same SNI/Host/path fails on foreign media IPs but succeeds
    on local GGC (or another same-SNI target with different IPs) — IP-level
    blocking/throttling on the failing path;
  - `false` when the same SNI fails identically across different IP paths —
    SNI/protocol-level blocking or an ineffective candidate;
  - `null` when evidence is inconclusive or mixed (e.g. foreign passes while
    local diagnostic fails, or different failure classes).
- Built-in comparisons recorded per candidate: foreign vs local GGC (same
  SNI/path) and redirector SNI vs media SNI on foreign IPs, plus generic
  same-SNI pairs for custom targets. Notes explain expected causes.
- Ranking: passing candidates first, then by gating targets passed, progress
  (TLS handshake/HTTP headers/bytes reached), post-512 KiB Mbps, TTFB, max
  stall, resets, bytes, local GGC diagnostic, id. Engine crashes are penalized.
- `best` contains the top candidate's exact `args_string` (join of args; empty
  means baseline) and metrics.
- `failure_summary` aggregates per-class counts (gating/optional/by-target),
  primary failure per candidate, IP-specificity counts and comparison patterns.
- `recommendations` suggest the next steps, e.g.:
  - `post_handshake_stall`/timeouts on foreign IPs only while local GGC
    succeeds → hybrid/external proxy routing for foreign IPs;
  - `reset_after_clienthello` → avoid OOB/disoob recipes (excluded here;
    remove them from production) and prefer tlsrec/split/disorder families;
  - `clienthello_no_serverhello` → distinguish SNI-specific vs IP-level block
    using redirector vs media and foreign vs local comparisons;
  - `throttled_low_throughput` → prefer highest post-512 Mbps family, try
    `--full`, else external route;
  - `tls_alert_handshake_error`, `http_error`, connect failures, missing media
    URL, engine errors; plus the failing family with best partial progress and
    a pointer to `--full`.

## JSON report outline

`schema`, `generated_at`, `mode`, `engine`, `ports`, `settings`,
`candidate_counts` (`generated`, `skipped_duplicates`, `after_only`, `cap`,
`after_cap`, `limit`, `selected`, `executed`, `groups_generated`,
`groups_selected`), `media` (`available`, `source`, `host`, `port`,
`path_query`, `url` (truncated if huge), `content_length`, `itag`, `mime`,
`client_name`, `video_id`, `resolved_via_port`, `error`, `resolution_log`,
`resolved_late_candidate`), `targets`, `results` (ranked list with `rank`,
`id`, `group`, `args`, `args_string`, `engine_cmd`, `startup_ok`,
`startup_ms`, `startup_error`, `duration_ms`, `engine_issue`,
`engine_returncode`, `overall_pass`, `foreign_gate_pass`,
`gating_failure_classes`, `optional_failure_classes`, `failure_classes`,
`primary_failure`, `gating_failures`, `optional_failures`, `diagnosis`,
`probes` and aggregate `metrics`), `best`, `failure_summary`,
`recommendations`, `taxonomy`, `excluded_flags`, `excluded_note`.

Each probe in `probes` contains target identity/mode/gate, SNI/Host/port/path,
configured/attempted IPs, `passed`, failure fields, `metrics` from the chosen
attempt (the passing attempt, else the one with the most progress) and every
`attempts` entry (all tried IPs) with its own failure class, detail, stage,
first bytes and metrics (`connect_ms`, `socks_ms`, `tls_ms`, `ttfb_ms`,
`body_ttfb_ms`, `headers_ms`, `stream_ms`, `total_ms`, `status`,
`status_line`, `location`, `content_range`, `content_length`, `bytes`,
`min_bytes`, `post512_mbps`, `overall_mbps`, `max_stall_ms`, `stalls`,
`resets`, `tls_version`, `cipher`, `first_bytes_len`, `first_bytes_hex`,
`first_bytes_text`, `server_bytes_received`, `http_snippet`,
`progress_score`).

## Notes

- `--insecure` disables TLS certificate verification for all targets
  (diagnosis only; e.g. to confirm certificate substitution/MITM or local GGC
  cert mismatch). Default verification is on.
- `--stall-threshold 0` disables the mid-stream stall abort (total timeout
  still applies) but `max_stall_ms` is still recorded. `--min-post512-mbps 0`
  disables the throughput floor; `--min-bytes` must stay above 512 KiB if the
  floor is enabled.
- Fixed built-in endpoints are IPv4 literals; custom targets with omitted
  `ips` are resolved once at startup.
- `--youtube-check` adds a non-gating `www.youtube.com/generate_204` probe when
  built-in targets are enabled.
