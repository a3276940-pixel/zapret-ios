import Foundation

/// Builds byedpi command lines that mirror the structure of zapret's
/// `general*.bat` (filter groups separated by `--new`).
///
/// byedpi picks the first group whose filters match, so the order is:
///   0. ipset-exclude              → no desync
///   1. UDP/443  (QUIC)            → fake QUIC Initial ×N  | drop
///   2. UDP Discord voice/STUN     → fake Discord packet ×N
///   3. UDP games (ipset, opt.)    → fake ×12
///   4. list-exclude               → no desync
///   5. googlevideo.com (inline)   → aggressive non-OOB profile (+ fallbacks)
///                                   [built-in strategies only]
///   6. list-google                → strategy.google  (+ auto fallbacks)
///   7. list-general               → strategy.general (+ auto fallbacks)
///   8. ipset-all (optional)       → strategy.general
///   9. everything else            → no desync
///
/// For the custom strategy every `--auto`/`-A` segment becomes its own
/// hostlist/ipset-restricted group (see `splitCustomSegments`); no segment is
/// ever emitted as an unrestricted global group or as a literal `-A` token.
enum EngineArgs {
    // 1080 / 10808 are defaults of many proxy apps (Shadowrocket, v2RayTun,
    // Happ, Xray...) and the port space is shared by all apps on the device,
    // so use uncommon ports and fall back to the next one if taken.
    static let tunnelPort = 10_930
    static let tunnelPortRange = 10_930...10_940
    /// Proxy mode. Must match the SOCKS5 outbound port in the remote
    /// sing-box profile (`singbox/profile.json` uses 10920).
    static let proxyPorts = [10_920, 10_921, 10_922, 10_923]
    static let testerPorts = [10_950, 10_951, 10_952, 10_953]
    static let testerPort = 10_950

    /// Extra args production appends to every hostlist strategy group.
    /// The strategy tester mirrors these so its measurements match what the
    /// engine will actually run for list-google / list-general.
    static let listStrategyExtras = ["--mod-http", "h,d"]

    /// Inline hostlist for the dedicated googlevideo.com group.
    ///
    /// `Vendor/byedpi/main.c` (`ftob`/`parse_hosts`) accepts `--hosts :<str>`
    /// and `Vendor/byedpi/mpool.c` (`host_cmp`) matches suffixes on a dot
    /// boundary, so `:googlevideo.com` covers `googlevideo.com` and every
    /// `*.googlevideo.com` (e.g. `redirector.googlevideo.com`).
    static let googlevideoHostList = ":googlevideo.com"

    /// Aggressive byte-level non-OOB recipe for googlevideo hosts.
    /// Same recipe as `StrategyCatalog.googlevideoProfile`.
    static let googlevideoDesync: [String] = StrategyCatalog.googlevideoProfile

    /// Value for `--tls-timeout <sec[:count[:bytes]]>`.
    ///
    /// `Vendor/byedpi/main.c` parses this into `tls_timeout` (ms),
    /// `tls_to_count_lim` and `tls_to_bytes_lim`; `extend.c` enforces them:
    ///   - `3` = seconds a TLS record (or the first ServerHello) may stall;
    ///   - `1` = timer-expiry counter threshold before `on_timeout()` triggers
    ///     the torst/ssl_err fallback (`++to_count >= 1`). Fallback therefore
    ///     runs after one 3 s silent stall, before the client aborts (logs
    ///     show clients giving up around 5-8 s, so the previous 5 s × 2
    ///     counter never got a chance to fall back);
    ///   - `16384` = bytes received from the server after which TLS record
    ///     monitoring is removed (`try_set_tls_timer` checks
    ///     `recv_count > tls_to_bytes_lim`). This covers the TLS handshake and
    ///     first response headers, then permanently disables the timer so an
    ///     established YouTube/WSS stream (or any direct HTTPS transfer) can
    ///     never be reset by slow partial records later.
    ///
    /// The old plain `3` left count=0 and bytes=0: byedpi fired on the very
    /// first 3 s partial record and never stopped monitoring, killing
    /// established streams mid-playback.
    static let autoFallbackTLSTimeout = "3:1:16384"

    static func build(config: AppConfig, strategy: Strategy, files: EngineFiles, port: Int = tunnelPort) -> [String] {
        var a: [String] = ["ciadpi", "-i", "127.0.0.1", "-p", String(port),
                           "-c", "768", "-x", config.verboseLog ? "1" : "0"]
        if config.autoFallback {
            // Userspace timer: fall back when the TLS handshake/record stalls.
            // See autoFallbackTLSTimeout for the exact sec:count:bytes meaning.
            a += ["--tls-timeout", autoFallbackTLSTimeout]
        }

        // byedpi: every `--auto`/`-A` starts a new filter group. `--auto=none`
        // creates a normal group that wins when its filters match (first match
        // wins); `--auto=torst,ssl_err` creates a fallback group that is only
        // selected after a reset/timeout/TLS error and must repeat its filter.
        func group(_ extra: [String]) { a += ["--auto=none"] + extra }
        func fallbackGroup(_ extra: [String]) { a += ["--auto=torst,ssl_err"] + extra }
        let ttl = String(max(1, min(255, config.udpFakeTTL)))
        let repeats = String(max(1, min(20, config.udpFakeRepeats)))
        let http = listStrategyExtras

        // 0. First group is implicit (no --auto before it).
        a += ["--ipset", files.ipsetExclude]

        // 1. QUIC
        switch config.quicMode {
        case .fake:
            if let quic = files.quicFake {
                group(["--proto", "udp", "--pf", "443", "--udp-fake", repeats, "--fake-data", quic, "--ttl", ttl])
            }
        case .block:
            group(["--proto", "udp", "--pf", "443", "--rst"])
        case .off:
            break
        }

        // 2. Discord voice / STUN
        if config.discordVoice, let discord = files.discordFake {
            for ports in ["50000-50100", "19294-19344"] {
                group(["--proto", "udp", "--pf", ports, "--udp-fake", repeats, "--fake-data", discord, "--ttl", ttl])
            }
        }

        // 3. Game filter (needs ipset-all, as in zapret)
        if config.gameFilter, let ipset = files.ipsetAll, let game = files.gameFake {
            group(["--proto", "udp", "--pf", "1024-65535", "--ipset", ipset,
                   "--udp-fake", "12", "--fake-data", game, "--ttl", ttl])
        }

        // 4. Excluded domains (must stay before googlevideo/list groups).
        group(["--hosts", files.exclude])

        // 5-8. Hostlists with optional automatic fallbacks.
        if strategy.id == StrategyCatalog.customID {
            // Custom args: `-A`/`--auto` tokens are group boundaries. Each
            // segment is emitted as its own group restricted to the same
            // hostlist/ipset (never an unrestricted group), with
            // `--auto=torst,ssl_err` between segments so the next segment is
            // only tried after reset/timeout/TLS error. When autoFallback is
            // enabled, the safe non-OOB StrategyCatalog.fallbacks are appended
            // after the custom segments (skipping duplicates of any segment).
            // Decision: user-written `-An` segments are an explicit custom
            // chain, so all segments are always emitted with
            // `--auto=torst,ssl_err` between them even when autoFallback is
            // off; autoFallback additionally controls `--tls-timeout` and the
            // built-in safe fallbacks below.
            func emitCustomGroups(_ filterOption: String, _ filterValue: String, _ desync: [String]) {
                let parsed = splitCustomSegments(tokens: desync)
                let groups = parsed.isEmpty ? [[]] : parsed
                for (index, segment) in groups.enumerated() {
                    let restricted = [filterOption, filterValue] + segment + http
                    if index == 0 {
                        group(restricted)
                    } else {
                        fallbackGroup(restricted)
                    }
                }
                if config.autoFallback {
                    for fb in StrategyCatalog.fallbacks where !parsed.contains(fb) {
                        fallbackGroup([filterOption, filterValue] + fb + http)
                    }
                }
            }
            emitCustomGroups("--hosts", files.google, strategy.google)
            emitCustomGroups("--hosts", files.general, strategy.general)
            if let ipset = files.ipsetAll {
                emitCustomGroups("--ipset", ipset, strategy.general)
            }
        } else {
            // Dedicated googlevideo.com group before list-google. Built-in
            // strategies use the aggressive byte-level non-OOB profile; custom
            // chains keep applying their own segments via list-google (which
            // contains googlevideo.com) so user args are never overridden.
            let gv = googlevideoDesync
            group(["--hosts", googlevideoHostList] + gv + http)
            if config.autoFallback {
                for fb in StrategyCatalog.fallbacks where fb != gv {
                    fallbackGroup(["--hosts", googlevideoHostList] + fb + http)
                }
            }

            // list-google and list-general.
            for (list, desync) in [(files.google, strategy.google), (files.general, strategy.general)] {
                group(["--hosts", list] + desync + http)
                if config.autoFallback {
                    for fb in StrategyCatalog.fallbacks where fb != desync {
                        fallbackGroup(["--hosts", list] + fb + http)
                    }
                }
            }

            // ipset-all (optional).
            if let ipset = files.ipsetAll {
                group(["--ipset", ipset] + strategy.general + http)
            }
        }

        // 9. Default: pass through untouched.
        a += ["--auto=none"]
        return a
    }

    /// Splits a user-supplied custom argument string into desync segments.
    ///
    /// byedpi's `--auto <val>` / `-A <val>` is not a desync option: `-A` starts
    /// a new filter group (`add_group()` in `Vendor/byedpi/main.c`). getopt
    /// accepts attached short values (`-An` is `-A` with optarg `n`, as well
    /// as `-Anone`/`-A=none`), long attached values (`--auto=none`,
    /// `--auto=torst,ssl_err`) and separate values (`-A none`, `-A n`,
    /// `--auto none`, `--auto torst,ssl_err`). Every one of those forms is
    /// treated as a group boundary and never forwarded verbatim to ciadpi.
    ///
    /// Empty segments from leading/trailing/consecutive boundaries are
    /// ignored; every non-empty segment is preserved in order. `-A`/`--auto`
    /// followed by a token that looks like another option keeps that token as
    /// desync input instead of swallowing it.
    static func splitCustomSegments(_ args: String) -> [[String]] {
        splitCustomSegments(tokens: Strategy.split(args))
    }

    static func splitCustomSegments(tokens: [String]) -> [[String]] {
        var segments: [[String]] = []
        var current: [String] = []
        func flush() {
            if !current.isEmpty {
                segments.append(current)
                current = []
            }
        }
        var i = 0
        while i < tokens.count {
            let tok = tokens[i]
            if tok == "--auto" || tok == "-A" {
                // Separate value form. getopt requires an argument for -A;
                // consume the next token as the auto value unless it starts
                // with `-` (then it is treated as the next desync token).
                flush()
                i += 1
                if i < tokens.count && !tokens[i].hasPrefix("-") {
                    i += 1
                }
                continue
            }
            if tok.hasPrefix("--auto=") || (tok.hasPrefix("-A") && tok.count > 2) {
                // Attached form: `--auto=...`, `-An`, `-A=none`, ...
                flush()
                i += 1
                continue
            }
            current.append(tok)
            i += 1
        }
        flush()
        return segments
    }

    /// Tester: one strategy applied to every connection (no hostlists).
    ///
    /// `productionExtras` mirrors the `--mod-http h,d` that `build` appends to
    /// every hostlist group; the no-bypass baseline leaves it off. Production
    /// auto-fallback groups and `--tls-timeout` are deliberately not mirrored:
    /// they are identical for every candidate, only activate after the primary
    /// recipe fails (after a timeout longer than the tester's per-stage
    /// budgets) and would hide which primary recipe actually works. The
    /// tester therefore measures the primary strategy recipe only.
    static func tester(desync: [String],
                       port: Int = testerPort,
                       productionExtras: Bool = true) -> [String] {
        var a = ["ciadpi", "-i", "127.0.0.1", "-p", String(port),
                 "-c", "128", "-x", "1"] + desync
        if productionExtras {
            a += listStrategyExtras
        }
        return a
    }
}
