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
///   5. list-google                → strategy.google  (+ auto fallbacks)
///   6. list-general               → strategy.general (+ auto fallbacks)
///   7. ipset-all (optional)       → strategy.general
///   8. everything else            → no desync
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

    /// Value for `--tls-timeout <sec[:count[:bytes]]>`.
    ///
    /// `Vendor/byedpi/main.c` parses this into `tls_timeout` (ms),
    /// `tls_to_count_lim` and `tls_to_bytes_lim`; `extend.c` enforces them:
    ///   - `5` = seconds a TLS record (or the first ServerHello) may stall;
    ///   - `2` = timer-expiry counter threshold before `on_timeout()` triggers
    ///     the torst/ssl_err fallback (`++to_count >= count`); the first 5 s
    ///     expiry only re-arms the timer, so a connection that makes no
    ///     progress falls back after ~10 s instead of 3 s, while an error or
    ///     reset still triggers the fallback immediately;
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
    static let autoFallbackTLSTimeout = "5:2:16384"

    static func build(config: AppConfig, strategy: Strategy, files: EngineFiles, port: Int = tunnelPort) -> [String] {
        var a: [String] = ["ciadpi", "-i", "127.0.0.1", "-p", String(port),
                           "-c", "768", "-x", config.verboseLog ? "1" : "0"]
        if config.autoFallback {
            // Userspace timer: fall back when the TLS handshake/record stalls.
            // See autoFallbackTLSTimeout for the exact sec:count:bytes meaning.
            a += ["--tls-timeout", autoFallbackTLSTimeout]
        }

        func group(_ extra: [String]) { a += ["--auto=none"] + extra }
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

        // 4. Excluded domains
        group(["--hosts", files.exclude])

        // 5-6. Hostlists with optional automatic fallbacks
        for (list, desync) in [(files.google, strategy.google), (files.general, strategy.general)] {
            group(["--hosts", list] + desync + http)
            if config.autoFallback {
                for fb in StrategyCatalog.fallbacks where fb != desync {
                    a += ["--auto=torst,ssl_err", "--hosts", list] + fb + http
                }
            }
        }

        // 7. ipset-all
        if let ipset = files.ipsetAll {
            group(["--ipset", ipset] + strategy.general + http)
        }

        // 8. Default: pass through untouched.
        a += ["--auto=none"]
        return a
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
