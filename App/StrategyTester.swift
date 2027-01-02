import Darwin
import Dispatch
import Foundation
import Network
import Observation
import Security

// MARK: - Tuning

/// Thresholds, timeouts and weights of the three-stage strategy benchmark.
/// Kept outside the @MainActor class so the nonisolated networking helpers can
/// read them without actor hops.
enum TesterTuning {
    /// Stage B always requests a 3 MiB range chunk (`Range: bytes=0-3145727`)
    /// from the resolved googlevideo.com playback URL, in both quick and full
    /// modes. 3 MiB is large enough to expose ISP throttling that starts after
    /// the first few hundred KiB of sustained TLS payload.
    static let stageBRequestBytes = 3 * 1024 * 1024

    /// Stage C always launches 12 parallel requests in both modes so that ISP
    /// connection-count throttling is measured identically in quick and full.
    static let stageCConcurrency = 12
    /// Stage C batch = 10 distinct 512 KiB googlevideo.com ranges +
    /// 1 ytimg.com thumbnail + 1 ggpht.com (yt3.ggpht.com) avatar.
    static let stageCGooglevideoStreams = 10
    static let stageCSliceBytes = 512 * 1024

    static let thumbnailMinBytes = 1024
    static let thumbnailMaxBytes = 256 * 1024
    static let avatarMinBytes = 512
    static let avatarMaxBytes = 256 * 1024

    /// Lightweight image assets fetched alongside the googlevideo range streams
    /// in Stage C. `urlTemplate` may contain `{videoID}`, replaced with the
    /// resolved video's ID; entries with `requiresVideoID` are skipped when the
    /// ID is empty. Keep `stageCGooglevideoStreams` + `stageCAssets.count` equal
    /// to `stageCConcurrency` when changing this list.
    struct StageCAssetTarget: Sendable {
        let id: String
        let urlTemplate: String
        let minBytes: Int
        let maxBytes: Int
        let requiresVideoID: Bool

        init(id: String, urlTemplate: String, minBytes: Int, maxBytes: Int,
             requiresVideoID: Bool = false) {
            self.id = id
            self.urlTemplate = urlTemplate
            self.minBytes = minBytes
            self.maxBytes = maxBytes
            self.requiresVideoID = requiresVideoID
        }
    }

    /// ytimg.com thumbnail for the resolved video + a small, stable
    /// yt3.ggpht.com channel avatar (verified HTTP 200 image/jpeg, ~7.8 KiB).
    static let stageCAssets: [StageCAssetTarget] = [
        StageCAssetTarget(
            id: "thumb0",
            urlTemplate: "https://i.ytimg.com/vi/{videoID}/hqdefault.jpg",
            minBytes: thumbnailMinBytes,
            maxBytes: thumbnailMaxBytes,
            requiresVideoID: true
        ),
        StageCAssetTarget(
            id: "ggpht0",
            urlTemplate: "https://yt3.ggpht.com/iBfheG6Fm_Ull8TzHHWIGc6HZ0X7ZbcHDb2nZAg1mB0PbRNkDlcP8hi2NY2nf1eLuO_duW3O46WxenU=s88-c-k-c0x00ffffff-no-rj",
            minBytes: avatarMinBytes,
            maxBytes: avatarMaxBytes
        ),
    ]

    /// A gap between chunks longer than this fails the probe (seconds).
    static let stallTimeout: TimeInterval = 2.0
    /// Stage B fails when throughput after the first 512 KiB is below this (Mbps).
    static let minPost512Mbps: Double = 1.5
    /// Optional override for the YouTube video used by the URL resolver.
    /// nil = try the ordered fallback list starting with dQw4w9WgXcQ.
    static let resolverVideoIDOverride: String? = nil

    static let stageARequestTimeout: TimeInterval = 6.0
    static let stageBRequestTimeout: TimeInterval = 10.0
    /// 3 MiB at the 1.5 Mbps eligibility floor needs ~17 s plus TTFB.
    static let stageBResourceTimeout: TimeInterval = 35.0
    static let stageCRequestTimeout: TimeInterval = 10.0
    static let stageCResourceTimeout: TimeInterval = 20.0
    static let stageAMaxConnectionsPerHost = 2
    static let stageBMaxConnectionsPerHost = 4
    static let stageCMaxConnectionsPerHost = 16
    static let resolverRequestTimeout: TimeInterval = 8.0
    static let resolverResourceTimeout: TimeInterval = 12.0
    static let resolverDeadline: TimeInterval = 25.0
    /// Direct resolution only runs once as a secondary fallback after proxy
    /// resolution fails, with a shorter budget than the proxy path.
    static let resolverDirectFallbackDeadline: TimeInterval = 10.0

    /// Strict foreign googlevideo gate (all modes; exhaustive matrix is the
    /// primary user). The redirector probe is a TLS+HTTP request through the
    /// candidate's SOCKS5 engine to the foreign redirector VIP; the sustained
    /// probe downloads the same 3 MiB range from an explicitly foreign-resolved
    /// `*.googlevideo.com` rr host (or is marked failed/unmeasured when no
    /// foreign endpoint can be reached legitimately via URLSession).
    /// Strict foreign googlevideo gate ranges (see foreignGooglevideoPrefixes
    /// in TUNING below). Local GGC 188.191.127.0/24 is deliberately NOT here.
    static let foreignRedirectorTimeout: TimeInterval = 6.0
    static let foreignSustainedRequestTimeout: TimeInterval = 8.0
    static let foreignSustainedResourceTimeout: TimeInterval = 28.0
    static let foreignMaxConnectionsPerHost = 2

    /// Optional override for the hostlist-derived Stage A target. When nil,
    /// the first entry of the user's general list is used; when that list is
    /// empty the probe falls back to `hostlistProbeFallbackHost`.
    static let hostlistProbeHostOverride: String? = nil
    static let hostlistProbeFallbackHost = "www.cloudflare.com"

    /// Composite = (Stage B sustained Mbps * 0.6 + Stage C aggregate Mbps * 0.4) * reliability.
    /// Stage B sustained is the slower of overall and post-512 KiB throughput,
    /// so an initial burst cannot mask throttling later in the 3 MiB chunk.
    static let compositeStageBWeight: Double = 0.6
    static let compositeStageCWeight: Double = 0.4
    static let penaltyCoreAFailure: Double = 0.15
    static let penaltyTelegramFailure: Double = 0.03
    static let penaltyStall: Double = 0.25
    static let penaltyReset: Double = 0.15
    static let penaltyStageCFailure: Double = 0.08
    static let penaltyStageBFailure: Double = 0.05
    static let minimumReliability: Double = 0.1
}

// MARK: - Probe models (file-private)

private struct TesterProbeSpec: Sendable {
    let id: String
    let url: URL
    let rangeStart: Int?
    let rangeLength: Int?
    let minBytes: Int
    let maxBytes: Int
    let userAgent: String
    /// Foreign sustained probe accepts a full HTTP 200 answer to a Range
    /// request (Google edges occasionally ignore Range) and caps the read at
    /// `maxBytes`; the local Stage B/C range probes keep requiring 206.
    let allowHTTP200: Bool

    init(id: String,
         url: URL,
         rangeStart: Int?,
         rangeLength: Int?,
         minBytes: Int,
         maxBytes: Int,
         userAgent: String,
         allowHTTP200: Bool = false) {
        self.id = id
        self.url = url
        self.rangeStart = rangeStart
        self.rangeLength = rangeLength
        self.minBytes = minBytes
        self.maxBytes = maxBytes
        self.userAgent = userAgent
        self.allowHTTP200 = allowHTTP200
    }
}

private struct TesterRangeResult: Sendable {
    let id: String
    let ok: Bool
    let status: Int
    let contentRange: String?
    let contentLength: Int64?
    let bytes: Int
    let requestedBytes: Int
    let ttfbMs: Int
    let totalMs: Int
    let sustainedMbps: Double
    let post512Mbps: Double
    let stalls: Int
    let resets: Int
    let error: String?
    /// Final URL host after any redirects followed by the probe session.
    let finalHost: String?
    /// Hosts of redirect targets in order (for logging/diagnostics).
    let redirectChain: [String]
    /// Remote peer address reported by URLSessionTaskMetrics. When a SOCKS
    /// proxy is used this is normally the local proxy peer, so it is logged
    /// but never used to prove a foreign destination; DNS classification of
    /// the forced host is used instead.
    let remoteAddress: String?
    /// Failure taxonomy derived from error/URLSession metrics, so Stage B
    /// (local GGC diagnostics) and the foreign sustained probe classify WHY
    /// they failed instead of only pass/fail.
    let failureClass: TesterFailureClass
}

private struct TesterStageAProbeTarget: Sendable {
    let id: String
    let url: URL
    /// Plain-HTTP probes skip TLS negotiation/version checks.
    let requiresTLS: Bool

    init(id: String, url: URL, requiresTLS: Bool = true) {
        self.id = id
        self.url = url
        self.requiresTLS = requiresTLS
    }
}

private struct TesterStageAOutput: Sendable {
    let id: String
    let ok: Bool
    let status: Int
    let tlsVersion: String?
    let millis: Int
    let error: String?
    let failureClass: TesterFailureClass
}

private struct TesterStageCRun: Sendable {
    let results: [TesterRangeResult]
    let durationMs: Int
}

private struct MediaSource: Sendable {
    let videoID: String
    let url: URL
    let contentLength: Int64
    let itag: Int?
    let mimeType: String
    let clientName: String
    let userAgent: String
}

private struct MediaResolution: Sendable {
    let source: MediaSource?
    let error: String?
}

private struct TesterMediaFormat {
    let url: URL
    let length: Int64
    let mimeType: String
    let itag: Int?
}

/// Failure taxonomy shared by Stage A, the strict foreign redirector/sustained
/// probes and the local GGC diagnostics. Raw values are stable technical tokens
/// written to tester.log; `causeDescription` provides the Russian UI wording.
enum TesterFailureClass: String, Sendable, Hashable {
    case ok = "ok"
    case tcpConnectTimeout = "tcp_connect_timeout"
    case tcpConnectReset = "tcp_connect_reset"
    case dnsError = "dns_error"
    case clientHelloNoServerHello = "clienthello_no_serverhello"
    case resetAfterClientHello = "reset_after_clienthello"
    case tlsAlertOrHandshakeError = "tls_alert_or_handshake_error"
    case tlsBelow12 = "tls_below_1_2"
    case httpError = "http_error"
    case postHandshakeStall = "post_handshake_stall"
    case resetDuringTransfer = "reset_during_transfer"
    case partialTransfer = "partial_transfer"
    case localGGCOrNonForeign = "local_ggc_or_non_foreign"
    case unmeasured = "unmeasured"
    case skipped = "skipped"
    case cancelled = "cancelled"
    case engineNotStarted = "engine_not_started"

    var causeDescription: String {
        switch self {
        case .ok: return "успех"
        case .tcpConnectTimeout: return "таймаут TCP-соединения"
        case .tcpConnectReset: return "сброс TCP-соединения"
        case .dnsError: return "ошибка DNS"
        case .clientHelloNoServerHello: return "ClientHello без ServerHello (дроп SNI/IP)"
        case .resetAfterClientHello: return "сброс после ClientHello (OOB/протокольная аномалия)"
        case .tlsAlertOrHandshakeError: return "TLS alert / ошибка handshake"
        case .tlsBelow12: return "TLS ниже 1.2"
        case .httpError: return "HTTP-ошибка"
        case .postHandshakeStall: return "throttle после handshake (зависание >2 с)"
        case .resetDuringTransfer: return "сброс при передаче данных"
        case .partialTransfer: return "недокачано меньше 3 МиБ"
        case .localGGCOrNonForeign: return "узел локальный GGC или не иностранный"
        case .unmeasured: return "не измерено"
        case .skipped: return "пропущено"
        case .cancelled: return "отменено"
        case .engineNotStarted: return "движок не запущен"
        }
    }
}

/// Strict foreign gate outcome for one candidate. Every mode runs both
/// probes; eligibility always requires `ok` (local GGC never satisfies it).
struct TesterForeignGateResult: Hashable, Sendable {
    let ran: Bool
    let ok: Bool
    let redirectorClass: TesterFailureClass
    let redirectorDetail: String
    let redirectorHost: String
    let redirectorIPs: [String]
    let redirectorStatus: Int
    let redirectorLocation: String?
    let sustainedClass: TesterFailureClass
    let sustainedDetail: String
    let sustainedHost: String
    let sustainedFinalHost: String?
    let sustainedIPs: [String]
    let sustainedStatus: Int
    let sustainedBytes: Int
    let sustainedStalls: Int
    let sustainedResets: Int
    let sustainedTtfbMs: Int
    let sustainedTotalMs: Int
    let sustainedMbps: Double
    let sustainedPost512Mbps: Double
    let remoteAddress: String?

    /// Combined failure class shown in UI/logs: redirector failures take
    /// precedence because the sustained foreign probe depends on reaching the
    /// foreign redirector VIP.
    var failureClass: TesterFailureClass {
        if !ran { return .skipped }
        if ok { return .ok }
        if redirectorClass != .ok { return redirectorClass }
        return sustainedClass
    }

    static func skipped(_ reason: String) -> TesterForeignGateResult {
        TesterForeignGateResult(
            ran: false, ok: false,
            redirectorClass: .skipped, redirectorDetail: reason,
            redirectorHost: "", redirectorIPs: [], redirectorStatus: 0,
            redirectorLocation: nil,
            sustainedClass: .skipped, sustainedDetail: reason,
            sustainedHost: "", sustainedFinalHost: nil, sustainedIPs: [],
            sustainedStatus: 0, sustainedBytes: 0, sustainedStalls: 0,
            sustainedResets: 0, sustainedTtfbMs: 0, sustainedTotalMs: 0,
            sustainedMbps: 0, sustainedPost512Mbps: 0, remoteAddress: nil
        )
    }

    static func engineFailed(_ reason: String) -> TesterForeignGateResult {
        TesterForeignGateResult(
            ran: true, ok: false,
            redirectorClass: .engineNotStarted, redirectorDetail: reason,
            redirectorHost: "", redirectorIPs: [], redirectorStatus: 0,
            redirectorLocation: nil,
            sustainedClass: .engineNotStarted, sustainedDetail: reason,
            sustainedHost: "", sustainedFinalHost: nil, sustainedIPs: [],
            sustainedStatus: 0, sustainedBytes: 0, sustainedStalls: 0,
            sustainedResets: 0, sustainedTtfbMs: 0, sustainedTotalMs: 0,
            sustainedMbps: 0, sustainedPost512Mbps: 0, remoteAddress: nil
        )
    }
}

/// One strategy-tester run target: the production `general` and `google`
/// recipes are carried separately so the log shows both even if a future
/// catalog entry diverges, while `mirrorProductionExtras` records whether the
/// engine command should include the hostlist extras (`--mod-http h,d`).
/// Matrix candidates carry their own explicit `--mod-http` variant (or omit it
/// deliberately) and therefore set `mirrorProductionExtras = false`.
private struct TesterCandidate: Sendable {
    let id: String
    let name: String
    let general: [String]
    let google: [String]
    let mirrorProductionExtras: Bool
    let isMatrix: Bool
}

// MARK: - Shared networking helpers

private enum TesterNetworking {
    static let userAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"

    static func uptime() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    static func makeProxyConfiguration(port: Int,
                                       requestTimeout: TimeInterval,
                                       resourceTimeout: TimeInterval,
                                       maxConnections: Int) -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = requestTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpShouldUsePipelining = false
        cfg.httpMaximumConnectionsPerHost = max(1, maxConnections)
        cfg.waitsForConnectivity = false
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        if #available(iOS 17.0, *) {
            let endpoint = NWEndpoint.hostPort(host: "127.0.0.1",
                                               port: NWEndpoint.Port(rawValue: UInt16(port))!)
            cfg.proxyConfigurations = [ProxyConfiguration(socksv5Proxy: endpoint)]
        } else {
            cfg.connectionProxyDictionary = [
                "SOCKSEnable": 1,
                "SOCKSProxy": "127.0.0.1",
                "SOCKSPort": port,
            ]
        }
        return cfg
    }

    static func makeDirectConfiguration(requestTimeout: TimeInterval,
                                        resourceTimeout: TimeInterval) -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = requestTimeout
        cfg.timeoutIntervalForResource = resourceTimeout
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.httpShouldUsePipelining = false
        cfg.waitsForConnectivity = false
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        return cfg
    }

    static func makeProbeRequest(_ spec: TesterProbeSpec) -> URLRequest {
        var request = URLRequest(url: spec.url)
        request.httpMethod = "GET"
        request.timeoutInterval = TesterTuning.stageBRequestTimeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue(spec.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        if let start = spec.rangeStart, let length = spec.rangeLength, length > 0 {
            request.setValue("bytes=\(start)-\(start + length - 1)", forHTTPHeaderField: "Range")
        }
        return request
    }

    /// Normalises a String(describing:) value of `negotiatedTLSProtocolVersion`
    /// without naming enum cases, so it stays stable across SDK spellings.
    private static func normalizeTLS(_ raw: String) -> String {
        raw.lowercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "_", with: ".")
            .replacingOccurrences(of: "tlsv", with: "tls")
    }

    /// Extracts TLS version numbers from `String(describing:)` of
    /// `tls_protocol_version_t`, which can be `TLSv13`,
    /// `tls_protocol_version_t(rawValue: 772)` or a bare numeric string.
    private static func tlsRawNumber(_ raw: String) -> UInt16? {
        let lower = raw.lowercased()
        if lower.contains("772") || lower.contains("0x0304") || lower.contains("0304") { return 772 }
        if lower.contains("771") || lower.contains("0x0303") || lower.contains("0303") { return 771 }
        if lower.contains("770") || lower.contains("0x0302") || lower.contains("0302") { return 770 }
        if lower.contains("769") || lower.contains("0x0301") || lower.contains("0301") { return 769 }
        return nil
    }

    static func isTLS13(_ raw: String?) -> Bool {
        guard let raw, !raw.isEmpty else { return false }
        if tlsRawNumber(raw) == 772 { return true }
        let compact = normalizeTLS(raw)
        if compact.contains("tlsv13") || compact.contains("tls13") || compact.contains("tls1.3") {
            return true
        }
        return compact == "13" || compact == "1.3"
    }

    /// TLS 1.2 is accepted as a valid diagnostic handshake for general
    /// targets (labelled "TLS 1.2") instead of being reported as "нужен 1.3".
    static func isTLS12(_ raw: String?) -> Bool {
        guard let raw, !raw.isEmpty else { return false }
        if tlsRawNumber(raw) == 771 { return true }
        let compact = normalizeTLS(raw)
        if compact.contains("tlsv12") || compact.contains("tls12") || compact.contains("tls1.2") {
            return true
        }
        return compact == "12" || compact == "1.2"
    }

    static func tlsLabel(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        if isTLS13(raw) { return "TLS 1.3" }
        if isTLS12(raw) { return "TLS 1.2" }
        let compact = normalizeTLS(raw)
        if compact.contains("tls11") || compact.contains("tls1.1") {
            return "TLS 1.1"
        }
        if compact.contains("tls10") || compact.contains("tls1.0") {
            return "TLS 1.0"
        }
        return raw
    }

    static func describe(_ error: Error) -> String {
        let ns = error as NSError
        if ns.domain == NSURLErrorDomain {
            switch ns.code {
            case NSURLErrorTimedOut: return "таймаут"
            case NSURLErrorNetworkConnectionLost: return "соединение потеряно"
            case NSURLErrorCannotConnectToHost: return "не удалось подключиться"
            case NSURLErrorCannotFindHost: return "узел не найден"
            case NSURLErrorDNSLookupFailed: return "ошибка DNS"
            case NSURLErrorNotConnectedToInternet: return "нет интернета"
            case NSURLErrorSecureConnectionFailed: return "ошибка TLS"
            case NSURLErrorCancelled: return "отменено"
            default: return ns.localizedDescription
            }
        }
        return ns.localizedDescription
    }

    static func isConnectionDrop(_ error: Error) -> Bool {
        let ns = error as NSError
        if isDrop(ns) { return true }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError, isDrop(underlying) {
            return true
        }
        return false
    }

    private static func isDrop(_ ns: NSError) -> Bool {
        if ns.domain == NSURLErrorDomain {
            switch ns.code {
            case NSURLErrorNetworkConnectionLost, NSURLErrorTimedOut,
                 NSURLErrorCannotConnectToHost, NSURLErrorCannotFindHost,
                 NSURLErrorDNSLookupFailed, NSURLErrorNotConnectedToInternet,
                 NSURLErrorSecureConnectionFailed:
                return true
            default:
                return false
            }
        }
        if ns.domain == NSPOSIXErrorDomain {
            let code = ns.code
            return code == Int(ECONNRESET) || code == Int(ECONNABORTED) || code == Int(EPIPE)
                || code == Int(ETIMEDOUT) || code == Int(ENETRESET)
        }
        return false
    }

    // MARK: Failure taxonomy & foreign destination classification

    static func describeTechnical(_ error: Error) -> String {
        let ns = error as NSError
        return "\(describe(error)) [\(ns.domain) \(ns.code)]"
    }

    /// Maps URLSession/POSIX/TLS errors to the shared failure taxonomy.
    /// `connected`/`tlsStarted`/`tlsDone` come from URLSessionTaskMetrics and
    /// let us separate TCP-connect failures from ClientHello drops and resets
    /// after ClientHello.
    static func classifyFailure(error: Error?,
                                connected: Bool,
                                tlsStarted: Bool,
                                tlsDone: Bool,
                                responseReceived: Bool) -> TesterFailureClass {
        guard let error else {
            if responseReceived { return .unmeasured }
            if tlsStarted && !tlsDone { return .clientHelloNoServerHello }
            return .unmeasured
        }
        let ns = error as NSError
        if ns.domain == NSURLErrorDomain {
            switch ns.code {
            case NSURLErrorTimedOut:
                // With a local SOCKS proxy `connected` only means TCP to
                // 127.0.0.1 succeeded; the target TCP connect is complete only
                // once TLS actually starts. So a timeout before tlsStarted is
                // a TCP-connect timeout, not a ClientHello timeout.
                if responseReceived { return .postHandshakeStall }
                if tlsStarted { return .clientHelloNoServerHello }
                return .tcpConnectTimeout
            case NSURLErrorNetworkConnectionLost:
                if responseReceived || tlsDone { return .resetDuringTransfer }
                if tlsStarted { return .resetAfterClientHello }
                return .tcpConnectReset
            case NSURLErrorCannotConnectToHost:
                return tlsStarted && !tlsDone ? .resetAfterClientHello : .tcpConnectReset
            case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed:
                return .dnsError
            case NSURLErrorCancelled:
                return .cancelled
            case NSURLErrorSecureConnectionFailed,
                 NSURLErrorServerCertificateUntrusted,
                 NSURLErrorServerCertificateHasBadDate,
                 NSURLErrorServerCertificateNotYetValid,
                 NSURLErrorServerCertificateHasUnknownRoot:
                return .tlsAlertOrHandshakeError
            default:
                break
            }
        }
        if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError {
            if underlying.domain == NSPOSIXErrorDomain {
                switch Int32(underlying.code) {
                case ECONNRESET, ECONNABORTED, EPIPE, ENETRESET:
                    if !connected { return .tcpConnectReset }
                    if tlsStarted && !tlsDone { return .resetAfterClientHello }
                    return .resetDuringTransfer
                case ETIMEDOUT:
                    if responseReceived { return .postHandshakeStall }
                    return tlsStarted ? .clientHelloNoServerHello : .tcpConnectTimeout
                default:
                    break
                }
            }
            if underlying.domain == NSOSStatusErrorDomain {
                return .tlsAlertOrHandshakeError
            }
        }
        if ns.domain == NSOSStatusErrorDomain {
            return .tlsAlertOrHandshakeError
        }
        if isConnectionDrop(error) {
            if responseReceived || tlsDone { return .resetDuringTransfer }
            if tlsStarted { return .resetAfterClientHello }
            return .tcpConnectReset
        }
        return .tlsAlertOrHandshakeError
    }

    struct DNSClass: Sendable, Hashable {
        let host: String
        let ipv4: [String]
        let error: String?
        let foreign: Bool
        let localGGC: Bool
    }

    /// Foreign googlevideo ranges from field diagnostics: 74.125.*,
    /// 173.194.*, 80.77.* plus the redirector VIP block 142.251.150-157.*.
    static func isForeignGooglevideoIP(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        if parts[0] == 74 && parts[1] == 125 { return true }
        if parts[0] == 173 && parts[1] == 194 { return true }
        if parts[0] == 80 && parts[1] == 77 { return true }
        if parts[0] == 142 && parts[1] == 251 && (150...157).contains(parts[2]) { return true }
        return false
    }

    /// Local Google Global Cache range observed in field diagnostics.
    static func isLocalGGCIP(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else { return false }
        return parts[0] == 188 && parts[1] == 191 && parts[2] == 127
    }

    /// Resolves IPv4 A records synchronously via getaddrinfo (the same call
    /// byedpi's SOCKS5 server uses to resolve a domain target). Runs off the
    /// main actor when called from the foreign-gate helper.
    static func resolveIPv4(host: String) -> (ips: [String], error: String?) {
        guard !host.isEmpty else { return ([], "пустой хост") }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = AI_ADDRCONFIG
        var res: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { getaddrinfo($0, nil, &hints, &res) }
        guard status == 0, let first = res else {
            if let pointer = gai_strerror(status) {
                return ([], String(cString: pointer))
            }
            return ([], "getaddrinfo \(status)")
        }
        defer { freeaddrinfo(first) }
        var ips: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            defer { cursor = info.pointee.ai_next }
            guard let addr = info.pointee.ai_addr,
                  addr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var address = sin.sin_addr
            let text: UnsafePointer<CChar>? = withUnsafePointer(to: &address) { pointer -> UnsafePointer<CChar>? in
                buffer.withUnsafeMutableBufferPointer { buf -> UnsafePointer<CChar>? in
                    inet_ntop(AF_INET, UnsafeRawPointer(pointer), buf.baseAddress, socklen_t(buf.count))
                }
            }
            if text != nil {
                let ip = String(cString: buffer)
                if !ips.contains(ip) { ips.append(ip) }
            }
        }
        return (ips, nil)
    }

    /// A destination counts as strictly foreign only when every resolved IPv4
    /// address is in the foreign googlevideo ranges and none is local GGC.
    /// Empty resolution (IPv6-only or DNS failure) is marked unmeasured/fail,
    /// never pass.
    static func classifyDNS(host: String) -> DNSClass {
        let resolved = resolveIPv4(host: host)
        let local = resolved.ips.contains(where: isLocalGGCIP)
        let foreign = !resolved.ips.isEmpty
            && !local
            && resolved.ips.allSatisfy(isForeignGooglevideoIP)
        return DNSClass(host: host,
                        ipv4: resolved.ips,
                        error: resolved.error,
                        foreign: foreign,
                        localGGC: local)
    }
}

// MARK: - Streaming range probe (Stage B / Stage C)

/// Thread-safe state of one streaming request. All mutable fields are guarded
/// by `lock`; the async task continuation is resumed at most once.
private final class TesterProbeState: @unchecked Sendable {
    private struct FinishAction {
        let result: TesterRangeResult
        let continuation: CheckedContinuation<TesterRangeResult, Never>?
        let taskToCancel: URLSessionDataTask?
        let timerToCancel: DispatchWorkItem?
    }

    private static let timerQueue = DispatchQueue(label: "zapret.tester.stall", qos: .userInitiated)

    let spec: TesterProbeSpec
    private let stallTimeout: TimeInterval
    private let lock = NSLock()

    private var continuation: CheckedContinuation<TesterRangeResult, Never>?
    private var task: URLSessionDataTask?
    private var taskIdentifier: Int?
    private var finished = false
    private var earlyResult: TesterRangeResult?
    private var startTime: TimeInterval?
    private var headersTime: TimeInterval?
    private var firstByteTime: TimeInterval?
    private var timeAt512: TimeInterval?
    private var lastActivity: TimeInterval?
    private var status = 0
    private var contentRange: String?
    private var contentLength: Int64?
    private var bytes = 0
    private var stalls = 0
    private var resets = 0
    private var timerItem: DispatchWorkItem?
    private var finalHost: String?
    private var redirectChain: [String] = []
    private var remoteAddress: String?
    private var connected = false
    private var tlsStarted = false
    private var tlsDone = false
    private var failureClass: TesterFailureClass = .unmeasured

    init(spec: TesterProbeSpec, stallTimeout: TimeInterval) {
        self.spec = spec
        self.stallTimeout = stallTimeout
        self.finalHost = spec.url.host
    }

    /// Called from `willPerformHTTPRedirection` before the redirect is
    /// followed, so the final destination host/chain can be verified as
    /// foreign after the probe completes.
    func handleRedirect(_ request: URLRequest) {
        lock.lock()
        if let host = request.url?.host, !host.isEmpty {
            finalHost = host
            redirectChain.append(host)
        }
        lock.unlock()
    }

    func handleMetrics(_ metrics: URLSessionTaskMetrics) {
        guard let tx = metrics.transactionMetrics.last else { return }
        lock.lock()
        if tx.connectEndDate != nil { connected = true }
        if tx.secureConnectionStartDate != nil { tlsStarted = true }
        if tx.secureConnectionEndDate != nil { tlsDone = true }
        if let address = tx.remoteAddress, !address.isEmpty {
            remoteAddress = address
        }
        lock.unlock()
    }

    var identifier: Int? {
        lock.lock()
        defer { lock.unlock() }
        return taskIdentifier
    }

    /// Stores the continuation and task. Returns false if the probe was already
    /// cancelled/finished before it could start.
    func attach(task: URLSessionDataTask?, continuation: CheckedContinuation<TesterRangeResult, Never>) -> Bool {
        lock.lock()
        if finished {
            failureClass = .cancelled
            let result = earlyResult ?? buildResultLocked(ok: false, error: "отменено", at: TesterNetworking.uptime())
            lock.unlock()
            continuation.resume(returning: result)
            return false
        }
        self.task = task
        self.taskIdentifier = task?.taskIdentifier
        self.continuation = continuation
        if startTime == nil {
            startTime = TesterNetworking.uptime()
        }
        lock.unlock()
        return true
    }

    func cancelExternally() {
        lock.lock()
        failureClass = .cancelled
        let result = buildResultLocked(ok: false, error: "отменено", at: TesterNetworking.uptime())
        let action = finishLocked(result: result, cancelTask: true)
        lock.unlock()
        perform(action)
    }

    func handleResponse(_ response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let now = TesterNetworking.uptime()
        var allow = false
        var action: FinishAction?
        lock.lock()
        if finished {
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        guard let http = response as? HTTPURLResponse else {
            failureClass = .httpError
            let result = buildResultLocked(ok: false, error: "не HTTP-ответ", at: now)
            action = finishLocked(result: result, cancelTask: true)
            lock.unlock()
            completionHandler(.cancel)
            perform(action)
            return
        }
        let code = http.statusCode
        let isRangeRequest = spec.rangeStart != nil && spec.rangeLength != nil
        var rejectReason: String?
        if (300...399).contains(code) {
            // URLSession follows redirects through the task delegate callback
            // below, so a 3xx arriving here has no usable Location. Never
            // accept a redirect body and never arm the stall watchdog for it.
            status = code
            headersTime = now
            lastActivity = now
            rejectReason = "HTTP \(code)"
            failureClass = .httpError
            let result = buildResultLocked(ok: false, error: rejectReason ?? "HTTP \(code)", at: now)
            action = finishLocked(result: result, cancelTask: true)
        } else {
            status = code
            contentRange = http.value(forHTTPHeaderField: "Content-Range")
            let headerLength = http.value(forHTTPHeaderField: "Content-Length").flatMap { Int64($0) }
            let expected = response.expectedContentLength
            if let headerLength {
                contentLength = headerLength
            } else if expected > 0 {
                contentLength = expected
            } else {
                contentLength = nil
            }
            headersTime = now
            lastActivity = now
            if code == 206 {
                if let length = contentLength, length > Int64(spec.maxBytes) {
                    rejectReason = "размер \(length) больше лимита \(spec.maxBytes) байт"
                } else {
                    allow = true
                }
            } else if code == 200 {
                if isRangeRequest && !spec.allowHTTP200 {
                    // A full-file 200 answer to a Range request would defeat the
                    // slice/pacing logic; reject it before downloading any body.
                    rejectReason = "HTTP 200 вместо 206"
                } else if let length = contentLength,
                          length > Int64(spec.maxBytes),
                          !spec.allowHTTP200 {
                    rejectReason = "размер \(length) больше лимита \(spec.maxBytes) байт"
                } else {
                    // With allowHTTP200 the read is capped at `maxBytes` in
                    // handleData, so an oversized full response is safe.
                    allow = true
                }
            } else {
                rejectReason = "HTTP \(code)"
            }
            if allow {
                // Watchdog starts at TTFB (final response headers); from here a
                // >2 s gap without body bytes fails the probe.
                armStallTimerLocked(after: stallTimeout)
            } else {
                failureClass = .httpError
                let result = buildResultLocked(ok: false, error: rejectReason ?? "HTTP \(code)", at: now)
                action = finishLocked(result: result, cancelTask: true)
            }
        }
        lock.unlock()
        if allow {
            completionHandler(.allow)
        } else {
            completionHandler(.cancel)
            perform(action)
        }
    }

    func handleData(_ data: Data) {
        if data.isEmpty { return }
        let now = TesterNetworking.uptime()
        var action: FinishAction?
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let last = lastActivity, now - last > stallTimeout {
            stalls += 1
            failureClass = .postHandshakeStall
            let result = buildResultLocked(ok: false, error: "зависание > \(Int(stallTimeout)) с", at: now)
            action = finishLocked(result: result, cancelTask: true)
            lock.unlock()
            perform(action)
            return
        }
        bytes += data.count
        lastActivity = now
        if firstByteTime == nil {
            firstByteTime = now
        }
        if timeAt512 == nil && bytes >= 512 * 1024 {
            timeAt512 = now
        }
        if bytes >= spec.maxBytes {
            let isRangeRequest = spec.rangeStart != nil && spec.rangeLength != nil
            let statusOK = status == 206
                || (status == 200 && (!isRangeRequest || spec.allowHTTP200))
            let ok = statusOK && stalls == 0 && resets == 0 && bytes >= spec.minBytes
            let error: String?
            if ok {
                error = nil
            } else if !statusOK {
                error = status > 0 ? "HTTP \(status)" : "нет ответа"
            } else {
                error = "получено \(bytes) из \(spec.minBytes) байт"
            }
            if ok {
                failureClass = .ok
            } else if !statusOK {
                failureClass = .httpError
            } else if resets > 0 {
                failureClass = .resetDuringTransfer
            } else {
                failureClass = .partialTransfer
            }
            let result = buildResultLocked(ok: ok, error: error, at: now)
            // Reaching the requested range limit is a normal end for this probe;
            // cancel the rest so an HTTP 200 full-file response cannot download
            // unbounded data.
            action = finishLocked(result: result, cancelTask: true)
        }
        lock.unlock()
        perform(action)
    }

    func handleComplete(_ error: Error?) {
        let now = TesterNetworking.uptime()
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        let isRangeRequest = spec.rangeStart != nil && spec.rangeLength != nil
        let statusOK = status == 206
            || (status == 200 && (!isRangeRequest || spec.allowHTTP200))
        var failure: String?
        let responseSeen = headersTime != nil || status > 0
        if let error {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled {
                failure = "отменено"
                failureClass = .cancelled
            } else {
                if TesterNetworking.isConnectionDrop(error) {
                    resets += 1
                }
                failure = TesterNetworking.describe(error)
                failureClass = TesterNetworking.classifyFailure(error: error,
                                                                connected: connected,
                                                                tlsStarted: tlsStarted,
                                                                tlsDone: tlsDone,
                                                                responseReceived: responseSeen)
            }
        } else {
            var classed: TesterFailureClass = .unmeasured
            if !statusOK {
                failure = status > 0 ? "HTTP \(status)" : "нет ответа"
                classed = status > 0 ? .httpError : .unmeasured
            } else if bytes < spec.minBytes {
                failure = "получено \(bytes) из \(spec.minBytes) байт"
                classed = resets > 0 ? .resetDuringTransfer : (stalls > 0 ? .postHandshakeStall : .partialTransfer)
            } else if stalls > 0 {
                failure = "зависаний: \(stalls)"
                classed = .postHandshakeStall
            } else if resets > 0 {
                failure = "сбросов: \(resets)"
                classed = .resetDuringTransfer
            } else {
                classed = .ok
            }
            failureClass = classed
        }
        let ok = failure == nil && statusOK && bytes >= spec.minBytes && stalls == 0 && resets == 0
        if failure == nil && !ok {
            failure = "неполный ответ"
        }
        if ok {
            failureClass = .ok
        } else if failureClass == .unmeasured {
            failureClass = .partialTransfer
        }
        let result = buildResultLocked(ok: ok, error: failure, at: now)
        let action = finishLocked(result: result, cancelTask: false)
        lock.unlock()
        perform(action)
    }

    private func stallTimerFired() {
        let now = TesterNetworking.uptime()
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        let last = lastActivity ?? headersTime ?? startTime ?? now
        let elapsed = now - last
        if elapsed >= stallTimeout {
            stalls += 1
            failureClass = .postHandshakeStall
            let result = buildResultLocked(ok: false, error: "зависание > \(Int(stallTimeout)) с", at: now)
            let action = finishLocked(result: result, cancelTask: true)
            lock.unlock()
            perform(action)
        } else {
            armStallTimerLocked(after: max(0.02, stallTimeout - elapsed))
            lock.unlock()
        }
    }

    private func armStallTimerLocked(after delay: TimeInterval) {
        timerItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            self?.stallTimerFired()
        }
        timerItem = item
        TesterProbeState.timerQueue.asyncAfter(deadline: .now() + max(0.01, delay), execute: item)
    }

    private func finishLocked(result: TesterRangeResult, cancelTask: Bool) -> FinishAction? {
        if finished { return nil }
        finished = true
        let cont = continuation
        continuation = nil
        if cont == nil {
            earlyResult = result
        }
        let pendingTask = cancelTask ? task : nil
        let pendingTimer = timerItem
        timerItem = nil
        return FinishAction(result: result,
                            continuation: cont,
                            taskToCancel: pendingTask,
                            timerToCancel: pendingTimer)
    }

    private func perform(_ action: FinishAction?) {
        guard let action else { return }
        action.timerToCancel?.cancel()
        action.taskToCancel?.cancel()
        action.continuation?.resume(returning: action.result)
    }

    private func buildResultLocked(ok: Bool, error: String?, at now: TimeInterval) -> TesterRangeResult {
        var totalMs = 0
        var ttfbMs = 0
        if let start = startTime {
            totalMs = Int(max(0, now - start) * 1000.0)
            // TTFB = time to first response body byte; fall back to response
            // headers when no body byte arrived (rejected/early failure).
            if let first = firstByteTime {
                ttfbMs = Int(max(0, first - start) * 1000.0)
            } else if let headers = headersTime {
                ttfbMs = Int(max(0, headers - start) * 1000.0)
            }
        }

        var sustained = 0.0
        if bytes > 0 {
            if let first = firstByteTime {
                var elapsed = now - first
                if elapsed < 0.001, let start = startTime {
                    elapsed = now - start
                }
                sustained = Double(bytes) * 8.0 / max(elapsed, 0.001) / 1_000_000.0
            } else if let start = startTime {
                sustained = Double(bytes) * 8.0 / max(now - start, 0.001) / 1_000_000.0
            }
        }

        var post512 = 0.0
        let firstSlice = 512 * 1024
        if bytes > firstSlice {
            if let t512 = timeAt512 {
                var elapsed = now - t512
                if elapsed < 0.001 {
                    let fallbackStart: TimeInterval?
                    if let first = firstByteTime {
                        fallbackStart = first
                    } else {
                        fallbackStart = startTime
                    }
                    if let fallbackStart {
                        elapsed = now - fallbackStart
                    }
                }
                if elapsed >= 0.001 {
                    post512 = Double(bytes - firstSlice) * 8.0 / elapsed / 1_000_000.0
                } else {
                    post512 = sustained
                }
            } else {
                // Whole range arrived in a single chunk; use the overall estimate.
                post512 = sustained
            }
        }

        return TesterRangeResult(
            id: spec.id,
            ok: ok,
            status: status,
            contentRange: contentRange,
            contentLength: contentLength,
            bytes: bytes,
            requestedBytes: spec.rangeLength ?? spec.minBytes,
            ttfbMs: ttfbMs,
            totalMs: totalMs,
            sustainedMbps: sustained,
            post512Mbps: post512,
            stalls: stalls,
            resets: resets,
            error: error,
            finalHost: finalHost,
            redirectChain: redirectChain,
            remoteAddress: remoteAddress,
            failureClass: failureClass
        )
    }
}

/// Owns one URLSession with a single delegate and multiplexes independent
/// streaming probes through it (Stage C needs a shared 16-connection pool).
private final class TesterProbeSession: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private var session: URLSession!
    private let lock = NSLock()
    private var probes: [Int: TesterProbeState] = [:]
    private let stallTimeout: TimeInterval

    init(configuration: URLSessionConfiguration, stallTimeout: TimeInterval) {
        self.stallTimeout = stallTimeout
        super.init()
        self.session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }

    func probe(_ spec: TesterProbeSpec) async -> TesterRangeResult {
        let state = TesterProbeState(spec: spec, stallTimeout: stallTimeout)
        let result: TesterRangeResult = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<TesterRangeResult, Never>) in
                self.start(spec: spec, state: state, continuation: continuation)
            }
        } onCancel: {
            state.cancelExternally()
        }
        cleanup(state)
        return result
    }

    func invalidate() {
        session?.invalidateAndCancel()
    }

    private func start(spec: TesterProbeSpec,
                       state: TesterProbeState,
                       continuation: CheckedContinuation<TesterRangeResult, Never>) {
        if Task.isCancelled {
            state.cancelExternally()
            _ = state.attach(task: nil, continuation: continuation)
            return
        }
        let request = TesterNetworking.makeProbeRequest(spec)
        let task = session.dataTask(with: request)
        let taskID = task.taskIdentifier
        lock.lock()
        probes[taskID] = state
        lock.unlock()
        if state.attach(task: task, continuation: continuation) {
            task.resume()
        } else {
            lock.lock()
            probes.removeValue(forKey: taskID)
            lock.unlock()
            task.cancel()
        }
    }

    private func probeState(for task: URLSessionTask) -> TesterProbeState? {
        lock.lock()
        defer { lock.unlock() }
        return probes[task.taskIdentifier]
    }

    private func cleanup(_ state: TesterProbeState) {
        guard let id = state.identifier else { return }
        lock.lock()
        probes.removeValue(forKey: id)
        lock.unlock()
    }

    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        // Follow redirects (googlevideo CDNs may redirect the media URL) and
        // record each hop so the foreign gate can verify the final host DNS.
        probeState(for: task)?.handleRedirect(request)
        completionHandler(request)
    }

    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    didFinishCollecting metrics: URLSessionTaskMetrics) {
        probeState(for: task)?.handleMetrics(metrics)
    }

    func urlSession(_ session: URLSession,
                    dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let state = probeState(for: dataTask) else {
            completionHandler(.cancel)
            return
        }
        state.handleResponse(response, completionHandler: completionHandler)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        probeState(for: dataTask)?.handleData(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let id = task.taskIdentifier
        lock.lock()
        let state = probes.removeValue(forKey: id)
        lock.unlock()
        state?.handleComplete(error)
    }
}

// MARK: - Stage A probe (TLS 1.3 + HTTP status)

private final class TesterStageAProbe: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private struct Snapshot {
        let status: Int
        let responseReceived: Bool
        let tlsRaw: String?
        let error: Error?
        let millis: Int
        let connected: Bool
        let tlsStarted: Bool
        let tlsDone: Bool
        let remoteAddress: String?
    }

    private let targetID: String
    private let url: URL
    private let port: Int
    private let requiresTLS: Bool
    private let lock = NSLock()

    private var session: URLSession?
    private var task: URLSessionDataTask?
    private var continuation: CheckedContinuation<TesterStageAOutput, Never>?
    private var finished = false
    private var earlyResult: TesterStageAOutput?
    private var status = 0
    private var responseReceived = false
    private var bytesReceived = 0
    private var cancelRequestedByProbe = false
    private var networkError: Error?
    private var tlsRaw: String?
    private var metricsCollected = false
    private var didComplete = false
    private var startTime: TimeInterval = 0
    private var graceWork: DispatchWorkItem?
    private var connected = false
    private var tlsStarted = false
    private var tlsDone = false
    private var remoteAddress: String?

    private static let maxBodyBytes = 32 * 1024
    private static let graceDelay: TimeInterval = 0.5

    private init(targetID: String, url: URL, port: Int, requiresTLS: Bool) {
        self.targetID = targetID
        self.url = url
        self.port = port
        self.requiresTLS = requiresTLS
        super.init()
    }

    static func run(_ target: TesterStageAProbeTarget, port: Int) async -> TesterStageAOutput {
        let probe = TesterStageAProbe(targetID: target.id, url: target.url, port: port,
                                      requiresTLS: target.requiresTLS)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<TesterStageAOutput, Never>) in
                probe.begin(continuation)
            }
        } onCancel: {
            probe.cancel()
        }
    }

    private func begin(_ continuation: CheckedContinuation<TesterStageAOutput, Never>) {
        lock.lock()
        if finished {
            let result = earlyResult ?? TesterStageAOutput(id: targetID, ok: false, status: 0,
                                                           tlsVersion: nil, millis: 0, error: "отменено",
                                                           failureClass: .cancelled)
            lock.unlock()
            continuation.resume(returning: result)
            return
        }
        self.continuation = continuation
        lock.unlock()

        if Task.isCancelled {
            cancel()
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = TesterTuning.stageARequestTimeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue(TesterNetworking.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let cfg = TesterNetworking.makeProxyConfiguration(
            port: port,
            requestTimeout: TesterTuning.stageARequestTimeout,
            resourceTimeout: TesterTuning.stageARequestTimeout + 3,
            maxConnections: TesterTuning.stageAMaxConnectionsPerHost
        )
        let newSession = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        let newTask = newSession.dataTask(with: request)

        lock.lock()
        if finished {
            lock.unlock()
            newSession.invalidateAndCancel()
            return
        }
        session = newSession
        task = newTask
        startTime = TesterNetworking.uptime()
        lock.unlock()

        if Task.isCancelled {
            cancel()
            return
        }
        newTask.resume()
    }

    private func cancel() {
        let millis = elapsedMillis()
        let output = TesterStageAOutput(id: targetID, ok: false, status: 0,
                                        tlsVersion: nil, millis: millis, error: "отменено",
                                        failureClass: .cancelled)
        finish(output, cancelTask: true)
    }

    private func elapsedMillis() -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard startTime > 0 else { return 0 }
        return Int(max(0, TesterNetworking.uptime() - startTime) * 1000.0)
    }

    private func finish(_ output: TesterStageAOutput, cancelTask: Bool) {
        var cont: CheckedContinuation<TesterStageAOutput, Never>?
        var taskToCancel: URLSessionDataTask?
        var sessionToInvalidate: URLSession?
        var work: DispatchWorkItem?
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        cont = continuation
        continuation = nil
        if cont == nil {
            earlyResult = output
        }
        if cancelTask {
            taskToCancel = task
        }
        sessionToInvalidate = session
        work = graceWork
        graceWork = nil
        lock.unlock()
        work?.cancel()
        taskToCancel?.cancel()
        sessionToInvalidate?.invalidateAndCancel()
        cont?.resume(returning: output)
    }

    func urlSession(_ session: URLSession,
                    dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let http = response as? HTTPURLResponse
        let code = http?.statusCode ?? 0
        lock.lock()
        if finished {
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        status = code
        responseReceived = true
        let acceptable = (200...399).contains(code)
        lock.unlock()

        if acceptable {
            completionHandler(.allow)
        } else {
            completionHandler(.cancel)
            let millis = elapsedMillis()
            let output = TesterStageAOutput(id: targetID, ok: false, status: code,
                                            tlsVersion: nil, millis: millis,
                                            error: code > 0 ? "HTTP \(code)" : "нет ответа",
                                            failureClass: code > 0 ? .httpError : .unmeasured)
            finish(output, cancelTask: true)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        bytesReceived += data.count
        let shouldCancel = bytesReceived >= TesterStageAProbe.maxBodyBytes
        if shouldCancel {
            cancelRequestedByProbe = true
        }
        lock.unlock()
        if shouldCancel {
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        let raw = TesterStageAProbe.tlsRaw(from: metrics)
        let tx = metrics.transactionMetrics.last
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let raw {
            tlsRaw = raw
        }
        if let tx {
            if tx.connectEndDate != nil { connected = true }
            if tx.secureConnectionStartDate != nil { tlsStarted = true }
            if tx.secureConnectionEndDate != nil { tlsDone = true }
            if let address = tx.remoteAddress, !address.isEmpty { remoteAddress = address }
        }
        metricsCollected = true
        lock.unlock()
        tryFinalize()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        didComplete = true
        if let error {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled && cancelRequestedByProbe {
                // We cancelled after receiving enough body bytes; metrics are kept.
            } else {
                networkError = error
            }
        }
        lock.unlock()
        tryFinalize()
    }

    private func tryFinalize() {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        guard didComplete else {
            lock.unlock()
            return
        }
        // didFinishCollecting normally arrives before didComplete; give it a
        // short grace period in case the order differs on a failed/cancelled
        // task (metrics phases drive the failure taxonomy).
        if !metricsCollected && (responseReceived || networkError != nil) {
            if graceWork == nil {
                let work = DispatchWorkItem { [weak self] in self?.graceExpired() }
                graceWork = work
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + TesterStageAProbe.graceDelay, execute: work)
            }
            lock.unlock()
            return
        }
        let snapshot = snapshotLocked()
        lock.unlock()
        finalize(snapshot)
    }

    private func graceExpired() {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        let snapshot = snapshotLocked()
        lock.unlock()
        finalize(snapshot)
    }

    private func snapshotLocked() -> Snapshot {
        var millis = 0
        if startTime > 0 {
            millis = Int(max(0, TesterNetworking.uptime() - startTime) * 1000.0)
        }
        return Snapshot(status: status,
                        responseReceived: responseReceived,
                        tlsRaw: tlsRaw,
                        error: networkError,
                        millis: millis,
                        connected: connected,
                        tlsStarted: tlsStarted,
                        tlsDone: tlsDone,
                        remoteAddress: remoteAddress)
    }

    private func finalize(_ snapshot: Snapshot) {
        let label = TesterNetworking.tlsLabel(snapshot.tlsRaw)
        let output: TesterStageAOutput
        if let error = snapshot.error {
            let failureClass = TesterNetworking.classifyFailure(error: error,
                                                                 connected: snapshot.connected,
                                                                 tlsStarted: snapshot.tlsStarted,
                                                                 tlsDone: snapshot.tlsDone,
                                                                 responseReceived: snapshot.responseReceived)
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: TesterNetworking.describe(error),
                                        failureClass: failureClass)
        } else if !snapshot.responseReceived {
            let failureClass = TesterNetworking.classifyFailure(error: nil,
                                                                 connected: snapshot.connected,
                                                                 tlsStarted: snapshot.tlsStarted,
                                                                 tlsDone: snapshot.tlsDone,
                                                                 responseReceived: false)
            output = TesterStageAOutput(id: targetID, ok: false, status: 0,
                                        tlsVersion: label, millis: snapshot.millis, error: "нет ответа",
                                        failureClass: failureClass)
        } else if !(200...399).contains(snapshot.status) {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: "HTTP \(snapshot.status)",
                                        failureClass: .httpError)
        } else if !requiresTLS {
            output = TesterStageAOutput(id: targetID, ok: true, status: snapshot.status,
                                        tlsVersion: nil, millis: snapshot.millis, error: nil,
                                        failureClass: .ok)
        } else if snapshot.tlsRaw == nil {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: nil, millis: snapshot.millis, error: "TLS не определён",
                                        failureClass: .unmeasured)
        } else if TesterNetworking.isTLS13(snapshot.tlsRaw) {
            output = TesterStageAOutput(id: targetID, ok: true, status: snapshot.status,
                                        tlsVersion: "TLS 1.3", millis: snapshot.millis, error: nil,
                                        failureClass: .ok)
        } else if TesterNetworking.isTLS12(snapshot.tlsRaw) {
            // TLS 1.2 handshakes with a valid HTTP response are accepted and
            // labelled correctly instead of being reported as "нужен 1.3".
            output = TesterStageAOutput(id: targetID, ok: true, status: snapshot.status,
                                        tlsVersion: "TLS 1.2", millis: snapshot.millis, error: nil,
                                        failureClass: .ok)
        } else {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: "TLS \(label ?? snapshot.tlsRaw ?? "?") — нужен 1.2+",
                                        failureClass: .tlsBelow12)
        }
        finish(output, cancelTask: false)
    }

    fileprivate static func tlsRaw(from metrics: URLSessionTaskMetrics) -> String? {
        // `negotiatedTLSProtocolVersion` is `tls_protocol_version_t` (0x0304 =
        // TLS 1.3, 0x0303 = TLS 1.2). String(describing:) may print the enum
        // description or the raw number "772", which the old "1.3"/"13"
        // heuristic misclassified; map the numeric rawValue explicitly.
        guard let version = metrics.transactionMetrics.last?.negotiatedTLSProtocolVersion else {
            return nil
        }
        switch version.rawValue {
        case 0x0304: return "TLS 1.3"
        case 0x0303: return "TLS 1.2"
        case 0x0302: return "TLS 1.1"
        case 0x0301: return "TLS 1.0"
        default: return String(describing: version)
        }
    }
}

// MARK: - Strict foreign redirector probe

private struct TesterRedirectorRaw: Sendable {
    let status: Int
    let location: String?
    let failureClass: TesterFailureClass
    let detail: String
    let millis: Int
    let tlsVersion: String?
    let remoteAddress: String?
    let connected: Bool
    let tlsStarted: Bool
    let tlsDone: Bool
}

/// TLS + HTTP probe to redirector.googlevideo.com through a candidate's local
/// SOCKS5 engine. Redirects are NOT followed: a 301/302/303/307/308 response
/// is the expected success (it also carries the rr hostname used by the
/// foreign sustained probe). URLSessionTaskMetrics phases separate TCP-connect
/// failures, ClientHello-without-ServerHello timeouts and resets after
/// ClientHello.
private final class TesterRedirectorProbe: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let url: URL
    private let port: Int
    private let lock = NSLock()

    private var session: URLSession?
    private var task: URLSessionDataTask?
    private var continuation: CheckedContinuation<TesterRedirectorRaw, Never>?
    private var finished = false
    private var earlyResult: TesterRedirectorRaw?
    private var status = 0
    private var responseReceived = false
    private var location: String?
    private var bytesReceived = 0
    private var cancelRequestedByProbe = false
    private var networkError: Error?
    private var connected = false
    private var tlsStarted = false
    private var tlsDone = false
    private var remoteAddress: String?
    private var tlsRaw: String?
    private var metricsCollected = false
    private var didComplete = false
    private var startTime: TimeInterval = 0
    private var graceWork: DispatchWorkItem?

    private static let maxBodyBytes = 16 * 1024
    private static let graceDelay: TimeInterval = 0.5
    private static let acceptedStatuses: Set<Int> = [200, 204, 301, 302, 303, 307, 308]

    private init(url: URL, port: Int) {
        self.url = url
        self.port = port
        super.init()
    }

    static func run(url: URL, port: Int) async -> TesterRedirectorRaw {
        let probe = TesterRedirectorProbe(url: url, port: port)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<TesterRedirectorRaw, Never>) in
                probe.begin(continuation)
            }
        } onCancel: {
            probe.cancel()
        }
    }

    private func begin(_ continuation: CheckedContinuation<TesterRedirectorRaw, Never>) {
        lock.lock()
        if finished {
            let raw = earlyResult ?? TesterRedirectorRaw(
                status: 0, location: nil, failureClass: .cancelled, detail: "отменено",
                millis: 0, tlsVersion: nil, remoteAddress: nil,
                connected: false, tlsStarted: false, tlsDone: false
            )
            lock.unlock()
            continuation.resume(returning: raw)
            return
        }
        self.continuation = continuation
        lock.unlock()

        if Task.isCancelled {
            cancel()
            return
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = TesterTuning.foreignRedirectorTimeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue(TesterNetworking.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let cfg = TesterNetworking.makeProxyConfiguration(
            port: port,
            requestTimeout: TesterTuning.foreignRedirectorTimeout,
            resourceTimeout: TesterTuning.foreignRedirectorTimeout + 3,
            maxConnections: TesterTuning.foreignMaxConnectionsPerHost
        )
        let newSession = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        let newTask = newSession.dataTask(with: request)

        lock.lock()
        if finished {
            lock.unlock()
            newSession.invalidateAndCancel()
            return
        }
        session = newSession
        task = newTask
        startTime = TesterNetworking.uptime()
        lock.unlock()

        if Task.isCancelled {
            cancel()
            return
        }
        newTask.resume()
    }

    private func cancel() {
        lock.lock()
        let raw = buildRawLocked(errorClass: .cancelled, detail: "отменено")
        lock.unlock()
        finish(raw, cancelTask: true)
    }

    private func buildRawLocked(errorClass: TesterFailureClass, detail: String) -> TesterRedirectorRaw {
        var millis = 0
        if startTime > 0 {
            millis = Int(max(0, TesterNetworking.uptime() - startTime) * 1000.0)
        }
        return TesterRedirectorRaw(
            status: status,
            location: location,
            failureClass: errorClass,
            detail: detail,
            millis: millis,
            tlsVersion: TesterNetworking.tlsLabel(tlsRaw),
            remoteAddress: remoteAddress,
            connected: connected,
            tlsStarted: tlsStarted,
            tlsDone: tlsDone
        )
    }

    private func finish(_ raw: TesterRedirectorRaw, cancelTask: Bool) {
        var cont: CheckedContinuation<TesterRedirectorRaw, Never>?
        var taskToCancel: URLSessionDataTask?
        var sessionToInvalidate: URLSession?
        var work: DispatchWorkItem?
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        finished = true
        cont = continuation
        continuation = nil
        if cont == nil {
            earlyResult = raw
        }
        if cancelTask {
            taskToCancel = task
        }
        sessionToInvalidate = session
        work = graceWork
        graceWork = nil
        lock.unlock()
        work?.cancel()
        taskToCancel?.cancel()
        sessionToInvalidate?.invalidateAndCancel()
        cont?.resume(returning: raw)
    }

    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock()
        if finished {
            lock.unlock()
            completionHandler(nil)
            return
        }
        if let value = response.value(forHTTPHeaderField: "Location") {
            location = value
        }
        // Record the redirect status even before the response callback (some
        // SDK builds deliver the 3xx via didReceive only after this returns).
        status = response.statusCode
        responseReceived = true
        lock.unlock()
        // Keep the 3xx itself as the final response: success only needs the
        // status/Location, never a redirect body or a redirected local GGC.
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession,
                    dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let http = response as? HTTPURLResponse
        let code = http?.statusCode ?? 0
        lock.lock()
        if finished {
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        status = code
        responseReceived = true
        if location == nil, let value = http?.value(forHTTPHeaderField: "Location") {
            location = value
        }
        let acceptable = TesterRedirectorProbe.acceptedStatuses.contains(code)
        let reject: TesterRedirectorRaw? = acceptable
            ? nil
            : buildRawLocked(errorClass: code > 0 ? .httpError : .unmeasured,
                             detail: code > 0 ? "HTTP \(code)" : "нет ответа")
        lock.unlock()
        if acceptable {
            completionHandler(.allow)
        } else {
            completionHandler(.cancel)
            if let reject {
                finish(reject, cancelTask: true)
            }
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        bytesReceived += data.count
        let shouldCancel = bytesReceived >= TesterRedirectorProbe.maxBodyBytes
        if shouldCancel {
            cancelRequestedByProbe = true
        }
        lock.unlock()
        if shouldCancel {
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        let tx = metrics.transactionMetrics.last
        let raw = TesterStageAProbe.tlsRaw(from: metrics)
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let raw {
            tlsRaw = raw
        }
        if let tx {
            if tx.connectEndDate != nil { connected = true }
            if tx.secureConnectionStartDate != nil { tlsStarted = true }
            if tx.secureConnectionEndDate != nil { tlsDone = true }
            if let address = tx.remoteAddress, !address.isEmpty { remoteAddress = address }
        }
        metricsCollected = true
        lock.unlock()
        tryFinalize()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        didComplete = true
        if let error {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled && cancelRequestedByProbe {
                // Probe cancelled after reading enough body; keep metrics.
            } else {
                networkError = error
            }
        }
        lock.unlock()
        tryFinalize()
    }

    private func tryFinalize() {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        guard didComplete else {
            lock.unlock()
            return
        }
        if !metricsCollected && (responseReceived || networkError != nil) && graceWork == nil {
            let work = DispatchWorkItem { [weak self] in self?.finalizeProbe() }
            graceWork = work
            lock.unlock()
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + TesterRedirectorProbe.graceDelay, execute: work)
            return
        }
        lock.unlock()
        finalizeProbe()
    }

    private func finalizeProbe() {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        let raw: TesterRedirectorRaw
        if let error = networkError {
            let cls = TesterNetworking.classifyFailure(error: error,
                                                       connected: connected,
                                                       tlsStarted: tlsStarted,
                                                       tlsDone: tlsDone,
                                                       responseReceived: responseReceived)
            raw = buildRawLocked(errorClass: cls, detail: TesterNetworking.describeTechnical(error))
        } else if !responseReceived {
            let cls = TesterNetworking.classifyFailure(error: nil,
                                                       connected: connected,
                                                       tlsStarted: tlsStarted,
                                                       tlsDone: tlsDone,
                                                       responseReceived: false)
            raw = buildRawLocked(errorClass: cls, detail: "нет ответа")
        } else if !TesterRedirectorProbe.acceptedStatuses.contains(status) {
            raw = buildRawLocked(errorClass: status > 0 ? .httpError : .unmeasured,
                                 detail: status > 0 ? "HTTP \(status)" : "нет ответа")
        } else {
            raw = buildRawLocked(errorClass: .ok, detail: "HTTP \(status)")
        }
        lock.unlock()
        finish(raw, cancelTask: false)
    }
}

// MARK: - Runtime googlevideo URL resolver

private enum YouTubeMediaResolver {
    private struct PlayerClient: Sendable {
        let label: String
        let name: String
        let version: String
        let userAgent: String
        let headerClientName: String
        let deviceMake: String?
        let deviceModel: String?
        let androidSdkVersion: Int?
        let osName: String
        let osVersion: String
    }

    /// YouTubei player API on youtubei.googleapis.com. Field logs show
    /// www.youtube.com timing out on foreign VIPs while
    /// youtubei.googleapis.com works, so the resolver must not depend on
    /// www.youtube.com for Stage B/C media URL resolution.
    private static let playerURL = URL(string: "https://youtubei.googleapis.com/youtubei/v1/player?key=AIzaSyA8eiZmM1FaDVjRy-df2KTyQ_vz_yYM39w&prettyPrint=false")!
    private static let videoIDs = [
        "dQw4w9WgXcQ", "9bZkp7q19f0", "kJQP7kiw5Fk",
        "M7lc1UVf-VE", "aqz-KE-bpKQ", "ScMzIvxBSi4",
    ]

    /// Tried in order. ANDROID_VR is the primary client; IOS and ANDROID are
    /// fallbacks with matching clientName/clientVersion/userAgent/headers.
    private static let clients: [PlayerClient] = [
        PlayerClient(label: "ANDROID_VR", name: "ANDROID_VR", version: "1.61.48",
                     userAgent: "com.google.android.apps.youtube.vr.oculus/1.61.48 (Linux; U; Android 12; GB) gzip",
                     headerClientName: "28", deviceMake: "Oculus", deviceModel: "Quest 3",
                     androidSdkVersion: 32, osName: "Android", osVersion: "12"),
        PlayerClient(label: "IOS", name: "IOS", version: "20.10.4",
                     userAgent: "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_1_0 like Mac OS X;)",
                     headerClientName: "5", deviceMake: "Apple", deviceModel: "iPhone16,2",
                     androidSdkVersion: nil, osName: "iPhone", osVersion: "18.1.0.22B83"),
        PlayerClient(label: "ANDROID", name: "ANDROID", version: "20.10.38",
                     userAgent: "com.google.android.youtube/20.10.38 (Linux; U; Android 15; en_US) gzip",
                     headerClientName: "3", deviceMake: "Google", deviceModel: "Pixel 7",
                     androidSdkVersion: 35, osName: "Android", osVersion: "15"),
    ]

    private static func resolverVideoIDs() -> [String] {
        let override = TesterTuning.resolverVideoIDOverride?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !override.isEmpty {
            return [override] + videoIDs.filter { $0 != override }
        }
        return videoIDs
    }

    /// Resolves a playable, direct googlevideo.com URL.
    ///
    /// When `port` is provided the player API is queried through that local
    /// byedpi SOCKS5 port first (the engine binds outgoing sockets to the
    /// physical uplink, so this works even while sing-box owns the default
    /// route). Direct resolution is only a secondary fallback and is skipped
    /// when `allowDirectFallback` is false.
    static func resolve(port: Int? = nil, allowDirectFallback: Bool = true) async -> MediaResolution {
        guard let port else {
            let direct = await resolve(viaPort: nil, deadlineSeconds: TesterTuning.resolverDeadline)
            if let source = direct.source {
                return MediaResolution(source: source, error: nil)
            }
            return MediaResolution(source: nil,
                                   error: "Не удалось получить ссылку googlevideo: \(direct.error ?? "нет ответа")")
        }

        let proxy = await resolve(viaPort: port, deadlineSeconds: TesterTuning.resolverDeadline)
        if let source = proxy.source {
            return MediaResolution(source: source, error: nil)
        }
        if Task.isCancelled {
            return MediaResolution(source: nil, error: "отменено")
        }
        let proxyError = proxy.error ?? "нет ответа"
        guard allowDirectFallback else {
            return MediaResolution(source: nil, error: proxyError)
        }

        Log.write("media: proxy 127.0.0.1:\(port) failed (\(proxyError)); trying direct fallback",
                  to: Paths.testerLog)
        let direct = await resolve(viaPort: nil,
                                   deadlineSeconds: TesterTuning.resolverDirectFallbackDeadline)
        if let source = direct.source {
            return MediaResolution(source: source, error: nil)
        }
        if Task.isCancelled {
            return MediaResolution(source: nil, error: "отменено")
        }
        let directError = direct.error ?? "нет ответа"
        return MediaResolution(source: nil,
                               error: "\(proxyError); напрямую: \(directError)")
    }

    private static func resolve(viaPort port: Int?,
                                deadlineSeconds: TimeInterval) async -> MediaResolution {
        let route: String
        let config: URLSessionConfiguration
        if let port {
            route = "proxy 127.0.0.1:\(port)"
            config = TesterNetworking.makeProxyConfiguration(
                port: port,
                requestTimeout: TesterTuning.resolverRequestTimeout,
                resourceTimeout: TesterTuning.resolverResourceTimeout,
                maxConnections: TesterTuning.stageAMaxConnectionsPerHost
            )
        } else {
            route = "direct"
            config = TesterNetworking.makeDirectConfiguration(
                requestTimeout: TesterTuning.resolverRequestTimeout,
                resourceTimeout: TesterTuning.resolverResourceTimeout
            )
        }
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let deadline = TesterNetworking.uptime() + deadlineSeconds
        let videoIDs = resolverVideoIDs()
        var lastProblem = "нет ответа"
        var attempt = 0

        Log.write("media: [\(route)] start (clients=\(clients.map(\.label).joined(separator: ",")), deadline=\(Int(deadlineSeconds))s)",
                  to: Paths.testerLog)

        attempts: for client in clients {
            for videoID in videoIDs {
                if Task.isCancelled {
                    Log.write("media: [\(route)] cancelled", to: Paths.testerLog)
                    return MediaResolution(source: nil, error: "отменено")
                }
                if TesterNetworking.uptime() > deadline {
                    lastProblem = "лимит времени исчерпан"
                    Log.write("media: [\(route)] deadline exceeded after \(attempt) attempts",
                              to: Paths.testerLog)
                    break attempts
                }
                attempt += 1
                let started = TesterNetworking.uptime()
                Log.write("media: [\(route)] #\(attempt) \(client.label) video=\(videoID) request",
                          to: Paths.testerLog)
                do {
                    let request = try makePlayerRequest(videoID: videoID, client: client)
                    let (data, response) = try await session.data(for: request)
                    let elapsedMs = Int(max(0, TesterNetworking.uptime() - started) * 1000.0)
                    if Task.isCancelled {
                        Log.write("media: [\(route)] cancelled", to: Paths.testerLog)
                        return MediaResolution(source: nil, error: "отменено")
                    }
                    guard let http = response as? HTTPURLResponse else {
                        lastProblem = "\(client.label): не HTTP-ответ"
                        Log.write("media: [\(route)] #\(attempt) \(client.label)/\(videoID) non-HTTP response (\(elapsedMs) ms)",
                                  to: Paths.testerLog)
                        continue
                    }
                    if http.statusCode != 200 {
                        lastProblem = "\(client.label): HTTP \(http.statusCode)"
                        let snippet = bodySnippet(data)
                        let suffix = snippet.isEmpty ? "" : " body=\(snippet)"
                        Log.write("media: [\(route)] #\(attempt) \(client.label)/\(videoID) HTTP \(http.statusCode) (\(elapsedMs) ms)\(suffix)",
                                  to: Paths.testerLog)
                        continue
                    }
                    let parsed = parsePlayerResponse(data: data,
                                                     videoID: videoID,
                                                     userAgent: client.userAgent,
                                                     clientName: client.name)
                    if let source = parsed.source {
                        let itagText = source.itag.map(String.init) ?? "-"
                        Log.write("media: [\(route)] #\(attempt) \(client.label)/\(videoID) HTTP 200 OK itag=\(itagText) bytes=\(source.contentLength) mime=\(source.mimeType) (\(elapsedMs) ms)",
                                  to: Paths.testerLog)
                        return MediaResolution(source: source, error: nil)
                    }
                    let problem = parsed.problem ?? "нет подходящего формата"
                    lastProblem = "\(client.label): \(problem)"
                    Log.write("media: [\(route)] #\(attempt) \(client.label)/\(videoID) HTTP 200 but no direct media: \(problem) (\(elapsedMs) ms)",
                              to: Paths.testerLog)
                } catch {
                    let elapsedMs = Int(max(0, TesterNetworking.uptime() - started) * 1000.0)
                    if Task.isCancelled {
                        Log.write("media: [\(route)] cancelled", to: Paths.testerLog)
                        return MediaResolution(source: nil, error: "отменено")
                    }
                    let ns = error as NSError
                    let described = TesterNetworking.describe(error)
                    lastProblem = "\(client.label): \(described)"
                    Log.write("media: [\(route)] #\(attempt) \(client.label)/\(videoID) error \(ns.domain) \(ns.code) \(described) (\(elapsedMs) ms)",
                              to: Paths.testerLog)
                }
            }
        }
        Log.write("media: [\(route)] failed: \(lastProblem)", to: Paths.testerLog)
        return MediaResolution(source: nil, error: lastProblem)
    }

    private static func bodySnippet(_ data: Data) -> String {
        let raw = String(decoding: data.prefix(240), as: UTF8.self)
        return raw
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
    }

    private static func makePlayerRequest(videoID: String, client: PlayerClient) throws -> URLRequest {
        var clientContext: [String: Any] = [
            "clientName": client.name,
            "clientVersion": client.version,
            "osName": client.osName,
            "osVersion": client.osVersion,
            "userAgent": client.userAgent,
            "hl": "en",
            "gl": "US",
            "utcOffsetMinutes": 0,
        ]
        if let deviceMake = client.deviceMake { clientContext["deviceMake"] = deviceMake }
        if let deviceModel = client.deviceModel { clientContext["deviceModel"] = deviceModel }
        if let sdk = client.androidSdkVersion { clientContext["androidSdkVersion"] = sdk }
        let body: [String: Any] = [
            "context": ["client": clientContext],
            "videoId": videoID,
            "contentCheckOk": true,
            "racyCheckOk": true,
        ]
        let data = try JSONSerialization.data(withJSONObject: body, options: [])
        var request = URLRequest(url: playerURL)
        request.httpMethod = "POST"
        request.timeoutInterval = TesterTuning.resolverRequestTimeout
        request.cachePolicy = .reloadIgnoringLocalCacheData
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(client.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(client.headerClientName, forHTTPHeaderField: "X-YouTube-Client-Name")
        request.setValue(client.version, forHTTPHeaderField: "X-YouTube-Client-Version")
        request.setValue("https://www.youtube.com", forHTTPHeaderField: "Origin")
        request.setValue("https://www.youtube.com/watch?v=\(videoID)", forHTTPHeaderField: "Referer")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = data
        return request
    }

    private static func parsePlayerResponse(data: Data,
                                            videoID: String,
                                            userAgent: String,
                                            clientName: String) -> (source: MediaSource?, problem: String?) {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let root = object as? [String: Any] else {
            return (nil, "некорректный JSON")
        }
        let playability = root["playabilityStatus"] as? [String: Any]
        let playabilityStatus = playability?["status"] as? String
        let playabilityReason = playability?["reason"] as? String
        guard let streaming = root["streamingData"] as? [String: Any] else {
            if let playabilityStatus {
                let reason = playabilityReason.map { ": \($0)" } ?? ""
                return (nil, "\(playabilityStatus)\(reason)")
            }
            return (nil, "нет streamingData")
        }
        let adaptive = streaming["adaptiveFormats"] as? [[String: Any]] ?? []
        let progressive = streaming["formats"] as? [[String: Any]] ?? []
        let formats = adaptive + progressive

        let minimumLength = Int64(TesterTuning.stageBRequestBytes)
        var candidates: [TesterMediaFormat] = []
        var sawCipherOnly = false
        var sawTooShort = false
        for format in formats {
            let mime = (format["mimeType"] as? String) ?? ""
            let itag = (format["itag"] as? NSNumber)?.intValue
            let length = int64Value(format["contentLength"]) ?? 0
            guard let urlString = format["url"] as? String,
                  let url = URL(string: urlString),
                  url.scheme?.lowercased() == "https",
                  let host = url.host?.lowercased(),
                  host == "googlevideo.com" || host.hasSuffix(".googlevideo.com"),
                  url.path.contains("videoplayback") else {
                if format["signatureCipher"] != nil || format["cipher"] != nil {
                    sawCipherOnly = true
                }
                continue
            }
            // Stage B always downloads 3 MiB, so only formats at least that
            // large can satisfy the range probe.
            guard length >= minimumLength else {
                sawTooShort = true
                continue
            }
            candidates.append(TesterMediaFormat(url: url, length: length, mimeType: mime, itag: itag))
        }
        guard !candidates.isEmpty else {
            if sawCipherOnly { return (nil, "только signatureCipher") }
            if sawTooShort {
                let mb = TesterTuning.stageBRequestBytes / 1024 / 1024
                return (nil, "нет прямых URL googlevideo >= \(mb) МБ")
            }
            return (nil, "нет прямых URL googlevideo")
        }

        let videos = candidates.filter { $0.mimeType.lowercased().hasPrefix("video/") }
        let pool = videos.isEmpty ? candidates : videos
        let eightMiB = Int64(8 * 1024 * 1024)
        let sixMiB = Int64(6 * 1024 * 1024)
        let fourMiB = Int64(4 * 1024 * 1024)
        let stageB = minimumLength
        let chosen = pool.filter { $0.length >= eightMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= sixMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= fourMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= stageB }.sorted { $0.length < $1.length }.first
        guard let chosen else {
            return (nil, "нет подходящего формата")
        }
        let source = MediaSource(
            videoID: videoID,
            url: chosen.url,
            contentLength: chosen.length,
            itag: chosen.itag,
            mimeType: chosen.mimeType,
            clientName: clientName,
            userAgent: userAgent
        )
        return (source, nil)
    }

    private static func int64Value(_ value: Any?) -> Int64? {
        if let number = value as? NSNumber {
            return number.int64Value
        }
        if let string = value as? String {
            return Int64(string)
        }
        return nil
    }
}

// MARK: - Strategy tester

/// iOS analogue of zapret's "test zapret.ps1": runs every strategy in a local
/// byedpi instance inside the app and benchmarks it on the *current* network:
///   A) TLS 1.3 + HTTP checks for youtube.com / googleapis.com / discord.com /
///      cloudflare.com / telegram.org, each with a failure-taxonomy class;
///   B) sustained 3 MiB range transfer (`Range: bytes=0-3145727`) from a real
///      googlevideo.com media URL, with a 2 s post-TTFB stall watchdog (local
///      GGC diagnostic; its bytes never satisfy the foreign gate);
///   C) 12 parallel requests: 10 distinct 512 KiB googlevideo.com ranges, one
///      ytimg.com thumbnail and one ggpht.com (yt3.ggpht.com) avatar.
///
/// Modes:
///   quick      — representative catalog subset (unchanged);
///   full       — all catalog strategies (unchanged);
///   exhaustive — "Матрица TSPU": deterministic iOS-valid matrix
///                (split/disorder/tlsrec/mod-http) + non-OOB catalog/custom,
///                with a strict foreign googlevideo gate: TLS+HTTP probe to
///                redirector.googlevideo.com (foreign VIP) and a sustained
///                >=3 MiB Range download from an explicitly foreign-resolved
///                *.googlevideo.com rr host. Exhaustive eligibility requires
///                engine start + redirector OK + foreign sustained OK + core
///                Stage A not regressed. Baseline exemption for unreachable
///                core targets never waives the foreign gate.
///
/// Telegram is recorded in Stage A but deliberately excluded from eligibility:
/// a network-wide Telegram IP block must not disqualify every strategy when
/// YouTube, Google, Discord and Cloudflare pass. Its failure only lowers the
/// reliability factor slightly. Quick/full eligibility requires all core Stage
/// A targets plus a passing local Stage B (zero >2 s stalls, post-512 KiB
/// throughput >= 1.5 Mbps).
///
/// Tested args mirror production's primary hostlist group: the strategy's
/// `general`/`google` recipe plus `--mod-http h,d` for catalog/custom
/// candidates. Matrix candidates carry their own explicit `--mod-http` variant
/// (or omit it) and pass `productionExtras: false` to avoid duplicate flags.
/// Production auto-fallback groups and `--tls-timeout` are not mirrored (see
/// `EngineArgs.tester`). Each candidate logs its exact general/google args,
/// engine command line, stage results, strict foreign probe results, local GGC
/// diagnostics, final composite/eligible and a focused FAIL line.
@Observable
@MainActor
final class StrategyTester {
    struct StageATarget: Identifiable, Hashable {
        let id: String
        let name: String
        let url: URL
        let isCore: Bool
        /// False for the plain-HTTP diagnostic probe (mod-http variants).
        let requiresTLS: Bool

        init(id: String, name: String, url: URL, isCore: Bool, requiresTLS: Bool = true) {
            self.id = id
            self.name = name
            self.url = url
            self.isCore = isCore
            self.requiresTLS = requiresTLS
        }
    }

    struct StageAResult: Identifiable, Hashable {
        let id: String
        let name: String
        let ok: Bool
        let status: Int
        let tlsVersion: String?
        let millis: Int
        let error: String?
        let isCore: Bool
        let failureClass: TesterFailureClass

        var summary: String {
            if ok {
                var parts: [String] = []
                if status > 0 { parts.append("HTTP \(status)") }
                if let tlsVersion { parts.append(tlsVersion) }
                return parts.isEmpty ? "OK" : parts.joined(separator: " · ")
            }
            if let error, !error.isEmpty { return error }
            return status > 0 ? "HTTP \(status)" : "ошибка"
        }
    }

    struct StageBResult: Hashable {
        let ok: Bool
        let ttfbMs: Int
        let sustainedMbps: Double
        let post512Mbps: Double
        let bytes: Int
        let requestedBytes: Int
        let totalMs: Int
        let stalls: Int
        let resets: Int
        let status: Int
        let contentRange: String?
        let contentLength: Int64?
        let failure: String?
        let finalHost: String?
        let remoteAddress: String?
        let failureClass: TesterFailureClass

        static func failed(_ reason: String) -> StageBResult {
            StageBResult(ok: false, ttfbMs: 0, sustainedMbps: 0, post512Mbps: 0, bytes: 0,
                         requestedBytes: TesterTuning.stageBRequestBytes, totalMs: 0,
                         stalls: 0, resets: 0, status: 0, contentRange: nil,
                         contentLength: nil, failure: reason,
                         finalHost: nil, remoteAddress: nil,
                         failureClass: .unmeasured)
        }
    }

    struct StageCResult: Hashable {
        let ok: Bool
        let ran: Bool
        let aggregateMbps: Double
        let requested: Int
        let succeeded: Int
        let failed: Int
        let bytes: Int
        let stalls: Int
        let resets: Int
        let durationMs: Int
        let failure: String?

        static func skipped(_ reason: String) -> StageCResult {
            StageCResult(ok: false, ran: false, aggregateMbps: 0, requested: 0,
                         succeeded: 0, failed: 0, bytes: 0, stalls: 0, resets: 0,
                         durationMs: 0, failure: reason)
        }
    }

    struct Result: Identifiable, Hashable {
        let id: String
        let name: String
        /// Exact desync args passed to `EngineArgs.tester` (without any
        /// production extras that the engine appends itself).
        let args: [String]
        /// True for generated exhaustive-matrix candidates, which carry their
        /// own explicit `--mod-http` variant (or omit it deliberately) and are
        /// applied by copying `args` into the custom strategy on selection.
        let isMatrix: Bool
        let stageA: [StageAResult]
        let stageB: StageBResult
        let stageC: StageCResult
        let foreignGate: TesterForeignGateResult
        let localHost: String?
        let localIPs: [String]
        let localGGC: Bool
        let localFailureClass: TesterFailureClass
        let engineFailure: String?
        let compositeScore: Double
        let eligible: Bool

        var argsText: String { args.joined(separator: " ") }
        var foreignGateOK: Bool { foreignGate.ran && foreignGate.ok }
        var foreignFailureClass: TesterFailureClass? {
            foreignGate.ran && !foreignGate.ok ? foreignGate.failureClass : nil
        }
        var passed: Int { stageA.filter(\.ok).count }
        var corePassed: Int { stageA.filter { $0.isCore && $0.ok }.count }
        var coreTotal: Int { stageA.filter(\.isCore).count }
        var coreOK: Bool { coreTotal > 0 && corePassed == coreTotal }
        var stageAAllPassed: Bool { !stageA.isEmpty && stageA.allSatisfy(\.ok) }
        var telegramPassed: Bool {
            guard let telegram = stageA.first(where: { $0.id == "telegram" }) else { return true }
            return telegram.ok
        }
    }

    enum Mode: String, CaseIterable, Identifiable {
        case quick, full, exhaustive
        var id: String { rawValue }
        var title: String {
            switch self {
            case .quick: return "Быстрый"
            case .full: return "Полный"
            case .exhaustive: return "Матрица TSPU"
            }
        }
    }

    static let baselineID = "__baseline"

    /// `www.youtube.com` is diagnostic only: field logs show the host timing
    /// out on foreign 142.251.150-157.* VIPs while youtubei.googleapis.com,
    /// YouTube media/img hosts, Discord, Cloudflare and local GGC work. It
    /// must not disqualify every candidate; core gating is done by the general
    /// targets (googleapis/discord/cloudflare) plus the strict foreign gate.
    static let stageATargets: [StageATarget] = {
        var targets: [StageATarget] = [
            StageATarget(id: "youtube", name: "YouTube",
                         url: URL(string: "https://www.youtube.com/")!, isCore: false),
            StageATarget(id: "googleapis", name: "Google",
                         url: URL(string: "https://youtubei.googleapis.com/generate_204")!, isCore: true),
            StageATarget(id: "discord", name: "Discord",
                         url: URL(string: "https://discord.com/api/v9/gateway")!, isCore: true),
            StageATarget(id: "telegram", name: "Telegram",
                         url: URL(string: "https://telegram.org/")!, isCore: false),
            StageATarget(id: "cloudflare", name: "Cloudflare",
                         url: URL(string: "https://cloudflare.com/cdn-cgi/trace")!, isCore: true),
            StageATarget(id: "cloudflare_ech", name: "Cloudflare ECH",
                         url: URL(string: "https://cloudflare-ech.com/")!, isCore: true),
            // Plain HTTP target: exercises --mod-http h/d/r variants, which
            // only modify HTTP requests (desync.c tamp()).
            StageATarget(id: "http", name: "HTTP 204",
                         url: URL(string: "http://connectivitycheck.gstatic.com/generate_204")!,
                         isCore: false, requiresTLS: false),
        ]
        if let hostlist = hostlistProbeTarget() {
            targets.append(hostlist)
        }
        return targets
    }()

    /// Configurable/hostlist-derived general TLS target: explicit override in
    /// TesterTuning, otherwise the first entry of the user's general list,
    /// otherwise a stable general HTTPS host.
    private static func hostlistProbeTarget() -> StageATarget? {
        let override = TesterTuning.hostlistProbeHostOverride?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var host = override
        if host.isEmpty {
            let userEntries = ListStore.entries(ListStore.read(.general, user: true), ipset: false)
            host = userEntries.first ?? TesterTuning.hostlistProbeFallbackHost
        }
        guard !host.isEmpty, !host.contains(" "), !host.contains("/"),
              !host.contains(":"), host.contains("."),
              let url = URL(string: "https://\(host)/") else {
            return nil
        }
        return StageATarget(id: "hostlist", name: "Список", url: url, isCore: false)
    }

    /// Quick mode keeps a representative subset; full mode checks every strategy.
    static let quickSet: Set<String> = [
        "general", "mobile", "alt", "alt4", "alt5", "alt7", "alt12",
        "fta", "fta_alt2", "sf", "sf_alt", "sf_alt2",
    ]

    private(set) var running = false
    private(set) var progress: Double = 0
    private(set) var current: String?
    private(set) var results: [Result] = []
    var error: String?
    /// Exhaustive-mode outcomes exposed to the UI after a run finishes.
    private(set) var bestEligible: Result?
    private(set) var bestLocal: Result?
    private(set) var runSummary: String?
    private(set) var dominantFailure: TesterFailureClass?

    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let engine = EngineRunner.shared
    @ObservationIgnored private var activeMode: Mode = .quick
    /// True when the baseline cannot reach Telegram either; then Telegram is
    /// purely diagnostic and its failures do not affect the reliability factor.
    @ObservationIgnored private var telegramDiagnosticOnly = false
    /// Googlevideo media resolved through a candidate's SOCKS5 engine during
    /// this run. Once any candidate succeeds, later candidates reuse it.
    @ObservationIgnored private var cachedMedia: MediaSource?
    /// The direct fallback is secondary and attempted at most once per run.
    @ObservationIgnored private var directFallbackAttempted = false
    /// Called on the main actor when a run finishes or is cancelled.
    @ObservationIgnored var onFinish: (() -> Void)?

    var sortedResults: [Result] {
        results.filter { $0.id != Self.baselineID }.sorted { lhs, rhs in
            if lhs.eligible != rhs.eligible {
                return lhs.eligible && !rhs.eligible
            }
            if lhs.compositeScore != rhs.compositeScore {
                return lhs.compositeScore > rhs.compositeScore
            }
            return lhs.id < rhs.id
        }
    }

    var baseline: Result? { results.first { $0.id == Self.baselineID } }

    func start(mode: Mode, config: AppConfig) {
        guard !running else { return }
        activeMode = mode
        var candidates: [TesterCandidate] = [
            TesterCandidate(id: Self.baselineID, name: "Без обхода",
                            general: [], google: [], mirrorProductionExtras: false,
                            isMatrix: false),
        ]
        let catalogPool: [Strategy]
        switch mode {
        case .quick:
            catalogPool = StrategyCatalog.all.filter { Self.quickSet.contains($0.id) }
        case .full, .exhaustive:
            catalogPool = StrategyCatalog.all
        }
        var skippedCatalog: [String] = []
        for strategy in catalogPool {
            if mode == .exhaustive
                && (Self.containsBannedIOSOptions(strategy.general)
                    || Self.containsBannedIOSOptions(strategy.google)) {
                skippedCatalog.append(strategy.id)
                continue
            }
            candidates.append(TesterCandidate(id: strategy.id, name: strategy.name,
                                              general: strategy.general, google: strategy.google,
                                              mirrorProductionExtras: true, isMatrix: false))
        }
        let custom = Strategy.split(config.customArgs)
        var customSkippedReason: String?
        if !custom.isEmpty {
            if mode == .exhaustive && !Self.validateIOSArgs(custom) {
                customSkippedReason = "custom args rejected by iOS validator: \(custom.joined(separator: " "))"
            } else {
                candidates.append(TesterCandidate(id: StrategyCatalog.customID,
                                                  name: "Свои параметры",
                                                  general: custom, google: custom,
                                                  mirrorProductionExtras: true, isMatrix: false))
            }
        }
        var matrixCount = 0
        var googlevideoIncluded = false
        if mode == .exhaustive {
            // Include the dedicated googlevideo profile exposed by
            // StrategyCatalog even though the matrix also covers its args.
            let gv = StrategyCatalog.googlevideoProfile
            if Self.validateIOSArgs(gv) {
                candidates.append(TesterCandidate(id: "googlevideo_profile",
                                                  name: "Googlevideo profile",
                                                  general: gv, google: gv,
                                                  mirrorProductionExtras: true,
                                                  isMatrix: true))
                googlevideoIncluded = true
            }
            let existing = Set(candidates.map { Self.effectiveArgsText($0) })
            let matrix = Self.makeExhaustiveMatrixCandidates(excluding: existing)
            candidates += matrix
            matrixCount = matrix.count
        }

        running = true
        progress = 0
        results = []
        error = nil
        bestEligible = nil
        bestLocal = nil
        runSummary = nil
        dominantFailure = nil
        telegramDiagnosticOnly = false
        cachedMedia = nil
        directFallbackAttempted = false
        current = "Подготовка…"
        // Preserve the previous run for diagnostics: rotate when the file
        // exceeds 1 MiB (otherwise append a run header to the existing log),
        // then reopen stderr on the current path via freopen. Never clear the
        // log in place before a run.
        Log.rotateIfNeeded(Paths.testerLog, limit: 1024 * 1024)
        zdpi_redirect_stderr(Paths.testerLog.path)
        if mode == .exhaustive {
            Log.write("tester: exhaustive candidate plan: total=\(candidates.count) matrix=\(matrixCount) googlevideoProfile=\(googlevideoIncluded ? "yes" : "no") catalog=\(catalogPool.count - skippedCatalog.count) skippedCatalog=[\(skippedCatalog.joined(separator: ","))] skippedCustom=\(customSkippedReason ?? "-") baseline=1 productionExtras=catalog/custom only",
                      to: Paths.testerLog)
        }
        Log.write("===== tester run start: mode=\(mode.rawValue) candidates=\(candidates.count) autoFallback=\(config.autoFallback) (production fallbacks/tls-timeout not tested) extras=\(EngineArgs.listStrategyExtras.joined(separator: " ")) tlsTimeout=\(EngineArgs.autoFallbackTLSTimeout)",
                  to: Paths.testerLog)
        let stageAPlan = Self.stageATargets
            .map { "\($0.id)=\($0.url.absoluteString)\($0.isCore ? "" : " (diag)")" }
            .joined(separator: " ")
        Log.write("tester: stage A targets: \(stageAPlan)", to: Paths.testerLog)

        task = Task { [weak self] in
            guard let self else { return }
            // The tester runs in the app process, not inside the tunnel
            // extension. Bind every candidate engine's outbound sockets to the
            // physical uplink before launching it, otherwise a system VPN
            // (sing-box) that owns the default route captures the probe
            // traffic and sends it to the stopped local SOCKS port. Resolve
            // the uplink explicitly because NWPath may expose only utun*.
            let uplink = await Task.detached { NetworkPathSelector.currentUplink() }.value
            if let uplink {
                zdpi_set_bound_interface(uplink.index)
                zdpi_ipv6_invalidate()
                Log.write("tester: binding engines to \(uplink.name) (\(uplink.kind.rawValue))",
                          to: Paths.testerLog)
            } else {
                Log.write("tester: no physical uplink found; engines use the system route",
                          to: Paths.testerLog)
            }
            // Media resolution happens per candidate, through that candidate's
            // local SOCKS5 engine, after the engine starts. Resolving directly
            // here would be captured by a system VPN (sing-box) that still owns
            // the default route and points at the stopped proxy port.
            for (index, candidate) in candidates.enumerated() {
                if Task.isCancelled { break }
                self.current = candidate.name
                let result = await self.run(candidate: candidate)
                self.results.append(result)
                if candidate.id == Self.baselineID {
                    self.telegramDiagnosticOnly = !result.telegramPassed
                }
                self.progress = Double(index + 1) / Double(candidates.count)
            }
            self.current = nil
            await self.stopEngine()
            self.summarizeExhaustiveRun()
            let eligibleCount = self.results.filter { $0.id != Self.baselineID && $0.eligible }.count
            Log.write("===== tester run end: results=\(self.results.count) eligible=\(eligibleCount)",
                      to: Paths.testerLog)
            self.running = false
            self.onFinish?()
            self.onFinish = nil
        }
    }

    /// Builds the run-level machine-readable BEST / BEST_LOCAL / failure
    /// taxonomy summary and publishes the corresponding state for TesterView.
    private func summarizeExhaustiveRun() {
        let nonBaseline = results.filter { $0.id != Self.baselineID }
        var redirectorCounts: [TesterFailureClass: Int] = [:]
        var sustainedCounts: [TesterFailureClass: Int] = [:]
        var primaryCounts: [TesterFailureClass: Int] = [:]
        var foreignGateOK = 0
        var localGGCOK = 0
        for result in nonBaseline {
            if result.localGGC && result.stageB.ok { localGGCOK += 1 }
            guard result.foreignGate.ran else { continue }
            redirectorCounts[result.foreignGate.redirectorClass, default: 0] += 1
            sustainedCounts[result.foreignGate.sustainedClass, default: 0] += 1
            if result.foreignGate.ok {
                foreignGateOK += 1
            } else {
                primaryCounts[result.foreignGate.failureClass, default: 0] += 1
            }
        }
        let dominant: TesterFailureClass
        if let top = primaryCounts.sorted(by: { lhs, rhs in
            lhs.value != rhs.value ? lhs.value > rhs.value : lhs.key.rawValue < rhs.key.rawValue
        }).first?.key {
            dominant = top
        } else {
            dominant = foreignGateOK > 0 ? .ok : .unmeasured
        }
        dominantFailure = dominant

        let eligibleList = sortedResults.filter(\.eligible)
        let best = eligibleList.first
        let localRanked = nonBaseline.filter { $0.engineFailure == nil }.sorted { lhs, rhs in
            if lhs.localGGC != rhs.localGGC { return lhs.localGGC && !rhs.localGGC }
            if lhs.compositeScore != rhs.compositeScore { return lhs.compositeScore > rhs.compositeScore }
            return lhs.id < rhs.id
        }
        let localBest = localRanked.first
        bestEligible = best
        bestLocal = localBest

        Log.write("FOREIGN SUMMARY: candidates=\(nonBaseline.count) foreignGateOK=\(foreignGateOK) localGGCOK=\(localGGCOK) dominant=\(dominant.rawValue) (\(dominant.causeDescription))",
                  to: Paths.testerLog)
        Log.write("FOREIGN TAXONOMY: redirector {\(Self.taxonomyText(redirectorCounts))} sustained {\(Self.taxonomyText(sustainedCounts))} primary {\(Self.taxonomyText(primaryCounts))}",
                  to: Paths.testerLog)
        var targetCounts: [String: [TesterFailureClass: Int]] = [:]
        for result in nonBaseline {
            for item in result.stageA {
                let key = item.ok ? TesterFailureClass.ok : item.failureClass
                targetCounts[item.id, default: [:]][key, default: 0] += 1
            }
        }
        let generalTaxonomy = Self.stageATargets.map { target -> String in
            let counts = targetCounts[target.id] ?? [:]
            return "\(target.id){\(Self.taxonomyText(counts))}"
        }.joined(separator: " ")
        Log.write("GENERAL TARGET TAXONOMY: \(generalTaxonomy)", to: Paths.testerLog)

        let recommendation = Self.recommendation(for: dominant,
                                                 foreignGateOK: foreignGateOK,
                                                 candidateCount: nonBaseline.count)
        Log.write("RECOMMENDATION: \(recommendation)", to: Paths.testerLog)
        if let best {
            Log.write("BEST: \(best.id) args=\(best.argsText)", to: Paths.testerLog)
        } else if foreignGateOK == 0 && !nonBaseline.isEmpty {
            Log.write("BEST: none (foreign googlevideo gate failed; likely IP-level throttle -> hybrid routing)",
                      to: Paths.testerLog)
            Log.write("SUMMARY: чистый TCP не проходит foreign googlevideo — требуется гибридная маршрутизация sing-box",
                      to: Paths.testerLog)
        } else {
            Log.write("BEST: none (no eligible candidate)", to: Paths.testerLog)
        }
        if let localBest {
            let b = localBest.stageB
            Log.write("BEST_LOCAL: \(localBest.id) args=\(localBest.argsText) composite=\(String(format: "%.2f", localBest.compositeScore)) localGGC=\(localBest.localGGC) localHost=\(localBest.localHost ?? "-") stageB=\(b.ok ? "ok" : "fail") post512=\(String(format: "%.2f", b.post512Mbps))Mbps stageC=\(localBest.stageC.ran ? (localBest.stageC.ok ? "ok" : "fail") : "skip")",
                      to: Paths.testerLog)
        } else {
            Log.write("BEST_LOCAL: none", to: Paths.testerLog)
        }
        for (offset, item) in localRanked.prefix(5).enumerated() {
            let b = item.stageB
            Log.write("TOP_LOCAL[\(offset + 1)]: \(item.id) args=\(item.argsText) localGGC=\(item.localGGC) class=\(item.localFailureClass.rawValue) stageB=\(b.ok ? "ok" : "fail") post512=\(String(format: "%.2f", b.post512Mbps))Mbps composite=\(String(format: "%.2f", item.compositeScore))",
                      to: Paths.testerLog)
        }

        var lines: [String] = []
        if let best {
            lines.append("BEST: \(best.id) args=\(best.argsText)")
        } else if foreignGateOK == 0 && !nonBaseline.isEmpty {
            lines.append("чистый TCP не проходит foreign googlevideo — требуется гибридная маршрутизация sing-box")
            lines.append("BEST: none (foreign googlevideo gate failed; likely IP-level throttle -> hybrid routing)")
        } else {
            lines.append("BEST: none (no eligible candidate)")
        }
        lines.append("Причина: \(dominant.rawValue) — \(dominant.causeDescription)")
        lines.append("Рекомендация: \(recommendation)")
        if let localBest {
            lines.append("BEST_LOCAL: \(localBest.name) · args=\(localBest.argsText)")
        } else {
            lines.append("BEST_LOCAL: none")
        }
        runSummary = lines.joined(separator: "\n")
    }

    private static func recommendation(for dominant: TesterFailureClass,
                                       foreignGateOK: Int,
                                       candidateCount: Int) -> String {
        if foreignGateOK > 0 {
            return "есть кандидаты, прошедшие иностранный гейт; применять лучший (BEST) и проверить на Wi-Fi/сотовой"
        }
        if candidateCount == 0 {
            return "нет завершённых кандидатов (отменено или движок не запускался)"
        }
        switch dominant {
        case .postHandshakeStall, .resetDuringTransfer, .partialTransfer:
            return "иностранные IP googlevideo: троттлинг/обрыв после TLS handshake — блокировка по IP; чистый TCP не поможет, нужна гибридная маршрутизация sing-box (proxy-external)"
        case .resetAfterClientHello:
            return "мгновенный RST после ClientHello — аномалия/DPI; исключить OOB/DISOOB (в матрице они уже исключены) и проверять tlsrec/split/disorder"
        case .clientHelloNoServerHello:
            return "ClientHello без ServerHello — фильтрация по SNI/IP; перебирать tlsrec/split/disorder без потерь и проверить DNS"
        case .tcpConnectTimeout, .tcpConnectReset, .dnsError:
            return "нет TCP/DNS до иностранных googlevideo IP — блокировка по IP/маршруту; нужна гибридная маршрутизация sing-box"
        case .localGGCOrNonForeign:
            return "DNS отдаёт локальный GGC 188.191.127.x вместо иностранного rr-хоста; проверить DNS и гибридную маршрутизацию"
        case .tlsAlertOrHandshakeError, .tlsBelow12:
            return "TLS alert/handshake failure — проверить SNI/сертификат или DPI-фильтрацию ClientHello"
        case .httpError:
            return "TLS проходит, но HTTP отклоняется — проверить endpoint/подпись URL и соответствие Host/SNI"
        default:
            return "причина не классифицирована; смотреть подробный tester.log и повторить на другой сети"
        }
    }

    private static func taxonomyText(_ counts: [TesterFailureClass: Int]) -> String {
        counts.sorted { $0.key.rawValue < $1.key.rawValue }
            .map { "\($0.key.rawValue)=\($0.value)" }
            .joined(separator: ",")
    }

    func cancel() {
        task?.cancel()
    }

    private func stopEngine() async {
        let engine = self.engine
        await Task.detached { engine.stop() }.value
    }

    private func run(candidate: TesterCandidate) async -> Result {
        let engine = self.engine
        let candidateArgs = candidate.general
        let isMatrix = candidate.isMatrix
        let generalText = candidate.general.isEmpty
            ? "(none)"
            : candidate.general.joined(separator: " ")
        let googleText = candidate.google == candidate.general
            ? (candidate.general.isEmpty ? "(none)" : "(= general)")
            : (candidate.google.isEmpty ? "(none)" : candidate.google.joined(separator: " "))
        Log.write("=== \(candidate.name) [\(candidate.id)]: general=\(generalText) google=\(googleText) matrix=\(isMatrix)",
                  to: Paths.testerLog)
        if candidate.google != candidate.general {
            Log.write("  WARNING: separate google recipe differs from general; the single-engine tester tests general only",
                      to: Paths.testerLog)
        }
        let extrasText: String
        if candidate.mirrorProductionExtras {
            extrasText = EngineArgs.listStrategyExtras.joined(separator: " ")
        } else if isMatrix {
            extrasText = "none (matrix args carry explicit mod-http or omit it)"
        } else {
            extrasText = "none (baseline)"
        }
        Log.write("  production extras: \(extrasText)", to: Paths.testerLog)
        var listening: Int?
        var launchedArgs: [String]?
        var attemptedArgs: [String]?
        var lastError: Error = EngineRunner.EngineError.exited(-5)
        for port in EngineArgs.testerPorts {
            if Task.isCancelled { break }
            let args = EngineArgs.tester(desync: candidate.general, port: port,
                                         productionExtras: candidate.mirrorProductionExtras)
            attemptedArgs = args
            do {
                try await Task.detached { try engine.start(args: args) }.value
                listening = port
                launchedArgs = args
                break
            } catch EngineRunner.EngineError.exited(-5) {
                continue
            } catch {
                lastError = error
                break
            }
        }
        guard let port = listening else {
            let detail = Task.isCancelled ? "отменено" : lastError.localizedDescription
            Log.write("  engine start FAILED: \(detail); last args: \(attemptedArgs?.joined(separator: " ") ?? "-")",
                      to: Paths.testerLog)
            let failedA = Self.stageATargets.map {
                StageAResult(id: $0.id, name: $0.name, ok: false, status: 0,
                             tlsVersion: nil, millis: 0, error: detail, isCore: $0.isCore,
                             failureClass: .engineNotStarted)
            }
            return makeResult(id: candidate.id, name: candidate.name,
                              args: candidateArgs, isMatrix: isMatrix,
                              stageA: failedA,
                              stageB: .failed(detail), stageC: .skipped("движок не запущен"),
                              foreignGate: .engineFailed(detail),
                              localHost: nil, localIPs: [], localGGC: false,
                              engineFailure: detail)
        }
        if let launchedArgs {
            Log.write("  engine args: \(launchedArgs.joined(separator: " "))",
                      to: Paths.testerLog)
        }

        let probeTargets = Self.stageATargets.map {
            TesterStageAProbeTarget(id: $0.id, url: $0.url, requiresTLS: $0.requiresTLS)
        }
        let rawA = await Self.probeStageA(targets: probeTargets, port: port)
        let stageA = Self.mergeStageA(rawA)
        let aTaxonomy = stageA.map { "\($0.id)=\($0.ok ? "ok" : $0.failureClass.rawValue)" }
            .joined(separator: " ")
        Log.write("  A.taxonomy: \(aTaxonomy)", to: Paths.testerLog)

        if Task.isCancelled {
            await stopEngine()
            return makeResult(id: candidate.id, name: candidate.name,
                              args: candidateArgs, isMatrix: isMatrix,
                              stageA: stageA,
                              stageB: .failed("отменено"), stageC: .skipped("отменено"),
                              foreignGate: .skipped("отменено"),
                              localHost: nil, localIPs: [], localGGC: false,
                              engineFailure: nil)
        }

        // Resolve the googlevideo URL through this candidate's engine when no
        // previous candidate has produced a playable URL yet. The engine opens
        // sockets on the physical uplink, so the request bypasses a system VPN
        // (sing-box) that would otherwise capture a direct URLSession request.
        var media = self.cachedMedia
        var mediaError: String?
        if let cached = media {
            let itagText = cached.itag.map(String.init) ?? "-"
            Log.write("  media: reusing cached googlevideo URL video=\(cached.videoID) itag=\(itagText) len=\(cached.contentLength)",
                      to: Paths.testerLog)
        } else {
            let allowDirect = !self.directFallbackAttempted
            Log.write("  media: resolving via engine 127.0.0.1:\(port) (directFallback=\(allowDirect))",
                      to: Paths.testerLog)
            let resolution = await YouTubeMediaResolver.resolve(port: port,
                                                                 allowDirectFallback: allowDirect)
            if Task.isCancelled {
                await stopEngine()
                return makeResult(id: candidate.id, name: candidate.name,
                                  args: candidateArgs, isMatrix: isMatrix,
                                  stageA: stageA,
                                  stageB: .failed("отменено"), stageC: .skipped("отменено"),
                                  foreignGate: .skipped("отменено"),
                                  localHost: nil, localIPs: [], localGGC: false,
                                  engineFailure: nil)
            }
            if let source = resolution.source {
                self.cachedMedia = source
                media = source
                let itagText = source.itag.map(String.init) ?? "-"
                Log.write("  media: OK via engine 127.0.0.1:\(port) video=\(source.videoID) itag=\(itagText) len=\(source.contentLength) mime=\(source.mimeType) client=\(source.clientName)",
                          to: Paths.testerLog)
            } else {
                if allowDirect && !self.directFallbackAttempted {
                    self.directFallbackAttempted = true
                }
                let detail = resolution.error ?? "нет ответа"
                mediaError = "не удалось получить URL googlevideo через движок (127.0.0.1:\(port)): \(detail)"
                Log.write("  media: FAILED via engine 127.0.0.1:\(port): \(detail)",
                          to: Paths.testerLog)
            }
        }

        // Stage B always requests the full 3 MiB range in both quick and full mode.
        // Its metrics are kept as the local GGC diagnostic even in exhaustive
        // mode where eligibility is decided by the strict foreign gate.
        let expectedStageBBytes = TesterTuning.stageBRequestBytes
        let stageB: StageBResult
        var rawB: TesterRangeResult?
        if let media {
            let probeRaw = await Self.probeStageB(port: port, media: media)
            rawB = probeRaw
            stageB = evaluateStageB(probeRaw, expectedBytes: expectedStageBBytes)
        } else {
            stageB = .failed(mediaError ?? "URL googlevideo недоступен")
        }

        // Classify the local endpoint (media URL, or the final redirect host)
        // via DNS so logs/UI can show local GGC 188.191.127.* versus foreign.
        let localHost = rawB?.finalHost ?? media?.url.host
        var localIPs: [String] = []
        if let host = localHost, !host.isEmpty {
            let resolved: TesterNetworking.DNSClass = await Task.detached {
                TesterNetworking.classifyDNS(host: host)
            }.value
            localIPs = resolved.ipv4
        }
        let localGGC = localIPs.contains(where: TesterNetworking.isLocalGGCIP)
        let localFailureClass = Self.classifyLocalStageB(stageB)
        Log.write("  local.ggc: host=\(localHost ?? "-") ips=[\(localIPs.joined(separator: ","))] isLocalGGC=\(localGGC) stageB=\(stageB.ok ? "ok" : "fail") class=\(localFailureClass.rawValue) finalHost=\(stageB.finalHost ?? "-") remote=\(stageB.remoteAddress ?? "-")",
                  to: Paths.testerLog)

        if Task.isCancelled {
            await stopEngine()
            return makeResult(id: candidate.id, name: candidate.name,
                              args: candidateArgs, isMatrix: isMatrix,
                              stageA: stageA,
                              stageB: stageB, stageC: .skipped("отменено"),
                              foreignGate: .skipped("отменено"),
                              localHost: localHost, localIPs: localIPs, localGGC: localGGC,
                              engineFailure: nil)
        }

        let stageC: StageCResult
        if stageB.ok, let media {
            if Task.isCancelled {
                stageC = .skipped("отменено")
            } else {
                let rawC = await Self.probeStageC(port: port, media: media)
                stageC = evaluateStageC(rawC)
            }
        } else {
            let reason: String
            if Task.isCancelled {
                reason = "отменено"
            } else if media == nil {
                reason = "URL googlevideo не получен через движок"
            } else {
                reason = "этап B не пройден"
            }
            stageC = .skipped(reason)
        }

        // Strict foreign googlevideo gate: enforced in every mode and never
        // waived by the baseline exemption. Quick/full keep their legacy
        // Stage B requirement in addition; exhaustive ranks foreign throughput.
        let foreignGate: TesterForeignGateResult
        if Task.isCancelled {
            foreignGate = .skipped("отменено")
        } else {
            foreignGate = await Self.runForeignGate(port: port, media: media)
        }

        await stopEngine()
        return makeResult(id: candidate.id, name: candidate.name,
                          args: candidateArgs, isMatrix: isMatrix,
                          stageA: stageA, stageB: stageB, stageC: stageC,
                          foreignGate: foreignGate,
                          localHost: localHost, localIPs: localIPs, localGGC: localGGC,
                          engineFailure: nil)
    }

    private static func mergeStageA(_ raw: [TesterStageAOutput]) -> [StageAResult] {
        Self.stageATargets.map { target in
            let item = raw.first { $0.id == target.id }
            return StageAResult(
                id: target.id,
                name: target.name,
                ok: item?.ok ?? false,
                status: item?.status ?? 0,
                tlsVersion: item?.tlsVersion,
                millis: item?.millis ?? 0,
                error: item?.error ?? "нет результата",
                isCore: target.isCore,
                failureClass: item?.failureClass ?? .unmeasured
            )
        }
    }

    private func evaluateStageB(_ raw: TesterRangeResult, expectedBytes: Int) -> StageBResult {
        var reasons: [String] = []
        if let error = raw.error {
            reasons.append(error)
        }
        if raw.stalls > 0 && raw.error == nil {
            reasons.append("зависаний: \(raw.stalls)")
        }
        if raw.resets > 0 && raw.error == nil {
            reasons.append("сбросов: \(raw.resets)")
        }
        let statusOK = raw.status == 206
        if !statusOK && raw.error == nil {
            reasons.append(raw.status > 0 ? "HTTP \(raw.status) вместо 206" : "нет ответа")
        }
        let bytesOK = raw.bytes >= expectedBytes
        if !bytesOK && raw.error == nil && statusOK && raw.bytes > 0 {
            reasons.append("получено \(raw.bytes) из \(expectedBytes) байт")
        }
        let speedOK = raw.post512Mbps >= TesterTuning.minPost512Mbps
        if raw.ok && !speedOK {
            reasons.append(String(format: "скорость после 512 КБ %.2f < %.2f Мбит/с",
                                  raw.post512Mbps, TesterTuning.minPost512Mbps))
        }
        let ok = raw.ok && raw.stalls == 0 && raw.resets == 0 && statusOK && bytesOK && speedOK
        let failure = ok ? nil : (reasons.isEmpty ? "этап B не пройден" : reasons.joined(separator: ", "))
        let failureClass: TesterFailureClass
        if ok {
            failureClass = .ok
        } else if raw.stalls > 0 || (statusOK && bytesOK && !speedOK) {
            failureClass = .postHandshakeStall
        } else if raw.resets > 0 {
            failureClass = raw.bytes > 0 ? .resetDuringTransfer : raw.failureClass
        } else if !statusOK {
            failureClass = raw.status > 0 ? .httpError : raw.failureClass
        } else if raw.failureClass != .unmeasured && raw.failureClass != .ok {
            failureClass = raw.failureClass
        } else if raw.bytes > 0 && raw.bytes < expectedBytes {
            failureClass = .partialTransfer
        } else {
            failureClass = raw.failureClass
        }
        return StageBResult(
            ok: ok,
            ttfbMs: raw.ttfbMs,
            sustainedMbps: raw.sustainedMbps,
            post512Mbps: raw.post512Mbps,
            bytes: raw.bytes,
            requestedBytes: raw.requestedBytes,
            totalMs: raw.totalMs,
            stalls: raw.stalls,
            resets: raw.resets,
            status: raw.status,
            contentRange: raw.contentRange,
            contentLength: raw.contentLength,
            failure: failure,
            finalHost: raw.finalHost,
            remoteAddress: raw.remoteAddress,
            failureClass: failureClass
        )
    }

    private func evaluateStageC(_ raw: TesterStageCRun) -> StageCResult {
        let results = raw.results
        let requested = results.count
        let succeeded = results.filter(\.ok).count
        let failed = requested - succeeded
        let bytes = results.reduce(0) { $0 + $1.bytes }
        let stalls = results.reduce(0) { $0 + $1.stalls }
        let resets = results.reduce(0) { $0 + $1.resets }
        let seconds = max(Double(raw.durationMs) / 1000.0, 0.001)
        let aggregate = requested > 0 ? Double(bytes) * 8.0 / seconds / 1_000_000.0 : 0
        let expected = TesterTuning.stageCConcurrency
        var reasons: [String] = []
        if requested == 0 {
            reasons.append("нет запросов")
        } else if requested != expected {
            reasons.append("запросов \(requested) из \(expected)")
        }
        if failed > 0 { reasons.append("неудачных: \(failed)") }
        if stalls > 0 { reasons.append("зависаний: \(stalls)") }
        if resets > 0 { reasons.append("сбросов: \(resets)") }
        let ok = requested == expected && failed == 0 && stalls == 0 && resets == 0
        let failure = ok ? nil : (reasons.isEmpty ? "частичные ошибки" : reasons.joined(separator: ", "))
        return StageCResult(
            ok: ok,
            ran: true,
            aggregateMbps: aggregate,
            requested: requested,
            succeeded: succeeded,
            failed: failed,
            bytes: bytes,
            stalls: stalls,
            resets: resets,
            durationMs: raw.durationMs,
            failure: failure
        )
    }

    /// True when a Stage A target also failed in the no-desync baseline run.
    /// Such a target is unreachable independently of the strategy on this
    /// network (blocked IP, endpoint outage, captive portal, region), so it
    /// must not disqualify every strategy or distort ranking. Telegram is
    /// always diagnostic via `telegramDiagnosticOnly`.
    private func baselineExempt(_ item: StageAResult) -> Bool {
        guard item.isCore, let baseline = results.first(where: { $0.id == Self.baselineID }),
              let baseItem = baseline.stageA.first(where: { $0.id == item.id }) else {
            return false
        }
        return !baseItem.ok
    }

    private static func classifyLocalStageB(_ b: StageBResult) -> TesterFailureClass {
        if b.ok { return .ok }
        if b.failureClass != .unmeasured { return b.failureClass }
        if b.status == 0 && b.bytes == 0 && b.stalls == 0 && b.resets == 0 {
            return b.failureClass
        }
        if b.resets > 0 { return b.bytes > 0 ? .resetDuringTransfer : .resetAfterClientHello }
        if b.stalls > 0 { return .postHandshakeStall }
        if b.status != 0 && b.status != 206 { return .httpError }
        if b.bytes > 0 && b.bytes < b.requestedBytes { return .partialTransfer }
        if let failure = b.failure, failure.contains("скорость") { return .postHandshakeStall }
        return .partialTransfer
    }

    private func makeResult(id: String,
                            name: String,
                            args: [String],
                            isMatrix: Bool,
                            stageA: [StageAResult],
                            stageB: StageBResult,
                            stageC: StageCResult,
                            foreignGate: TesterForeignGateResult,
                            localHost: String?,
                            localIPs: [String],
                            localGGC: Bool,
                            engineFailure: String?) -> Result {
        let strictForeign = true
        // Require every core target that the baseline could reach. Targets that
        // fail even without a strategy are recorded as diagnostic on this
        // network instead of making all strategies ineligible. The strict
        // foreign googlevideo gate is NEVER covered by this baseline exemption.
        let gatedCore = stageA.filter { $0.isCore && !baselineExempt($0) }
        let coreOK = gatedCore.allSatisfy(\.ok)
        // Quick/full keep their Stage B requirement (local quality scoring) on
        // top of the strict gate; exhaustive treats Stage B/C as local GGC
        // diagnostics and ranks passing foreign-gate candidates by foreign rate.
        let eligible = engineFailure == nil && coreOK && foreignGate.ok
            && (activeMode == .exhaustive || stageB.ok)
        let localFailureClass = Self.classifyLocalStageB(stageB)

        // Composite sustained throughput and zero-stall reliability. In
        // exhaustive mode a passing foreign gate ranks by the foreign 3 MiB
        // rate; when the foreign gate fails, local GGC Stage B/C metrics are
        // still ranked for BEST_LOCAL. Bounded by both overall and post-512 KiB
        // rates so an initial burst cannot hide throttling later in the chunk.
        let localStageBThroughput = min(stageB.sustainedMbps, stageB.post512Mbps)
        let foreignThroughput = min(foreignGate.sustainedMbps, foreignGate.sustainedPost512Mbps)
        let stageBThroughput = (strictForeign && foreignGate.ok) ? foreignThroughput : localStageBThroughput
        let throughput = stageBThroughput * TesterTuning.compositeStageBWeight
            + stageC.aggregateMbps * TesterTuning.compositeStageCWeight
        var penalty = 0.0
        for item in stageA where !item.ok && !baselineExempt(item) {
            if item.isCore {
                penalty += TesterTuning.penaltyCoreAFailure
            } else if !telegramDiagnosticOnly {
                penalty += TesterTuning.penaltyTelegramFailure
            }
        }
        penalty += Double(stageB.stalls) * TesterTuning.penaltyStall
        penalty += Double(stageB.resets) * TesterTuning.penaltyReset
        if !stageB.ok && engineFailure == nil {
            penalty += TesterTuning.penaltyStageBFailure
        }
        penalty += Double(stageC.failed) * TesterTuning.penaltyStageCFailure
        penalty += Double(stageC.stalls + stageC.resets) * TesterTuning.penaltyStall
        if engineFailure != nil {
            penalty += 1.0
        }
        let reliability = max(TesterTuning.minimumReliability, 1.0 - penalty)
        let score = max(0.0, throughput) * reliability
        let aLine = stageA.map { item in
            "\(item.id)=\(item.ok ? "ok" : "fail")(\(item.status),\(item.tlsVersion ?? "-"),\(item.error ?? "-"))"
        }.joined(separator: " ")
        Log.write("  A: \(aLine)", to: Paths.testerLog)
        let aTaxonomy = stageA.map { "\($0.id)=\($0.ok ? "ok" : $0.failureClass.rawValue)" }
            .joined(separator: " ")
        Log.write("  A.class: \(aTaxonomy)", to: Paths.testerLog)
        let bPost = String(format: "%.2f", stageB.post512Mbps)
        let bSustained = String(format: "%.2f", stageB.sustainedMbps)
        let bEffective = String(format: "%.2f", localStageBThroughput)
        let bLength = stageB.contentLength ?? Int64(-1)
        let bRange = stageB.contentRange ?? "-"
        let bFailure = stageB.failure ?? "-"
        Log.write("  B: ok=\(stageB.ok) status=\(stageB.status) range=\(bRange) req=\(stageB.requestedBytes) ttfb=\(stageB.ttfbMs)ms sustained=\(bSustained)Mbps post512=\(bPost)Mbps scoreRate=\(bEffective)Mbps bytes=\(stageB.bytes) stalls=\(stageB.stalls) resets=\(stageB.resets) len=\(bLength) failure=\(bFailure)", to: Paths.testerLog)
        Log.write("  LOCAL_GGC: host=\(localHost ?? "-") ips=[\(localIPs.joined(separator: ","))] isLocalGGC=\(localGGC) stageBClass=\(localFailureClass.rawValue) finalHost=\(stageB.finalHost ?? "-") remote=\(stageB.remoteAddress ?? "-")", to: Paths.testerLog)
        if foreignGate.ran {
            let fClass = foreignGate.failureClass.rawValue
            Log.write("  F: ok=\(foreignGate.ok) class=\(fClass) redirector=\(foreignGate.redirectorClass.rawValue)(status=\(foreignGate.redirectorStatus),host=\(foreignGate.redirectorHost),ips=[\(foreignGate.redirectorIPs.joined(separator: ","))],location=\(foreignGate.redirectorLocation ?? "-")) sustained=\(foreignGate.sustainedClass.rawValue)(status=\(foreignGate.sustainedStatus),bytes=\(foreignGate.sustainedBytes),stalls=\(foreignGate.sustainedStalls),resets=\(foreignGate.sustainedResets),host=\(foreignGate.sustainedHost),finalHost=\(foreignGate.sustainedFinalHost ?? "-"),ips=[\(foreignGate.sustainedIPs.joined(separator: ","))])", to: Paths.testerLog)
        }
        let cAgg = String(format: "%.2f", stageC.aggregateMbps)
        let cFailure = stageC.failure ?? "-"
        Log.write("  C: ok=\(stageC.ok) ran=\(stageC.ran) agg=\(cAgg)Mbps \(stageC.succeeded)/\(stageC.requested) failed=\(stageC.failed) bytes=\(stageC.bytes) stalls=\(stageC.stalls) resets=\(stageC.resets) ms=\(stageC.durationMs) failure=\(cFailure)", to: Paths.testerLog)
        let scoreText = String(format: "%.2f", score)
        let reliabilityText = String(format: "%.2f", reliability)
        let throughputText = String(format: "%.2f", throughput)
        let penaltyText = String(format: "%.2f", penalty)
        Log.write("  SCORE: composite=\(scoreText) throughput=\(throughputText) reliability=\(reliabilityText) eligible=\(eligible) penalties=\(penaltyText) foreignGate=\(foreignGate.ran ? (foreignGate.ok ? "ok" : "fail") : "skip")", to: Paths.testerLog)
        let stageAOK = stageA.filter(\.ok).count
        let gatedCoreOK = gatedCore.filter(\.ok).count
        let stageCState = stageC.ran ? (stageC.ok ? "ok" : "fail") : "skip"
        let fState: String
        if foreignGate.ran {
            fState = foreignGate.ok ? "ok" : "fail(\(foreignGate.failureClass.rawValue))"
        } else {
            fState = "skip"
        }
        var failureReasons: [String] = []
        if let engine = engineFailure {
            failureReasons.append("engine: \(engine)")
        } else if strictForeign {
            for item in gatedCore where !item.ok {
                failureReasons.append("A.\(item.id): \(item.error ?? "ошибка") [\(item.failureClass.rawValue)]")
            }
            if !foreignGate.ok {
                failureReasons.append("F.redirector: \(foreignGate.redirectorClass.rawValue): \(foreignGate.redirectorDetail)")
                failureReasons.append("F.sustained: \(foreignGate.sustainedClass.rawValue): \(foreignGate.sustainedDetail)")
            }
            if !stageB.ok, let failure = stageB.failure {
                failureReasons.append("B(local GGC): \(failure)")
            }
            if stageC.ran, !stageC.ok, let failure = stageC.failure {
                failureReasons.append("C(local GGC): \(failure)")
            } else if !stageC.ran, let skip = stageC.failure, !skip.isEmpty {
                failureReasons.append("C(local GGC): пропущен (\(skip))")
            }
        } else {
            for item in gatedCore where !item.ok {
                failureReasons.append("A.\(item.id): \(item.error ?? "ошибка") [\(item.failureClass.rawValue)]")
            }
            if !stageB.ok {
                failureReasons.append("B: \(stageB.failure ?? "не пройден")")
            }
            if stageC.ran, !stageC.ok {
                failureReasons.append("C: \(stageC.failure ?? "не пройден")")
            } else if !stageC.ran, let skip = stageC.failure, !skip.isEmpty {
                failureReasons.append("C: пропущен (\(skip))")
            }
        }
        Log.write("  RESULT: \(id) \"\(name)\" \(eligible ? "ELIGIBLE" : "NOT_ELIGIBLE") composite=\(scoreText) A=\(stageAOK)/\(stageA.count) core=\(gatedCoreOK)/\(gatedCore.count) B=\(stageB.ok ? "ok" : "fail") C=\(stageCState) F=\(fState)",
                  to: Paths.testerLog)
        if !eligible {
            let detail = failureReasons.isEmpty ? "причина не записана" : failureReasons.joined(separator: " | ")
            Log.write("  FAIL: \(id) \"\(name)\": \(detail)", to: Paths.testerLog)
        }
        return Result(
            id: id,
            name: name,
            args: args,
            isMatrix: isMatrix,
            stageA: stageA,
            stageB: stageB,
            stageC: stageC,
            foreignGate: foreignGate,
            localHost: localHost,
            localIPs: localIPs,
            localGGC: localGGC,
            localFailureClass: localFailureClass,
            engineFailure: engineFailure,
            compositeScore: score,
            eligible: eligible
        )
    }

    // MARK: - Exhaustive matrix generator (iOS-valid args only)

    /// iOS byedpi cannot craft raw packets, so --fake/--md5sig/--tls-sni/
    /// --oob/--disoob are excluded from every generated candidate. Every flag
    /// value below was checked against Vendor/byedpi/main.c parse_offset():
    ///   - plain and `-1` positions parse; negative positions are counted from
    ///     the end by gen_offset(), so `--split -1` is valid;
    ///   - first flag char is s/h/n and optional second char is e/m/r/s, so
    ///     `1+sm`, `0+s`, `0+sm`, `1+se` are all accepted;
    ///   - `--tlsrec` rejects pos > 0xffff, all generated offsets are small;
    ///   - repeated `--tlsrec` appends to dp->tlsrec[] (double tlsrec pairs);
    ///   - `--mod-http` accepts h,d,r combinations (h,d / h / d / omitted).
    /// `--ttl` only affects fake packets and UDP fakes in desync.c; disorder
    /// always calls setttl(fd, 1) and discards the TTL, so no --ttl variants
    /// are generated for disorder/split/tlsrec.
    private static let matrixSplitPositions = [
        "1", "2", "3", "1+s", "2+s", "3+s", "4+s", "5+s", "6+s", "0+s", "-1",
    ]
    private static let matrixDisorderPositions = [
        "1", "2", "3", "1+s", "2+s", "3+s", "4+s", "5+s", "0+s", "1+sm",
    ]
    private static let matrixTLSRecPositions = [
        "1+s", "2+s", "3+s", "4+s", "5+s", "0+s", "0+sm",
    ]
    private static let matrixDoubleTLSRecPairs: [[String]] = [
        ["1+s", "3+s"], ["2+s", "5+s"], ["1+s", "2+s"], ["3+s", "4+s"],
    ]
    private static let matrixTripleTLSRecPairs: [[String]] = [
        ["1+s", "3+s", "5+s"], ["0+s", "2+s", "4+s"],
    ]
    private static let matrixTopFamilyPairs: [[String]] = [
        ["1", "1+s"], ["1", "3+s"], ["2", "1+s"], ["2", "3+s"],
        ["0+s", "0+sm"], ["1+s", "1+s"], ["3", "4+s"], ["-1", "1+s"],
    ]

    private static let bannedIOSTokens: Set<String> = [
        "--oob", "-o", "--disoob", "-q", "--fake", "-f", "--md5sig", "-S",
        "--fake-sni", "-n", "--tls-sni", "--fake-data", "-l",
        "--fake-offset", "-O", "--fake-tls-mod", "-Q", "--oob-data", "-e",
    ]

    private static func containsBannedIOSOptions(_ args: [String]) -> Bool {
        args.contains { token in
            let name = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                .first.map(String.init) ?? token
            return bannedIOSTokens.contains(name)
        }
    }

    private static func matrixSlug(_ value: String) -> String {
        value
            .replacingOccurrences(of: "+", with: "_")
            .replacingOccurrences(of: "-", with: "neg")
            .replacingOccurrences(of: ",", with: "_")
    }

    private static func effectiveArgsText(_ candidate: TesterCandidate) -> String {
        var args = candidate.general
        if candidate.mirrorProductionExtras {
            args += EngineArgs.listStrategyExtras
        }
        return args.joined(separator: " ")
    }

    private static func makeExhaustiveMatrixCandidates(
        excluding existing: Set<String> = []
    ) -> [TesterCandidate] {
        var out: [TesterCandidate] = []
        var seen = existing
        var index = 0

        func add(_ args: [String], label: String) {
            guard Self.validateIOSArgs(args) else { return }
            let text = args.joined(separator: " ")
            guard !text.isEmpty, !seen.contains(text) else { return }
            seen.insert(text)
            index += 1
            let id = "mx_" + String(format: "%03d", index) + "_" + matrixSlug(label)
            out.append(TesterCandidate(id: id,
                                       name: "Матрица: \(text)",
                                       general: args, google: args,
                                       mirrorProductionExtras: false,
                                       isMatrix: true))
        }

        // 1) Single blocks with the default production-style --mod-http h,d.
        for pos in matrixSplitPositions {
            add(["--split", pos, "--mod-http", "h,d"], label: "split_\(matrixSlug(pos))")
        }
        for pos in matrixDisorderPositions {
            add(["--disorder", pos, "--mod-http", "h,d"], label: "disorder_\(matrixSlug(pos))")
        }
        for pos in matrixTLSRecPositions {
            add(["--tlsrec", pos, "--mod-http", "h,d"], label: "tlsrec_\(matrixSlug(pos))")
        }
        for pair in matrixDoubleTLSRecPairs {
            add(["--tlsrec", pair[0], "--tlsrec", pair[1], "--mod-http", "h,d"],
                label: "tlsrec2_\(matrixSlug(pair[0]))_\(matrixSlug(pair[1]))")
        }
        for triple in matrixTripleTLSRecPairs {
            var args: [String] = []
            for pos in triple { args += ["--tlsrec", pos] }
            args += ["--mod-http", "h,d"]
            add(args, label: "tlsrec3_\(triple.map { matrixSlug($0) }.joined(separator: "_"))")
        }

        // 2) Primary matrix: all split x disorder pairs (11 x 10 = 110).
        for split in matrixSplitPositions {
            for disorder in matrixDisorderPositions {
                add(["--split", split, "--disorder", disorder, "--mod-http", "h,d"],
                    label: "s_\(matrixSlug(split))_d_\(matrixSlug(disorder))")
            }
        }

        // 3) Representative triples (bounded family, not a blind Cartesian):
        // split x disorder x single/double tlsrec.
        let tripleSplits = ["1", "2", "0+s", "1+s"]
        let tripleDisorders = ["1", "1+s", "3+s"]
        let tripleTLSRecs: [[String]] = [["1+s"], ["3+s"], ["1+s", "3+s"], ["2+s", "5+s"]]
        for split in tripleSplits {
            for disorder in tripleDisorders {
                for tlsrec in tripleTLSRecs {
                    var args = ["--split", split, "--disorder", disorder]
                    for pos in tlsrec { args += ["--tlsrec", pos] }
                    args += ["--mod-http", "h,d"]
                    let tlsLabel = tlsrec.joined(separator: "_")
                    add(args, label: "s_\(matrixSlug(split))_d_\(matrixSlug(disorder))_r_\(matrixSlug(tlsLabel))")
                }
            }
        }

        // 3b) Triple TLS-record fragmentation with a small split/disorder core.
        for split in ["1", "2"] {
            for disorder in ["1", "1+s"] {
                var args = ["--split", split, "--disorder", disorder]
                for pos in ["1+s", "3+s", "5+s"] { args += ["--tlsrec", pos] }
                args += ["--mod-http", "h,d"]
                add(args, label: "s_\(matrixSlug(split))_d_\(matrixSlug(disorder))_r3_1s_3s_5s")
            }
        }

        // 4) --mod-http variants (h; d; omitted) on the top split+disorder
        // families. The h,d variant is already covered by the pair matrix.
        for pair in matrixTopFamilyPairs {
            let base = ["--split", pair[0], "--disorder", pair[1]]
            let prefix = "s_\(matrixSlug(pair[0]))_d_\(matrixSlug(pair[1]))"
            add(base + ["--mod-http", "h"], label: "\(prefix)_mh")
            add(base + ["--mod-http", "d"], label: "\(prefix)_md")
            add(base, label: "\(prefix)_mnone")
        }
        return out
    }

    /// Validator mirroring Vendor/byedpi/main.c for the iOS-safe subset:
    /// only --split/-s, --disorder/-d, --tlsrec/-r and --mod-http/-M are
    /// accepted; unsupported/OOB/fake options and malformed values are rejected.
    private static func validateIOSArgs(_ args: [String]) -> Bool {
        guard !args.isEmpty, !containsBannedIOSOptions(args) else { return false }
        var i = 0
        while i < args.count {
            let token = args[i]
            var name = token
            var inlineValue: String?
            if let eq = token.firstIndex(of: "=") {
                name = String(token[..<eq])
                inlineValue = String(token[token.index(after: eq)...])
            }
            switch name {
            case "--split", "-s":
                guard let value = takeArgValue(index: &i, inlineValue: inlineValue, args: args),
                      isValidOffset(value, isTLSRec: false) else { return false }
            case "--disorder", "-d":
                guard let value = takeArgValue(index: &i, inlineValue: inlineValue, args: args),
                      isValidOffset(value, isTLSRec: false) else { return false }
            case "--tlsrec", "-r":
                guard let value = takeArgValue(index: &i, inlineValue: inlineValue, args: args),
                      isValidOffset(value, isTLSRec: true) else { return false }
            case "--mod-http", "-M":
                guard let value = takeArgValue(index: &i, inlineValue: inlineValue, args: args),
                      isValidModHTTP(value) else { return false }
            default:
                // Attached short forms: -s1, -d1+s, -r1+s, -Mh,d.
                if token.hasPrefix("-s"), token.count > 2 {
                    guard isValidOffset(String(token.dropFirst(2)), isTLSRec: false) else { return false }
                } else if token.hasPrefix("-d"), token.count > 2 {
                    guard isValidOffset(String(token.dropFirst(2)), isTLSRec: false) else { return false }
                } else if token.hasPrefix("-r"), token.count > 2 {
                    guard isValidOffset(String(token.dropFirst(2)), isTLSRec: true) else { return false }
                } else if token.hasPrefix("-M"), token.count > 2 {
                    guard isValidModHTTP(String(token.dropFirst(2))) else { return false }
                } else {
                    return false
                }
            }
            i += 1
        }
        return true
    }

    private static func takeArgValue(index: inout Int, inlineValue: String?, args: [String]) -> String? {
        if let inlineValue { return inlineValue }
        guard index + 1 < args.count else { return nil }
        index += 1
        return args[index]
    }

    private static func isValidIntegerLiteral(_ text: String, allowNegative: Bool) -> Bool {
        let chars = Array(text)
        guard !chars.isEmpty else { return false }
        var idx = 0
        if chars[0] == "-" || chars[0] == "+" {
            if chars[0] == "-" && !allowNegative { return false }
            idx = 1
        }
        guard idx < chars.count else { return false }
        if chars.count - idx > 2, chars[idx] == "0", chars[idx + 1] == "x" || chars[idx + 1] == "X" {
            idx += 2
            guard idx < chars.count else { return false }
            return chars[idx...].allSatisfy { $0.isHexDigit }
        }
        return chars[idx...].allSatisfy { $0.isNumber }
    }

    private static func isValidModHTTP(_ raw: String) -> Bool {
        guard !raw.isEmpty else { return false }
        let parts = raw.split(separator: ",", omittingEmptySubsequences: false)
        guard !parts.isEmpty else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.allSatisfy { $0 == "h" || $0 == "d" || $0 == "r" }
        }
    }

    private static func isValidOffset(_ raw: String, isTLSRec: Bool) -> Bool {
        guard !raw.isEmpty else { return false }
        var basePart = raw
        var flagPart: String?
        if let plus = raw.firstIndex(of: "+") {
            basePart = String(raw[..<plus])
            flagPart = String(raw[raw.index(after: plus)...])
        }
        let segments = basePart.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard (1...3).contains(segments.count) else { return false }
        guard isValidIntegerLiteral(segments[0], allowNegative: true),
              let pos = Int64(segments[0]) else { return false }
        if isTLSRec && pos > 0xffff { return false }
        if segments.count >= 2 {
            guard isValidIntegerLiteral(segments[1], allowNegative: false),
                  let repeats = Int64(segments[1]),
                  repeats > 0, repeats <= Int64(Int32.max) else { return false }
        }
        if segments.count == 3 {
            guard isValidIntegerLiteral(segments[2], allowNegative: false),
                  let skip = Int64(segments[2]),
                  skip >= 0, skip <= Int64(Int32.max) else { return false }
        }
        if let flagPart {
            let flags = Array(flagPart)
            guard !flags.isEmpty else { return false }
            guard flags[0] == "s" || flags[0] == "h" || flags[0] == "n" else { return false }
            if flags.count >= 2 {
                guard flags[1] == "e" || flags[1] == "m" || flags[1] == "r" || flags[1] == "s" else { return false }
            }
            // main.c ignores trailing bytes after the second flag char, but
            // generated/custom args stay canonical.
            guard flags.count <= 2 else { return false }
        }
        return true
    }

    // MARK: - Strict foreign googlevideo gate

    nonisolated private static func redirectorRewriteURL(from mediaURL: URL) -> URL? {
        guard var comps = URLComponents(url: mediaURL, resolvingAgainstBaseURL: false) else { return nil }
        comps.scheme = "https"
        comps.host = "redirector.googlevideo.com"
        comps.port = nil
        guard let url = comps.url, url.host == "redirector.googlevideo.com" else { return nil }
        return url
    }

    nonisolated private static func resolveLocationURL(_ location: String, base: URL) -> URL? {
        let trimmed = location.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed), url.scheme != nil { return url }
        return URL(string: trimmed, relativeTo: base)?.absoluteURL
    }

    nonisolated private static func probeForeignSustained(port: Int,
                                                         url: URL,
                                                         userAgent: String) async -> TesterRangeResult {
        let requestBytes = TesterTuning.stageBRequestBytes
        let spec = TesterProbeSpec(
            id: "foreignSustained",
            url: url,
            rangeStart: 0,
            rangeLength: requestBytes,
            minBytes: requestBytes,
            maxBytes: requestBytes,
            userAgent: userAgent,
            allowHTTP200: true
        )
        let config = TesterNetworking.makeProxyConfiguration(
            port: port,
            requestTimeout: TesterTuning.foreignSustainedRequestTimeout,
            resourceTimeout: TesterTuning.foreignSustainedResourceTimeout,
            maxConnections: TesterTuning.foreignMaxConnectionsPerHost
        )
        let session = TesterProbeSession(configuration: config, stallTimeout: TesterTuning.stallTimeout)
        defer { session.invalidate() }
        return await session.probe(spec)
    }

    /// Runs the strict foreign gate through a candidate engine:
    ///  a) redirector.googlevideo.com TLS+HTTP probe (status 200/301/302/303/307/308,
    ///     destination DNS verified as foreign);
    ///  b) sustained Range >= 3 MiB from an explicitly foreign-resolved
    ///     googlevideo rr host. If the media URL and the redirector Location
    ///     only resolve to local GGC (188.191.127.*), the probe is marked
    ///     local_ggc_or_non_foreign/unmeasured — local GGC bytes are never
    ///     counted as foreign and no fixed foreign IP is guessed via URLSession
    ///     (URLSession cannot pin an IP while preserving googlevideo SNI).
    nonisolated private static func runForeignGate(port: Int,
                                                  media: MediaSource?) async -> TesterForeignGateResult {
        let redirectorHost = "redirector.googlevideo.com"
        let redirectorDNS = TesterNetworking.classifyDNS(host: redirectorHost)
        Log.write("  F.dns: \(redirectorHost) -> [\(redirectorDNS.ipv4.joined(separator: ","))] foreign=\(redirectorDNS.foreign) localGGC=\(redirectorDNS.localGGC) error=\(redirectorDNS.error ?? "-")",
                  to: Paths.testerLog)

        var probeURLs: [URL] = []
        if let media, let rewritten = redirectorRewriteURL(from: media.url) {
            probeURLs.append(rewritten)
        }
        if let root = URL(string: "https://redirector.googlevideo.com/"), !probeURLs.contains(root) {
            probeURLs.append(root)
        }
        guard var chosenURL = probeURLs.first else {
            return TesterForeignGateResult(
                ran: true, ok: false,
                redirectorClass: .unmeasured,
                redirectorDetail: "не удалось построить URL redirector.googlevideo.com",
                redirectorHost: redirectorHost, redirectorIPs: redirectorDNS.ipv4,
                redirectorStatus: 0, redirectorLocation: nil,
                sustainedClass: .unmeasured,
                sustainedDetail: "redirector URL не построен",
                sustainedHost: "", sustainedFinalHost: nil, sustainedIPs: [],
                sustainedStatus: 0, sustainedBytes: 0, sustainedStalls: 0,
                sustainedResets: 0, sustainedTtfbMs: 0, sustainedTotalMs: 0,
                sustainedMbps: 0, sustainedPost512Mbps: 0, remoteAddress: nil
            )
        }

        var rawRedirector = await TesterRedirectorProbe.run(url: chosenURL, port: port)
        var attempt = 0
        while rawRedirector.failureClass == .httpError
            && attempt + 1 < probeURLs.count
            && !Task.isCancelled {
            attempt += 1
            chosenURL = probeURLs[attempt]
            Log.write("  F.redirector: retry url=\(chosenURL.host ?? "-")\(chosenURL.path) after \(rawRedirector.detail)",
                      to: Paths.testerLog)
            rawRedirector = await TesterRedirectorProbe.run(url: chosenURL, port: port)
        }
        var redirectorClass = rawRedirector.failureClass
        var redirectorDetail = rawRedirector.detail
        if redirectorClass == .ok && !redirectorDNS.foreign {
            redirectorClass = redirectorDNS.localGGC ? .localGGCOrNonForeign : .unmeasured
            redirectorDetail = "DNS redirector не иностранный: [\(redirectorDNS.ipv4.joined(separator: ","))] error=\(redirectorDNS.error ?? "-")"
        }
        Log.write("  F.redirector: urlHost=\(chosenURL.host ?? "-") class=\(redirectorClass.rawValue) status=\(rawRedirector.status) tls=\(rawRedirector.tlsVersion ?? "-") remote=\(rawRedirector.remoteAddress ?? "-") connected=\(rawRedirector.connected) tlsStarted=\(rawRedirector.tlsStarted) tlsDone=\(rawRedirector.tlsDone) ms=\(rawRedirector.millis) location=\(rawRedirector.location ?? "-") detail=\(redirectorDetail)",
                  to: Paths.testerLog)

        var sustainedClass: TesterFailureClass = .unmeasured
        var sustainedDetail = "не измерено"
        var sustainedHost = ""
        var sustainedFinalHost: String?
        var sustainedIPs: [String] = []
        var sustainedStatus = 0
        var sustainedBytes = 0
        var sustainedStalls = 0
        var sustainedResets = 0
        var sustainedTtfbMs = 0
        var sustainedTotalMs = 0
        var sustainedMbps = 0.0
        var sustainedPost512 = 0.0
        var remoteAddress: String?
        var sustainedOK = false
        let redirectorOK = redirectorClass == .ok

        if Task.isCancelled {
            sustainedClass = .cancelled
            sustainedDetail = "отменено"
        } else if !redirectorOK {
            sustainedClass = .skipped
            sustainedDetail = "redirector.googlevideo.com не прошёл (\(redirectorClass.rawValue))"
        } else if media == nil {
            sustainedClass = .unmeasured
            sustainedDetail = "нет media URL googlevideo от player API — иностранный 3 МиБ не измерен"
        } else if let media {
            let mediaHost = media.url.host ?? ""
            let mediaDNS = TesterNetworking.classifyDNS(host: mediaHost)
            Log.write("  F.dns: media host \(mediaHost) -> [\(mediaDNS.ipv4.joined(separator: ","))] foreign=\(mediaDNS.foreign) localGGC=\(mediaDNS.localGGC) error=\(mediaDNS.error ?? "-")",
                      to: Paths.testerLog)
            let locationURL = rawRedirector.location.flatMap { resolveLocationURL($0, base: chosenURL) }
            let locationHost = locationURL?.host ?? ""
            var locationDNS: TesterNetworking.DNSClass?
            if !locationHost.isEmpty {
                let dns = TesterNetworking.classifyDNS(host: locationHost)
                locationDNS = dns
                Log.write("  F.dns: redirector Location host \(locationHost) -> [\(dns.ipv4.joined(separator: ","))] foreign=\(dns.foreign) localGGC=\(dns.localGGC) error=\(dns.error ?? "-")",
                          to: Paths.testerLog)
            }

            var targetURL: URL?
            var targetNote = ""
            if mediaDNS.foreign && !mediaDNS.localGGC {
                targetURL = media.url
                targetNote = "media host foreign"
            } else if let locationURL, let locationDNS,
                      locationDNS.foreign && !locationDNS.localGGC {
                targetURL = locationURL
                targetNote = "redirector Location foreign rr"
            } else if let locationDNS, locationDNS.localGGC {
                sustainedClass = .localGGCOrNonForeign
                sustainedDetail = "redirector Location \(locationHost) [\(locationDNS.ipv4.joined(separator: ","))] — локальный GGC, не иностранный узел (3 МиБ не засчитаны)"
                sustainedHost = locationHost
                sustainedFinalHost = locationHost
                sustainedIPs = locationDNS.ipv4
            } else if mediaDNS.localGGC {
                sustainedClass = .localGGCOrNonForeign
                sustainedDetail = "media URL host \(mediaHost) [\(mediaDNS.ipv4.joined(separator: ","))] — локальный GGC, иностранный rr-хост не получен"
                sustainedHost = mediaHost
                sustainedFinalHost = mediaHost
                sustainedIPs = mediaDNS.ipv4
            } else {
                sustainedClass = .unmeasured
                sustainedDetail = "иностранный rr-хост не определён: media=[\(mediaDNS.ipv4.joined(separator: ","))] foreign=\(mediaDNS.foreign), Location=\(locationHost.isEmpty ? "-" : locationHost)"
                sustainedHost = mediaHost
                sustainedFinalHost = locationHost.isEmpty ? mediaHost : locationHost
                sustainedIPs = mediaDNS.ipv4
            }

            if let targetURL {
                sustainedHost = targetURL.host ?? ""
                let raw = await probeForeignSustained(port: port, url: targetURL, userAgent: media.userAgent)
                let finalHost = raw.finalHost ?? targetURL.host ?? ""
                let finalDNS = TesterNetworking.classifyDNS(host: finalHost)
                Log.write("  F.dns: sustained finalHost \(finalHost) -> [\(finalDNS.ipv4.joined(separator: ","))] foreign=\(finalDNS.foreign) localGGC=\(finalDNS.localGGC) error=\(finalDNS.error ?? "-")",
                          to: Paths.testerLog)
                sustainedFinalHost = finalHost
                sustainedIPs = finalDNS.ipv4
                sustainedStatus = raw.status
                sustainedBytes = raw.bytes
                sustainedStalls = raw.stalls
                sustainedResets = raw.resets
                sustainedTtfbMs = raw.ttfbMs
                sustainedTotalMs = raw.totalMs
                sustainedMbps = raw.sustainedMbps
                sustainedPost512 = raw.post512Mbps
                remoteAddress = raw.remoteAddress
                let requestBytes = TesterTuning.stageBRequestBytes
                let statusOK = raw.status == 200 || raw.status == 206
                let destinationForeign = finalDNS.foreign && !finalDNS.localGGC
                let speedOK = raw.post512Mbps >= TesterTuning.minPost512Mbps
                let transferredOK = raw.ok && raw.bytes >= requestBytes
                    && raw.stalls == 0 && raw.resets == 0 && statusOK && speedOK
                if transferredOK && destinationForeign {
                    sustainedClass = .ok
                    sustainedOK = true
                    sustainedDetail = "\(targetNote): HTTP \(raw.status), \(raw.bytes) Б, stalls=\(raw.stalls), resets=\(raw.resets), post512=\(String(format: "%.2f", raw.post512Mbps)) Мбит/с, finalHost=\(finalHost) иностранный"
                } else if transferredOK && !destinationForeign {
                    sustainedClass = finalDNS.localGGC ? .localGGCOrNonForeign : .unmeasured
                    sustainedDetail = "\(raw.bytes) Б получено, но конечный узел \(finalHost) [\(finalDNS.ipv4.joined(separator: ","))] не иностранный"
                } else if statusOK && raw.bytes >= requestBytes && raw.stalls == 0 && raw.resets == 0
                            && !destinationForeign {
                    sustainedClass = finalDNS.localGGC ? .localGGCOrNonForeign : .unmeasured
                    sustainedDetail = "\(raw.bytes) Б получено, но конечный узел \(finalHost) [\(finalDNS.ipv4.joined(separator: ","))] не иностранный"
                } else if statusOK && raw.bytes >= requestBytes && !speedOK
                            && raw.stalls == 0 && raw.resets == 0 {
                    sustainedClass = .postHandshakeStall
                    sustainedDetail = String(format: "скорость после 512 КБ %.2f < %.2f Мбит/с (недостаточно для sustained)",
                                             raw.post512Mbps, TesterTuning.minPost512Mbps)
                } else if raw.stalls > 0 || (raw.error?.contains("зависание") ?? false) {
                    sustainedClass = .postHandshakeStall
                    sustainedDetail = raw.error ?? "зависание > \(Int(TesterTuning.stallTimeout)) с"
                } else if raw.failureClass != .ok && raw.failureClass != .unmeasured {
                    sustainedClass = raw.failureClass
                    sustainedDetail = raw.error ?? raw.failureClass.causeDescription
                } else if let error = raw.error, error.contains("таймаут") {
                    // TesterProbeState counts NSURLErrorTimedOut as a
                    // connection drop in `resets`, so check timeout first.
                    sustainedClass = (raw.status == 0 && raw.bytes == 0) ? .clientHelloNoServerHello : .postHandshakeStall
                    sustainedDetail = error
                } else if raw.resets > 0 {
                    sustainedClass = raw.bytes > 0 ? .resetDuringTransfer : .resetAfterClientHello
                    sustainedDetail = raw.error ?? "сбросов: \(raw.resets)"
                } else if raw.status != 0 && !statusOK {
                    sustainedClass = .httpError
                    sustainedDetail = "HTTP \(raw.status)" + (raw.error.map { ": \($0)" } ?? "")
                } else if raw.bytes > 0 && raw.bytes < requestBytes {
                    sustainedClass = .partialTransfer
                    sustainedDetail = "получено \(raw.bytes) из \(requestBytes) Б" + (raw.error.map { ": \($0)" } ?? "")
                } else if let error = raw.error {
                    if error.contains("сброс") || error.contains("потеряно") || error.contains("подключиться") {
                        sustainedClass = raw.status == 0 ? .resetAfterClientHello : .resetDuringTransfer
                    } else {
                        sustainedClass = .unmeasured
                    }
                    sustainedDetail = error
                } else {
                    sustainedClass = .unmeasured
                    sustainedDetail = "проба не завершилась (status=\(raw.status), bytes=\(raw.bytes))"
                }
                Log.write("  F.sustained: targetHost=\(sustainedHost) finalHost=\(finalHost) chain=[\(raw.redirectChain.joined(separator: "->"))] class=\(sustainedClass.rawValue) ok=\(sustainedOK) status=\(raw.status) bytes=\(raw.bytes) req=\(requestBytes) stalls=\(raw.stalls) resets=\(raw.resets) ttfb=\(raw.ttfbMs)ms total=\(raw.totalMs)ms sustained=\(String(format: "%.2f", raw.sustainedMbps))Mbps post512=\(String(format: "%.2f", raw.post512Mbps))Mbps remote=\(raw.remoteAddress ?? "-") detail=\(sustainedDetail)",
                          to: Paths.testerLog)
            } else {
                Log.write("  F.sustained: skipped class=\(sustainedClass.rawValue) host=\(sustainedHost) finalHost=\(sustainedFinalHost ?? "-") ips=[\(sustainedIPs.joined(separator: ","))] detail=\(sustainedDetail)",
                          to: Paths.testerLog)
            }
        }

        let gateOK = redirectorOK && sustainedOK
        let gate = TesterForeignGateResult(
            ran: true,
            ok: gateOK,
            redirectorClass: redirectorClass,
            redirectorDetail: redirectorDetail,
            redirectorHost: redirectorHost,
            redirectorIPs: redirectorDNS.ipv4,
            redirectorStatus: rawRedirector.status,
            redirectorLocation: rawRedirector.location,
            sustainedClass: sustainedClass,
            sustainedDetail: sustainedDetail,
            sustainedHost: sustainedHost,
            sustainedFinalHost: sustainedFinalHost,
            sustainedIPs: sustainedIPs,
            sustainedStatus: sustainedStatus,
            sustainedBytes: sustainedBytes,
            sustainedStalls: sustainedStalls,
            sustainedResets: sustainedResets,
            sustainedTtfbMs: sustainedTtfbMs,
            sustainedTotalMs: sustainedTotalMs,
            sustainedMbps: sustainedMbps,
            sustainedPost512Mbps: sustainedPost512,
            remoteAddress: remoteAddress
        )
        Log.write("  F.gate: ok=\(gateOK) class=\(gate.failureClass.rawValue) redirector=\(redirectorClass.rawValue) sustained=\(sustainedClass.rawValue)",
                  to: Paths.testerLog)
        return gate
    }

    // MARK: Nonisolated network stages

    nonisolated private static func probeStageA(targets: [TesterStageAProbeTarget],
                                                port: Int) async -> [TesterStageAOutput] {
        await withTaskGroup(of: TesterStageAOutput.self) { group -> [TesterStageAOutput] in
            for target in targets {
                group.addTask {
                    await TesterStageAProbe.run(target, port: port)
                }
            }
            var out: [TesterStageAOutput] = []
            out.reserveCapacity(targets.count)
            for await item in group {
                out.append(item)
            }
            return out
        }
    }

    nonisolated private static func probeStageB(port: Int, media: MediaSource) async -> TesterRangeResult {
        let requestBytes = TesterTuning.stageBRequestBytes
        let spec = TesterProbeSpec(
            id: "stageB",
            url: media.url,
            rangeStart: 0,
            rangeLength: requestBytes,
            minBytes: requestBytes,
            maxBytes: requestBytes,
            userAgent: media.userAgent
        )
        let config = TesterNetworking.makeProxyConfiguration(
            port: port,
            requestTimeout: TesterTuning.stageBRequestTimeout,
            resourceTimeout: TesterTuning.stageBResourceTimeout,
            maxConnections: TesterTuning.stageBMaxConnectionsPerHost
        )
        let session = TesterProbeSession(configuration: config, stallTimeout: TesterTuning.stallTimeout)
        defer { session.invalidate() }
        return await session.probe(spec)
    }

    nonisolated private static func probeStageC(port: Int, media: MediaSource) async -> TesterStageCRun {
        let specs = makeStageCSpecs(media: media)
        let config = TesterNetworking.makeProxyConfiguration(
            port: port,
            requestTimeout: TesterTuning.stageCRequestTimeout,
            resourceTimeout: TesterTuning.stageCResourceTimeout,
            maxConnections: TesterTuning.stageCMaxConnectionsPerHost
        )
        let session = TesterProbeSession(configuration: config, stallTimeout: TesterTuning.stallTimeout)
        defer { session.invalidate() }
        let started = TesterNetworking.uptime()
        let results = await withTaskGroup(of: TesterRangeResult.self) { group -> [TesterRangeResult] in
            for spec in specs {
                group.addTask {
                    await session.probe(spec)
                }
            }
            var out: [TesterRangeResult] = []
            out.reserveCapacity(specs.count)
            var stopped = false
            for await item in group {
                out.append(item)
                // On the first failed/stalled/reset request stop launching work
                // and cancel the rest of the batch immediately.
                if !stopped && (!item.ok || item.stalls > 0 || item.resets > 0) {
                    stopped = true
                    group.cancelAll()
                }
            }
            return out
        }
        let elapsedMs = Int(max(0, TesterNetworking.uptime() - started) * 1000.0)
        return TesterStageCRun(results: results, durationMs: elapsedMs)
    }

    /// Builds the Stage C batch: always 12 parallel requests in both modes —
    /// 10 distinct 512 KiB googlevideo.com range streams plus the configurable
    /// lightweight assets from `TesterTuning.stageCAssets` (ytimg.com thumbnail
    /// and yt3.ggpht.com avatar).
    nonisolated private static func makeStageCSpecs(media: MediaSource) -> [TesterProbeSpec] {
        let total = TesterTuning.stageCConcurrency
        let slice = TesterTuning.stageCSliceBytes

        // Resolve assets first so the googlevideo stream count is derived from
        // the configured asset list while keeping the batch at `total`.
        var assetSpecs: [TesterProbeSpec] = []
        for asset in TesterTuning.stageCAssets {
            guard assetSpecs.count < total else { break }
            if asset.requiresVideoID && media.videoID.isEmpty { continue }
            let urlString = asset.urlTemplate.replacingOccurrences(of: "{videoID}", with: media.videoID)
            guard let url = URL(string: urlString) else { continue }
            assetSpecs.append(TesterProbeSpec(
                id: asset.id,
                url: url,
                rangeStart: nil,
                rangeLength: nil,
                minBytes: asset.minBytes,
                maxBytes: asset.maxBytes,
                userAgent: TesterNetworking.userAgent
            ))
        }

        let gvTarget = min(TesterTuning.stageCGooglevideoStreams, max(0, total - assetSpecs.count))
        let totalSlices: Int? = media.contentLength > 0
            ? max(1, Int(media.contentLength / Int64(slice)))
            : nil
        let baseIndex = TesterTuning.stageBRequestBytes / slice

        var specs: [TesterProbeSpec] = []
        specs.reserveCapacity(gvTarget + assetSpecs.count)
        for index in 0..<gvTarget {
            let sliceIndex: Int
            if let totalSlices {
                // Start after the Stage B chunk and wrap around the media length
                // so ranges stay in bounds even for unusually short media.
                sliceIndex = (baseIndex + index) % totalSlices
            } else {
                sliceIndex = index
            }
            let start = sliceIndex * slice
            specs.append(TesterProbeSpec(
                id: "gv\(index)",
                url: media.url,
                rangeStart: start,
                rangeLength: slice,
                minBytes: slice,
                maxBytes: slice,
                userAgent: media.userAgent
            ))
        }
        specs.append(contentsOf: assetSpecs)
        return specs
    }
}
