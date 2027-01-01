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
    /// Stage B range size: light in quick mode, full spec in full mode.
    static let quickStageBRequestBytes = 1 * 1024 * 1024
    static let fullStageBRequestBytes = 3 * 1024 * 1024
    static let quickConcurrency = 8
    static let fullConcurrency = 12
    /// Stage C batch = 512 KiB range streams + one small ytimg thumbnail.
    static let quickGooglevideoStreams = 7
    static let fullGooglevideoStreams = 11
    static let thumbnailsPerBatch = 1
    /// Stage C fetches distinct 512 KiB ranges from the same googlevideo URL.
    static let stageCSliceBytes = 512 * 1024
    static let thumbnailMinBytes = 1024
    static let thumbnailMaxBytes = 256 * 1024
    /// Hard byte caps for one Stage C batch (all requests stopped at these limits).
    static let quickStageCMaxBytes = quickGooglevideoStreams * stageCSliceBytes + thumbnailMaxBytes
    static let fullStageCMaxBytes = fullGooglevideoStreams * stageCSliceBytes + thumbnailMaxBytes
    /// A gap between chunks longer than this fails the probe (seconds).
    static let stallTimeout: TimeInterval = 2.0
    /// Stage B fails when throughput after the first 512 KiB is below this (Mbps).
    static let minPost512Mbps: Double = 1.5
    /// Optional override for the YouTube video used by the URL resolver.
    /// nil = try the ordered fallback list starting with dQw4w9WgXcQ.
    static let resolverVideoIDOverride: String? = nil

    static func stageBRequestBytes(full: Bool) -> Int {
        full ? fullStageBRequestBytes : quickStageBRequestBytes
    }

    static let stageARequestTimeout: TimeInterval = 6.0
    static let stageBRequestTimeout: TimeInterval = 10.0
    static let stageBResourceTimeout: TimeInterval = 25.0
    static let stageCRequestTimeout: TimeInterval = 10.0
    static let stageCResourceTimeout: TimeInterval = 20.0
    static let stageAMaxConnectionsPerHost = 2
    static let stageBMaxConnectionsPerHost = 4
    static let stageCMaxConnectionsPerHost = 16
    static let resolverRequestTimeout: TimeInterval = 8.0
    static let resolverResourceTimeout: TimeInterval = 12.0
    static let resolverDeadline: TimeInterval = 25.0

    /// Composite = (Stage B post-512 Mbps * 0.6 + Stage C aggregate Mbps * 0.4) * reliability.
    static let compositeStageBWeight: Double = 0.6
    static let compositeStageCWeight: Double = 0.4
    static let penaltyCoreAFailure: Double = 0.15
    static let penaltyTelegramFailure: Double = 0.03
    static let penaltyStall: Double = 0.15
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
}

private struct TesterStageAProbeTarget: Sendable {
    let id: String
    let url: URL
}

private struct TesterStageAOutput: Sendable {
    let id: String
    let ok: Bool
    let status: Int
    let tlsVersion: String?
    let millis: Int
    let error: String?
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

    static func isTLS13(_ raw: String?) -> Bool {
        guard let raw, !raw.isEmpty else { return false }
        let compact = normalizeTLS(raw)
        return compact.contains("1.3") || compact.contains("tls13") || compact.contains("13")
    }

    static func tlsLabel(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        if isTLS13(raw) { return "TLS 1.3" }
        let compact = normalizeTLS(raw)
        if compact.contains("1.2") || compact.contains("tls12") || compact.contains("12") {
            return "TLS 1.2"
        }
        if compact.contains("1.1") || compact.contains("tls11") || compact.contains("11") {
            return "TLS 1.1"
        }
        if compact.contains("1.0") || compact.contains("tls10") || compact.contains("10") {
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

    init(spec: TesterProbeSpec, stallTimeout: TimeInterval) {
        self.spec = spec
        self.stallTimeout = stallTimeout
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
            let result = buildResultLocked(ok: false, error: "не HTTP-ответ", at: now)
            action = finishLocked(result: result, cancelTask: true)
            lock.unlock()
            completionHandler(.cancel)
            perform(action)
            return
        }
        status = http.statusCode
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
        let code = http.statusCode
        let isRangeRequest = spec.rangeStart != nil && spec.rangeLength != nil
        var rejectReason: String?
        if (300...399).contains(code) {
            // Let URLSession follow redirects; the final response overwrites status.
            allow = true
        } else if code == 206 {
            if let length = contentLength, length > Int64(spec.maxBytes) {
                rejectReason = "размер \(length) больше лимита \(spec.maxBytes) байт"
            } else {
                allow = true
            }
        } else if code == 200 {
            if isRangeRequest {
                // A full-file 200 answer to a Range request would defeat the
                // slice/pacing logic; reject it before downloading any body.
                rejectReason = "HTTP 200 вместо 206"
            } else if let length = contentLength, length > Int64(spec.maxBytes) {
                rejectReason = "размер \(length) больше лимита \(spec.maxBytes) байт"
            } else {
                allow = true
            }
        } else {
            rejectReason = "HTTP \(code)"
        }
        if allow {
            armStallTimerLocked(after: stallTimeout)
        } else {
            let result = buildResultLocked(ok: false, error: rejectReason ?? "HTTP \(code)", at: now)
            action = finishLocked(result: result, cancelTask: true)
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
            let ok = bytes >= spec.minBytes
            let error = ok ? nil : "получено \(bytes) из \(spec.minBytes) байт"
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
        let statusOK = status == 206 || (!isRangeRequest && status == 200)
        var failure: String?
        if let error {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled {
                failure = "отменено"
            } else {
                if TesterNetworking.isConnectionDrop(error) {
                    resets += 1
                }
                failure = TesterNetworking.describe(error)
            }
        } else {
            if !statusOK {
                failure = status > 0 ? "HTTP \(status)" : "нет ответа"
            } else if bytes < spec.minBytes {
                failure = "получено \(bytes) из \(spec.minBytes) байт"
            } else if stalls > 0 {
                failure = "зависаний: \(stalls)"
            } else if resets > 0 {
                failure = "сбросов: \(resets)"
            }
        }
        let ok = failure == nil && statusOK && bytes >= spec.minBytes && stalls == 0 && resets == 0
        if failure == nil && !ok {
            failure = "неполный ответ"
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
            if let headers = headersTime {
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
            error: error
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
    }

    private let targetID: String
    private let url: URL
    private let port: Int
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

    private static let maxBodyBytes = 32 * 1024
    private static let graceDelay: TimeInterval = 0.5

    private init(targetID: String, url: URL, port: Int) {
        self.targetID = targetID
        self.url = url
        self.port = port
        super.init()
    }

    static func run(_ target: TesterStageAProbeTarget, port: Int) async -> TesterStageAOutput {
        let probe = TesterStageAProbe(targetID: target.id, url: target.url, port: port)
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
                                                           tlsVersion: nil, millis: 0, error: "отменено")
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
                                        tlsVersion: nil, millis: millis, error: "отменено")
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
                                            error: code > 0 ? "HTTP \(code)" : "нет ответа")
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
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let raw {
            tlsRaw = raw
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
        if !metricsCollected, let metrics = task.metrics {
            if let raw = TesterStageAProbe.tlsRaw(from: metrics) {
                tlsRaw = raw
            }
            metricsCollected = true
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
        // short grace period in case the order differs on a cancelled task.
        if networkError == nil && !metricsCollected && responseReceived {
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
        if !metricsCollected, let metrics = task?.metrics {
            if let raw = TesterStageAProbe.tlsRaw(from: metrics) {
                tlsRaw = raw
            }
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
                        millis: millis)
    }

    private func finalize(_ snapshot: Snapshot) {
        let label = TesterNetworking.tlsLabel(snapshot.tlsRaw)
        let output: TesterStageAOutput
        if let error = snapshot.error {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: TesterNetworking.describe(error))
        } else if !snapshot.responseReceived {
            output = TesterStageAOutput(id: targetID, ok: false, status: 0,
                                        tlsVersion: label, millis: snapshot.millis, error: "нет ответа")
        } else if !(200...399).contains(snapshot.status) {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: "HTTP \(snapshot.status)")
        } else if snapshot.tlsRaw == nil {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: nil, millis: snapshot.millis, error: "TLS не определён")
        } else if !TesterNetworking.isTLS13(snapshot.tlsRaw) {
            output = TesterStageAOutput(id: targetID, ok: false, status: snapshot.status,
                                        tlsVersion: label, millis: snapshot.millis,
                                        error: "TLS \(label ?? snapshot.tlsRaw ?? "?") — нужен 1.3")
        } else {
            output = TesterStageAOutput(id: targetID, ok: true, status: snapshot.status,
                                        tlsVersion: label ?? "TLS 1.3", millis: snapshot.millis, error: nil)
        }
        finish(output, cancelTask: false)
    }

    private static func tlsRaw(from metrics: URLSessionTaskMetrics) -> String? {
        // `negotiatedTLSProtocolVersion` can be imported as optional or
        // non-optional depending on SDK; String(describing:) handles both.
        guard let version = metrics.transactionMetrics.last?.negotiatedTLSProtocolVersion else {
            return nil
        }
        return String(describing: version)
    }
}

// MARK: - Runtime googlevideo URL resolver

private enum YouTubeMediaResolver {
    private static let playerURL = URL(string: "https://www.youtube.com/youtubei/v1/player?key=AIzaSyA8eiZmM1FaDVjRy-df2KTyQ_vz_yYM39w&prettyPrint=false")!
    private static let videoIDs = [
        "dQw4w9WgXcQ", "9bZkp7q19f0", "kJQP7kiw5Fk",
        "M7lc1UVf-VE", "aqz-KE-bpKQ", "ScMzIvxBSi4",
    ]

    private static func resolverVideoIDs() -> [String] {
        let override = TesterTuning.resolverVideoIDOverride?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !override.isEmpty {
            return [override] + videoIDs.filter { $0 != override }
        }
        return videoIDs
    }
    private static let clientName = "ANDROID_VR"
    private static let clientVersion = "1.61.48"
    private static let clientUserAgent = "com.google.android.apps.youtube.vr.oculus/1.61.48 (Linux; U; Android 12; GB) gzip"

    static func resolve() async -> MediaResolution {
        let config = TesterNetworking.makeDirectConfiguration(
            requestTimeout: TesterTuning.resolverRequestTimeout,
            resourceTimeout: TesterTuning.resolverResourceTimeout
        )
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        let deadline = TesterNetworking.uptime() + TesterTuning.resolverDeadline
        var lastProblem = "нет ответа"

        for videoID in resolverVideoIDs() {
            if Task.isCancelled {
                return MediaResolution(source: nil, error: "отменено")
            }
            if TesterNetworking.uptime() > deadline {
                lastProblem = "лимит времени исчерпан"
                break
            }
            do {
                let request = try makePlayerRequest(videoID: videoID)
                let (data, response) = try await session.data(for: request)
                if Task.isCancelled {
                    return MediaResolution(source: nil, error: "отменено")
                }
                guard let http = response as? HTTPURLResponse else {
                    lastProblem = "не HTTP-ответ"
                    continue
                }
                if http.statusCode != 200 {
                    lastProblem = "HTTP \(http.statusCode)"
                    continue
                }
                let parsed = parsePlayerResponse(data: data,
                                                 videoID: videoID,
                                                 userAgent: clientUserAgent,
                                                 clientName: clientName)
                if let source = parsed.source {
                    return MediaResolution(source: source, error: nil)
                }
                if let problem = parsed.problem {
                    lastProblem = problem
                }
            } catch {
                if Task.isCancelled {
                    return MediaResolution(source: nil, error: "отменено")
                }
                lastProblem = TesterNetworking.describe(error)
            }
        }
        return MediaResolution(source: nil,
                               error: "Не удалось получить ссылку googlevideo: \(lastProblem)")
    }

    private static func makePlayerRequest(videoID: String) throws -> URLRequest {
        let client: [String: Any] = [
            "clientName": clientName,
            "clientVersion": clientVersion,
            "deviceMake": "Oculus",
            "deviceModel": "Quest 3",
            "androidSdkVersion": 32,
            "osName": "Android",
            "osVersion": "12",
            "userAgent": clientUserAgent,
            "hl": "en",
            "gl": "US",
            "utcOffsetMinutes": 0,
        ]
        let body: [String: Any] = [
            "context": ["client": client],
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
        request.setValue(clientUserAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("28", forHTTPHeaderField: "X-YouTube-Client-Name")
        request.setValue(clientVersion, forHTTPHeaderField: "X-YouTube-Client-Version")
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

        var candidates: [TesterMediaFormat] = []
        var sawCipherOnly = false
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
            candidates.append(TesterMediaFormat(url: url, length: length, mimeType: mime, itag: itag))
        }
        guard !candidates.isEmpty else {
            return (nil, sawCipherOnly ? "только signatureCipher" : "нет прямых URL googlevideo")
        }

        let videos = candidates.filter { $0.mimeType.lowercased().hasPrefix("video/") }
        let pool = videos.isEmpty ? candidates : videos
        let eightMiB = Int64(8 * 1024 * 1024)
        let sixMiB = Int64(6 * 1024 * 1024)
        let fourMiB = Int64(4 * 1024 * 1024)
        let stageB = Int64(TesterTuning.fullStageBRequestBytes)
        let chosen = pool.filter { $0.length >= eightMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= sixMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= fourMiB }.sorted { $0.length < $1.length }.first
            ?? pool.filter { $0.length >= stageB }.sorted { $0.length < $1.length }.first
            ?? pool.sorted { $0.length > $1.length }.first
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
///      telegram.org;
///   B) sustained 3 MiB range transfer from a real googlevideo.com media URL;
///   C) parallel 512 KiB ranges + ytimg.com thumbnails.
///
/// Telegram is recorded in Stage A but deliberately excluded from eligibility:
/// a network-wide Telegram IP block must not disqualify every strategy when
/// YouTube, Google and Discord pass. Its failure only lowers the reliability
/// factor slightly. Eligibility requires all three core Stage A targets plus a
/// passing Stage B (no >2 s stall, post-512 KiB throughput >= 1.5 Mbps).
@Observable
@MainActor
final class StrategyTester {
    struct StageATarget: Identifiable, Hashable {
        let id: String
        let name: String
        let url: URL
        let isCore: Bool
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

        static func failed(_ reason: String) -> StageBResult {
            StageBResult(ok: false, ttfbMs: 0, sustainedMbps: 0, post512Mbps: 0, bytes: 0,
                         requestedBytes: TesterTuning.fullStageBRequestBytes, totalMs: 0,
                         stalls: 0, resets: 0, status: 0, contentRange: nil,
                         contentLength: nil, failure: reason)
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
        let stageA: [StageAResult]
        let stageB: StageBResult
        let stageC: StageCResult
        let engineFailure: String?
        let compositeScore: Double
        let eligible: Bool

        var passed: Int { stageA.filter(\.ok).count }
        var corePassed: Int { stageA.filter { $0.isCore && $0.ok }.count }
        var coreTotal: Int { stageA.filter(\.isCore).count }
        var coreOK: Bool { coreTotal > 0 && corePassed == coreTotal }
        var stageAAllPassed: Bool { !stageA.isEmpty && stageA.allSatisfy(\.ok) }
        var telegramPassed: Bool {
            guard let telegram = stageA.first(where: { !$0.isCore }) else { return true }
            return telegram.ok
        }
    }

    enum Mode: String, CaseIterable, Identifiable {
        case quick, full
        var id: String { rawValue }
        var title: String { self == .quick ? "Быстрый" : "Полный" }
    }

    static let baselineID = "__baseline"

    static let stageATargets: [StageATarget] = [
        StageATarget(id: "youtube", name: "YouTube",
                     url: URL(string: "https://www.youtube.com/")!, isCore: true),
        StageATarget(id: "googleapis", name: "Google",
                     url: URL(string: "https://youtubei.googleapis.com/generate_204")!, isCore: true),
        StageATarget(id: "discord", name: "Discord",
                     url: URL(string: "https://discord.com/api/v9/gateway")!, isCore: true),
        StageATarget(id: "telegram", name: "Telegram",
                     url: URL(string: "https://telegram.org/")!, isCore: false),
    ]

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

    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let engine = EngineRunner.shared
    /// True when the baseline cannot reach Telegram either; then Telegram is
    /// purely diagnostic and its failures do not affect the reliability factor.
    @ObservationIgnored private var telegramDiagnosticOnly = false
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
        var candidates: [(id: String, name: String, args: [String])] = [
            (id: Self.baselineID, name: "Без обхода", args: []),
        ]
        let pool = mode == .quick
            ? StrategyCatalog.all.filter { Self.quickSet.contains($0.id) }
            : StrategyCatalog.all
        candidates += pool.map { (id: $0.id, name: $0.name, args: $0.general) }
        if !config.customArgs.trimmingCharacters(in: .whitespaces).isEmpty {
            candidates.append((id: StrategyCatalog.customID,
                               name: "Свои параметры",
                               args: Strategy.split(config.customArgs)))
        }

        running = true
        progress = 0
        results = []
        error = nil
        telegramDiagnosticOnly = false
        current = "Получение потока googlevideo…"
        Log.clear(Paths.testerLog)
        zdpi_redirect_stderr(Paths.testerLog.path)

        task = Task { [weak self] in
            guard let self else { return }
            let resolution = await YouTubeMediaResolver.resolve()
            if Task.isCancelled {
                self.current = nil
                await self.stopEngine()
                self.running = false
                self.onFinish?()
                self.onFinish = nil
                return
            }
            if let message = resolution.error {
                self.error = message
            }
            let media = resolution.source
            let mediaError = resolution.error
            for (index, candidate) in candidates.enumerated() {
                if Task.isCancelled { break }
                self.current = candidate.name
                let result = await self.run(candidate: candidate,
                                            media: media,
                                            mediaError: mediaError,
                                            mode: mode)
                self.results.append(result)
                if candidate.id == Self.baselineID {
                    self.telegramDiagnosticOnly = !result.telegramPassed
                }
                self.progress = Double(index + 1) / Double(candidates.count)
            }
            self.current = nil
            await self.stopEngine()
            self.running = false
            self.onFinish?()
            self.onFinish = nil
        }
    }

    func cancel() {
        task?.cancel()
    }

    private func stopEngine() async {
        let engine = self.engine
        await Task.detached { engine.stop() }.value
    }

    private func run(candidate: (id: String, name: String, args: [String]),
                     media: MediaSource?,
                     mediaError: String?,
                     mode: Mode) async -> Result {
        let engine = self.engine
        Log.write("=== \(candidate.name): \(candidate.args.joined(separator: " "))", to: Paths.testerLog)
        var listening: Int?
        var lastError: Error = EngineRunner.EngineError.exited(-5)
        for port in EngineArgs.testerPorts {
            if Task.isCancelled { break }
            let args = EngineArgs.tester(desync: candidate.args, port: port)
            do {
                try await Task.detached { try engine.start(args: args) }.value
                listening = port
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
            let failedA = Self.stageATargets.map {
                StageAResult(id: $0.id, name: $0.name, ok: false, status: 0,
                             tlsVersion: nil, millis: 0, error: detail, isCore: $0.isCore)
            }
            return makeResult(id: candidate.id, name: candidate.name, stageA: failedA,
                              stageB: .failed(detail), stageC: .skipped("движок не запущен"),
                              engineFailure: detail)
        }

        let probeTargets = Self.stageATargets.map { TesterStageAProbeTarget(id: $0.id, url: $0.url) }
        let rawA = await Self.probeStageA(targets: probeTargets, port: port)
        let stageA = Self.mergeStageA(rawA)

        if Task.isCancelled {
            await stopEngine()
            return makeResult(id: candidate.id, name: candidate.name, stageA: stageA,
                              stageB: .failed("отменено"), stageC: .skipped("отменено"),
                              engineFailure: nil)
        }

        let full = mode == .full
        let expectedStageBBytes = TesterTuning.stageBRequestBytes(full: full)
        let stageB: StageBResult
        if let media {
            let rawB = await Self.probeStageB(port: port, media: media, full: full)
            stageB = evaluateStageB(rawB, expectedBytes: expectedStageBBytes)
        } else {
            stageB = .failed(mediaError ?? "URL googlevideo недоступен")
        }

        if Task.isCancelled {
            await stopEngine()
            return makeResult(id: candidate.id, name: candidate.name, stageA: stageA,
                              stageB: stageB, stageC: .skipped("отменено"),
                              engineFailure: nil)
        }

        let stageC: StageCResult
        if stageB.ok, let media {
            if Task.isCancelled {
                stageC = .skipped("отменено")
            } else {
                let rawC = await Self.probeStageC(port: port, media: media, full: full)
                stageC = evaluateStageC(rawC)
            }
        } else {
            let reason: String
            if Task.isCancelled {
                reason = "отменено"
            } else if stageB.ok {
                reason = media == nil ? "URL googlevideo недоступен" : "этап B не пройден"
            } else {
                reason = "этап B не пройден"
            }
            stageC = .skipped(reason)
        }

        await stopEngine()
        return makeResult(id: candidate.id, name: candidate.name, stageA: stageA,
                          stageB: stageB, stageC: stageC, engineFailure: nil)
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
                isCore: target.isCore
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
            failure: failure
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
        var reasons: [String] = []
        if requested == 0 { reasons.append("нет запросов") }
        if failed > 0 { reasons.append("неудачных: \(failed)") }
        if stalls > 0 { reasons.append("зависаний: \(stalls)") }
        if resets > 0 { reasons.append("сбросов: \(resets)") }
        let ok = requested > 0 && failed == 0 && stalls == 0 && resets == 0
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

    private func makeResult(id: String,
                            name: String,
                            stageA: [StageAResult],
                            stageB: StageBResult,
                            stageC: StageCResult,
                            engineFailure: String?) -> Result {
        // Require every core target that the baseline could reach. Targets that
        // fail even without a strategy are recorded as diagnostic on this
        // network instead of making all strategies ineligible.
        let gatedCore = stageA.filter { $0.isCore && !baselineExempt($0) }
        let coreOK = gatedCore.allSatisfy(\.ok)
        let eligible = engineFailure == nil && coreOK && stageB.ok

        let throughput = stageB.post512Mbps * TesterTuning.compositeStageBWeight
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
        let bPost = String(format: "%.2f", stageB.post512Mbps)
        let bSustained = String(format: "%.2f", stageB.sustainedMbps)
        let bLength = stageB.contentLength ?? Int64(-1)
        let bRange = stageB.contentRange ?? "-"
        let bFailure = stageB.failure ?? "-"
        Log.write("  B: ok=\(stageB.ok) status=\(stageB.status) ttfb=\(stageB.ttfbMs)ms post512=\(bPost)Mbps sustained=\(bSustained)Mbps bytes=\(stageB.bytes) stalls=\(stageB.stalls) resets=\(stageB.resets) range=\(bRange) len=\(bLength) failure=\(bFailure)", to: Paths.testerLog)
        let cAgg = String(format: "%.2f", stageC.aggregateMbps)
        let cFailure = stageC.failure ?? "-"
        Log.write("  C: ok=\(stageC.ok) ran=\(stageC.ran) agg=\(cAgg)Mbps \(stageC.succeeded)/\(stageC.requested) failed=\(stageC.failed) bytes=\(stageC.bytes) stalls=\(stageC.stalls) resets=\(stageC.resets) ms=\(stageC.durationMs) failure=\(cFailure)", to: Paths.testerLog)
        return Result(
            id: id,
            name: name,
            stageA: stageA,
            stageB: stageB,
            stageC: stageC,
            engineFailure: engineFailure,
            compositeScore: score,
            eligible: eligible
        )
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

    nonisolated private static func probeStageB(port: Int, media: MediaSource, full: Bool) async -> TesterRangeResult {
        let requestBytes = TesterTuning.stageBRequestBytes(full: full)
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

    nonisolated private static func probeStageC(port: Int, media: MediaSource, full: Bool) async -> TesterStageCRun {
        let specs = makeStageCSpecs(media: media, full: full)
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

    nonisolated private static func makeStageCSpecs(media: MediaSource, full: Bool) -> [TesterProbeSpec] {
        let total = full ? TesterTuning.fullConcurrency : TesterTuning.quickConcurrency
        let desiredGV = full ? TesterTuning.fullGooglevideoStreams : TesterTuning.quickGooglevideoStreams
        let budget = full ? TesterTuning.fullStageCMaxBytes : TesterTuning.quickStageCMaxBytes
        let slice = TesterTuning.stageCSliceBytes
        let stageBBytes = TesterTuning.stageBRequestBytes(full: full)
        let totalSlices: Int? = media.contentLength > 0
            ? Int(media.contentLength / Int64(slice))
            : nil
        var gvCount = min(desiredGV, total)
        if let totalSlices {
            gvCount = min(gvCount, max(0, totalSlices))
        }

        var specs: [TesterProbeSpec] = []
        var plannedBytes = 0
        let baseIndex = stageBBytes / slice
        for index in 0..<gvCount {
            guard plannedBytes + slice <= budget else { break }
            let sliceIndex: Int
            if let totalSlices, totalSlices > 0 {
                // Wrap around the media length so slices stay distinct and in bounds.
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
            plannedBytes += slice
        }

        // One small thumbnail per batch (never full videos). Use the video
        // chosen dynamically by the resolver; no fixed fallback video ID.
        let thumbVideoID = media.videoID
        if TesterTuning.thumbnailsPerBatch > 0,
           !thumbVideoID.isEmpty,
           specs.count < total,
           plannedBytes + TesterTuning.thumbnailMaxBytes <= budget,
           let url = URL(string: "https://i.ytimg.com/vi/\(thumbVideoID)/hqdefault.jpg") {
            specs.append(TesterProbeSpec(
                id: "thumb0",
                url: url,
                rangeStart: nil,
                rangeLength: nil,
                minBytes: TesterTuning.thumbnailMinBytes,
                maxBytes: TesterTuning.thumbnailMaxBytes,
                userAgent: TesterNetworking.userAgent
            ))
        }
        return specs
    }
}
