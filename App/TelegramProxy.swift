// TelegramProxy.swift
//
// Local MTProto → WebSocket bridge for Telegram (tg-ws-proxy concept).
//
// Telegram connects to 127.0.0.1:1443 as a local MTProto proxy and this bridge
// relays the stream over WSS to Telegram's `kws*.web.telegram.org` endpoints
// (with a direct TCP fallback for DCs without a WebSocket endpoint or when the
// WSS connection fails). Because the WSS connections carry the TLS SNI of
// `*.web.telegram.org`, they match Zapret's host lists / sing-box rule-set
// (`telegram.org`) and get the same desync treatment as the rest of Telegram
// web traffic.
//
// Portions adapted from:
//   - Flowseal/tg-ws-proxy (MIT) — https://github.com/Flowseal/tg-ws-proxy
//   - mIwr/tg-ws-proxy-ios / SwTgWs (MIT) — https://github.com/mIwr/tg-ws-proxy-ios
//
// MIT License
//
// Copyright (c) 2026 mIwr
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

import CommonCrypto
import Darwin
import Foundation
import Network
import Observation
import Security

// MARK: - Errors & helpers

enum TGError: LocalizedError {
    case closed
    case cancelled
    case timeout
    case protocolError(String)

    var errorDescription: String? {
        switch self {
        case .closed: return "соединение закрыто"
        case .cancelled: return "соединение отменено"
        case .timeout: return "таймаут"
        case .protocolError(let message): return message
        }
    }
}

struct TGWsHandshakeError: LocalizedError {
    let statusCode: Int
    let statusLine: String
    let headers: [String: String]
    let location: String?

    var isRedirect: Bool {
        [301, 302, 303, 307, 308].contains(statusCode)
    }

    var errorDescription: String? {
        if let location, !location.isEmpty {
            return "HTTP \(statusCode) → \(location)"
        }
        return "HTTP \(statusCode) \(statusLine)"
    }
}

/// Human-readable error text for Telegram proxy diagnostics. `TGError` keeps
/// its localized descriptions for the UI, but log lines should include an
/// explicit English reason (timeout, connection closed, ...).
private func tgDescribe(_ error: Error) -> String {
    if let error = error as? TGError {
        switch error {
        case .closed: return "connection closed"
        case .cancelled: return "cancelled"
        case .timeout: return "timeout"
        case .protocolError(let message): return message
        }
    }
    if let error = error as? TGWsHandshakeError {
        return error.localizedDescription
    }
    if let error = error as? NWError {
        switch error {
        case .posix(let code):
            return "posix \(code.rawValue): \(String(cString: strerror(code.rawValue)))"
        case .dns(let code):
            return "dns error \(code)"
        case .tls(let status):
            return "tls error \(status)"
        default:
            return error.localizedDescription
        }
    }
    return error.localizedDescription
}

/// True for errors that simply mean the local Telegram client closed or
/// aborted its connection (or the proxy was stopped). These are expected and
/// must not be reported as connection failures.
private func tgIsNormalClientDisconnect(_ error: Error) -> Bool {
    if error is CancellationError { return true }
    if let error = error as? TGError {
        switch error {
        case .closed, .cancelled: return true
        case .timeout, .protocolError(_): return false
        }
    }
    if let nwError = error as? NWError {
        switch nwError {
        case .posix(let code):
            switch code {
            case .ECONNRESET, .ECONNABORTED, .EPIPE, .ECANCELED, .ENOTCONN:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }
    return false
}

/// True for a remote direct-TCP connection that was closed by us or ended
/// cleanly. A TCP reset is deliberately not covered, so it is still logged.
private func tgIsNormalRemoteClose(_ error: Error) -> Bool {
    if error is CancellationError { return true }
    if let error = error as? TGError {
        switch error {
        case .closed, .cancelled: return true
        case .timeout, .protocolError(_): return false
        }
    }
    if let nwError = error as? NWError {
        switch nwError {
        case .posix(let code):
            switch code {
            case .ECANCELED, .ECONNABORTED, .ENOTCONN:
                return true
            default:
                return false
            }
        default:
            return false
        }
    }
    return false
}

/// Limits repetitive expected log lines (local port probes, idle handshakes)
/// to `limit` emissions per `window` seconds per key and reports how many
/// identical lines were dropped on the next emitted one.
private final class TGLogThrottle: @unchecked Sendable {
    private struct Bucket {
        var windowStart: Date
        var emitted: Int
        var suppressed: Int
    }

    private let lock = NSLock()
    private var buckets: [String: Bucket] = [:]
    private let limit: Int
    private let window: TimeInterval

    init(limit: Int = 3, window: TimeInterval = 60) {
        self.limit = limit
        self.window = window
    }

    /// Returns whether the line may be written now, and how many identical
    /// lines were suppressed since the previous written one.
    func admit(_ key: String, now: Date = Date()) -> (admitted: Bool, suppressed: Int) {
        lock.lock()
        defer { lock.unlock() }
        var bucket = buckets[key] ?? Bucket(windowStart: now, emitted: 0, suppressed: 0)
        if now.timeIntervalSince(bucket.windowStart) >= window {
            bucket.windowStart = now
            bucket.emitted = 0
        }
        if bucket.emitted < limit {
            bucket.emitted += 1
            let suppressed = bucket.suppressed
            bucket.suppressed = 0
            buckets[key] = bucket
            return (true, suppressed)
        }
        bucket.suppressed += 1
        buckets[key] = bucket
        return (false, 0)
    }
}

/// Resumes a continuation at most once. On failure it also cancels the
/// associated connection so a timed-out `receive()`/`send()` is not left
/// suspended forever.
private final class TGContinuationBox<T> {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    // Weak on purpose: NWConnection retains its stateUpdateHandler closure,
    // which retains this box. A strong reference here would leak every
    // connection opened through TGIO.open().
    private weak var connection: NWConnection?
    private let cancelOnFailure: Bool

    init(_ continuation: CheckedContinuation<T, Error>,
         connection: NWConnection? = nil,
         cancelOnFailure: Bool = true) {
        self.continuation = continuation
        self.connection = connection
        self.cancelOnFailure = cancelOnFailure
    }

    @discardableResult
    func finish(_ result: Result<T, Error>) -> Bool {
        lock.lock()
        guard let continuation else {
            lock.unlock()
            return false
        }
        self.continuation = nil
        lock.unlock()

        if case .failure = result, cancelOnFailure {
            connection?.cancel()
        }
        continuation.resume(with: result)
        return true
    }
}

private let tgNetworkQueue = DispatchQueue(label: "zapret.telegram.io", qos: .userInitiated)
private let tgVerifyQueue = DispatchQueue(label: "zapret.telegram.tls.verify", qos: .userInitiated)

/// Small async wrappers around NWConnection.
private enum TGIO {
    static func open(_ connection: NWConnection, timeout: TimeInterval) async throws {
        // Connections delivered by NWListener may already be ready; setting a
        // state handler in that case would not produce a new transition.
        if connection.state == .ready { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let box = TGContinuationBox<Void>(continuation, connection: connection)
            connection.stateUpdateHandler = { [weak connection] state in
                switch state {
                case .ready:
                    if box.finish(.success(())) {
                        connection?.stateUpdateHandler = nil
                    }
                case .failed(let error):
                    if box.finish(.failure(error)) {
                        connection?.stateUpdateHandler = nil
                    }
                case .cancelled:
                    if box.finish(.failure(TGError.cancelled)) {
                        connection?.stateUpdateHandler = nil
                    }
                default:
                    break
                }
            }
            connection.start(queue: tgNetworkQueue)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
                box.finish(.failure(TGError.timeout))
            }
        }
    }

    static func send(_ connection: NWConnection, data: Data, timeout: TimeInterval = 15) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let box = TGContinuationBox<Void>(continuation, connection: connection)
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    box.finish(.failure(error))
                } else {
                    box.finish(.success(()))
                }
            })
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
                box.finish(.failure(TGError.timeout))
            }
        }
    }

    /// Reads at least one byte. `timeout <= 0` waits until data arrives or the
    /// connection closes (used for long-lived bridges).
    static func receiveSome(_ connection: NWConnection, maxLength: Int, timeout: TimeInterval) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let box = TGContinuationBox<Data>(continuation, connection: connection)
            connection.receive(minimumIncompleteLength: 1, maximumLength: maxLength) { data, _, isComplete, error in
                if let error {
                    box.finish(.failure(error))
                } else if let data, !data.isEmpty {
                    box.finish(.success(data))
                } else if isComplete {
                    box.finish(.failure(TGError.closed))
                } else {
                    box.finish(.failure(TGError.closed))
                }
            }
            if timeout > 0 {
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
                    box.finish(.failure(TGError.timeout))
                }
            }
        }
    }

    static func receiveExact(_ connection: NWConnection, count: Int, timeout: TimeInterval) async throws -> Data {
        var data = Data()
        while data.count < count {
            let chunk = try await receiveSome(connection, maxLength: count - data.count, timeout: timeout)
            if chunk.isEmpty { throw TGError.closed }
            data.append(chunk)
        }
        return data
    }
}

// MARK: - Crypto primitives

private func tgAESECBBlock(_ block: [UInt8], key: [UInt8]) -> [UInt8] {
    var encrypted = [UInt8](repeating: 0, count: kCCBlockSizeAES128 * 2)
    var encryptedCount: size_t = 0
    let status = CCCrypt(
        CCOperation(kCCEncrypt),
        CCAlgorithm(kCCAlgorithmAES),
        CCOptions(kCCOptionECBMode),
        key, key.count,
        nil,
        block, block.count,
        &encrypted, encrypted.count,
        &encryptedCount
    )
    precondition(status == kCCSuccess, "AES-ECB failed: \(status)")
    return Array(encrypted.prefix(kCCBlockSizeAES128))
}

private func tgSHA256(_ bytes: [UInt8]) -> [UInt8] {
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    let data = Data(bytes)
    data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        CC_SHA256(base, CC_LONG(data.count), &digest)
    }
    return digest
}

private func tgRandomBytes(_ count: Int) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: count)
    let status = bytes.withUnsafeMutableBytes { buffer -> Int32 in
        guard let base = buffer.baseAddress else { return errSecParam }
        return SecRandomCopyBytes(kSecRandomDefault, count, base)
    }
    if status != errSecSuccess {
        arc4random_buf(&bytes, count)
    }
    return bytes
}

private func tgHex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func tgBytes(fromHex hex: String) -> [UInt8] {
    var bytes: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
        if let byte = UInt8(hex[index..<next], radix: 16) {
            bytes.append(byte)
        }
        index = next
    }
    return bytes
}

final class TGAESCTR: @unchecked Sendable {
    private var key: [UInt8]
    private var counter: [UInt8]
    private var keystream: [UInt8] = []
    private var keystreamOffset = 0

    init(key: [UInt8], iv: [UInt8]) {
        precondition(key.count == 32, "AES-256 key must be 32 bytes")
        precondition(iv.count == 16, "IV must be 16 bytes")
        self.key = key
        self.counter = iv
    }

    func process(_ data: [UInt8]) -> [UInt8] {
        guard !data.isEmpty else { return [] }
        var out = [UInt8](repeating: 0, count: data.count)
        var offset = 0
        while offset < data.count {
            if keystreamOffset >= keystream.count {
                keystream = tgAESECBBlock(counter, key: key)
                keystreamOffset = 0
                incrementCounter()
            }
            let available = keystream.count - keystreamOffset
            let needed = data.count - offset
            let chunk = min(available, needed)
            for index in 0..<chunk {
                out[offset + index] = data[offset + index] ^ keystream[keystreamOffset + index]
            }
            offset += chunk
            keystreamOffset += chunk
        }
        return out
    }

    func process(_ data: Data) -> Data {
        Data(process([UInt8](data)))
    }

    private func incrementCounter() {
        for index in stride(from: 15, through: 0, by: -1) {
            counter[index] &+= 1
            if counter[index] != 0 { break }
        }
    }
}

// MARK: - MTProto handshake

enum TGMTProtoTag: UInt32, Sendable {
    case abridged = 0xEFEFEFEF
    case intermediate = 0xEEEEEEEE
    case secure = 0xDDDDDDDD

    init?(bytes: [UInt8]) {
        guard bytes.count == 4 else { return nil }
        let value = UInt32(bytes[0])
            | (UInt32(bytes[1]) << 8)
            | (UInt32(bytes[2]) << 16)
            | (UInt32(bytes[3]) << 24)
        self.init(rawValue: value)
    }

    var bytes: [UInt8] {
        switch self {
        case .abridged: return [0xEF, 0xEF, 0xEF, 0xEF]
        case .intermediate: return [0xEE, 0xEE, 0xEE, 0xEE]
        case .secure: return [0xDD, 0xDD, 0xDD, 0xDD]
        }
    }
}

struct TGHandshake {
    static let handshakeLen = 64
    static let skipLen = 8
    static let prekeyLen = 32
    static let ivLen = 16
    static let protoTagPos = 56
    static let dcIdxPos = 60
    static let zero64 = [UInt8](repeating: 0, count: 64)

    private static let reservedFirstBytes: Set<UInt8> = [0xEF]
    private static let reservedStarts: Set<[UInt8]> = [
        [0x48, 0x45, 0x41, 0x44], // HEAD
        [0x50, 0x4F, 0x53, 0x54], // POST
        [0x47, 0x45, 0x54, 0x20], // GET
        [0xEE, 0xEE, 0xEE, 0xEE],
        [0xDD, 0xDD, 0xDD, 0xDD],
        [0x16, 0x03, 0x01, 0x02],
        [0x4F, 0x50, 0x54, 0x49], // OPTI
    ]
    private static let reservedContinue: [UInt8] = [0, 0, 0, 0]

    let dcIdx: Int16
    let tag: TGMTProtoTag
    /// 48 bytes: prekey (32) + IV (16) used to decrypt data from the client.
    let clientDecPrekeyIV: [UInt8]

    var dcId: Int { abs(Int(dcIdx)) }
    var isMedia: Bool { dcIdx < 0 }

    static func randomSecret() -> [UInt8] {
        tgRandomBytes(16)
    }

    static func isValidSecret(_ hex: String) -> Bool {
        hex.count == 32 && hex.allSatisfy { $0.isHexDigit }
    }

    /// Parses the 64-byte obfuscated2 client init packet. With a secret the
    /// key is SHA-256(prekey + secret); the decrypted protocol tag validates it.
    static func parse(_ handshake: [UInt8], secret: [UInt8]) -> TGHandshake? {
        guard handshake.count == handshakeLen, secret.count == 16 else { return nil }
        let prekeyIV = Array(handshake[skipLen..<(skipLen + prekeyLen + ivLen)])
        let prekey = Array(prekeyIV[0..<prekeyLen])
        let iv = Array(prekeyIV[prekeyLen..<(prekeyLen + ivLen)])
        let decKey = tgSHA256(prekey + secret)
        let decrypted = TGAESCTR(key: decKey, iv: iv).process(handshake)
        guard let tag = TGMTProtoTag(bytes: Array(decrypted[protoTagPos..<(protoTagPos + 4)])) else {
            return nil
        }
        let dcRaw = UInt16(decrypted[dcIdxPos]) | (UInt16(decrypted[dcIdxPos + 1]) << 8)
        let dcIdx = Int16(bitPattern: dcRaw)
        guard dcIdx != 0 else { return nil }
        return TGHandshake(dcIdx: dcIdx, tag: tag, clientDecPrekeyIV: prekeyIV)
    }

    /// Generates the relay's own obfuscated2 init packet (no secret hash).
    static func makeRelayInit(tag: TGMTProtoTag, dcIdx: Int16) -> [UInt8] {
        while true {
            var random = tgRandomBytes(handshakeLen)
            if reservedFirstBytes.contains(random[0]) { continue }
            if reservedStarts.contains(Array(random[0..<4])) { continue }
            if Array(random[4..<8]) == reservedContinue { continue }

            let encKey = Array(random[skipLen..<(skipLen + prekeyLen)])
            let encIV = Array(random[(skipLen + prekeyLen)..<(skipLen + prekeyLen + ivLen)])

            // Keystream bytes 56..64 for the tail.
            let keystream = TGAESCTR(key: encKey, iv: encIV).process(zero64)
            let dcRaw = UInt16(bitPattern: dcIdx)
            let tailPlain = tag.bytes
                + [UInt8(dcRaw & 0xFF), UInt8((dcRaw >> 8) & 0xFF)]
                + tgRandomBytes(2)
            for index in 0..<8 {
                random[protoTagPos + index] = tailPlain[index] ^ keystream[protoTagPos + index]
            }
            return random
        }
    }

    /// WebSocket hostnames for this DC after applying `overrides` (for example
    /// DC203 → DC2's kws2.web.telegram.org endpoint).
    func wsDomains(overrides: [Int: Int]) -> [String] {
        let effective = overrides[dcId] ?? dcId
        if isMedia {
            return ["kws\(effective)-1.web.telegram.org", "kws\(effective).web.telegram.org"]
        }
        return ["kws\(effective).web.telegram.org", "kws\(effective)-1.web.telegram.org"]
    }
}

struct TGCryptoContext: @unchecked Sendable {
    let clientDec: TGAESCTR
    let clientEnc: TGAESCTR
    let tgEnc: TGAESCTR
    let tgDec: TGAESCTR

    init(clientDecPrekeyIV: [UInt8], secret: [UInt8], relayInit: [UInt8]) {
        let decPrekey = Array(clientDecPrekeyIV[0..<32])
        let decIV = Array(clientDecPrekeyIV[32..<48])
        let decKey = tgSHA256(decPrekey + secret)
        let clientDec = TGAESCTR(key: decKey, iv: decIV)
        _ = clientDec.process(TGHandshake.zero64)

        let encPrekeyIV = Array(clientDecPrekeyIV.reversed())
        let encPrekey = Array(encPrekeyIV[0..<32])
        let encIV = Array(encPrekeyIV[32..<48])
        let encKey = tgSHA256(encPrekey + secret)
        let clientEnc = TGAESCTR(key: encKey, iv: encIV)

        let relayEncKey = Array(relayInit[8..<40])
        let relayEncIV = Array(relayInit[40..<56])
        let tgEnc = TGAESCTR(key: relayEncKey, iv: relayEncIV)
        _ = tgEnc.process(TGHandshake.zero64)

        let relayDecPrekeyIV = Array(relayInit[8..<56].reversed())
        let tgDecKey = Array(relayDecPrekeyIV[0..<32])
        let tgDecIV = Array(relayDecPrekeyIV[32..<48])
        let tgDec = TGAESCTR(key: tgDecKey, iv: tgDecIV)

        self.clientDec = clientDec
        self.clientEnc = clientEnc
        self.tgEnc = tgEnc
        self.tgDec = tgDec
    }
}

/// Splits the outgoing MTProto-over-TCP byte stream into individual transport
/// packets so Telegram's WebSocket endpoint receives one WS frame per packet.
final class TGMsgSplitter: @unchecked Sendable {
    private let dec: TGAESCTR
    private let tag: TGMTProtoTag
    private var cipherBuffer = Data()
    private var plainBuffer = Data()
    private var disabled = false

    init(relayInit: [UInt8], tag: TGMTProtoTag) {
        self.dec = TGAESCTR(key: Array(relayInit[8..<40]), iv: Array(relayInit[40..<56]))
        self.tag = tag
        _ = dec.process(TGHandshake.zero64)
    }

    func split(_ chunk: Data) -> [Data] {
        guard !chunk.isEmpty else { return [] }
        if disabled { return [chunk] }

        cipherBuffer.append(chunk)
        plainBuffer.append(dec.process(chunk))

        var parts: [Data] = []
        while !cipherBuffer.isEmpty {
            guard let packetLength = nextPacketLength() else { break }
            if packetLength <= 0 {
                parts.append(cipherBuffer)
                cipherBuffer.removeAll()
                plainBuffer.removeAll()
                disabled = true
                break
            }
            parts.append(cipherBuffer.prefix(packetLength))
            cipherBuffer.removeFirst(packetLength)
            plainBuffer.removeFirst(packetLength)
        }
        return parts
    }

    private func nextPacketLength() -> Int? {
        guard !plainBuffer.isEmpty else { return nil }
        switch tag {
        case .abridged:
            let first = plainBuffer[plainBuffer.startIndex]
            let headerLength: Int
            let payloadLength: Int
            if first == 0x7F || first == 0xFF {
                guard plainBuffer.count >= 4 else { return nil }
                let base = plainBuffer.startIndex
                payloadLength = (Int(plainBuffer[base + 1])
                    | (Int(plainBuffer[base + 2]) << 8)
                    | (Int(plainBuffer[base + 3]) << 16)) * 4
                headerLength = 4
            } else {
                payloadLength = Int(first & 0x7F) * 4
                headerLength = 1
            }
            guard payloadLength > 0 else { return 0 }
            let packetLength = headerLength + payloadLength
            return plainBuffer.count >= packetLength ? packetLength : nil

        case .intermediate, .secure:
            guard plainBuffer.count >= 4 else { return nil }
            let base = plainBuffer.startIndex
            let length = UInt32(plainBuffer[base])
                | (UInt32(plainBuffer[base + 1]) << 8)
                | (UInt32(plainBuffer[base + 2]) << 16)
                | (UInt32(plainBuffer[base + 3]) << 24)
            let payloadLength = Int(length & 0x7FFF_FFFF)
            guard payloadLength > 0 else { return 0 }
            let packetLength = 4 + payloadLength
            return plainBuffer.count >= packetLength ? packetLength : nil
        }
    }
}

// MARK: - Raw WebSocket (TLS + binary framing)

actor TGRawWebSocket {
    private var connection: NWConnection?
    private(set) var isClosed = false
    /// Set when the peer sends a WebSocket close frame, e.g.
    /// `close code 1000` or `close code 1011: internal error`.
    private(set) var closeCode: Int?
    private(set) var closeDescription: String?
    private var receiveBuffer = Data()

    private static let opContinuation: UInt8 = 0x0
    private static let opText: UInt8 = 0x1
    private static let opBinary: UInt8 = 0x2
    private static let opClose: UInt8 = 0x8
    private static let opPing: UInt8 = 0x9
    private static let opPong: UInt8 = 0xA
    private static let maxFrameLength = 16 * 1024 * 1024

    static func connect(ip: String, domain: String, path: String = "/apiws",
                        timeout: TimeInterval = 10) async throws -> TGRawWebSocket {
        let ws = TGRawWebSocket()
        try await ws.performConnect(ip: ip, domain: domain, path: path, timeout: timeout)
        return ws
    }

    private func performConnect(ip: String, domain: String, path: String,
                                timeout: TimeInterval) async throws {
        let tlsOptions = NWProtocolTLS.Options()
        // Connect to the known DC IP (so poisoned DNS cannot break us) while
        // presenting the web.telegram.org hostname as SNI. sing-box sniffing
        // and byedpi host matching both key off this SNI.
        domain.withCString { serverName in
            sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, serverName)
        }
        sec_protocol_options_set_verify_block(tlsOptions.securityProtocolOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            SecTrustSetPolicies(secTrust, SecPolicyCreateSSL(true, domain as CFString))
            var error: CFError?
            let ok = SecTrustEvaluateWithError(secTrust, &error)
            complete(ok)
        }, tgVerifyQueue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = Int(timeout)

        let parameters = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(ip),
                                           port: NWEndpoint.Port(rawValue: 443)!)
        let connection = NWConnection(to: endpoint, using: parameters)
        self.connection = connection

        do {
            try await TGIO.open(connection, timeout: timeout)

            let key = Data(tgRandomBytes(16)).base64EncodedString()
            let request = [
                "GET \(path) HTTP/1.1",
                "Host: \(domain)",
                "Upgrade: websocket",
                "Connection: Upgrade",
                "Sec-WebSocket-Key: \(key)",
                "Sec-WebSocket-Version: 13",
                "Sec-WebSocket-Protocol: binary",
                "Origin: https://web.telegram.org",
                "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                "",
                "",
            ].joined(separator: "\r\n")
            try await TGIO.send(connection, data: Data(request.utf8), timeout: timeout)

            let terminator = Data("\r\n\r\n".utf8)
            var headerData = Data()
            while headerData.range(of: terminator) == nil {
                let chunk = try await TGIO.receiveSome(connection, maxLength: 4096, timeout: timeout)
                if chunk.isEmpty { throw TGError.closed }
                headerData.append(chunk)
                if headerData.count > 65_536 {
                    throw TGError.protocolError("WebSocket response header too large")
                }
            }
            guard let range = headerData.range(of: terminator) else { throw TGError.closed }
            let headerText = String(data: headerData[..<range.lowerBound], encoding: .utf8) ?? ""
            let extra = headerData[range.upperBound...]
            if !extra.isEmpty { receiveBuffer.append(extra) }

            let lines = headerText.components(separatedBy: "\r\n")
            let firstLine = lines.first ?? ""
            let parts = firstLine.split(separator: " ", maxSplits: 2)
            let statusCode = parts.count >= 2 ? Int(parts[1]) ?? 0 : 0
            if statusCode == 101 { return }

            var headers: [String: String] = [:]
            for line in lines.dropFirst() {
                if let colon = line.firstIndex(of: ":") {
                    let keyPart = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    headers[keyPart] = value
                }
            }
            throw TGWsHandshakeError(statusCode: statusCode, statusLine: firstLine,
                                     headers: headers, location: headers["location"])
        } catch {
            connection.cancel()
            self.connection = nil
            throw error
        }
    }

    func send(_ data: Data) async throws {
        guard !isClosed, let connection else { throw TGError.closed }
        let frame = buildFrame(opcode: Self.opBinary, data: data, mask: true)
        do {
            try await TGIO.send(connection, data: frame)
        } catch {
            isClosed = true
            connection.cancel()
            self.connection = nil
            throw error
        }
    }

    func sendBatch(_ parts: [Data]) async throws {
        guard !isClosed, let connection else { throw TGError.closed }
        var combined = Data()
        for part in parts {
            combined.append(buildFrame(opcode: Self.opBinary, data: part, mask: true))
        }
        do {
            try await TGIO.send(connection, data: combined)
        } catch {
            isClosed = true
            connection.cancel()
            self.connection = nil
            throw error
        }
    }

    /// Returns the next complete binary/text message, or nil when closed.
    func recv() async throws -> Data? {
        var fragmented: Data?
        while !isClosed {
            let (fin, opcode, payload) = try await readFrame()
            switch opcode {
            case Self.opClose:
                isClosed = true
                let closeBytes = [UInt8](payload)
                if closeBytes.count >= 2 {
                    closeCode = (Int(closeBytes[0]) << 8) | Int(closeBytes[1])
                }
                closeDescription = Self.describeCloseFrame(payload)
                if let connection {
                    let closeFrame = buildFrame(opcode: Self.opClose,
                                                data: Data(payload.prefix(2)), mask: true)
                    _ = try? await TGIO.send(connection, data: closeFrame, timeout: 2)
                    connection.cancel()
                    self.connection = nil
                }
                return nil

            case Self.opPing:
                if let connection {
                    let pong = buildFrame(opcode: Self.opPong, data: payload, mask: true)
                    try? await TGIO.send(connection, data: pong, timeout: 5)
                }
                continue

            case Self.opPong:
                continue

            case Self.opBinary, Self.opText:
                if fin { return payload }
                fragmented = payload

            case Self.opContinuation:
                guard var current = fragmented else { continue }
                current.append(payload)
                if fin {
                    fragmented = nil
                    return current
                }
                fragmented = current

            default:
                continue
            }
        }
        return nil
    }

    func close() async {
        guard !isClosed else { return }
        isClosed = true
        if let connection {
            let frame = buildFrame(opcode: Self.opClose, data: Data(), mask: true)
            _ = try? await TGIO.send(connection, data: frame, timeout: 2)
            connection.cancel()
            self.connection = nil
        }
    }

    // MARK: Framing

    private static func describeCloseFrame(_ payload: Data) -> String {
        let bytes = [UInt8](payload)
        guard bytes.count >= 2 else { return "close frame without status code" }
        let code = (Int(bytes[0]) << 8) | Int(bytes[1])
        let reason = String(data: Data(bytes.dropFirst(2)), encoding: .utf8) ?? ""
        return reason.isEmpty ? "close code \(code)" : "close code \(code): \(reason)"
    }

    private func readExact(_ count: Int) async throws -> Data {
        while receiveBuffer.count < count {
            guard let connection else { throw TGError.closed }
            let chunk = try await TGIO.receiveSome(connection, maxLength: 65_536, timeout: 0)
            if chunk.isEmpty { throw TGError.closed }
            receiveBuffer.append(chunk)
        }
        let result = Data(receiveBuffer.prefix(count))
        receiveBuffer.removeFirst(count)
        return result
    }

    private func readFrame() async throws -> (fin: Bool, opcode: UInt8, payload: Data) {
        let header = try await readExact(2)
        let b0 = header[header.startIndex]
        let b1 = header[header.startIndex + 1]
        let fin = (b0 & 0x80) != 0
        let opcode = b0 & 0x0F
        let masked = (b1 & 0x80) != 0
        var length = UInt64(b1 & 0x7F)

        if length == 126 {
            let ext = try await readExact(2)
            length = (UInt64(ext[ext.startIndex]) << 8) | UInt64(ext[ext.startIndex + 1])
        } else if length == 127 {
            let ext = try await readExact(8)
            length = 0
            for index in 0..<8 {
                length = (length << 8) | UInt64(ext[ext.startIndex + index])
            }
        }
        guard length <= UInt64(Self.maxFrameLength) else {
            throw TGError.protocolError("WebSocket frame too large: \(length)")
        }

        var maskKey = Data()
        if masked {
            maskKey = try await readExact(4)
        }
        var payload: Data
        if length > 0 {
            payload = try await readExact(Int(length))
        } else {
            payload = Data()
        }
        if masked {
            let mask = [UInt8](maskKey)
            for index in 0..<payload.count {
                let dataIndex = payload.index(payload.startIndex, offsetBy: index)
                payload[dataIndex] ^= mask[index % 4]
            }
        }
        return (fin, opcode, payload)
    }

    private func buildFrame(opcode: UInt8, data: Data, mask: Bool) -> Data {
        var frame = Data()
        frame.append(0x80 | opcode)
        let length = data.count
        let maskBit: UInt8 = mask ? 0x80 : 0

        if length < 126 {
            frame.append(maskBit | UInt8(length))
        } else if length < 65_536 {
            frame.append(maskBit | 126)
            frame.append(UInt8((length >> 8) & 0xFF))
            frame.append(UInt8(length & 0xFF))
        } else {
            frame.append(maskBit | 127)
            for shift in stride(from: 56, through: 0, by: -8) {
                frame.append(UInt8((UInt64(length) >> UInt64(shift)) & 0xFF))
            }
        }

        if mask {
            let maskKey = tgRandomBytes(4)
            frame.append(contentsOf: maskKey)
            var masked = [UInt8](repeating: 0, count: length)
            let bytes = [UInt8](data)
            for index in 0..<length {
                masked[index] = bytes[index] ^ maskKey[index % 4]
            }
            frame.append(contentsOf: masked)
        } else {
            frame.append(data)
        }
        return frame
    }
}

// MARK: - Local MTProto server

final class TGMTProtoServer: @unchecked Sendable {
    // DCs that have a WebSocket endpoint (kwsN.web.telegram.org). Connect to
    // the known IP so poisoned DNS cannot break us.
    private static let dcRedirects: [Int: String] = [
        2: "149.154.167.220",
        4: "149.154.167.220",
    ]
    private static let dcDefaultIPs: [Int: String] = [
        1: "149.154.175.50",
        2: "149.154.167.51",
        3: "149.154.175.100",
        4: "149.154.167.91",
        5: "149.154.171.5",
        203: "91.105.192.100",
    ]
    // DC203 uses DC2's WebSocket endpoint; its own default IP is only used for
    // the direct TCP fallback.
    private static let dcOverrides: [Int: Int] = [203: 2]

    private let secret: [UInt8]
    private let queue = DispatchQueue(label: "zapret.telegram.listener", qos: .userInitiated)
    private let lock = NSLock()
    private let expectedLogs = TGLogThrottle(limit: 3, window: 60)
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var stopped = false

    var onFailure: (@Sendable (String) -> Void)?

    init(secret: [UInt8]) {
        self.secret = secret
    }

    func start(port: UInt16) async throws {
        let parameters = NWParameters.tcp
        if let tcp = parameters.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
        }
        parameters.allowLocalEndpointReuse = true
        parameters.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )

        let listener = try NWListener(using: parameters)
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let box = TGContinuationBox<Void>(continuation)
                listener.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready:
                        box.finish(.success(()))
                    case .failed(let error):
                        if !box.finish(.failure(error)) {
                            self?.onFailure?(error.localizedDescription)
                        }
                    case .cancelled:
                        box.finish(.failure(TGError.cancelled))
                    default:
                        break
                    }
                }
                listener.newConnectionHandler = { [weak self] connection in
                    guard let self, !self.isStopped else {
                        connection.cancel()
                        return
                    }
                    self.register(connection)
                    Task.detached(priority: .userInitiated) { [weak self] in
                        await self?.handle(connection)
                    }
                }
                listener.start(queue: queue)
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) {
                    box.finish(.failure(TGError.timeout))
                }
            }
        } catch {
            listener.cancel()
            throw error
        }

        lock.lock()
        if stopped {
            lock.unlock()
            listener.cancel()
            throw TGError.cancelled
        }
        self.listener = listener
        lock.unlock()
    }

    func stop() {
        lock.lock()
        stopped = true
        let listener = self.listener
        self.listener = nil
        let active = Array(connections.values)
        connections.removeAll()
        lock.unlock()

        listener?.cancel()
        for connection in active {
            connection.cancel()
        }
    }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func register(_ connection: NWConnection) {
        lock.lock()
        connections[ObjectIdentifier(connection)] = connection
        lock.unlock()
    }

    private func unregister(_ connection: NWConnection) {
        lock.lock()
        connections.removeValue(forKey: ObjectIdentifier(connection))
        lock.unlock()
    }

    /// Writes a log line for an expected condition, throttling repetitions so
    /// client probes and idle connections do not flood the log. Real failures
    /// use `Log.write` directly. Suppressed repetitions are reported on the
    /// next emitted line.
    private func logExpected(_ key: String, _ message: String) {
        let verdict = expectedLogs.admit(key)
        guard verdict.admitted else { return }
        if verdict.suppressed > 0 {
            Log.write("\(message) [\(verdict.suppressed) similar suppressed]")
        } else {
            Log.write(message)
        }
    }

    // MARK: Connection pipeline

    private func handle(_ connection: NWConnection) async {
        defer {
            unregister(connection)
            connection.cancel()
        }

        do {
            try await TGIO.open(connection, timeout: 10)
        } catch {
            if let tg = error as? TGError, case .timeout = tg {
                logExpected("local-open-timeout",
                            "telegram: local connection not ready after 10s (idle connection ignored)")
            } else if !tgIsNormalClientDisconnect(error) {
                Log.write("telegram: local connection open failed: \(tgDescribe(error))")
            }
            return
        }

        let handshakeData: Data
        do {
            handshakeData = try await TGIO.receiveExact(connection, count: TGHandshake.handshakeLen, timeout: 10)
        } catch {
            if let tg = error as? TGError {
                switch tg {
                case .closed, .cancelled:
                    break
                case .timeout:
                    logExpected("handshake-timeout",
                                "telegram: local connection idle before MTProto handshake (10s timeout)")
                case .protocolError(_):
                    Log.write("telegram: handshake read failed: \(tgDescribe(error))")
                }
            } else if !tgIsNormalClientDisconnect(error) {
                Log.write("telegram: handshake read failed: \(tgDescribe(error))")
            }
            return
        }

        let handshakeBytes = [UInt8](handshakeData)
        guard let handshake = TGHandshake.parse(handshakeBytes, secret: secret) else {
            // Telegram and local port scanners open connections that are not
            // MTProto clients; this is expected and rate-limited.
            logExpected("bad-handshake",
                        "telegram: ignored non-MTProto client (bad handshake: wrong secret or not Telegram)")
            _ = try? await TGIO.receiveSome(connection, maxLength: 4096, timeout: 1)
            return
        }

        let dc = handshake.dcId
        let mediaTag = handshake.isMedia ? " media" : ""
        let label = "DC\(dc)\(mediaTag)"
        let relayInit = TGHandshake.makeRelayInit(tag: handshake.tag, dcIdx: handshake.dcIdx)
        let context = TGCryptoContext(clientDecPrekeyIV: handshake.clientDecPrekeyIV,
                                      secret: secret, relayInit: relayInit)

        Log.write("telegram: \(label) handshake ok")

        // Resolve the WSS DC through dcOverrides (DC203 is served by DC2's
        // kws2.web.telegram.org endpoint). Test DCs never use production
        // redirect IPs.
        let wsIP: String?
        if handshake.isTestDC {
            wsIP = nil
        } else {
            let wsDC = Self.dcOverrides[dc] ?? dc
            wsIP = Self.dcRedirects[wsDC]
        }
        let wssAttempted = wsIP != nil

        var webSocket: TGRawWebSocket?
        if let wsIP {
            for domain in handshake.wsDomains(overrides: Self.dcOverrides) {
                do {
                    webSocket = try await TGRawWebSocket.connect(ip: wsIP, domain: domain, timeout: 10)
                    Log.write("telegram: \(label) → wss://\(domain)/apiws (\(wsIP))")
                    break
                } catch {
                    Log.write("telegram: \(label) WSS \(domain) failed: \(tgDescribe(error))")
                }
            }
        }

        if let webSocket {
            let splitter = TGMsgSplitter(relayInit: relayInit, tag: handshake.tag)
            do {
                try await webSocket.send(Data(relayInit))
                await bridgeWebSocket(connection: connection, webSocket: webSocket,
                                      context: context, splitter: splitter, label: label)
                return
            } catch {
                await webSocket.close()
                Log.write("telegram: \(label) WSS initial send failed: \(tgDescribe(error))")
                // Fall through to the direct TCP fallback below.
            }
        }

        if let fallbackIP = Self.dcDefaultIPs[dc] ?? Self.dcRedirects[dc] {
            if wssAttempted {
                Log.write("telegram: \(label) WSS failed; falling back to direct TCP \(fallbackIP):443")
            } else {
                Log.write("telegram: \(label) has no WSS endpoint; using direct TCP \(fallbackIP):443")
            }
            await bridgeTCP(connection: connection, destination: fallbackIP, port: 443,
                            relayInit: relayInit, context: context, label: label)
        } else if handshake.isTestDC {
            Log.write("telegram: \(label) test DC is not routed by the proxy")
        } else {
            Log.write("telegram: \(label) no WSS or TCP route configured")
        }
    }

    private func bridgeWebSocket(connection: NWConnection, webSocket: TGRawWebSocket,
                                 context: TGCryptoContext, splitter: TGMsgSplitter,
                                 label: String) async {
        await withTaskGroup(of: Void.self) { group in
            // Client → Telegram
            group.addTask {
                while true {
                    let chunk: Data
                    do {
                        chunk = try await TGIO.receiveSome(connection, maxLength: 65_536, timeout: 0)
                    } catch {
                        if !tgIsNormalClientDisconnect(error) {
                            Log.write("telegram: \(label) local client read failed: \(tgDescribe(error))")
                        }
                        break
                    }
                    if chunk.isEmpty { break }
                    let plain = context.clientDec.process(chunk)
                    let encrypted = context.tgEnc.process(plain)
                    let parts = splitter.split(encrypted)
                    if parts.isEmpty { continue }
                    do {
                        if parts.count > 1 {
                            try await webSocket.sendBatch(parts)
                        } else if let part = parts.first {
                            try await webSocket.send(part)
                        }
                    } catch {
                        // `.closed` means the WSS side is already closed; the
                        // receive task reports the server close code if any.
                        if let tg = error as? TGError {
                            switch tg {
                            case .closed, .cancelled:
                                break
                            case .timeout, .protocolError(_):
                                Log.write("telegram: \(label) WSS send failed: \(tgDescribe(error))")
                            }
                        } else {
                            Log.write("telegram: \(label) WSS send failed: \(tgDescribe(error))")
                        }
                        break
                    }
                }
                await webSocket.close()
            }

            // Telegram → Client
            group.addTask {
                do {
                    while let data = try await webSocket.recv() {
                        let plain = context.tgDec.process(data)
                        let encrypted = context.clientEnc.process(plain)
                        do {
                            try await TGIO.send(connection, data: encrypted)
                        } catch {
                            if !tgIsNormalClientDisconnect(error) {
                                Log.write("telegram: \(label) local client write failed: \(tgDescribe(error))")
                            }
                            break
                        }
                    }
                    if let close = await webSocket.closeDescription {
                        let code = await webSocket.closeCode
                        if code == 1000 || code == 1001 || code == 1005 {
                            self.logExpected("wss-normal-close",
                                             "telegram: \(label) WSS closed by server (\(close))")
                        } else {
                            Log.write("telegram: \(label) WSS closed by server (\(close))")
                        }
                    }
                } catch {
                    // A local close or a send failure on the other side closes
                    // the socket intentionally; only report remote failures.
                    let closed = await webSocket.isClosed
                    if !closed {
                        if let tg = error as? TGError, case .closed = tg {
                            Log.write("telegram: \(label) WSS connection closed without close frame")
                        } else {
                            Log.write("telegram: \(label) WSS receive failed: \(tgDescribe(error))")
                        }
                    }
                }
                connection.cancel()
            }

            await group.next()
            group.cancelAll()
        }
    }

    private func bridgeTCP(connection: NWConnection, destination: String, port: UInt16,
                           relayInit: [UInt8], context: TGCryptoContext, label: String) async {
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = 10
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(destination),
                                           port: NWEndpoint.Port(rawValue: port)!)
        let remote = NWConnection(to: endpoint, using: parameters)

        do {
            try await TGIO.open(remote, timeout: 10)
        } catch {
            remote.cancel()
            Log.write("telegram: \(label) TCP fallback connect to \(destination):\(port) failed: \(tgDescribe(error))")
            return
        }
        do {
            try await TGIO.send(remote, data: Data(relayInit))
        } catch {
            remote.cancel()
            Log.write("telegram: \(label) TCP fallback init to \(destination):\(port) failed: \(tgDescribe(error))")
            return
        }

        await withTaskGroup(of: Void.self) { group in
            // Client → Telegram DC
            group.addTask {
                while true {
                    let chunk: Data
                    do {
                        chunk = try await TGIO.receiveSome(connection, maxLength: 65_536, timeout: 0)
                    } catch {
                        if !tgIsNormalClientDisconnect(error) {
                            Log.write("telegram: \(label) local client read failed: \(tgDescribe(error))")
                        }
                        break
                    }
                    if chunk.isEmpty { break }
                    let plain = context.clientDec.process(chunk)
                    let encrypted = context.tgEnc.process(plain)
                    do {
                        try await TGIO.send(remote, data: encrypted)
                    } catch {
                        // Use the remote-close classifier here: a reset from
                        // the Telegram DC must still be reported even if the
                        // peer task later observes the cancellation we cause.
                        if !tgIsNormalRemoteClose(error) {
                            Log.write("telegram: \(label) TCP fallback send to \(destination):\(port) failed: \(tgDescribe(error))")
                        }
                        break
                    }
                }
                remote.cancel()
            }

            // Telegram DC → Client
            group.addTask {
                while true {
                    let chunk: Data
                    do {
                        chunk = try await TGIO.receiveSome(remote, maxLength: 65_536, timeout: 0)
                    } catch {
                        if !tgIsNormalRemoteClose(error) {
                            Log.write("telegram: \(label) TCP fallback receive from \(destination):\(port) failed: \(tgDescribe(error))")
                        }
                        break
                    }
                    if chunk.isEmpty { break }
                    let plain = context.tgDec.process(chunk)
                    let encrypted = context.clientEnc.process(plain)
                    do {
                        try await TGIO.send(connection, data: encrypted)
                    } catch {
                        if !tgIsNormalClientDisconnect(error) {
                            Log.write("telegram: \(label) local client write failed: \(tgDescribe(error))")
                        }
                        break
                    }
                }
                connection.cancel()
            }

            await group.next()
            group.cancelAll()
        }
        remote.cancel()
    }
}

private extension TGHandshake {
    var isTestDC: Bool { dcId >= 10_000 }
}

// MARK: - Controller

/// Owns the embedded local Telegram MTProto→WebSocket proxy. The secret is
/// generated once and persisted so the link added to Telegram stays valid
/// across restarts.
@Observable
@MainActor
final class TelegramProxyController {
    enum State: Equatable {
        case stopped
        case starting
        case running
        case failed(String)
    }

    static let defaultPort = 1443
    static let fallbackPorts = Array(1443...1448)

    private(set) var state: State = .stopped
    private(set) var activePort: Int?
    private(set) var secret: String
    /// Preferred listener port persisted together with the secret. Normally
    /// 1443, but if that port was busy on the first launch we keep the chosen
    /// fallback so the `tg://` link already added to Telegram stays valid.
    private(set) var preferredPort: Int

    @ObservationIgnored private var server: TGMTProtoServer?
    @ObservationIgnored private var keepAlive: BackgroundKeepAlive?
    @ObservationIgnored private var startGeneration = 0

    init() {
        let stored = Self.loadOrCreateStored()
        secret = stored.secret
        preferredPort = stored.port.flatMap { port in
            Self.fallbackPorts.contains(port) ? port : nil
        } ?? Self.defaultPort
    }

    var isRunning: Bool { state == .running }

    var errorMessage: String? {
        if case .failed(let message) = state { return message }
        return nil
    }

    /// `tg://proxy?...` link for Telegram. Uses the active port when running,
    /// otherwise the persisted preferred port (1443 unless it was busy).
    var link: String {
        let port = activePort ?? preferredPort
        return "tg://proxy?server=127.0.0.1&port=\(port)&secret=dd\(secret)"
    }

    var linkURL: URL? { URL(string: link) }

    /// Starts the listener if enabled. `useKeepAlive` is true in VPN mode,
    /// where the app itself is not kept alive by the in-app SOCKS controller.
    func start(config: AppConfig, useKeepAlive: Bool) async {
        guard config.telegramProxyEnabled else {
            stop()
            return
        }

        if state == .running {
            updateKeepAlive(useKeepAlive: useKeepAlive, audioEnabled: config.keepAliveAudio)
            return
        }
        guard state != .starting else { return }

        startGeneration &+= 1
        let generation = startGeneration
        state = .starting
        activePort = nil

        let secretBytes = tgBytes(fromHex: secret)
        let ports = [preferredPort] + Self.fallbackPorts.filter { $0 != preferredPort }
        for port in ports {
            let candidate = TGMTProtoServer(secret: secretBytes)
            candidate.onFailure = { [weak self] message in
                Task { @MainActor in
                    self?.listenerFailed(message)
                }
            }
            do {
                try await candidate.start(port: UInt16(port))
                guard generation == startGeneration, !Task.isCancelled else {
                    candidate.stop()
                    return
                }
                server = candidate
                activePort = port
                if preferredPort != port {
                    preferredPort = port
                    persist()
                }
                state = .running
                if useKeepAlive {
                    let manager = keepAlive ?? BackgroundKeepAlive()
                    keepAlive = manager
                    manager.start(audioEnabled: config.keepAliveAudio)
                } else {
                    keepAlive?.stop()
                    keepAlive = nil
                }
                Log.write("telegram: listening on 127.0.0.1:\(port)")
                return
            } catch {
                candidate.stop()
                guard generation == startGeneration else { return }
                Log.write("telegram: port \(port) unavailable: \(error.localizedDescription)")
            }
        }

        guard generation == startGeneration else { return }
        state = .failed("Не удалось запустить локальный прокси Telegram: порты 1443–1448 заняты")
    }

    func stop() {
        startGeneration &+= 1
        server?.stop()
        server = nil
        activePort = nil
        keepAlive?.stop()
        keepAlive = nil
        if state != .stopped {
            Log.write("telegram: stopped")
            state = .stopped
        }
    }

    func updateKeepAlive(useKeepAlive: Bool, audioEnabled: Bool) {
        guard state == .running else { return }
        if useKeepAlive {
            if keepAlive == nil { keepAlive = BackgroundKeepAlive() }
            keepAlive?.start(audioEnabled: audioEnabled)
        } else {
            keepAlive?.stop()
            keepAlive = nil
        }
    }

    private func listenerFailed(_ message: String) {
        guard state == .running else { return }
        server?.stop()
        server = nil
        activePort = nil
        keepAlive?.stop()
        keepAlive = nil
        state = .failed("Прокси Telegram остановлен: \(message)")
        Log.write("telegram: listener failed: \(message)")
    }

    // MARK: Persistent secret

    private struct StoredSecret: Codable {
        var secret: String
        var port: Int?
    }

    private static var storeURL: URL {
        Paths.container.appendingPathComponent("telegram-proxy.json")
    }

    private static func loadOrCreateStored() -> StoredSecret {
        if let data = try? Data(contentsOf: storeURL),
           let stored = try? JSONDecoder().decode(StoredSecret.self, from: data),
           TGHandshake.isValidSecret(stored.secret) {
            return stored
        }
        let stored = StoredSecret(secret: tgHex(TGHandshake.randomSecret()),
                                  port: Self.defaultPort)
        persist(stored)
        return stored
    }

    private static func persist(_ stored: StoredSecret) {
        if let data = try? JSONEncoder().encode(stored) {
            try? data.write(to: storeURL, options: .atomic)
        }
    }

    private func persist() {
        Self.persist(StoredSecret(secret: secret, port: preferredPort))
    }
}
