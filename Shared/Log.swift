import Darwin
import Foundation

/// Tiny file logger shared by the app and the extension.
enum Log {
    private static let queueKey = DispatchSpecificKey<UInt8>()
    private static let queue: DispatchQueue = {
        let q = DispatchQueue(label: "zapret.log")
        q.setSpecific(key: queueKey, value: 1)
        return q
    }()
    private static let maxSize: UInt64 = 512 * 1024

    /// Safety cap for exported log files (the UI itself still shows less).
    static let exportLimit = 2 * 1024 * 1024

    private static let formatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return f
    }()

    static func write(_ message: String, to url: URL = Paths.tunnelLog) {
        queue.async {
            let line = "\(formatter.string(from: Date())) \(message)\n"
            // Logs written directly by a child process through stderr are
            // rotated explicitly before `zdpi_redirect_stderr`; rotating them
            // here mid-run would move the active inode away from stderr and
            // send the rest of the engine output to the `.old` file.
            if autoRotates(url) {
                rotateIfNeededLocked(url, limit: maxSize)
            }
            guard let data = line.data(using: .utf8) else { return }
            append(data, to: url)
        }
    }

    private static let nonAutoRotatedPaths: Set<String> = [
        Paths.engineLog.standardizedFileURL.path,
        Paths.hevLog.standardizedFileURL.path,
        Paths.testerLog.standardizedFileURL.path,
    ]

    private static func autoRotates(_ url: URL) -> Bool {
        !nonAutoRotatedPaths.contains(url.standardizedFileURL.path)
    }

    /// Blocks until every queued write has been handed to the filesystem.
    /// Safe to call from any thread; a no-op when already on the log queue.
    static func flush() {
        sync { }
    }

    static func rotateIfNeeded(_ url: URL, limit: UInt64 = maxSize) {
        sync { rotateIfNeededLocked(url, limit: limit) }
    }

    private static func rotateIfNeededLocked(_ url: URL, limit: UInt64) {
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? UInt64, size > limit else { return }
        let old = rotatedURL(url)
        try? fm.removeItem(at: old)
        try? fm.moveItem(at: url, to: old)
    }

    /// Path of the rotated copy kept next to a log (e.g. `tunnel.log.old`).
    static func rotatedURL(_ url: URL) -> URL {
        url.appendingPathExtension("old")
    }

    static func read(_ url: URL, maxBytes: Int = 200_000) -> String {
        tail(url, maxBytes: maxBytes)?.text ?? ""
    }

    struct Tail: Sendable {
        let text: String
        let size: UInt64
        let truncated: Bool
    }

    /// Reads at most the last `maxBytes` bytes without modifying the file.
    static func tail(_ url: URL, maxBytes: Int) -> Tail? {
        guard maxBytes > 0, let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        let size = (try? handle.seekToEnd()) ?? 0
        let limit = UInt64(maxBytes)
        let start = size > limit ? size - limit : 0
        try? handle.seek(toOffset: start)
        let data = (try? handle.readToEnd()) ?? Data()
        return Tail(text: String(decoding: data, as: UTF8.self),
                    size: size, truncated: size > limit)
    }

    struct FileInfo: Sendable {
        let size: UInt64
        let modified: Date?
    }

    /// Size and modification date of a log file, or nil when it does not exist.
    static func fileInfo(_ url: URL) -> FileInfo? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? UInt64 else { return nil }
        return FileInfo(size: size, modified: attrs[.modificationDate] as? Date)
    }

    /// Truncates the log in place so stderr redirected to it by byedpi /
    /// tun2socks keeps writing to the same file description.
    static func clear(_ url: URL) {
        sync {
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                try? handle.truncate(atOffset: 0)
            } else {
                try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                         withIntermediateDirectories: true)
                try? Data().write(to: url, options: .atomic)
            }
            // "Clear log" in the UI clears the rotated copy too, otherwise
            // old diagnostics would keep reappearing in the full export.
            try? FileManager.default.removeItem(at: rotatedURL(url))
        }
    }

    /// Runs `work` on the serial log queue, unless we already are on it.
    private static func sync<T>(_ work: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return work()
        }
        return queue.sync(execute: work)
    }

    /// Appends with O_APPEND so concurrent writers in the app and the tunnel
    /// extension never overwrite each other's lines.
    private static func append(_ data: Data, to url: URL) {
        var fd = url.path.withCString { open($0, O_WRONLY | O_CREAT | O_APPEND, 0o644) }
        if fd < 0 {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            fd = url.path.withCString { open($0, O_WRONLY | O_CREAT | O_APPEND, 0o644) }
        }
        guard fd >= 0 else { return }
        defer { _ = close(fd) }
        data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(fd, base.advanced(by: offset), buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if written == 0 { break }
                offset += written
            }
        }
    }
}
