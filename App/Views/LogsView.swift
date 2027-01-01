import CoreTransferable
import Darwin
import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct LogsView: View {
    enum Source: String, CaseIterable, Identifiable {
        case tunnel, engine, tun2socks, tester
        var id: String { rawValue }
        var title: String {
            switch self {
            case .tunnel: return "Туннель"
            case .engine: return "byedpi"
            case .tun2socks: return "tun2socks"
            case .tester: return "Подбор"
            }
        }
        var url: URL {
            switch self {
            case .tunnel: return Paths.tunnelLog
            case .engine: return Paths.engineLog
            case .tun2socks: return Paths.hevLog
            case .tester: return Paths.testerLog
            }
        }
    }

    @Environment(AppModel.self) private var model
    @State private var source: Source = .tunnel
    @State private var text = ""
    @State private var info: Log.FileInfo?
    @State private var truncated = false

    private static let uiByteLimit = 200_000

    var body: some View {
        VStack(spacing: 0) {
            Picker("Журнал", selection: $source) {
                ForEach(Source.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding()

            Text(metaText)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal)
                .padding(.bottom, 6)

            ScrollView {
                Text(text.isEmpty ? "Пусто" : text)
                    .font(.system(.caption2, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
                    .padding(.horizontal)
            }
        }
        .navigationTitle("Журналы")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                ShareLink(item: selectedExport,
                          preview: SharePreview(LocalizedStringResource("Zapret log"))) {
                    Image(systemName: "square.and.arrow.up")
                }
                .accessibilityLabel("Скачать выбранный журнал")
                Button {
                    Log.clear(source.url)
                    reload()
                } label: {
                    Image(systemName: "trash")
                }
                .accessibilityLabel("Очистить журнал")
                Button { reload() } label: { Image(systemName: "arrow.clockwise") }
                    .accessibilityLabel("Обновить")
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            diagnosticsBar
        }
        .task(id: source) {
            while !Task.isCancelled {
                reload()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private var diagnosticsBar: some View {
        ShareLink(item: diagnosticsExport,
                  preview: SharePreview(LocalizedStringResource("Диагностика Zapret"))) {
            Label("Скачать диагностику (все журналы)", systemImage: "square.and.arrow.up.on.square")
                .frame(maxWidth: .infinity)
        }
        .prominentButton()
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private var metaText: String {
        guard let info else { return "Файл журнала ещё не создан" }
        var parts = [ByteFormat.string(info.size)]
        if let modified = info.modified {
            parts.append("обновлён " + Self.timeFormatter.string(from: modified))
        }
        if truncated {
            parts.append("показан конец файла (до 200 КБ)")
        }
        return parts.joined(separator: " · ")
    }

    private var selectedExport: LogExportFile {
        let slug = source.rawValue
        let url = source.url
        return LogExportFile(
            makeFilename: { LogExportNaming.single(sourceSlug: slug) },
            makeData: {
                Log.flush()
                let snapshot = Log.tail(url, maxBytes: Log.exportLimit)
                return Data((snapshot?.text ?? "").utf8)
            }
        )
    }

    private var diagnosticsExport: LogExportFile {
        let header = LogDiagnostics.header(for: model)
        let urls = Source.allCases.map { $0.url }
        return LogExportFile(
            makeFilename: { LogExportNaming.diagnostics() },
            makeData: {
                Data(LogDiagnostics.document(header: header, urls: urls).utf8)
            }
        )
    }

    private func reload() {
        Log.flush()
        let snapshot = Log.tail(source.url, maxBytes: Self.uiByteLimit)
        let newText = snapshot?.text ?? ""
        if text != newText { text = newText }
        let newTruncated = snapshot?.truncated ?? false
        if truncated != newTruncated { truncated = newTruncated }
        let newInfo = Log.fileInfo(source.url)
        if info?.size != newInfo?.size || info?.modified != newInfo?.modified {
            info = newInfo
        }
    }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "dd.MM HH:mm:ss"
        return f
    }()
}

/// A file that is materialized in the temporary directory only when the share
/// sheet asks for it, so the content and filename timestamp are current at
/// share time.
struct LogExportFile: Transferable, Sendable {
    let makeFilename: @Sendable () -> String
    let makeData: @Sendable () -> Data

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: .plainText) { item in
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("ZapretLogExports", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            LogExportFile.prune(directory)
            let url = directory.appendingPathComponent(item.makeFilename())
            try item.makeData().write(to: url, options: .atomic)
            return SentTransferredFile(url)
        }
    }

    /// Keeps recent exports long enough for an in-flight share to finish and
    /// removes older ones.
    private static func prune(_ directory: URL) {
        let fm = FileManager.default
        guard let urls = try? fm.contentsOfDirectory(at: directory,
                                                     includingPropertiesForKeys: [.contentModificationDateKey]) else { return }
        let cutoff = Date().addingTimeInterval(-3600)
        for url in urls {
            let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
                ?? .distantPast
            if modified < cutoff { try? fm.removeItem(at: url) }
        }
    }
}

enum LogExportNaming {
    static var edition: String { AppEdition.isLite ? "lite" : "full" }

    /// POSIX-safe local timestamp: `yyyy-MM-dd-HHmmss`.
    static func timestamp(_ date: Date = Date()) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.calendar = Calendar(identifier: .gregorian)
        f.timeZone = .current
        f.dateFormat = "yyyy-MM-dd-HHmmss"
        return f.string(from: date)
    }

    static func single(sourceSlug: String, date: Date = Date()) -> String {
        "zapret-\(edition)-\(timestamp(date))-\(sourceSlug).log"
    }

    static func diagnostics(date: Date = Date()) -> String {
        "zapret-\(edition)-\(timestamp(date))-diagnostics.txt"
    }
}

enum LogDiagnostics {
    @MainActor
    static func header(for model: AppModel, date: Date = Date()) -> String {
        let config = model.config
        var lines: [String] = []
        lines.append("Zapret — диагностика")
        lines.append(String(repeating: "=", count: 72))
        lines.append("")
        lines.append("Дата: \(dateFormatter.string(from: date))")
        lines.append("Приложение: \(AppEdition.name) [\(AppEdition.isLite ? "lite" : "full")]")
        lines.append("Версия: \(AppIdentity.appVersion) (\(AppIdentity.buildNumber))")
        lines.append("Bundle ID: \(AppIdentity.appBundleID)")
        lines.append("App Group: \(AppIdentity.appGroupID) — \(Paths.hasSharedContainer ? "доступна" : "недоступна")")
        lines.append("iOS: \(UIDevice.current.systemName) \(UIDevice.current.systemVersion)")
        lines.append("Устройство: \(UIDevice.current.model) (\(deviceIdentifier()))")
        lines.append("")
        lines.append("--- Состояние ---")
        lines.append("Режим: \(model.mode.title) [\(model.mode.rawValue)]")
        lines.append("Обход включён: \(onOff(model.isOn))")
        lines.append("Переходное состояние: \(onOff(model.isTransitioning))")
        lines.append("Активная стратегия: \(model.activeStrategyID) — \(StrategyCatalog.name(for: model.activeStrategyID))")
        lines.append("Сеть: \(model.currentNetwork.title) [\(model.currentNetwork.rawValue)]")
        let activePort = model.proxy.activePort.map { String($0) } ?? "—"
        lines.append("Порт SOCKS5: \(activePort) (настройка: \(config.proxyPort))")
        let gatewaySuffix = model.proxy.ipv4Gateway.map { ", шлюз " + $0 } ?? ""
        lines.append("Интерфейс: \(model.proxy.interfaceName ?? "—")\(gatewaySuffix)")

        var vpnState = model.tunnel.isConnected ? "подключён" : "не подключён"
        if model.tunnel.isTransitioning { vpnState += " (переход)" }
        if model.tunnel.isBusy { vpnState += " (занят)" }
        lines.append("VPN: \(vpnState)")
        if let status = model.tunnel.tunnelStatus {
            var tunnelLine = "Туннель: движок \(status.engineRunning ? "работает" : "остановлен")"
            tunnelLine += ", стратегия \(status.strategyID) — \(StrategyCatalog.name(for: status.strategyID))"
            tunnelLine += ", перезапусков \(status.restarts)"
            tunnelLine += ", трафик TX \(ByteFormat.string(status.txBytes)) / RX \(ByteFormat.string(status.rxBytes))"
            if let radio = status.radio { tunnelLine += ", радио \(radio)" }
            lines.append(tunnelLine)
        } else {
            lines.append("Туннель: статус недоступен")
        }
        if let error = model.tunnel.lastError {
            lines.append("Ошибка VPN: \(oneLine(error))")
        }

        lines.append("Прокси: \(proxyState(model.proxy.state)), перезапусков \(model.proxy.restarts)")
        if let error = model.proxy.errorMessage {
            lines.append("Ошибка прокси: \(oneLine(error))")
        }

        let telegramPort = model.telegram.activePort.map { String($0) } ?? "—"
        lines.append("Telegram-прокси: \(onOff(config.telegramProxyEnabled)), состояние: \(telegramState(model.telegram.state)), порт: \(telegramPort) (предпочтительный: \(model.telegram.preferredPort))")
        if let error = model.telegram.errorMessage {
            lines.append("Ошибка Telegram-прокси: \(oneLine(error))")
        }

        var testerLine = "Тестер: \(model.tester.running ? "запущен" : "не запущен")"
        if model.tester.running {
            let percent = Int((model.tester.progress * 100).rounded())
            testerLine += " (\(percent)%, \(oneLine(model.tester.current ?? "—")))"
        }
        testerLine += ", результатов: \(model.tester.results.count)"
        lines.append(testerLine)
        if let error = model.tester.error {
            lines.append("Ошибка тестера: \(oneLine(error))")
        }
        lines.append("Ошибка: \(model.errorMessage.map { oneLine($0) } ?? "—")")

        let lists = model.listsMeta
        let listsDate = lists.lastUpdate.map { dateFormatter.string(from: $0) } ?? "никогда"
        var listsLine = "Списки: обновлены \(listsDate)"
        if !lists.counts.isEmpty {
            let counts = lists.counts.keys.sorted().map { "\($0)=\(lists.counts[$0] ?? 0)" }
            listsLine += ", строк: " + counts.joined(separator: ", ")
        }
        lines.append(listsLine)
        if let error = lists.lastError {
            lines.append("Ошибка обновления списков: \(oneLine(error))")
        }

        lines.append("")
        lines.append("--- Конфигурация ---")
        lines.append("Режим (config): \(config.mode.rawValue)")
        let dohSuffix = config.dns.dohURL.map { ", DoH: " + $0.absoluteString } ?? ""
        lines.append("DNS: \(config.dns.title) [\(config.dns.rawValue)]\(dohSuffix)")
        lines.append("Подробный журнал (verboseLog): \(onOff(config.verboseLog))")
        lines.append("IPv6 через туннель: \(onOff(config.ipv6))")
        lines.append("Автоподключение (onDemand): \(onOff(config.onDemand))")
        lines.append("QUIC: \(config.quicMode.title) [\(config.quicMode.rawValue)]")
        lines.append("Голос Discord (UDP-фейки): \(onOff(config.discordVoice))")
        lines.append("Game filter: \(onOff(config.gameFilter))")
        lines.append("ipset: \(config.ipsetMode.title)")
        lines.append("TTL UDP-фейков: \(config.udpFakeTTL), повторов: \(config.udpFakeRepeats)")
        lines.append("Отдельный профиль для сотовой: \(onOff(config.separateCellularProfile))")
        lines.append("Авто-фолбэк: \(onOff(config.autoFallback))")
        lines.append("Стратегия Wi-Fi: \(config.wifiStrategyID) — \(StrategyCatalog.name(for: config.wifiStrategyID))")
        lines.append("Стратегия сотовая: \(config.cellularStrategyID) — \(StrategyCatalog.name(for: config.cellularStrategyID))")
        lines.append("Тихий звук (keepAliveAudio): \(onOff(config.keepAliveAudio))")
        lines.append("Прокси Telegram включён: \(onOff(config.telegramProxyEnabled))")
        lines.append("Свои параметры: \(oneLine(config.customArgs))")
        return lines.joined(separator: "\n") + "\n"
    }

    /// Flushes pending writes, then builds the full diagnostics document.
    static func document(header: String, urls: [URL]) -> String {
        Log.flush()
        var parts: [String] = [header]
        for url in urls {
            parts.append(section(label: url.lastPathComponent, url: url))
            let rotated = Log.rotatedURL(url)
            if Log.fileInfo(rotated) != nil {
                parts.append(section(label: rotated.lastPathComponent, url: rotated))
            }
        }
        return parts.joined(separator: "\n")
    }

    static func section(label: String, url: URL) -> String {
        var lines: [String] = []
        lines.append("===== \(label) =====")
        guard let snapshot = Log.tail(url, maxBytes: Log.exportLimit) else {
            lines.append("(файл отсутствует)")
            return lines.joined(separator: "\n") + "\n"
        }
        var sizeLine = "Размер: \(snapshot.size) байт"
        if snapshot.truncated {
            sizeLine += " (показаны последние \(Log.exportLimit) байт)"
        }
        lines.append(sizeLine)
        lines.append("")
        if snapshot.text.isEmpty {
            lines.append("(пусто)")
        } else {
            let body = snapshot.text.hasSuffix("\n") ? String(snapshot.text.dropLast()) : snapshot.text
            lines.append(body)
        }
        return lines.joined(separator: "\n") + "\n"
    }

    @MainActor
    private static func proxyState(_ state: ProxyController.State) -> String {
        switch state {
        case .stopped: return "остановлен"
        case .starting: return "запуск"
        case .running: return "работает"
        case .failed(let message): return "ошибка: \(oneLine(message))"
        }
    }

    @MainActor
    private static func telegramState(_ state: TelegramProxyController.State) -> String {
        switch state {
        case .stopped: return "остановлен"
        case .starting: return "запуск"
        case .running: return "работает"
        case .failed(let message): return "ошибка: \(oneLine(message))"
        }
    }

    private static func onOff(_ flag: Bool) -> String {
        flag ? "да" : "нет"
    }

    private static func oneLine(_ value: String) -> String {
        let flat = value
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return flat.isEmpty ? "—" : flat
    }

    private static func deviceIdentifier() -> String {
        var systemInfo = utsname()
        _ = uname(&systemInfo)
        let mirror = Mirror(reflecting: systemInfo.machine)
        let identifier = mirror.children.reduce(into: "") { result, element in
            guard let value = element.value as? Int8, value != 0 else { return }
            result.append(Character(UnicodeScalar(UInt8(value))))
        }
        return identifier.isEmpty ? "unknown" : identifier
    }

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss zzz"
        return f
    }()
}
