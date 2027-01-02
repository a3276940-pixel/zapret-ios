import Foundation
import SwiftUI
import UIKit

struct TesterView: View {
    @Environment(AppModel.self) private var model
    @State private var mode: StrategyTester.Mode = .quick
    @State private var applyTarget: StrategyTester.Result?

    private var tester: StrategyTester { model.tester }

    private var applyTitle: String {
        guard let target = applyTarget else { return "" }
        return target.eligible
            ? "Применить «\(target.name)»"
            : "Применить «\(target.name)» (не прошла проверку)"
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("Режим", selection: $mode) {
                        ForEach(StrategyTester.Mode.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .disabled(tester.running)

                    if tester.running {
                        VStack(alignment: .leading, spacing: 8) {
                            ProgressView(value: tester.progress)
                            Text("Проверяется: \(tester.current ?? "…")")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        Button("Остановить", role: .destructive) { tester.cancel() }
                    } else {
                        Button {
                            Task { await model.runTester(mode: mode) }
                        } label: {
                            Label("Подобрать стратегию: \(model.currentNetwork.title)", systemImage: "play.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .prominentButton()
                        .listRowBackground(Color.clear)
                        .listRowInsets(EdgeInsets())
                    }
                } footer: {
                    Text("Каждая стратегия запускается локально. Этап A — TLS 1.3 (TLS 1.2 принимается и подписывается корректно) и HTTP для youtubei.googleapis.com, Discord, Telegram, Cloudflare, Cloudflare ECH, пользовательского хоста из списка и HTTP 204 (проверка mod-http); www.youtube.com — диагностическая цель и не блокирует выбор. Этап B — всегда загрузка \(TesterTuning.stageBRequestBytes / 1_048_576) МБ (Range: bytes=0-\(TesterTuning.stageBRequestBytes - 1)) с googlevideo.com: TTFB, устойчивая скорость (включая участок после 512 КБ, порог \(TesterTuning.minPost512Mbps) Мбит/с), зависания >\(Int(TesterTuning.stallTimeout)) с и сбросы (в матрице это локальный GGC-диагностика). Этап C — всегда \(TesterTuning.stageCConcurrency) параллельных запросов: \(TesterTuning.stageCGooglevideoStreams) срезов по \(TesterTuning.stageCSliceBytes / 1024) КБ с googlevideo.com, превью ytimg.com и аватар ggpht.com. Быстрый режим проверяет избранные стратегии, полный — все. Режим «Матрица TSPU» дополнительно перебирает детерминированную матрицу iOS-допустимых split/disorder/tlsrec/mod-http (без OOB/fake/md5sig/tls-sni). Во всех режимах действует строгий иностранный гейт: TLS+HTTP до redirector.googlevideo.com и устойчивую загрузку ≥3 МиБ с иностранного узла *.googlevideo.com; локальный GGC 188.191.127.*, YouTube и ytimg успех не засчитывают, и базовая недоступность цели его не отменяет. Для каждого кандидата и цели пишется классификация отказа (TCP/ClientHello/RST/TLS/HTTP/троттлинг после handshake). Telegram и цели этапа A, недоступные даже без обхода, фиксируются как диагностические, но иностранный гейт не отменяется. Обход на время проверки выключается и включается обратно. Проверку стоит повторить отдельно на Wi-Fi и на мобильном интернете.")
                }

                if let baseline = tester.baseline {
                    Section("Без обхода") {
                        ResultRow(result: baseline)
                    }
                }

                if let summary = tester.runSummary {
                    Section("Строгий иностранный гейт") {
                        Text(summary)
                            .font(.footnote)
                            .foregroundStyle(tester.bestEligible != nil ? Color.green : Color.orange)
                        if let best = tester.bestEligible {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Лучшая: \(best.name)")
                                    .font(.footnote.weight(.semibold))
                                Text(best.argsText)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        if let local = tester.bestLocal {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Лучшая локальная: \(local.name)")
                                    .font(.footnote.weight(.semibold))
                                Text(local.argsText)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !tester.sortedResults.isEmpty {
                    Section("Результаты (нажмите, чтобы применить)") {
                        ForEach(tester.sortedResults) { result in
                            Button {
                                applyTarget = result
                            } label: {
                                ResultRow(result: result)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                if let error = tester.error {
                    Section { Text(error).foregroundStyle(.red) }
                }
            }
            .navigationTitle("Подбор стратегии")
            .confirmationDialog(applyTitle,
                                isPresented: Binding(get: { applyTarget != nil }, set: { if !$0 { applyTarget = nil } }),
                                titleVisibility: .visible) {
                if let result = applyTarget {
                    Button("Для Wi-Fi") { apply(result, to: .wifi) }
                    Button("Для сотовой сети") { apply(result, to: .cellular) }
                    Button("Для всех сетей") {
                        model.config.separateCellularProfile = false
                        apply(result, to: .wifi)
                    }
                    Button("Скопировать аргументы") {
                        UIPasteboard.general.string = result.argsText
                    }
                }
            }
        }
    }

    /// Applies a runner-up result. Catalog/custom results apply by strategy ID
    /// as before; generated matrix candidates copy their exact args into the
    /// custom strategy and select it, because their IDs are not in the catalog.
    private func apply(_ result: StrategyTester.Result, to kind: NetworkKind) {
        var targetID = result.id
        if result.isMatrix {
            model.config.customArgs = result.argsText
            targetID = StrategyCatalog.customID
        }
        switch kind {
        case .wifi:
            model.setStrategy(targetID, for: .wifi)
        case .cellular:
            model.config.separateCellularProfile = true
            model.setStrategy(targetID, for: .cellular)
        case .other:
            model.setStrategy(targetID, for: .wifi)
        }
    }
}

private struct ResultRow: View {
    let result: StrategyTester.Result

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(result.name)
                    .font(.body.weight(.semibold))
                Spacer(minLength: 4)
                VStack(alignment: .trailing, spacing: 1) {
                    Text(String(format: "%.1f", result.compositeScore))
                        .font(.body.monospacedDigit().weight(.semibold))
                        .foregroundStyle(scoreColor)
                    Text(result.eligible ? "подходит" : "не прошла")
                        .font(.caption2)
                        .foregroundStyle(result.eligible ? Color.green : Color.secondary)
                }
            }

            stageAView
            statusLine(color: stageBColor, text: stageBSummary)
            statusLine(color: stageCColor, text: stageCSummary)
            if result.foreignGate.ran {
                statusLine(color: foreignGateColor, text: foreignGateSummary)
            }

            if let detail = failureDetail {
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(4)
            }
        }
        .contentShape(Rectangle())
    }

    @ViewBuilder
    private var stageAView: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(result.stageA.prefix(stageAHalf))) { check in
                    stageACell(check)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(result.stageA.dropFirst(stageAHalf))) { check in
                    stageACell(check)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var stageAHalf: Int {
        (result.stageA.count + 1) / 2
    }

    private func stageACell(_ check: StrategyTester.StageAResult) -> some View {
        HStack(spacing: 4) {
            Circle()
                .fill(stageAColor(check))
                .frame(width: 6, height: 6)
            Text(check.name)
                .foregroundStyle(.primary)
            Text(check.summary)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .font(.caption2)
    }

    private func statusLine(color: Color, text: String) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(text)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
    }

    private var stageBSummary: String {
        let b = result.stageB
        let label = result.localGGC ? "B (локальный GGC)" : "B"
        if b.status == 0 && b.bytes == 0 && b.ttfbMs == 0 && b.stalls == 0 && b.resets == 0 {
            return "\(label) · не выполнен"
        }
        var text = "\(label) · TTFB \(b.ttfbMs) мс · \(formatMbps(b.sustainedMbps)) Мбит/с ср. · \(formatMbps(b.post512Mbps)) Мбит/с 512КБ+ · \(formatBytes(b.bytes)) · завис. \(b.stalls)"
        if b.resets > 0 {
            text += " · сбр. \(b.resets)"
        }
        return text
    }

    private var foreignGateSummary: String {
        let f = result.foreignGate
        if f.ok {
            return "F · иностранный узел OK · redirector \(f.redirectorStatus) · \(formatBytes(f.sustainedBytes)) · \(formatMbps(f.sustainedPost512Mbps)) Мбит/с 512КБ+"
        }
        let cause = f.failureClass == .localGGCOrNonForeign
            ? "локальный GGC / не иностранный IP"
            : f.failureClass.causeDescription
        return "F · не пройден · \(f.failureClass.rawValue): \(cause)"
    }

    private var foreignGateColor: Color {
        let f = result.foreignGate
        if f.ok { return .green }
        if f.redirectorClass == .ok { return .orange }
        return .red
    }

    private var stageCSummary: String {
        let c = result.stageC
        guard c.ran else {
            if let failure = c.failure, !failure.isEmpty {
                return "C · пропущен (\(failure))"
            }
            return "C · пропущен"
        }
        var text = "C · \(formatMbps(c.aggregateMbps)) Мбит/с · \(c.succeeded)/\(c.requested)"
        if c.failed > 0 {
            text += " (ошибок \(c.failed))"
        }
        text += " · завис. \(c.stalls)"
        if c.resets > 0 {
            text += " · сбр. \(c.resets)"
        }
        return text
    }

    private var failureDetail: String? {
        var parts: [String] = []
        if let engine = result.engineFailure {
            parts.append(engine)
        }
        if result.engineFailure == nil, !result.stageB.ok, let failure = result.stageB.failure {
            parts.append("B: \(failure)")
        }
        if result.stageC.ran, !result.stageC.ok, let failure = result.stageC.failure {
            parts.append("C: \(failure)")
        }
        if result.foreignGate.ran, !result.foreignGate.ok {
            var fparts: [String] = []
            if result.foreignGate.redirectorClass != .ok {
                fparts.append("redirector \(result.foreignGate.redirectorClass.rawValue): \(result.foreignGate.redirectorDetail)")
            }
            if result.foreignGate.sustainedClass != .ok {
                fparts.append("sustained \(result.foreignGate.sustainedClass.rawValue): \(result.foreignGate.sustainedDetail)")
            }
            if !fparts.isEmpty {
                parts.append("F: " + fparts.joined(separator: " · "))
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    private var scoreColor: Color {
        if result.engineFailure != nil { return .red }
        if result.eligible { return .green }
        if result.foreignGate.ran && !result.foreignGate.ok { return .red }
        if result.corePassed > 0 { return .orange }
        return .red
    }

    private var stageBColor: Color {
        result.stageB.ok ? .green : .red
    }

    private var stageCColor: Color {
        let c = result.stageC
        if !c.ran { return Color.gray.opacity(0.6) }
        if c.ok { return .green }
        return c.succeeded > 0 ? .orange : .red
    }

    private func stageAColor(_ check: StrategyTester.StageAResult) -> Color {
        if check.ok { return .green }
        return check.isCore ? .red : .orange
    }

    private func formatMbps(_ value: Double) -> String {
        String(format: "%.1f", value)
    }

    private func formatBytes(_ value: Int) -> String {
        if value >= 1_048_576 {
            return String(format: "%.1f МБ", Double(value) / 1_048_576.0)
        }
        if value >= 1024 {
            return "\(value / 1024) КБ"
        }
        return "\(value) Б"
    }
}
