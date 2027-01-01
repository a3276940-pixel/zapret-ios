import AVFoundation
import Foundation
import Network
import Observation

/// Proxy mode: the engine runs inside the app as a SOCKS5 server on
/// 127.0.0.1 and a VPN client from the App Store (sing-box) feeds traffic
/// into it. No Network Extension, so it works with a free Apple ID.
@Observable
@MainActor
final class ProxyController {
    enum State: Equatable {
        case stopped, starting, running
        case failed(String)
    }

    private(set) var state: State = .stopped
    private(set) var startedAt: Date?
    private(set) var network: NetworkKind = .other
    private(set) var interfaceName: String?
    private(set) var ipv4Gateway: String?
    private(set) var activeStrategyID: String?
    /// Port the engine actually listens on (may differ from the preferred one).
    private(set) var activePort: Int?
    private(set) var restarts = 0

    @ObservationIgnored private let engine = EngineRunner.shared
    @ObservationIgnored private let keepAlive = BackgroundKeepAlive()
    @ObservationIgnored private var monitor: NWPathMonitor?
    @ObservationIgnored private var config = AppConfig()
    @ObservationIgnored private var pendingRestart: Task<Void, Never>?
    @ObservationIgnored private var interfaceIndex: UInt32 = 0
    @ObservationIgnored private var hasAttachedUplink = false

    var isRunning: Bool { state == .running }

    var errorMessage: String? {
        if case .failed(let message) = state { return message }
        return nil
    }

    init() {
        startMonitor()
    }

    func start(config: AppConfig) async {
        guard state != .starting else { return }
        self.config = config
        state = .starting
        Log.rotateIfNeeded(Paths.engineLog, limit: 1024 * 1024)
        zdpi_redirect_stderr(Paths.engineLog.path)
        do {
            try await launchEngine()
            if config.keepAliveAudio {
                do { try keepAlive.start() } catch {
                    Log.write("keep-alive audio failed: \(error.localizedDescription)")
                }
            }
            startedAt = Date()
            state = .running
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func stop() async {
        pendingRestart?.cancel()
        keepAlive.stop()
        let engine = self.engine
        await Task.detached { engine.stop() }.value
        startedAt = nil
        activeStrategyID = nil
        activePort = nil
        state = .stopped
        Log.write("proxy: stopped")
    }

    /// Applies a new configuration to the running engine.
    func reload(config: AppConfig) async {
        let old = self.config
        self.config = config
        guard isRunning else { return }
        if old.keepAliveAudio != config.keepAliveAudio {
            if config.keepAliveAudio { try? keepAlive.start() } else { keepAlive.stop() }
        }
        await restart(reason: "config")
    }

    private func restart(reason: String) async {
        let engine = self.engine
        await Task.detached { engine.stop() }.value
        do {
            try await launchEngine()
            restarts += 1
            Log.write("proxy: engine restarted (\(reason))")
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    private func launchEngine() async throws {
        let strategy = StrategyCatalog.strategy(id: config.strategyID(for: network), config: config)
        let files = ListStore.prepareEngineFiles(config: config)
        let engine = self.engine
        var ports = [activePort ?? config.proxyPort]
        ports += EngineArgs.proxyPorts.filter { !ports.contains($0) }
        for port in ports {
            let args = EngineArgs.build(config: config, strategy: strategy, files: files, port: port)
            do {
                try await Task.detached { try engine.start(args: args) }.value
            } catch EngineRunner.EngineError.exited(-5) {
                Log.write("proxy: port \(port) is busy, trying next")
                continue
            }
            activePort = port
            activeStrategyID = strategy.id
            Log.write("proxy: engine on 127.0.0.1:\(port), strategy=\(strategy.id), network=\(network.rawValue), iface=\(interfaceName ?? "—")")
            return
        }
        throw PortsBusyError()
    }

    struct PortsBusyError: LocalizedError {
        var errorDescription: String? {
            let ports = EngineArgs.proxyPorts
            return "Порты \(ports.first!)–\(ports.last!) заняты другим приложением. Закройте другие VPN- и прокси-клиенты (кроме sing-box) и попробуйте снова."
        }
    }

    // MARK: - Physical interface tracking

    private func startMonitor() {
        // Do not rely on NWPathMonitor's primary interface: while a VPN owns
        // the default route it is a `utun` interface, which would send the
        // engine's own connections straight back into the VPN. Resolve the
        // underlying physical uplink explicitly instead.
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let selection = NetworkPathSelector.select(from: path)
            Task { @MainActor in self?.pathChanged(selection) }
        }
        monitor.start(queue: DispatchQueue(label: "zapret.proxy.path"))
        self.monitor = monitor
    }

    private func pathChanged(_ selection: UplinkInterface?) {
        // No physical uplink is available right now (handover, airplane mode,
        // or a path exposing only utun/ipsec/lo0). Ignore the update entirely
        // and keep the previous binding: binding to a virtual tunnel would
        // route the engine's own traffic back into the VPN.
        guard let selection else { return }

        let oldName = interfaceName
        let oldIndex = interfaceIndex
        let oldKind = network
        let oldGateway = ipv4Gateway

        // First physical selection after launch. Bind it for new sockets and
        // update the strategy/UI state, but do not tear down a running engine:
        // the initial NWPath callback usually arrives right after start(), and
        // the engine was launched with the best kind known at that moment.
        if !hasAttachedUplink {
            hasAttachedUplink = true
            interfaceIndex = selection.index
            interfaceName = selection.name
            network = selection.kind
            if let gateway = selection.ipv4Gateway { ipv4Gateway = gateway }
            // Applies to new connections immediately, no restart required.
            zdpi_set_bound_interface(selection.index)
            zdpi_ipv6_invalidate()
            if isRunning {
                var message = "proxy: uplink \(selection.name) (\(selection.kind.rawValue))"
                if let gateway = ipv4Gateway { message += ", gw \(gateway)" }
                Log.write(message)
            }
            return
        }

        let identityChanged = selection.index != oldIndex || selection.name != oldName
        let kindChanged = selection.kind != oldKind
        let realKindChanged = kindChanged && oldKind != .other
        // Only a known gateway changing to a different known gateway is a
        // real change. Route-table absence (nil) while a VPN owns the default
        // route is not a gateway change and must not cause restarts.
        let gatewayChanged = oldGateway != nil
            && selection.ipv4Gateway != nil
            && oldGateway != selection.ipv4Gateway

        // Keep the physical binding current for new sockets immediately.
        if selection.index != interfaceIndex {
            interfaceIndex = selection.index
            zdpi_set_bound_interface(selection.index)
        }
        zdpi_ipv6_invalidate()
        if selection.name != interfaceName { interfaceName = selection.name }
        if selection.kind != network { network = selection.kind }
        if let gateway = selection.ipv4Gateway, gateway != ipv4Gateway {
            ipv4Gateway = gateway
        }

        guard isRunning else { return }
        guard identityChanged || realKindChanged || gatewayChanged else {
            // A newly visible gateway on the same interface is useful state,
            // but it is not a reason to restart the engine.
            if oldGateway == nil, let gateway = ipv4Gateway {
                Log.write("proxy: gateway \(gateway) via \(selection.name)")
            }
            return
        }

        var parts: [String] = []
        if realKindChanged {
            parts.append("network \(oldKind.rawValue) → \(selection.kind.rawValue)")
        }
        if identityChanged {
            var detail = "interface \(oldName ?? "—") → \(selection.name)"
            if selection.index != oldIndex { detail += " (idx \(oldIndex) → \(selection.index))" }
            parts.append(detail)
        }
        if gatewayChanged, let newGateway = selection.ipv4Gateway {
            parts.append("gateway \(oldGateway ?? "—") → \(newGateway)")
        }
        if let gateway = ipv4Gateway, !gatewayChanged {
            parts.append("gw \(gateway)")
        }
        Log.write("proxy: " + parts.joined(separator: ", "))

        let reason: String
        if identityChanged {
            reason = "interface \(selection.name)"
        } else if realKindChanged {
            reason = "network \(selection.kind.rawValue)"
        } else {
            reason = "gateway \(selection.ipv4Gateway ?? "—")"
        }
        scheduleRestart(reason: reason)
    }

    private func scheduleRestart(reason: String) {
        pendingRestart?.cancel()
        pendingRestart = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.5))
            guard !Task.isCancelled else { return }
            await self?.restart(reason: reason)
        }
    }
}

/// Keeps the app alive in the background by playing silence (mixed with
/// other audio, so music from other apps is not interrupted).
final class BackgroundKeepAlive {
    private var engine: AVAudioEngine?
    private var player: AVAudioPlayerNode?
    private var observers: [NSObjectProtocol] = []
    private(set) var isActive = false

    func start() throws {
        guard !isActive else { return }
        let session = AVAudioSession.sharedInstance()
        try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
        try session.setActive(true)

        let engine = AVAudioEngine()
        let player = AVAudioPlayerNode()
        guard let format = AVAudioFormat(standardFormatWithSampleRate: 22_050, channels: 1),
              let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 22_050) else { return }
        buffer.frameLength = 22_050 // zero-filled: one second of silence
        engine.attach(player)
        engine.connect(player, to: engine.mainMixerNode, format: format)
        player.volume = 0
        try engine.start()
        player.scheduleBuffer(buffer, at: nil, options: .loops)
        player.play()

        self.engine = engine
        self.player = player
        isActive = true
        observe()
    }

    func stop() {
        observers.forEach(NotificationCenter.default.removeObserver)
        observers.removeAll()
        player?.stop()
        engine?.stop()
        player = nil
        engine = nil
        isActive = false
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
    }

    private func observe() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: .main) { [weak self] note in
            guard let raw = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
                  AVAudioSession.InterruptionType(rawValue: raw) == .ended else { return }
            self?.restart()
        })
        observers.append(center.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: .main) { [weak self] _ in
            self?.restart()
        })
        observers.append(center.addObserver(forName: .AVAudioEngineConfigurationChange, object: nil, queue: .main) { [weak self] _ in
            self?.restart()
        })
    }

    private func restart() {
        guard isActive else { return }
        stop()
        try? start()
    }
}
