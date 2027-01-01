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
    /// Physical uplink the currently running engine was launched with.
    @ObservationIgnored private var engineUplink: UplinkInterface?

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
        pendingRestart?.cancel()
        pendingRestart = nil
        // Resolve and bind the physical uplink before launching the engine so
        // IP_BOUND_IF is set even if NWPathMonitor has not delivered its first
        // callback yet. Never binds a virtual/tunnel interface.
        let resolved = await Task.detached { () -> UplinkInterface? in
            NetworkPathSelector.currentUplink()
        }.value
        if let resolved {
            adoptUplink(resolved)
        }
        Log.write("proxy: start: v\(AppIdentity.appVersion) (\(AppIdentity.buildNumber)), network=\(network.rawValue), iface=\(interfaceName ?? "—"), port=\(config.proxyPort), group=\(AppIdentity.appGroupID), shared=\(Paths.hasSharedContainer)")
        zdpi_ipv6_invalidate()
        Log.rotateIfNeeded(Paths.engineLog, limit: 1024 * 1024)
        zdpi_redirect_stderr(Paths.engineLog.path)
        do {
            try await launchEngine()
            keepAlive.start(audioEnabled: config.keepAliveAudio)
            startedAt = Date()
            state = .running
        } catch {
            Log.write("proxy: start failed: \(error.localizedDescription)")
            state = .failed(error.localizedDescription)
        }
    }

    func stop() async {
        pendingRestart?.cancel()
        pendingRestart = nil
        engineUplink = nil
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
            keepAlive.setAudioEnabled(config.keepAliveAudio)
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
            Log.write("proxy: engine restart failed (\(reason)): \(error.localizedDescription)")
            state = .failed(error.localizedDescription)
        }
    }

    private func launchEngine() async throws {
        // Re-apply the physical-interface binding on every launch so engine
        // restarts always inherit the current uplink.
        if interfaceIndex != 0 {
            zdpi_set_bound_interface(interfaceIndex)
        }
        zdpi_ipv6_invalidate()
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
            engineUplink = uplinkSnapshot()
            Log.write("proxy: engine on 127.0.0.1:\(port), strategy=\(strategy.id), network=\(network.rawValue), iface=\(interfaceName ?? "—")")
            if config.verboseLog {
                Log.write("proxy: engine args: " + args.joined(separator: " "))
            }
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
        // or a path exposing only utun/ipsec/lo0/bridge/...). Ignore the
        // update entirely and keep the previous binding: binding to a virtual
        // tunnel would route the engine's own traffic back into the VPN, and
        // it must never be recorded or logged as a network change
        // (e.g. wifi -> other).
        guard let selection else { return }

        let oldName = interfaceName
        let oldIndex = interfaceIndex
        let oldKind = network
        let oldGateway = ipv4Gateway

        if !hasAttachedUplink {
            // First physical selection. Bind it for new sockets and update
            // the strategy/UI state without tearing down a running engine.
            // If start() could not resolve an uplink yet, only restart when
            // the launched strategy belongs to a different network kind.
            adoptUplink(selection)
            if isRunning {
                var message = "proxy: uplink \(selection.name) (\(selection.kind.rawValue))"
                if let gateway = ipv4Gateway { message += ", gw \(gateway)" }
                Log.write(message)
                let strategyMismatch = config.strategyID(for: oldKind)
                    != config.strategyID(for: selection.kind)
                if strategyMismatch {
                    scheduleRestart(reason: "network \(selection.kind.rawValue)")
                } else {
                    engineUplink = uplinkSnapshot()
                }
            }
            return
        }

        let identityChanged = selection.name != oldName || selection.index != oldIndex
        let kindChanged = selection.kind != oldKind
        let realKindChanged = kindChanged && oldKind != .other
        // Only a known gateway changing to a different known gateway is a
        // real change. Route-table absence (nil) while a VPN owns the default
        // route is not a gateway change and must not cause restarts.
        let gatewayChanged = oldGateway != nil
            && selection.ipv4Gateway != nil
            && oldGateway != selection.ipv4Gateway

        // Keep the physical binding and strategy/UI state current for new
        // sockets immediately.
        if identityChanged {
            interfaceIndex = selection.index
            interfaceName = selection.name
            zdpi_set_bound_interface(selection.index)
            // A different physical interface always adopts its own route
            // state (even when no gateway is exposed yet).
            ipv4Gateway = selection.ipv4Gateway
        } else if let gateway = selection.ipv4Gateway, gateway != ipv4Gateway {
            ipv4Gateway = gateway
        }
        if selection.kind != network { network = selection.kind }
        zdpi_ipv6_invalidate()

        guard isRunning else { return }

        // Restart only for a real physical interface or IPv4 route change.
        // Kind-only changes on the same interface are state updates; virtual
        // tunnel updates never reach here because select() returns nil.
        guard identityChanged || gatewayChanged else {
            // A newly visible gateway on the same interface is useful state,
            // but it is not a reason to restart the engine.
            if oldGateway == nil, let gateway = ipv4Gateway {
                engineUplink = uplinkSnapshot()
                Log.write("proxy: gateway \(gateway) via \(selection.name)")
            }
            return
        }

        // Compare against the physical uplink the running engine was actually
        // launched with: a quick en0 -> pdp_ip0 -> en0 flap inside the debounce
        // window must not restart an engine that is still on en0.
        if let running = engineUplink,
           let current = uplinkSnapshot(),
           !current.physicalRouteDiffers(from: running) {
            pendingRestart?.cancel()
            pendingRestart = nil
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
        } else {
            reason = "gateway \(selection.ipv4Gateway ?? "—")"
        }
        scheduleRestart(reason: reason)
    }

    private func adoptUplink(_ selection: UplinkInterface) {
        hasAttachedUplink = true
        interfaceIndex = selection.index
        interfaceName = selection.name
        network = selection.kind
        ipv4Gateway = selection.ipv4Gateway
        // Applies to new connections immediately, no restart required.
        zdpi_set_bound_interface(selection.index)
        zdpi_ipv6_invalidate()
    }

    private func uplinkSnapshot() -> UplinkInterface? {
        guard interfaceIndex != 0, let name = interfaceName else { return nil }
        return UplinkInterface(kind: network, index: interfaceIndex,
                               name: name, ipv4Gateway: ipv4Gateway)
    }

    private func scheduleRestart(reason: String) {
        pendingRestart?.cancel()
        pendingRestart = Task { [weak self] in
            // 600 ms debounce: coalesce bursty NWPathMonitor updates.
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            await self?.performScheduledRestart(reason: reason)
        }
    }

    private func performScheduledRestart(reason: String) async {
        guard isRunning else { return }
        // Path may have flapped back while waiting; only restart when the
        // current physical interface/route still differs from the engine's.
        if let running = engineUplink,
           let current = uplinkSnapshot(),
           !current.physicalRouteDiffers(from: running) {
            return
        }
        await restart(reason: reason)
    }
}
