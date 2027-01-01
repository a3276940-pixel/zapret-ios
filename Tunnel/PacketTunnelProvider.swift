import CoreTelephony
import Foundation
import Network
import NetworkExtension

/// tun (iOS) → hev-socks5-tunnel (lwIP) → 127.0.0.1 SOCKS5 → byedpi (desync) → Internet
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let engine = EngineRunner()
    private let controlQueue = DispatchQueue(label: "zapret.tunnel.control")
    private var hevThread: Thread?
    private var pathMonitor: NWPathMonitor?
    private var pendingNetworkChange: DispatchWorkItem?
    private var listsTimer: DispatchSourceTimer?

    private var config = AppConfig()
    private var network: NetworkKind = .other
    private var interfaceName: String?
    private var interfaceIndex: UInt32 = 0
    private var ipv4Gateway: String?
    private var hasAttachedUplink = false
    /// Physical uplink snapshot the running engine was launched with.
    private var engineUplink: UplinkInterface?
    private var startedAt = Date()
    private var restarts = 0
    private var lastError: String?
    private var enginePort = EngineArgs.tunnelPort
    private var activeStrategyID = StrategyCatalog.defaultWifi

    // MARK: - Lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Log.rotateIfNeeded(Paths.engineLog, limit: 1024 * 1024)
        Log.rotateIfNeeded(Paths.hevLog, limit: 1024 * 1024)
        zdpi_redirect_stderr(Paths.engineLog.path)

        config = ConfigStore.load()
        interfaceName = nil
        interfaceIndex = 0
        ipv4Gateway = nil
        hasAttachedUplink = false
        engineUplink = nil
        if let uplink = PacketTunnelProvider.currentUplink() {
            network = uplink.kind
            interfaceName = uplink.name
            interfaceIndex = uplink.index
            ipv4Gateway = uplink.ipv4Gateway
            hasAttachedUplink = true
            // Bind outbound engine sockets to the physical uplink before the
            // engine starts, even before the path monitor's first callback.
            zdpi_set_bound_interface(uplink.index)
            zdpi_ipv6_invalidate()
        } else {
            network = .other
        }
        startedAt = Date()
        Log.write("start: v\(AppIdentity.appVersion) (\(AppIdentity.buildNumber)), network=\(network.rawValue), iface=\(interfaceName ?? "—"), group=\(AppIdentity.appGroupID), shared=\(Paths.hasSharedContainer)")

        setTunnelNetworkSettings(makeNetworkSettings()) { [weak self] error in
            guard let self else { return }
            if let error {
                Log.write("setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.controlQueue.async {
                do {
                    try self.startEngine()
                    try self.startTun2Socks()
                    self.startPathMonitor()
                    self.scheduleListsUpdates()
                    Log.write("tunnel is up, strategy=\(self.activeStrategyID)")
                    completionHandler(nil)
                } catch {
                    Log.write("start failed: \(error.localizedDescription)")
                    self.lastError = error.localizedDescription
                    self.engine.stop()
                    completionHandler(error)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Log.write("stop: reason=\(reason.rawValue)")
        pendingNetworkChange?.cancel()
        pendingNetworkChange = nil
        engineUplink = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        listsTimer?.cancel()
        listsTimer = nil
        controlQueue.async {
            hev_socks5_tunnel_quit()
            self.engine.stop()
            completionHandler()
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        // Sockets may be stale after a long sleep; let the path monitor decide.
    }

    // MARK: - App messages

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let request = try? JSONDecoder().decode(TunnelRequest.self, from: messageData) else {
            completionHandler?(nil)
            return
        }
        switch request.command {
        case .status:
            completionHandler?(try? JSONEncoder().encode(status()))
        case .reload:
            controlQueue.async {
                self.reload()
                completionHandler?(try? JSONEncoder().encode(self.status()))
            }
        }
    }

    private func status() -> TunnelStatus {
        var tx = 0, txb = 0, rx = 0, rxb = 0
        hev_socks5_tunnel_stats(&tx, &txb, &rx, &rxb)
        return TunnelStatus(network: network,
                            radio: PacketTunnelProvider.radioTechnology(),
                            strategyID: activeStrategyID,
                            engineRunning: engine.isRunning,
                            startedAt: startedAt,
                            txBytes: UInt64(txb),
                            rxBytes: UInt64(rxb),
                            restarts: restarts,
                            lastError: lastError)
    }

    private func reload() {
        let old = config
        config = ConfigStore.load()
        Log.write("reload requested")
        let needsNetworkSettings = old.dns != config.dns || old.ipv6 != config.ipv6
        if needsNetworkSettings {
            let sem = DispatchSemaphore(value: 0)
            setTunnelNetworkSettings(makeNetworkSettings()) { error in
                if let error { Log.write("network settings update failed: \(error.localizedDescription)") }
                sem.signal()
            }
            _ = sem.wait(timeout: .now() + 10)
        }
        restartEngine(reason: "config reload")
    }

    // MARK: - Engine

    /// - Parameter ports: candidate ports. On first start any free port from the
    ///   range is fine; on restart tun2socks is already bound to `enginePort`.
    private func startEngine(ports: [Int] = Array(EngineArgs.tunnelPortRange)) throws {
        // Re-apply the physical-interface binding on every launch so outbound
        // engine sockets can never loop back into a utun/VPN tunnel.
        if interfaceIndex != 0 {
            zdpi_set_bound_interface(interfaceIndex)
        }
        zdpi_ipv6_invalidate()
        let strategy = StrategyCatalog.strategy(id: config.strategyID(for: network), config: config)
        let files = ListStore.prepareEngineFiles(config: config)
        var lastFailure: Error?
        for port in ports {
            let args = EngineArgs.build(config: config, strategy: strategy, files: files, port: port)
            do {
                try engine.start(args: args)
                enginePort = port
                activeStrategyID = strategy.id
                lastError = nil
                engineUplink = uplinkSnapshot()
                Log.write("engine: strategy=\(strategy.id) network=\(network.rawValue) port=\(port)")
                if config.verboseLog { Log.write("engine args: " + args.joined(separator: " ")) }
                return
            } catch EngineRunner.EngineError.exited(-5) {
                lastFailure = EngineRunner.EngineError.exited(-5)
                usleep(200_000)
                continue
            } catch {
                lastFailure = error
                break
            }
        }
        throw lastFailure ?? EngineRunner.EngineError.timeout
    }

    private func restartEngine(reason: String) {
        engine.stop()
        do {
            // Same port every attempt: tun2socks keeps pointing at it.
            try startEngine(ports: Array(repeating: enginePort, count: 5))
            restarts += 1
            Log.write("engine restarted (\(reason))")
        } catch {
            lastError = error.localizedDescription
            Log.write("engine restart failed: \(error.localizedDescription)")
        }
    }

    // MARK: - tun2socks

    private var tunnelFileDescriptor: Int32? {
        // KVC on packetFlow ("socket.fileDescriptor") can throw an ObjC
        // exception on newer iOS, so scan for the utun control socket instead.
        let fd = zapret_find_tun_fd()
        return fd >= 0 ? fd : nil
    }

    private func startTun2Socks() throws {
        guard let fd = tunnelFileDescriptor else {
            throw NSError(domain: "Zapret", code: 1, userInfo: [NSLocalizedDescriptionKey: "Не найден дескриптор utun"])
        }
        let yaml = """
        tunnel:
          mtu: 1500
        socks5:
          port: \(enginePort)
          address: 127.0.0.1
          udp: 'udp'
          udp-address: 127.0.0.1
        misc:
          task-stack-size: 24576
          tcp-buffer-size: 4096
          max-session-count: 1200
          connect-timeout: 10000
          tcp-read-write-timeout: 300000
          udp-read-write-timeout: 60000
          log-file: \(Paths.hevLog.path)
          log-level: \(config.verboseLog ? "info" : "warn")
        """
        let thread = Thread {
            let data = Array(yaml.utf8)
            let code = data.withUnsafeBufferPointer { buf in
                hev_socks5_tunnel_main_from_str(buf.baseAddress, UInt32(buf.count), fd)
            }
            Log.write("tun2socks exited with code \(code)")
        }
        thread.name = "zapret.tun2socks"
        thread.stackSize = 1 << 20
        thread.qualityOfService = .userInitiated
        thread.start()
        hevThread = thread
    }

    // MARK: - Network settings

    private func makeNetworkSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = 1500

        let v4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        v4.includedRoutes = [NEIPv4Route.default()]
        v4.excludedRoutes = [
            ("10.0.0.0", "255.0.0.0"),
            ("100.64.0.0", "255.192.0.0"),
            ("127.0.0.0", "255.0.0.0"),
            ("169.254.0.0", "255.255.0.0"),
            ("172.16.0.0", "255.240.0.0"),
            ("192.168.0.0", "255.255.0.0"),
            ("224.0.0.0", "240.0.0.0"),
        ].map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) }
        settings.ipv4Settings = v4

        if config.ipv6 {
            let v6 = NEIPv6Settings(addresses: ["fd66:f83a:c650::1"], networkPrefixLengths: [120])
            v6.includedRoutes = [NEIPv6Route.default()]
            v6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
                NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8),
            ]
            settings.ipv6Settings = v6
        }

        let preset = config.dns
        if let url = preset.dohURL {
            let doh = NEDNSOverHTTPSSettings(servers: preset.servers)
            doh.serverURL = url
            doh.matchDomains = [""]
            settings.dnsSettings = doh
        } else if !preset.servers.isEmpty {
            let dns = NEDNSSettings(servers: preset.servers)
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }
        return settings
    }

    // MARK: - Network changes (Wi-Fi ⇄ cellular)

    private func startPathMonitor() {
        let monitor = Network.NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            self?.handlePath(path)
        }
        monitor.start(queue: controlQueue)
        pathMonitor = monitor
    }

    private func handlePath(_ path: Network.NWPath) {
        guard path.status == .satisfied else { return }
        // Ignore paths that expose only a tunnel/virtual interface (our own
        // utun, sing-box utun7/utun8, ipsec, lo0, bridge, ...). Never map them
        // to .other and never restart the engine for them.
        guard let selection = NetworkPathSelector.select(from: path) else { return }

        let oldKind = network
        let oldName = interfaceName
        let oldIndex = interfaceIndex
        let oldGateway = ipv4Gateway

        if !hasAttachedUplink {
            // First physical selection: bind it for new sockets and update
            // the strategy/UI state. Do not restart a running engine unless
            // its launched strategy was chosen for a different kind.
            hasAttachedUplink = true
            network = selection.kind
            interfaceName = selection.name
            interfaceIndex = selection.index
            ipv4Gateway = selection.ipv4Gateway
            zdpi_set_bound_interface(selection.index)
            zdpi_ipv6_invalidate()
            let strategyMismatch = config.strategyID(for: oldKind)
                != config.strategyID(for: selection.kind)
            if strategyMismatch {
                Log.write("network changed: \(oldKind.rawValue) → \(selection.kind.rawValue), iface=\(selection.name)")
                scheduleEngineRestart(reason: "network \(selection.kind.rawValue)")
            } else {
                engineUplink = uplinkSnapshot()
            }
            return
        }

        let identityChanged = selection.name != oldName || selection.index != oldIndex
        let kindChanged = selection.kind != oldKind
        let realKindChanged = kindChanged && oldKind != .other
        // Ignore nil gateway (route hidden while a VPN owns the default
        // route); only a known gateway changing to another known gateway is
        // a real physical/route change.
        let gatewayChanged = oldGateway != nil
            && selection.ipv4Gateway != nil
            && oldGateway != selection.ipv4Gateway

        // Keep binding and state current for new sockets immediately.
        if identityChanged {
            interfaceName = selection.name
            interfaceIndex = selection.index
            ipv4Gateway = selection.ipv4Gateway
            zdpi_set_bound_interface(selection.index)
        } else if let gateway = selection.ipv4Gateway, gateway != ipv4Gateway {
            ipv4Gateway = gateway
        }
        if selection.kind != network { network = selection.kind }
        // Let the C IPv6 route detector refresh after a physical path change.
        zdpi_ipv6_invalidate()

        // Restart only for a real physical interface or IPv4 route change.
        guard identityChanged || gatewayChanged else {
            // A newly visible gateway is useful state, not a restart reason.
            if oldGateway == nil, let gateway = ipv4Gateway {
                engineUplink = uplinkSnapshot()
                Log.write("network: gateway \(gateway) via \(selection.name)")
            }
            return
        }

        // Ignore a flap that already returned to what the engine is using.
        if let running = engineUplink,
           let current = uplinkSnapshot(),
           !current.physicalRouteDiffers(from: running) {
            pendingNetworkChange?.cancel()
            pendingNetworkChange = nil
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
        Log.write("network changed: " + parts.joined(separator: ", "))

        let reason: String
        if identityChanged {
            reason = "interface \(selection.name)"
        } else {
            reason = "gateway \(selection.ipv4Gateway ?? "—")"
        }
        scheduleEngineRestart(reason: reason)
    }

    private func uplinkSnapshot() -> UplinkInterface? {
        guard interfaceIndex != 0, let name = interfaceName else { return nil }
        return UplinkInterface(kind: network, index: interfaceIndex,
                               name: name, ipv4Gateway: ipv4Gateway)
    }

    private func scheduleEngineRestart(reason: String) {
        pendingNetworkChange?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            // Path may have flapped back while waiting; only restart when the
            // physical uplink the running engine uses really differs.
            if let running = self.engineUplink,
               let current = self.uplinkSnapshot(),
               !current.physicalRouteDiffers(from: running) {
                return
            }
            // Restart on a real physical/gateway change: the per-IP strategy
            // cache learned on another network (other DPI) is not valid here.
            self.restartEngine(reason: reason)
        }
        pendingNetworkChange = work
        // 600 ms debounce: coalesce bursty NWPathMonitor updates.
        controlQueue.asyncAfter(deadline: .now() + .milliseconds(600), execute: work)
    }

    static func currentUplink() -> UplinkInterface? {
        NetworkPathSelector.currentUplink()
    }

    static func currentNetworkKind() -> NetworkKind {
        currentUplink()?.kind ?? .other
    }

    static func radioTechnology() -> String? {
        let info = CTTelephonyNetworkInfo()
        guard let tech = info.serviceCurrentRadioAccessTechnology?.values.first else { return nil }
        if #available(iOS 14.1, *) {
            if tech == CTRadioAccessTechnologyNR || tech == CTRadioAccessTechnologyNRNSA { return "5G" }
        }
        switch tech {
        case CTRadioAccessTechnologyLTE: return "LTE"
        case CTRadioAccessTechnologyWCDMA, CTRadioAccessTechnologyHSDPA, CTRadioAccessTechnologyHSUPA,
             CTRadioAccessTechnologyCDMAEVDORev0, CTRadioAccessTechnologyCDMAEVDORevA,
             CTRadioAccessTechnologyCDMAEVDORevB, CTRadioAccessTechnologyeHRPD:
            return "3G"
        case CTRadioAccessTechnologyEdge, CTRadioAccessTechnologyGPRS, CTRadioAccessTechnologyCDMA1x:
            return "2G"
        default: return nil
        }
    }

    // MARK: - Lists auto-update

    private func scheduleListsUpdates() {
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + 20, repeating: 6 * 3600)
        timer.setEventHandler { [weak self] in
            guard let self, self.config.listsAutoUpdate, ListStore.isStale else { return }
            Task {
                let result = await ListStore.updateFromUpstream()
                switch result {
                case .success(let n):
                    Log.write("lists updated (\(n) files)")
                    self.controlQueue.async { self.restartEngine(reason: "lists updated") }
                case .failure(let error):
                    Log.write("lists update failed: \(error.localizedDescription)")
                }
            }
        }
        timer.resume()
        listsTimer = timer
    }
}
