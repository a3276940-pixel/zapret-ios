import Darwin
import Foundation
import Network

/// A real network uplink (Wi-Fi, wired Ethernet, or cellular) that can carry
/// the engine's outbound connections without re-entering a system VPN tunnel.
struct UplinkInterface: Equatable {
    let kind: NetworkKind
    let index: UInt32
    let name: String
    /// IPv4 gateway of the physical interface, when the BSD routing table
    /// exposes one. May be `nil` while another VPN owns the default route.
    let ipv4Gateway: String?

    init(kind: NetworkKind, index: UInt32, name: String, ipv4Gateway: String? = nil) {
        self.kind = kind
        self.index = index
        self.name = name
        self.ipv4Gateway = ipv4Gateway
    }
}

/// Selects the underlying physical uplink from an `NWPath`.
///
/// When another app (for example sing-box) owns the default route, `NWPath`
/// describes the `utun` interface as `.other`. Binding the embedded engine to
/// that interface makes its outbound traffic enter the VPN again, so the proxy
/// cannot reach the network. Only real physical uplink interfaces are eligible
/// here; virtual interfaces are rejected by both type and name.
enum NetworkPathSelector {
    /// Prefixes of Darwin interfaces that never represent a physical uplink.
    private static let virtualPrefixes = [
        "utun", "ipsec", "lo0", "lo", "tap", "tun", "ppp", "awdl", "llw",
        "anpi", "bridge", "ap", "gif", "stf", "vlan", "iptap", "feth",
        "XHC", "wg",
    ]

    /// Physical uplink names on iOS/iPadOS. Kept broad (same family as the
    /// C engine's detector) so the selection is not tied to one device model:
    /// Wi-Fi/Ethernet (`en*`, `eth*`, `em*`, `wl*`, `wlan*`) and cellular
    /// (`pdp_ip*`, `wwan*`). Everything virtual is rejected by prefix.
    private static let physicalPrefixes = [
        "en", "pdp_ip", "wwan", "eth", "em", "wl", "wlan",
    ]

    /// Preferred order when more than one physical uplink is available.
    private static func priority(of type: NWInterface.InterfaceType) -> Int? {
        switch type {
        case .wiredEthernet: return 0
        case .wifi: return 1
        case .cellular: return 2
        default: return nil
        }
    }

    private static func networkKind(for type: NWInterface.InterfaceType) -> NetworkKind? {
        switch type {
        case .wiredEthernet, .wifi: return .wifi
        case .cellular: return .cellular
        default: return nil
        }
    }

    /// True for names known to be virtual/tunnel interfaces.
    static func isVirtual(name: String) -> Bool {
        guard !name.isEmpty else { return false }
        for prefix in virtualPrefixes where name.hasPrefix(prefix) {
            return true
        }
        return false
    }

    /// True only for real physical uplink names (`en*`, `pdp_ip*`) that are
    /// not in the virtual-interface list.
    static func isPhysical(name: String) -> Bool {
        guard !name.isEmpty, !isVirtual(name: name) else { return false }
        for prefix in physicalPrefixes where name.hasPrefix(prefix) {
            return true
        }
        return false
    }

    private static func candidate(for interface: NWInterface) -> (kind: NetworkKind, rank: Int)? {
        guard interface.index > 0,
              let kind = networkKind(for: interface.type),
              let rank = priority(of: interface.type),
              isPhysical(name: interface.name) else { return nil }
        return (kind: kind, rank: rank)
    }

    /// Returns the physical uplink for `path`, or `nil` when the path exposes
    /// only virtual/tunnel interfaces (never returns a `utun`).
    static func select(from path: NWPath) -> UplinkInterface? {
        let available = path.availableInterfaces
        let candidates: [(interface: NWInterface, kind: NetworkKind, rank: Int)] =
            available.compactMap { interface in
                guard let info = candidate(for: interface) else { return nil }
                return (interface: interface, kind: info.kind, rank: info.rank)
            }

        if let chosen = preferredCandidate(from: candidates, path: path) {
            return uplink(name: chosen.interface.name,
                          index: UInt32(chosen.interface.index),
                          kind: chosen.kind)
        }

        // A path that exposes only tunnel/virtual (or otherwise non-physical)
        // interfaces is ignored. Never return a utun (or any other virtual
        // interface): callers keep their previous physical binding instead.
        let exposesNoPhysicalName = !available.isEmpty
            && available.allSatisfy { !isPhysical(name: $0.name) }
        if exposesNoPhysicalName { return nil }

        // Last resort: enumerate BSD interfaces when the path lists no usable
        // physical candidate (for example an empty or unsupported-type path).
        // The fallback is restricted to en*/pdp_ip*.
        return scanPhysicalInterfaces()
    }

    private static func preferredCandidate(
        from candidates: [(interface: NWInterface, kind: NetworkKind, rank: Int)],
        path: NWPath
    ) -> (interface: NWInterface, kind: NetworkKind, rank: Int)? {
        // If the path itself explicitly uses a physical type, trust that first.
        if let used = candidates.first(where: { path.usesInterfaceType($0.interface.type) }) {
            return used
        }

        // Otherwise (normally while a VPN owns the default route) fall back to
        // the best available physical interface: wired > Wi-Fi > cellular.
        return candidates.min { lhs, rhs in
            lhs.rank != rhs.rank ? lhs.rank < rhs.rank : lhs.interface.index < rhs.interface.index
        }
    }

    private static func uplink(name: String, index: UInt32, kind: NetworkKind) -> UplinkInterface {
        let gateway = PhysicalRoute.inspect(interfaceName: name)?.ipv4Gateway
        return UplinkInterface(kind: kind, index: index, name: name, ipv4Gateway: gateway)
    }

    /// Last-resort enumeration via `getifaddrs` when the path lists no usable
    /// physical candidate. Only `en*` and `pdp_ip*` are considered; virtual
    /// interfaces are never returned.
    private static func scanPhysicalInterfaces() -> UplinkInterface? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return nil }
        defer { freeifaddrs(head) }

        struct Candidate {
            let name: String
            let index: UInt32
            let kind: NetworkKind
            let rank: Int
            var hasAddress: Bool
        }

        var candidates: [String: Candidate] = [:]
        var pointer = head
        while let current = pointer {
            defer { pointer = current.pointee.ifa_next }

            let flags = Int32(current.pointee.ifa_flags)
            guard flags & IFF_UP != 0,
                  flags & IFF_RUNNING != 0,
                  flags & IFF_LOOPBACK == 0 else { continue }

            let name = String(cString: current.pointee.ifa_name)
            guard isPhysical(name: name) else { continue }

            let kind: NetworkKind
            let rank: Int
            if name.hasPrefix("pdp_ip") || name.hasPrefix("wwan") {
                kind = .cellular
                rank = 2
            } else if name.hasPrefix("eth") || name.hasPrefix("em") {
                kind = .wifi
                rank = 0
            } else if name.hasPrefix("en") || name.hasPrefix("wl") || name.hasPrefix("wlan") {
                kind = .wifi
                rank = 1
            } else {
                continue
            }

            var hasAddress = false
            if let address = current.pointee.ifa_addr {
                hasAddress = address.pointee.sa_family == sa_family_t(AF_INET)
                    || address.pointee.sa_family == sa_family_t(AF_INET6)
            }

            if var candidate = candidates[name] {
                candidate.hasAddress = candidate.hasAddress || hasAddress
                candidates[name] = candidate
            } else {
                let index = if_nametoindex(name)
                guard index > 0 else { continue }
                candidates[name] = Candidate(name: name,
                                             index: index,
                                             kind: kind,
                                             rank: rank,
                                             hasAddress: hasAddress)
            }
        }

        let best = candidates.values
            .filter { $0.hasAddress }
            .min { lhs, rhs in
                lhs.rank != rhs.rank ? lhs.rank < rhs.rank : lhs.name < rhs.name
            }
        guard let best else { return nil }
        return uplink(name: best.name, index: best.index, kind: best.kind)
    }
}

/// IPv4 routing information for a physical uplink, obtained from the C engine
/// (`zdpi_ipv4_gateway`) which parses the real OS routing headers on Darwin or
/// `/proc/net/route` on Linux. This avoids hardcoding platform struct layouts
/// in Swift and works across iOS/iPadOS versions.
struct PhysicalRoute: Equatable {
    let interfaceName: String
    /// Best available IPv4 gateway; `nil` when no route is exposed or the
    /// routing table cannot be parsed.
    let ipv4Gateway: String?

    /// Returns `nil` only for virtual/unknown interfaces. For a physical
    /// interface the result is available with `ipv4Gateway == nil` when no
    /// gateway route exists.
    static func inspect(interfaceName: String) -> PhysicalRoute? {
        guard NetworkPathSelector.isPhysical(name: interfaceName),
              if_nametoindex(interfaceName) > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: 64)
        let found = interfaceName.withCString { name in
            buffer.withUnsafeMutableBufferPointer { ptr in
                zdpi_ipv4_gateway(name, ptr.baseAddress, Int32(ptr.count))
            }
        }
        let gateway = found != 0 ? String(cString: buffer) : nil
        return PhysicalRoute(interfaceName: interfaceName, ipv4Gateway: gateway)
    }

    static func ipv4Gateway(for interfaceName: String) -> String? {
        inspect(interfaceName: interfaceName)?.ipv4Gateway
    }
}
