import Darwin
import Foundation
import Network

/// A real network uplink (Wi-Fi, wired Ethernet, or cellular) that can carry
/// the engine's outbound connections without re-entering a system VPN tunnel.
struct UplinkInterface: Equatable {
    let kind: NetworkKind
    let index: UInt32
    let name: String
}

/// Selects the underlying physical uplink from an `NWPath`.
///
/// When another app (for example sing-box) owns the default route, `NWPath`
/// describes the `utun` interface as `.other`. Binding the embedded engine to
/// that interface makes its outbound traffic enter the VPN again, so the proxy
/// cannot reach the network. Only real uplink interface types are eligible
/// here; known virtual interfaces are rejected as a second line of defence.
enum NetworkPathSelector {
    /// Prefixes of Darwin interfaces that never represent a physical uplink.
    private static let virtualPrefixes = [
        "lo", "utun", "ipsec", "tap", "tun", "ppp", "awdl", "llw", "anpi",
        "bridge", "ap", "gif", "stf", "vlan", "iptap", "feth", "XHC", "wg",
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

    private static func isPhysical(name: String) -> Bool {
        guard !name.isEmpty else { return false }
        for prefix in virtualPrefixes where name.hasPrefix(prefix) {
            return false
        }
        return true
    }

    /// Returns the physical uplink for `path`, or `nil` when no physical
    /// interface is currently available.
    static func select(from path: NWPath) -> UplinkInterface? {
        let candidates: [(interface: NWInterface, kind: NetworkKind, rank: Int)] =
            path.availableInterfaces.compactMap { interface in
                guard interface.index > 0,
                      let kind = networkKind(for: interface.type),
                      let rank = priority(of: interface.type),
                      isPhysical(name: interface.name) else { return nil }
                return (interface: interface, kind: kind, rank: rank)
            }

        // If the path itself explicitly uses a physical type, trust that first.
        if let used = candidates.first(where: { path.usesInterfaceType($0.interface.type) }) {
            return UplinkInterface(kind: used.kind,
                                   index: UInt32(used.interface.index),
                                   name: used.interface.name)
        }

        // Otherwise (normally while a VPN owns the default route) fall back to
        // the best available physical interface: wired > Wi-Fi > cellular.
        if let best = candidates.min(by: { lhs, rhs in
            lhs.rank != rhs.rank ? lhs.rank < rhs.rank : lhs.interface.index < rhs.interface.index
        }) {
            return UplinkInterface(kind: best.kind,
                                   index: UInt32(best.interface.index),
                                   name: best.interface.name)
        }

        // Some VPN configurations hide the physical interface from the path's
        // list. Enumerate the BSD interfaces in that case instead of binding to
        // the tunnel or leaving the engine without an uplink.
        return scanPhysicalInterfaces()
    }

    /// Last-resort enumeration via `getifaddrs` for configurations where
    /// `NWPath.availableInterfaces` contains only the tunnel interface.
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
            if name.hasPrefix("en") {
                kind = .wifi
                rank = 1
            } else if name.hasPrefix("pdp_ip") {
                kind = .cellular
                rank = 2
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
        return UplinkInterface(kind: best.kind, index: best.index, name: best.name)
    }
}
