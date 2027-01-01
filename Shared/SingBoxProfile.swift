import Foundation

/// sing-box (≥ 1.12) profile for proxy mode.
///
/// Only hosts from the zapret lists (plus Discord voice ports) are sent to the
/// local engine; everything else goes direct. So if iOS ever suspends the app,
/// only YouTube/Discord stop working, not the whole internet.
///
/// sing-box sends destinations as IP addresses (no sniff override), so the
/// engine never has to resolve names itself; it reads the SNI from the
/// ClientHello for hostlist matching.
enum SingBoxProfile {
    static let remoteProfileURL = URL(string: "https://raw.githubusercontent.com/\(Links.repoOwner)/\(Links.repoName)/main/singbox/profile.json")!
    static let remoteRuleSetURL = "https://raw.githubusercontent.com/\(Links.repoOwner)/\(Links.repoName)/main/singbox/zapret-domains.json"

    /// Root domains always present in the rule-set. Any subdomain under them is
    /// collapsed to the root: `domain_suffix` already matches every subdomain,
    /// and clean roots avoid redundant/malformed entries.
    static let rootDomains = [
        "googlevideo.com",
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "ggpht.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "discord.com",
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "discord.media",
        "telegram.org",
        "t.me",
    ]

    /// `sing-box://import-remote-profile?url=…#name` — opens sing-box and adds an auto-updating profile.
    static var importURL: URL? {
        guard let encoded = remoteProfileURL.absoluteString.addingPercentEncoding(withAllowedCharacters: .alphanumerics) else { return nil }
        return URL(string: "sing-box://import-remote-profile?url=\(encoded)#Zapret")
    }

    /// Profile with the user's merged lists inlined (exported as a file).
    /// `activePort` is the port the local engine is actually listening on; when
    /// nil (e.g. before the proxy starts) the first/default port is used.
    static func localProfile(config: AppConfig, activePort: Int? = nil) -> Data {
        let files = ListStore.prepareEngineFiles(config: config)
        var suffixes = Set(rootDomains)
        for path in [files.google, files.general] {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            for domain in normalizedDomains(from: text) where domain != ListKind.general.placeholder && domain != ListKind.google.placeholder {
                suffixes.insert(domain)
            }
        }
        let ruleSet: [String: Any] = [
            "type": "inline",
            "tag": "zapret-domains",
            "rules": [["domain_suffix": suffixes.sorted()]],
        ]
        return make(port: activePort ?? EngineArgs.proxyPorts[0], dns: config.dns, ruleSet: ruleSet)
    }

    /// Normalises one list line: strips comments/`^`, lowercases, rejects
    /// malformed wildcard/path/whitespace entries, strips a leading `*.` or `.`
    /// and trailing dots.
    static func cleanDomain(_ raw: String) -> String? {
        var line = raw
        if let hash = line.firstIndex(of: "#") { line = String(line[..<hash]) }
        line = line.trimmingCharacters(in: .whitespacesAndNewlines)
        while line.hasPrefix("^") { line.removeFirst() }
        line = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !line.isEmpty else { return nil }
        guard !line.contains(where: { $0.isWhitespace }) else { return nil }
        for bad in ["/", "\\", "?", ":", "#"] where line.contains(bad) { return nil }
        if line.hasPrefix("*.") {
            line.removeFirst(2)
        } else if line.hasPrefix(".") {
            line.removeFirst()
        }
        while line.hasSuffix(".") { line.removeLast() }
        guard !line.isEmpty, !line.contains("*") else { return nil }
        let labels = line.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }
        for label in labels {
            guard let first = label.first, let last = label.last,
                  first != "-", last != "-",
                  label.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
            else { return nil }
        }
        return line
    }

    /// Collapses subdomains of well-known roots (YouTube/Google/Discord) to the
    /// clean root itself; other domains are returned unchanged.
    static func canonicalDomain(_ domain: String) -> String {
        for root in rootDomains where domain == root || domain.hasSuffix("." + root) {
            return root
        }
        return domain
    }

    /// Cleans, collapses and deduplicates all domain entries in a list text.
    static func normalizedDomains(from text: String) -> [String] {
        var out: [String] = []
        var seen = Set<String>()
        for raw in text.split(whereSeparator: { $0.isNewline }) {
            guard let clean = cleanDomain(String(raw)) else { continue }
            let domain = canonicalDomain(clean)
            if seen.insert(domain).inserted { out.append(domain) }
        }
        return out
    }

    /// Builds the typed sing-box 1.12 DNS servers for the selected preset.
    /// Every preset exposes both `dns-remote` (the resolver used for traffic)
    /// and `dns-local` (used as `route.default_domain_resolver`).
    private static func dnsServers(for dns: DNSPreset) -> [[String: Any]] {
        let local: [String: Any] = ["type": "local", "tag": "dns-local"]
        func doh(_ server: String) -> [[String: Any]] {
            [
                ["type": "https", "tag": "dns-remote", "server": server, "path": "/dns-query"],
                local,
            ]
        }
        switch dns {
        case .cloudflareDoH: return doh("1.1.1.1")
        case .googleDoH: return doh("8.8.8.8")
        case .quad9DoH: return doh("9.9.9.9")
        case .adguardDoH: return doh("94.140.14.14")
        case .cloudflarePlain:
            return [
                ["type": "udp", "tag": "dns-remote", "server": "1.1.1.1"],
                local,
            ]
        case .system:
            return [
                ["type": "local", "tag": "dns-remote"],
                local,
            ]
        }
    }

    static func make(port: Int, dns: DNSPreset, ruleSet: [String: Any]) -> Data {
        let outbounds: [[String: Any]] = [
            ["type": "direct", "tag": "direct"],
            ["type": "socks", "tag": "zapret", "server": "127.0.0.1", "server_port": port, "version": "5"],
        ]
        let rules: [[String: Any]] = [
            ["action": "sniff"],
            ["protocol": "dns", "action": "hijack-dns"],
            ["ip_version": 6, "action": "reject", "method": "drop"],
            ["protocol": "quic", "action": "reject", "method": "drop"],
            ["network": "udp", "port": 443, "action": "reject", "method": "drop"],
            ["ip_is_private": true, "outbound": "direct"],
            ["rule_set": ["zapret-domains"], "outbound": "zapret"],
            ["network": "udp", "port_range": ["50000:50100", "19294:19344"], "outbound": "zapret"],
        ]
        let profile: [String: Any] = [
            "log": ["level": "warn"],
            "dns": [
                "servers": dnsServers(for: dns),
                "final": "dns-remote",
                "strategy": "ipv4_only",
                "independent_cache": true,
            ],
            "inbounds": [[
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "mtu": 1400,
                "auto_route": true,
                "strict_route": false,
                "stack": "system",
            ]],
            "outbounds": outbounds,
            "route": [
                "rules": rules,
                "rule_set": [ruleSet],
                "final": "direct",
                "default_domain_resolver": "dns-local",
                "auto_detect_interface": true,
            ],
        ]
        return (try? JSONSerialization.data(withJSONObject: profile, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])) ?? Data()
    }

    /// Writes the local profile to a temporary file for the share sheet.
    static func exportFile(config: AppConfig, activePort: Int? = nil) -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Zapret-sing-box.json")
        try? localProfile(config: config, activePort: activePort).write(to: url, options: .atomic)
        return url
    }
}
