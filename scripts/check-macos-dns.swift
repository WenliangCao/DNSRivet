// Read-only lifecycle checks for a Mac with a stable default route.
// Run with `swift scripts/check-macos-dns.swift` for usage.
import Foundation
import SystemConfiguration

struct CheckError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

struct Service: Codable, Equatable {
    var name: String
    var enabled: Bool
    var servers: [String]  // Empty means the service has no explicit DNS addresses.
}

struct Snapshot: Codable, Equatable {
    var location: String
    var services: [String: Service]
    var global: [String]

    // Only services exposed to networksetup participate. SystemConfiguration
    // can also list internal services that DNSRivet never attempts to modify.
    static func capture() throws -> Snapshot {
        let task = Process(), output = Pipe()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        task.arguments = ["-listallnetworkservices"]
        task.standardOutput = output
        try task.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationStatus == 0, let text = String(data: data, encoding: .utf8) else {
            throw CheckError("Cannot list network services")
        }
        let names = text.split(separator: "\n").dropFirst()
        let label = "DNSRivet lifecycle check" as CFString
        guard let prefs = SCPreferencesCreate(nil, label, nil),
              let set = SCNetworkSetCopyCurrent(prefs),
              let location = SCNetworkSetGetSetID(set),
              let members = SCNetworkSetCopyServices(set) as? [SCNetworkService],
              let store = SCDynamicStoreCreate(nil, label, nil, nil),
              let dns = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString)
                as? [String: Any],
              let global = dns[kSCPropNetDNSServerAddresses as String] as? [String], !global.isEmpty
        else { throw CheckError("Cannot read the current network location and global DNS") }

        var services = [String: Service]()
        for line in names {
            let enabled = !line.hasPrefix("*")
            let name = String(enabled ? line : line.dropFirst())
            let matches = members.filter { SCNetworkServiceGetName($0) as String? == name }
            guard matches.count == 1, let service = matches.first,
                  let id = SCNetworkServiceGetServiceID(service) as String?, services[id] == nil,
                  SCNetworkServiceGetEnabled(service) == enabled,
                  let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS),
                  SCNetworkProtocolGetEnabled(proto)
            else { throw CheckError("Ambiguous or unavailable DNS configuration for \(name)") }
            let config = SCNetworkProtocolGetConfiguration(proto) as? [String: Any]
            let raw = config?[kSCPropNetDNSServerAddresses as String]
            guard let servers = (raw ?? [String]()) as? [String] else {
                throw CheckError("Invalid DNS address list for \(name)")
            }
            services[id] = Service(name: name, enabled: enabled, servers: servers)
        }
        guard services.values.contains(where: { $0.enabled }) else {
            throw CheckError("No enabled service to check")
        }
        return Snapshot(location: location as String, services: services, global: global)
    }

    // Adjust only the expected display name. Keep the original service ID,
    // enabled state, DNS list and all other snapshot checks intact.
    func renamed(from oldName: String, to newName: String) throws -> Snapshot {
        let matches = services.filter { $0.value.name == oldName }
        guard matches.count == 1, let id = matches.first?.key, !newName.isEmpty,
              !services.values.contains(where: { $0.name == newName }) else {
            throw CheckError("Expected one original service and an unused new name")
        }
        var expected = self
        expected.services[id]?.name = newName
        return expected
    }

    // Trust only the replacement's own pre-adoption settings. All surviving
    // IDs, their original DNS lists and the global resolver come from before.
    func replaced(_ name: String, in observed: Snapshot, keepingAs newName: String?) throws -> Snapshot {
        let originals = services.filter { $0.value.name == name }
        let additions = observed.services.filter { services[$0.key] == nil }
        guard location == observed.location, originals.count == 1, let (oldID, old) = originals.first,
              additions.count == 1, let (id, replacement) = additions.first,
              replacement.name == name, replacement.enabled, !replacement.servers.isEmpty,
              !replacement.servers.contains("127.0.0.1"), replacement.servers != old.servers
        else { throw CheckError("Expected one new same-name service with distinct manual DNS before takeover") }

        var expected = self
        if let newName {
            expected = try renamed(from: name, to: newName)
        } else {
            expected.services.removeValue(forKey: oldID)
        }
        expected.services[id] = replacement
        guard expected.services.keys == observed.services.keys,
              expected.services.allSatisfy({ key, service in
                  observed.services[key]?.name == service.name && observed.services[key]?.enabled == service.enabled
              }) else { throw CheckError("Unexpected service change during replacement") }
        return expected
    }

    func verify(_ current: Snapshot, takeover: String?) throws {
        guard location == current.location else { throw CheckError("Network location ID changed") }
        guard services.keys == current.services.keys else {
            throw CheckError("Network service IDs changed, check for removal or same-name replacement")
        }
        for (id, var expected) in services {
            if let address = takeover, expected.enabled { expected.servers = [address] }
            guard expected == current.services[id] else {
                throw CheckError("Service name, enabled state or ordered DNS differs for \(expected.name)")
            }
        }
        guard current.global == (takeover.map { [$0] } ?? global) else {
            throw CheckError("Effective global DNS differs")
        }
    }
}

func selfTest() throws {
    let original = Snapshot(location: "home", services: [
        "wifi": Service(name: "Wi-Fi", enabled: true, servers: []),
        "lan": Service(name: "LAN", enabled: true, servers: ["192.0.2.1", "192.0.2.2"]),
        "usb": Service(name: "USB", enabled: false, servers: ["192.0.2.3"]),
    ], global: ["192.0.2.1"])
    let address = "127.0.0.1"
    var active = original
    active.services["wifi"]?.servers = [address]
    active.services["lan"]?.servers = [address]
    active.global = [address]
    try original.verify(original, takeover: nil)
    try original.verify(active, takeover: address)

    func reject(_ snapshot: Snapshot, expected: Snapshot = original, takeover: String? = nil,
                _ edit: (inout Snapshot) -> Void) throws {
        var changed = snapshot
        edit(&changed)
        do { try expected.verify(changed, takeover: takeover) }
        catch is CheckError { return }
        throw CheckError("Accepted an incorrect DNS snapshot")
    }
    try reject(original) { $0.location = "other" }
    try reject(original) { $0.services["new"] = $0.services.removeValue(forKey: "lan") }
    try reject(original) { $0.services["wifi"]?.name = "Renamed" }
    var renamed = original
    renamed.services["lan"]?.name = "Renamed"
    let expected = try original.renamed(from: "LAN", to: "Renamed")
    try expected.verify(renamed, takeover: nil)
    try reject(renamed, expected: expected) { $0.services["new"] = $0.services.removeValue(forKey: "lan") }
    try reject(renamed, expected: expected) { $0.services["lan"]?.servers.reverse() }
    try reject(renamed, expected: expected) { $0.services["usb"]?.enabled = true }
    for newName in [nil, "Renamed"] {
        var observed = active, restored = original
        let replacement = Service(name: "LAN", enabled: true, servers: ["192.0.2.8", "192.0.2.9"])
        if let newName {
            observed.services["lan"]?.name = newName
            restored.services["lan"]?.name = newName
        } else {
            observed.services.removeValue(forKey: "lan")
            restored.services.removeValue(forKey: "lan")
        }
        observed.services["new"] = replacement
        restored.services["new"] = replacement
        let expected = try original.replaced("LAN", in: observed, keepingAs: newName)
        try expected.verify(restored, takeover: nil)
        try reject(restored, expected: expected) { $0.services["new"]?.servers = ["192.0.2.1", "192.0.2.2"] }
        try reject(restored, expected: expected) { $0.services["new"]?.servers.reverse() }
        try reject(restored, expected: expected) { $0.services["wifi"]?.servers = [address] }
        var extra = observed
        extra.services.removeValue(forKey: "usb")
        guard (try? original.replaced("LAN", in: extra, keepingAs: newName)) == nil else {
            throw CheckError("Accepted an unrelated service removal")
        }
        observed.services["new"]?.servers = [address]
        guard (try? original.replaced("LAN", in: observed, keepingAs: newName)) == nil else {
            throw CheckError("Accepted a replacement snapshot after watchdog adoption")
        }
    }
    try reject(original) { $0.services["wifi"]?.servers = ["192.0.2.1"] }
    try reject(original) { $0.services["lan"]?.servers.reverse() }
    try reject(active, takeover: address) { $0.services["usb"]?.servers = [address] }
    try reject(active, takeover: address) { $0.services["lan"]?.servers.append("192.0.2.2") }
    try reject(active, takeover: address) { $0.global = original.global }
}

func readSnapshot(_ path: String) throws -> Snapshot {
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    return try JSONDecoder().decode(Snapshot.self, from: data)
}

do {
    let args = Array(CommandLine.arguments.dropFirst())
    if args == ["snapshot"] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(Snapshot.capture())
        print(String(decoding: data, as: UTF8.self))
    } else if args == ["self-test"] {
        try selfTest()
        print("Snapshot comparison checks passed")
    } else if (args.count == 3 && args[0] == "active") || (args.count == 2 && args[0] == "restored")
                || (args.count == 4 && args[0] == "restored-renamed")
                || ((4...5).contains(args.count) && args[0] == "restored-replaced") {
        var before = try readSnapshot(args[1])
        if args[0] == "restored-renamed" {
            before = try before.renamed(from: args[2], to: args[3])
        } else if args[0] == "restored-replaced" {
            before = try before.replaced(args[3], in: readSnapshot(args[2]), keepingAs: args.count == 5 ? args[4] : nil)
        }
        let current = try Snapshot.capture()
        try before.verify(current, takeover: args[0] == "active" ? args[2] : nil)
        print("Verified \(args[0]) DNS for \(current.services.count) services and the global resolver")
    } else {
        throw CheckError("Usage: swift scripts/check-macos-dns.swift snapshot | active BEFORE IP | restored BEFORE | restored-renamed BEFORE OLD_NAME NEW_NAME | restored-replaced BEFORE OBSERVED NAME [NEW_NAME] | self-test")
    }
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
