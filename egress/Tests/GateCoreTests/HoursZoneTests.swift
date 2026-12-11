import Foundation
import Testing
@testable import GateCore

/// Stand-in 5.3 (S3): hours are two digits each; an optional IANA zone, only with hours, decides the hour.
struct HoursZoneTests {
    func grant(hours: String?, tz: String?) -> Grant {
        var g = Grant(name: "K", value: "pv_" + UUID().uuidString, hosts: ["api.example.test"])
        g.hours = hours; g.hoursTZ = tz
        return g
    }
    func starts(_ g: Grant) -> Bool { (try? Gate(grants: [g])) != nil }

    @Test func badHoursOrZonesStopTheGate() {
        #expect(starts(grant(hours: "09-17", tz: nil)))
        #expect(starts(grant(hours: "22-06", tz: "Europe/Belgrade")))
        for h in ["9-17", "09-7", "09:00-17:00", "25-01", "09-09", "x"] { #expect(!starts(grant(hours: h, tz: nil)), "\(h)") }
        #expect(!starts(grant(hours: "09-17", tz: "Mars/Olympus")), "an unknown zone")
        #expect(!starts(grant(hours: nil, tz: "Europe/Belgrade")), "a zone without hours")
    }

    @Test func theZoneDecidesTheHour() throws {
        // 2026-10-29 12:00 UTC is 13:00 in Belgrade and 05:00 in Los Angeles (both on winter time by then).
        let noon = Date(timeIntervalSince1970: 1_793_275_200)
        let gate = try Gate(grants: [grant(hours: "09-17", tz: "America/Los_Angeles")])
        let r = Request(method: "GET", host: "api.example.test", path: "/x", headers: [("Authorization", "Bearer \(gate.placeholder(for: "K")!)")], body: Data())
        guard case .refuse(_, _, let code, _) = gate.decide(r, now: noon) else { Issue.record("05:00 in Los Angeles was inside 09-17"); return }
        #expect(code == "outside-hours")
        let belgrade = try Gate(grants: [grant(hours: "09-17", tz: "Europe/Belgrade")])
        let r2 = Request(method: "GET", host: "api.example.test", path: "/x", headers: [("Authorization", "Bearer \(belgrade.placeholder(for: "K")!)")], body: Data())
        if case .refuse(_, let why, _, _) = belgrade.decide(r2, now: noon) { Issue.record("13:00 in Belgrade was refused: \(why)") }
    }
}
