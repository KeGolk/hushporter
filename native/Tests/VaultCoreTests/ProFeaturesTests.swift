import Testing
@testable import VaultCore

/// Open core, item 1: the hook only. No feature is moved behind it yet.
struct ProFeaturesTests {
    static let sample = ProFeatures.Feature(id: "sample-feature", name: "Sample feature")

    @Test func commercialProFeaturesAreRegistered() {
        #expect(ProFeatures.all.count == 4)
        #expect(ProFeatures.feature("managed-cloud-sync")?.name == "Managed Cloud Vault Sync")
        #expect(ProFeatures.feature("unknown-feature") == nil)
    }

    @Test func aProFeatureIsRefusedWithoutALicenceAndAllowedWithOne() {
        #expect(ProFeatures.check(Self.sample, licensed: false) == .refused(ProFeatures.refusal(Self.sample)))
        #expect(ProFeatures.check(Self.sample, licensed: true) == .allowed)
    }

    @Test func theRefusalIsPlainAndExitsWith77() {
        let r = ProFeatures.refusal(Self.sample)
        #expect(r == "Sample feature needs a Hushporter Pro licence. Everything else keeps working.")
        #expect(!r.contains("!") && !r.contains("http"))
        #expect(ProFeatures.exitCode == 77)
    }

    @Test func featureIDsAreShortLowercaseAndUnique() {
        #expect(ProFeatures.isID("sample-feature") && ProFeatures.isID("a"))
        for bad in ["", "Sample", "a b", "a_b", "-a", String(repeating: "a", count: 41)] { #expect(!ProFeatures.isID(bad), "\(bad)") }
        let ids = ProFeatures.all.map(\.id)
        #expect(Set(ids).count == ids.count && ids.allSatisfy(ProFeatures.isID))
    }
}
