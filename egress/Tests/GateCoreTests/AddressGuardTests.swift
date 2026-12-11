import Testing
@testable import GateCore

@Test func privateAddressesAreRecognised() {
    for ip in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
               "224.0.0.1", "::1", "::", "fd00:ec2::254", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "nonsense"] {
        #expect(AddressGuard.isPrivate(ip), "\(ip)")
    }
    for ip in ["140.82.112.6", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
        #expect(!AddressGuard.isPrivate(ip), "\(ip)")
    }
}

@Test func aPublicNameThatResolvesPrivateIsRefused() {
    #expect(AddressGuard.refusal(host: "api.example.com", resolve: { _ in ["93.184.215.14"] }) == nil)
    #expect(AddressGuard.refusal(host: "api.example.com", resolve: { _ in ["93.184.215.14", "127.0.0.1"] }) == "api.example.com resolves to 127.0.0.1, a private or local address")
    #expect(AddressGuard.refusal(host: "evil.example", resolve: { _ in ["169.254.169.254"] })?.contains("169.254.169.254") == true)
    #expect(AddressGuard.refusal(host: "gone.example", resolve: { _ in [] }) == "gone.example does not resolve")
    // A host the user bound on purpose to their own network is theirs to use.
    #expect(AddressGuard.refusal(host: "nas.local", resolve: { _ in ["192.168.1.5"] }) == nil)
    #expect(AddressGuard.refusal(host: "10.0.0.7", resolve: { _ in ["10.0.0.7"] }) == nil)
}

@Test func realResolutionWorks() {
    #expect(AddressGuard.resolve("localhost").contains(where: AddressGuard.isPrivate))
}

/// L4: benchmarking space, and IPv6 forms that carry a private IPv4 address.
@Test func embeddedAndBenchmarkAddresses() {
    for ip in ["198.18.0.1", "198.19.255.254", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::10.0.0.1", "2002:7f00:1::1",
               "2002:a9fe:a9fe::", "2002:c0a8:101::5", "::127.0.0.1", "::10.0.0.1", "64:ff9b:1:7f00:0:100::"] {
        #expect(AddressGuard.isPrivate(ip), "\(ip)")
    }
    for ip in ["198.17.255.255", "198.20.0.1", "64:ff9b::808:808", "2002:808:808::1", "64:ff9b:1:808:8:800::"] {
        #expect(!AddressGuard.isPrivate(ip), "\(ip)")
    }
}
