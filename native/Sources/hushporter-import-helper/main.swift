import Darwin
import Foundation
import VaultCore

// The import parser process (import spec section 6). One request on stdin, one reply on stdout, then exit. Before
// it reads a byte it drops every right but computation: no files, no network, no other processes, a CPU limit and
// no core dumps. A crash, a limit or a refusal means "this file could not be read", and nothing is imported.

@_silgen_name("sandbox_init")
private func sandbox_init(_ profile: UnsafePointer<CChar>, _ flags: UInt64, _ errorbuf: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32

private func refuse(_ why: String) -> Never {
    FileHandle.standardError.write(Data("hushporter-import-helper: \(why)\n".utf8))
    exit(70)
}

var core = rlimit(rlim_cur: 0, rlim_max: 0)
setrlimit(RLIMIT_CORE, &core)
var cpu = rlimit(rlim_cur: 120, rlim_max: 120)
setrlimit(RLIMIT_CPU, &cpu)
// Foundation loads some data files lazily (host parsing in URLComponents, for one). Inside the sandbox that load
// fails quietly and the parse gives nil, so titles and codes were lost. Touch each part once while files still open.
_ = URLComponents(string: "https://www.example.test:8443/a?b=c")?.host
_ = "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP".range(of: #"secret=[A-Z2-7]+"#, options: .regularExpression)
_ = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: 0))
var err: UnsafeMutablePointer<CChar>?
// SANDBOX_NAMED = 1; "pure-computation" (kSBXProfilePureComputation) allows nothing but computing.
guard sandbox_init("pure-computation", 1, &err) == 0 else { refuse("could not enter the sandbox") }

#if DEBUG
// Test builds only: prove the sandbox holds. `--probe PATH PORT` tries to read a file and connect to a local port.
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--probe" {
    let read = FileManager.default.contents(atPath: CommandLine.arguments[2]) != nil
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_port = in_port_t(UInt16(CommandLine.arguments[3])!).bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let connected = fd >= 0 && withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } == 0
    print("read=\(read) connected=\(connected)")
    exit(0)
}
#endif

// RT-07: `--integrations FORMAT`: stdin is the export file itself (the vault process passes the open descriptor), the
// reply is only the parsed record list.
if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--integrations" {
    let format = CommandLine.arguments[2]
    let data = FileHandle.standardInput.readData(ofLength: EcosystemIntegrations.maxImportBytes + 1)
    let reply: EcosystemIntegrations.HelperReply
    if data.count > EcosystemIntegrations.maxImportBytes || !EcosystemIntegrations.importFormats.contains(format) {
        reply = .failure("This file could not be read. Nothing was imported.")
    } else if let recs = try? EcosystemIntegrations.parseImport(format: format, data: data) {
        reply = .records(recs)
    } else {
        reply = .failure("This file could not be read. Nothing was imported.")
    }
    let enc = PropertyListEncoder()
    enc.outputFormat = .binary
    guard let out = try? enc.encode(reply) else { refuse("could not encode the reply") }
    var n = UInt32(out.count).bigEndian
    FileHandle.standardOutput.write(Data(bytes: &n, count: 4) + out)
    exit(0)
}

let input = FileHandle.standardInput.readDataToEndOfFile()
guard let request = try? PropertyListDecoder().decode(ImportHelperRequest.self, from: input) else { refuse("bad request") }
let reply: ImportHelperReply
do { reply = try ImportHelperReply.handle(request) } catch let e as ImportError { reply = .failure(e.description) } catch { reply = .failure("This file could not be read. Nothing was imported.") }
let enc = PropertyListEncoder()
enc.outputFormat = .binary
guard let out = try? enc.encode(reply) else { refuse("could not encode the reply") }
var n = UInt32(out.count).bigEndian
FileHandle.standardOutput.write(Data(bytes: &n, count: 4) + out)
exit(0)
