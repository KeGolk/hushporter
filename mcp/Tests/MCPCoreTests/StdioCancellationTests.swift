import Foundation
import Testing
@testable import MCPCore

private actor HeldCall {
    private var started = false
    private var observer: CheckedContinuation<Void, Never>?
    private var held: CheckedContinuation<Void, Never>?

    func hold() async {
        started = true
        observer?.resume()
        await withCheckedContinuation { held = $0 }
    }

    func waitForStart() async {
        if !started { await withCheckedContinuation { observer = $0 } }
    }

    func release() { held?.resume() }
}

private final class Replies: @unchecked Sendable {
    private let lock = NSLock()
    private var results: [String] = []
    func send(_ message: [String: Any]) {
        lock.withLock { results.append(message["result"] as? String ?? "unexpected reply") }
    }
    var values: [String] { lock.withLock { results } }
}

@Test func cancelledCallCannotReplyOrRemoveTheNextCallWithThatID() async throws {
    let old = HeldCall(), replacement = HeldCall(), other = HeldCall()
    let replies = Replies()
    let requests = StdioRequests(handle: { msg in
        let name = msg["method"] as! String
        switch name {
        case "old": await old.hold()
        case "new": await replacement.hold()
        case "string": await other.hold()
        default: return nil
        }
        return ["id": msg["id"]!, "result": Task.isCancelled ? "cancelled" : name]
    }, send: replies.send)
    func call(_ id: Any, _ name: String) async throws -> Task<Void, Never> {
        try #require(await requests.receive(["jsonrpc": "2.0", "id": id, "method": name]))
    }

    let oldTask = try await call(7, "old")
    let otherTask = try await call("7", "string")
    await old.waitForStart()
    await other.waitForStart()
    #expect(await requests.receive(["jsonrpc": "2.0", "method": "notifications/cancelled", "params": ["requestId": 7]]) == nil)
    #expect(oldTask.isCancelled)
    #expect(!otherTask.isCancelled)
    let nextTask = try await call(7, "new")
    await replacement.waitForStart()
    // The old handler deliberately ignores cancellation until after the replacement has claimed its ID.
    await old.release()
    await oldTask.value
    #expect(replies.values.isEmpty)
    await replacement.release()
    await nextTask.value
    await other.release()
    await otherTask.value
    #expect(replies.values == ["new", "string"])
}
