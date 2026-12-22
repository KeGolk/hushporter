import Foundation

enum RequestID: Hashable {
    case string(String), integer(Int)

    init?(_ raw: Any?) {
        if let value = raw as? String {
            self = .string(value)
        } else if let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
                  let value = raw as? Int {
            self = .integer(value)
        } else {
            return nil
        }
    }
}

/// The reader registers messages in wire order. Tool handlers run concurrently, while cancellation and
/// delivery share one actor so a cancelled handler cannot send a late reply.
public actor StdioRequests {
    private final class Call {
        var task: Task<Void, Never>?
        /// The call has gone to the gate with a key that may ask: an approval card can be open for minutes.
        var mayAsk = false
    }
    /// Asks whether the call a handler is running for may still go to the gate.
    @TaskLocal private static var gate: (@Sendable (Bool) async -> Bool)?

    /// A handler says this right before it sends a request to the gate; `asks`: the request may open an approval card.
    /// Throws when it may and the input has ended: nobody waits for the answer, so nothing is sent.
    static func aboutToSend(asks: Bool) async throws {
        if let gate, await !gate(asks) { throw CancellationError() }
    }

    private func maySend(_ call: Call, asks: Bool) -> Bool {
        guard asks else { return true }
        call.mayAsk = true
        guard ended else { return true }
        dropped += 1
        call.task?.cancel()
        return false
    }

    private func run(_ message: [String: Any], _ call: Call) async -> [String: Any]? {
        nonisolated(unsafe) let call = call, message = message
        return await Self.$gate.withValue({ await self.maySend(call, asks: $0) }) { await handle(message) }
    }

    private let handle: ([String: Any]) async -> [String: Any]?
    private let send: ([String: Any]) -> Void
    private var active: [RequestID: Call] = [:]
    /// Calls whose id is none of JSON-RPC's: no message can name them, but the end of the input stops them too.
    private var unnamed: [ObjectIdentifier: Call] = [:]
    private var ended = false
    /// How many calls the end of the input stopped.
    public private(set) var dropped = 0

    public init(handle: @escaping ([String: Any]) async -> [String: Any]?,
                send: @escaping ([String: Any]) -> Void) {
        self.handle = handle
        self.send = send
    }

    public func receive(_ message: [String: Any]) -> Task<Void, Never>? {
        guard let rawID = message["id"] else {
            if message["jsonrpc"] as? String == "2.0", message["method"] as? String == "notifications/cancelled",
               let params = message["params"] as? [String: Any], let id = RequestID(params["requestId"]) {
                active.removeValue(forKey: id)?.task?.cancel()
            }
            return nil
        }
        guard let id = RequestID(rawID) else {
            // Let the protocol handler return the error appropriate to this request.
            let call = Call(), key = ObjectIdentifier(call)
            unnamed[key] = call
            let task = Task {
                let reply = Task.isCancelled ? nil : await run(message, call)
                unnamed.removeValue(forKey: key)
                if !Task.isCancelled, let reply { send(reply) }
            }
            call.task = task
            return task
        }
        guard active[id] == nil else {
            send(["jsonrpc": "2.0", "id": rawID, "error": ["code": -32600, "message": "Request ID already in use"]])
            return nil
        }

        let call = Call()
        active[id] = call
        let task = Task {
            let reply = Task.isCancelled ? nil : await run(message, call)
            // The client can reuse the ID as soon as it cancels. Only this particular call can finish itself.
            guard active[id] === call else { return }
            active.removeValue(forKey: id)
            if !Task.isCancelled, let reply { send(reply) }
        }
        call.task = task
        return task
    }

    /// Stand-in section 8: a client that closed the input no longer waits. Its open calls that may have a card on the
    /// screen are dropped, so that a yes that comes after sends nothing, and a call that has not come that far is
    /// dropped when it would (`aboutToSend`). Everything else finishes and answers, so a request piped in by a script
    /// works.
    public func inputEnded() {
        ended = true
        for call in Array(active.values) + Array(unnamed.values) where call.mayAsk {
            dropped += 1
            call.task?.cancel()
        }
    }
}
