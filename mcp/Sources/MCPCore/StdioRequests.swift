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
        /// A tool call that goes to the gate, where an approval card can be open for minutes.
        var mayAsk: Bool
        init(mayAsk: Bool) { self.mayAsk = mayAsk }
    }
    /// Marks the call a handler is running for.
    @TaskLocal private static var clear: (@Sendable () async -> Void)?

    /// For a handler that knows its request opens no card: the call then finishes and answers after the input has ended.
    static func noCardForThisCall() async { await clear?() }

    private func noCard(_ call: Call) { call.mayAsk = false }

    private func run(_ message: [String: Any], _ call: Call) async -> [String: Any]? {
        nonisolated(unsafe) let call = call, message = message
        return await Self.$clear.withValue({ await self.noCard(call) }) { await handle(message) }
    }

    private let handle: ([String: Any]) async -> [String: Any]?
    private let send: ([String: Any]) -> Void
    private var active: [RequestID: Call] = [:]
    /// Calls whose id is none of JSON-RPC's: no message can name them, but the end of the input stops them too.
    private var unnamed: [ObjectIdentifier: Call] = [:]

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
            let call = Call(mayAsk: Self.goesToGate(message)), key = ObjectIdentifier(call)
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

        let call = Call(mayAsk: Self.goesToGate(message))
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

    /// Every tool but the ones that never ask the gate for a request: http_request and the imported API tools.
    private static func goesToGate(_ message: [String: Any]) -> Bool {
        guard message["method"] as? String == "tools/call", let name = (message["params"] as? [String: Any])?["name"] as? String else { return false }
        return !["list_keys", "request_key", "run_with_keys"].contains(name)
    }

    /// Stand-in section 8: a client that closed the input no longer waits. Its open calls that may have a card on the
    /// screen are dropped, so that a yes that comes after sends nothing; everything else finishes and answers, so a
    /// request piped in by a script works. Gives how many were dropped.
    public func inputEnded() -> Int {
        let gone = (Array(active.values) + Array(unnamed.values)).filter(\.mayAsk)
        for call in gone { call.task?.cancel() }
        return gone.count
    }
}
