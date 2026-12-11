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
    }

    private let handle: ([String: Any]) async -> [String: Any]?
    private let send: ([String: Any]) -> Void
    private var active: [RequestID: Call] = [:]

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
            return Task { if let reply = await handle(message) { send(reply) } }
        }
        guard active[id] == nil else {
            send(["jsonrpc": "2.0", "id": rawID, "error": ["code": -32600, "message": "Request ID already in use"]])
            return nil
        }

        let call = Call()
        active[id] = call
        let task = Task {
            let reply = Task.isCancelled ? nil : await handle(message)
            // The client can reuse the ID as soon as it cancels. Only this particular call can finish itself.
            guard active[id] === call else { return }
            active.removeValue(forKey: id)
            if !Task.isCancelled, let reply { send(reply) }
        }
        call.task = task
        return task
    }
}
