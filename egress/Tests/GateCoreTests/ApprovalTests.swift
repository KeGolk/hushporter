import Foundation
import Testing
@testable import GateCore

@Test func approveDenyRememberAndSingleUse() async {
    let a = Approvals(timeout: 5)
    var token = ""
    let ok = await a.ask(scope: "G GET /x", summary: "GET x with G", write: false) { t in token = t; DispatchQueue.global().async { a.resolve(t, true, remember: 600) } }
    #expect(ok && token.count == 64)
    #expect(a.isApproved("G GET /x"))
    #expect(!a.resolve(token, true, remember: 0))      // a used token does nothing
    let denied = await a.ask(scope: "H GET /x", summary: "s", write: false) { t in DispatchQueue.global().async { a.resolve(t, false, remember: 600) } }
    #expect(!denied && !a.isApproved("H GET /x"))
}

@Test func timeoutDenies() async {
    let a = Approvals(timeout: 0.2)
    #expect(await a.ask(scope: "G GET /x", summary: "s", write: false) { _ in } == false)
}

@Test func rememberIsCappedAtOneHour() async {
    let a = Approvals(timeout: 5)
    _ = await a.ask(scope: "G GET /x", summary: "s", write: false) { t in DispatchQueue.global().async { a.resolve(t, true, remember: 999_999) } }
    #expect(a.isApproved("G GET /x", now: Date().addingTimeInterval(3500)))
    #expect(!a.isApproved("G GET /x", now: Date().addingTimeInterval(3700)))
}


@Test func rememberedApprovalsAreScopedAndCounted() async {
    let a = Approvals(timeout: 5)
    _ = await a.ask(scope: Approvals.scope(grant: "G", method: "get", path: "/v1/models?x=1"), summary: "s", write: false) { t in
        DispatchQueue.global().async { a.resolve(t, true, remember: 600) }
    }
    // G2: the query is part of the scope, and (1.0.3) the headers' key.
    let h = " " + Approvals.headerKey([])
    #expect(Approvals.scope(grant: "G", method: "get", path: "/v1/models?x=1") == "G GET /v1/models?x=1" + h)
    // Another path, query or method is not covered.
    #expect(!a.isApproved("G GET /v1/files" + h))
    #expect(!a.isApproved("G GET /v1/models" + h))
    #expect(!a.isApproved("G GET /v1/models?x=2" + h))
    #expect(!a.isApproved("G POST /v1/models" + h))
    // Twenty uses, then it asks again.
    for _ in 0..<Approvals.maxUses { #expect(a.isApproved("G GET /v1/models?x=1" + h)) }
    #expect(!a.isApproved("G GET /v1/models?x=1" + h))
}

@Test func aWriteIsNeverRemembered() async {
    let a = Approvals(timeout: 5)
    var wrote = false
    let ok = await a.ask(scope: "G POST /v1/files", summary: "s", write: true) { t in
        wrote = a.isWrite(t)
        DispatchQueue.global().async { a.resolve(t, true, remember: 3600) }
    }
    #expect(ok && wrote)
    #expect(!a.isApproved("G POST /v1/files"))
}

@Test func notificationAlwaysAskRequiresAFreshDecision() async {
    let approvals = Approvals(timeout: 5)
    let scope = Approvals.scope(grant: "DEMO", method: "GET", path: "/items")

    let once = await approvals.ask(scope: scope, summary: "Read items", write: false, alwaysAsk: true) { token in
        #expect(!approvals.canRemember(token))
        approvals.resolve(token, true, remember: 600)
    }
    #expect(once)
    #expect(!approvals.isApproved(scope))

    let regular = await approvals.ask(scope: scope, summary: "Read items", write: false) { token in
        #expect(approvals.canRemember(token))
        approvals.resolve(token, true, remember: 600)
    }
    #expect(regular)
    #expect(!approvals.isApproved(scope, alwaysAsk: true))
    #expect(approvals.isApproved(scope))
}
