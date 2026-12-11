import Foundation
import Testing
@testable import VaultCore

// docs/specs/pass-design.md, build step 2: "also writes" (first hour at most), the budget (500 requests, 50 writes),
// and the SSH sign card only with writes.
struct PassWritesTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    let writes = ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

    @Test func aReadsPassStillRefusesWritesAndSSH() throws {
        var book = PassBook()
        _ = try book.start(.hour, asker: "a", now: t0)
        for m in writes { #expect(book.covering(.card(method: m), now: t0.addingTimeInterval(60)) == nil, "\(m)") }
        #expect(book.covering(.ssh, now: t0.addingTimeInterval(60)) == nil)
    }

    @Test func withWritesTickedWritesAndSSHAreCoveredForTheFirstHourOnly() throws {
        var book = PassBook()
        let p = try book.start(.fourHours, asker: "a", now: t0, writes: true)
        #expect(p.writes && p.writesUntil == t0.addingTimeInterval(3600))
        for m in writes { #expect(book.covering(.card(method: m), now: t0.addingTimeInterval(60)) != nil, "\(m)") }
        #expect(book.covering(.ssh, now: t0.addingTimeInterval(60)) != nil)
        let later = t0.addingTimeInterval(3601)
        for m in writes { #expect(book.covering(.card(method: m), now: later) == nil, "\(m) after the hour") }
        #expect(book.covering(.ssh, now: later) == nil)
        #expect(book.covering(.card(method: "GET"), now: later) != nil)   // reads go on for the 4 hours
    }

    @Test func aShortPassWithWritesCoversWritesForItsWholeSpan() throws {
        var book = PassBook()
        let p = try book.start(.quarter, asker: "a", now: t0, writes: true)
        #expect(p.writesUntil == p.until)
        #expect(book.covering(.card(method: "POST"), now: t0.addingTimeInterval(899)) != nil)
    }

    @Test func fiftyWritesThenWritesAsk() throws {
        var book = PassBook()
        _ = try book.start(.hour, asker: "a", now: t0, writes: true)
        for i in 0..<PassBook.writeBudget { #expect(book.covering(.card(method: "POST"), now: t0.addingTimeInterval(Double(i))) != nil, "\(i)") }
        #expect(book.covering(.card(method: "POST"), now: t0.addingTimeInterval(60)) == nil)
        #expect(book.covering(.ssh, now: t0.addingTimeInterval(60)) == nil)
        #expect(book.covering(.card(method: "GET"), now: t0.addingTimeInterval(60)) != nil)
        #expect(book.current != nil)   // a spent budget brings panels back; the pass itself goes on
        #expect(book.writesUsed == 50 && book.used == 51)
    }

    @Test func fiveHundredRequestsThenEverythingAsks() throws {
        var book = PassBook()
        _ = try book.start(.fourHours, asker: "a", now: t0)
        for i in 0..<PassBook.requestBudget {
            let use: UsePass.Use = i % 2 == 0 ? .key : .card(method: "GET")
            #expect(book.covering(use, now: t0.addingTimeInterval(Double(i))) != nil, "\(i)")
        }
        #expect(book.covering(.card(method: "GET"), now: t0.addingTimeInterval(600)) == nil)
        #expect(book.covering(.key, now: t0.addingTimeInterval(600)) == nil)
        #expect(book.used == 500)
    }

    @Test func aRefusedAnswerCountsNothing() throws {
        var book = PassBook()
        _ = try book.start(.hour, asker: "a", now: t0)
        _ = book.covering(.card(method: "POST"), now: t0.addingTimeInterval(1))
        _ = book.covering(.ssh, now: t0.addingTimeInterval(1))
        #expect(book.used == 0 && book.writesUsed == 0)
    }

    @Test func aNewPassStartsWithAFreshBudget() throws {
        var book = PassBook()
        _ = try book.start(.hour, asker: "a", now: t0, writes: true)
        for _ in 0..<5 { _ = book.covering(.card(method: "POST"), now: t0.addingTimeInterval(1)) }
        book.end(.endPass)
        _ = try book.start(.hour, asker: "a", now: t0.addingTimeInterval(2))
        #expect(book.used == 0 && book.writesUsed == 0)
    }

    @Test func theWireCarriesTheWritesTickAndTheCounts() {
        for r in [PassRequest.start(.hour, writes: false), .start(.fourHours, writes: true)] { #expect(PassRequest.decode(r.encoded()) == r) }
        let a = PassAnswer.running(pass: "ab12", span: .hour, until: 1_800_003_600, writes: true, used: 37, writesUsed: 4)
        #expect(PassAnswer.decode(a.encoded()) == a)
        #expect(PassRequest.decode(Data("{\"op\":\"start\",\"span\":\"1h\",\"writes\":\"maybe\"}".utf8)) == nil)
    }
}
