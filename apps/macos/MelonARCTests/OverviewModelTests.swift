import Foundation
import XCTest

private final class Signal {
    private let condition = NSCondition()
    private var fired = false

    func fire() {
        condition.lock()
        fired = true
        condition.broadcast()
        condition.unlock()
    }

    @discardableResult
    func wait(timeout: TimeInterval = 5) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while !fired, deadline > Date() {
            condition.wait(until: deadline)
        }
        return fired
    }
}

final class OverviewModelTests: XCTestCase {
    private func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    private func status(_ version: String) throws -> StatusView {
        let raw = """
        {"version":"\(version)","uptime_seconds":12,"config_path":null,
         "rule_count":4,"policy_count":2}
        """
        return try decoder().decode(StatusView.self, from: Data(raw.utf8))
    }

    private func configuration() throws -> ConfigurationView {
        let raw = """
        {"system_proxy":false,"system_proxy_state":{"state":"off"},"pending_restart":[]}
        """
        return try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
    }

    func testGateReleasesTheGateOnStopAndRejectsLateTokens() {
        var gate = RefreshGate()
        let first = gate.begin()
        XCTAssertTrue(gate.inFlight)
        let stopped = gate.stop()
        XCTAssertFalse(gate.inFlight)
        XCTAssertFalse(gate.isValid(first))
        XCTAssertFalse(gate.finish(first))
        XCTAssertTrue(gate.isValid(stopped))

        let current = gate.begin()
        XCTAssertTrue(gate.isValid(current))
        XCTAssertTrue(gate.finish(current))
        XCTAssertFalse(gate.inFlight)
    }

    func testTwentyStartStopCyclesStillRefreshAndDropStaleTokens() {
        var gate = RefreshGate()
        var stale: [Int] = []
        for _ in 0..<20 {
            stale.append(gate.begin())
            _ = gate.stop()
        }
        let current = gate.begin()
        for token in stale {
            XCTAssertFalse(gate.finish(token))
        }
        XCTAssertTrue(gate.inFlight)
        XCTAssertTrue(gate.finish(current))
        XCTAssertFalse(gate.inFlight)
    }

    func testLateResponseIsIgnoredAndTheNextRefreshStillWrites() throws {
        let firstStarted = Signal()
        let releaseFirst = Signal()
        let secondCompleted = expectation(description: "the second status arrived")
        let first = try status("first")
        let second = try status("second")
        let config = try configuration()
        let lock = NSLock()
        var calls = 0

        let model = OverviewModel(
            statusLoader: {
                lock.lock()
                let call = calls
                calls += 1
                lock.unlock()
                if call == 0 {
                    firstStarted.fire()
                    releaseFirst.wait()
                    return first
                }
                secondCompleted.fulfill()
                return second
            },
            configurationLoader: { config }
        )

        model.start()
        XCTAssertTrue(firstStarted.wait(timeout: 2))
        model.stop()
        releaseFirst.fire()
        model.start()
        wait(for: [secondCompleted], timeout: 2)

        let read = expectation(description: "the interface read the second refresh")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            XCTAssertEqual(model.status, Optional(second))
            XCTAssertNotNil(model.lastStatusSuccess)
            XCTAssertNotNil(model.lastConfigurationSuccess)
            read.fulfill()
        }
        wait(for: [read], timeout: 2)
    }

    func testARepeatedStartCreatesOnlyOneTimer() throws {
        let firstCall = Signal()
        let config = try configuration()
        let lock = NSLock()
        var calls = 0
        let model = OverviewModel(
            statusLoader: {
                lock.lock()
                calls += 1
                let total = calls
                lock.unlock()
                if total == 1 { firstCall.fire() }
                return try self.status("ready")
            },
            configurationLoader: { config }
        )

        model.start()
        model.start()
        XCTAssertTrue(firstCall.wait(timeout: 2))
        XCTAssertTrue(model.isRunning)
        let read = expectation(description: "one refresh was in flight")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            lock.lock()
            let total = calls
            lock.unlock()
            XCTAssertEqual(total, 1)
            read.fulfill()
        }
        wait(for: [read], timeout: 2)
        model.stop()
        XCTAssertFalse(model.isRunning)
    }

    func testPoliciesLoaderPopulatesGroupNamesForDefaultTarget() throws {
        let responded = expectation(description: "the policies read finished")
        let groups = [
            PolicyView(name: "QAFeed", type: "select", active: "Beta", healthyMembers: 1, allUnhealthy: false, members: []),
            PolicyView(name: "Other", type: "select", active: "Alpha", healthyMembers: 0, allUnhealthy: false, members: []),
        ]
        let model = OverviewModel(
            statusLoader: { try self.status("ready") },
            configurationLoader: { try self.configuration() },
            policiesLoader: {
                responded.fulfill()
                return groups
            }
        )
        model.refresh()
        wait(for: [responded], timeout: 2)

        let read = expectation(description: "the policies reached the interface")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            XCTAssertEqual(model.policies?.map(\.name), ["QAFeed", "Other"])
            read.fulfill()
        }
        wait(for: [read], timeout: 2)
    }

    func testMissingTokenIsReportedForBothReads() throws {
        let responded = expectation(description: "both reads failed")
        let model = OverviewModel(
            statusLoader: { throw APIError.tokenMissing("/tmp/token") },
            configurationLoader: {
                responded.fulfill()
                throw APIError.tokenMissing("/tmp/token")
            }
        )
        model.refresh()
        wait(for: [responded], timeout: 2)

        let read = expectation(description: "the failures reached the interface")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            XCTAssertEqual(model.statusFailure?.code, "token_missing")
            XCTAssertEqual(model.configurationFailure?.code, "token_missing")
            XCTAssertNil(model.status)
            read.fulfill()
        }
        wait(for: [read], timeout: 2)
    }
}
