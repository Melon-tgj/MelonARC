import XCTest

final class PanelStateTests: XCTestCase {
    func testLoadPhaseDistinguishesEmptyFromLoadedAndFailure() {
        let error = APIError.api("unreachable", 503, nil)
        XCTAssertNotEqual(PanelLoadPhase.empty, .loaded)
        XCTAssertNotEqual(PanelLoadPhase.loaded, .failed(error))
        XCTAssertEqual(PanelLoadPhase.failed(error), .failed(error))
    }

    func testSnapshotsReportWhetherTheyCarryRows() {
        XCTAssertFalse(PanelLoadSnapshot.subscriptions([]).hasContent)
        XCTAssertTrue(PanelLoadSnapshot.subscriptions([
            SubscriptionView(
                name: "demo",
                nodes: 1,
                skipped: 0,
                fetchedAt: nil,
                nextAt: nil,
                attempts: 1,
                error: nil
            )
        ]).hasContent)
        XCTAssertFalse(PanelLoadSnapshot.rules([], total: 4).hasContent)
        XCTAssertTrue(PanelLoadSnapshot.rules([RuleView(
            index: 0,
            type: "final",
            payload: nil,
            target: "DIRECT",
            source: nil,
            line: nil,
            noResolve: nil
        )], total: 1).hasContent)
    }

    func testSubscriptionCreateRequestOmitsTheDefaultInterval() throws {
        let request = SubscriptionCreateRequest(name: "demo", url: "https://example.org/feed", intervalSeconds: nil)
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let object = try JSONSerialization.jsonObject(with: encoder.encode(request)) as? [String: Any]
        XCTAssertNil(object?["interval_seconds"])
    }

    func testPolicySelectionRefreshDecisionForNotSelectable() {
        XCTAssertTrue(PolicyView.shouldRefreshAfterSelectionErrorCode("not_selectable"))
        XCTAssertFalse(PolicyView.shouldRefreshAfterSelectionErrorCode("unknown_policy"))
    }

    func testSubscriptionRefreshResultsAreTrackedPerName() async throws {
        let client = APIClient(
            address: APIAddress(host: "127.0.0.1", port: 7946),
            tokenURL: URL(fileURLWithPath: "/nonexistent-melonarc-token"),
            timeout: 0.01
        )
        let model = SubscriptionsModel(client: client) { name in
            if name == "good" {
                return SubscriptionRefreshView(
                    subscription: name,
                    refreshed: true,
                    reloaded: false,
                    nodes: 4,
                    skipped: 0,
                    fetchedAt: "2026-11-30T00:00:00Z",
                    attempts: 1,
                    error: nil,
                    errorCode: nil
                )
            }
            throw APIError.transport(.timedOut, "the request timed out")
        }

        try await model.refreshNow("good")
        XCTAssertEqual(model.result(for: "good")?.phase, .succeeded)

        do {
            try await model.refreshNow("slow")
            XCTFail("a timed-out refresh should report an error")
        } catch let error as APIError {
            XCTAssertEqual(error.code, "request_timeout")
        }
        XCTAssertEqual(model.result(for: "slow")?.phase, .unknown)
        XCTAssertEqual(model.result(for: "good")?.phase, .succeeded)
    }

    func testRefreshWithoutLoaderCallsTheSubscriptionEndpoint() async throws {
        let server = try LoopbackHTTPServer { request in
            XCTAssertTrue(request.hasPrefix("POST /v1/subscriptions/demo/refresh "))
            return LoopbackHTTPServer.Response(status: 401, body: "")
        }
        defer { server.stop() }
        let directory = try TemporaryDirectory()
        let token = directory.file("api-token")
        try Data("test-token".utf8).write(to: token)
        let client = APIClient(address: APIAddress(host: "127.0.0.1", port: Int(server.port)), tokenURL: token)
        let model = SubscriptionsModel(client: client)

        do {
            try await model.refreshNow("demo")
            XCTFail("expected the API's unauthorized response")
        } catch let error as APIError {
            XCTAssertEqual(error, .unauthorized)
        }
        XCTAssertEqual(model.result(for: "demo")?.phase, .failed)
        if case .unauthorized? = model.result(for: "demo")?.failure {
            // expected
        } else {
            XCTFail("expected unauthorized, got \(String(describing: model.result(for: "demo")?.failure))")
        }
    }

    // MARK: - Rules paging model

    private func rulePage(offset: Int, limit: Int, version: Int = 1) -> RulePage {
        let end = min(offset + limit, 206)
        return RulePage(
            total: 206,
            offset: offset,
            limit: limit,
            version: version,
            rules: (offset..<end).map { index in
                RuleView(
                    index: index,
                    type: index == 205 ? "FINAL" : "DOMAIN",
                    payload: nil,
                    target: "DIRECT",
                    source: nil,
                    line: nil,
                    noResolve: nil
                )
            }
        )
    }

    func testRulesModelLoadsTwoPagesThroughAnInjectedLoader() async throws {
        let log = RulePageLog()
        let model = RulesModel(client: nil) { offset, limit in
            log.offsets.append(offset)
            log.limits.append(limit)
            return self.rulePage(offset: offset, limit: limit)
        }

        let snapshot = try await model.loadRulesFirstPage()
        if case .rules(let rows, let total) = snapshot {
            XCTAssertEqual(rows.count, 200)
            XCTAssertEqual(total, 206)
        } else {
            XCTFail("the first page should return a rules snapshot")
        }
        XCTAssertEqual(model.rules.count, 200)
        XCTAssertEqual(model.total, 206)
        XCTAssertTrue(model.rulePagination.hasMore)

        try await model.loadMoreRules()
        XCTAssertEqual(model.rules.count, 206)
        XCTAssertEqual(model.rulePagination.rules.map(\.index), Array(0..<206))
        XCTAssertEqual(model.rules.last?.type, "FINAL")
        XCTAssertFalse(model.rulePagination.hasMore)
        XCTAssertEqual(log.offsets, [0, 200])
        XCTAssertEqual(log.limits, [200, 200])
    }

    func testRulesModelKeepsTheFirstPageAndRetriesAFailedSecondPage() async throws {
        let log = RulePageLog()
        let model = RulesModel(client: nil) { offset, limit in
            log.offsets.append(offset)
            log.limits.append(limit)
            if log.offsets.count == 2 { throw APIError.transport(.timedOut, "timeout") }
            return self.rulePage(offset: offset, limit: limit)
        }

        try await model.loadRulesFirstPage()
        do {
            try await model.loadMoreRules()
            XCTFail("a timed-out second page should report an error")
        } catch let error as APIError {
            XCTAssertEqual(error.code, "request_timeout")
        }
        XCTAssertEqual(model.rules.count, 200)
        XCTAssertEqual(model.rulePagination.currentPageFailure?.code, "request_timeout")
        XCTAssertTrue(model.rulePagination.hasPageFailure)

        try await model.retryRules()
        XCTAssertEqual(model.rules.count, 206)
        XCTAssertEqual(model.rules.last?.type, "FINAL")
        XCTAssertNil(model.rulePagination.currentPageFailure)
        XCTAssertEqual(log.offsets, [0, 200, 200])
    }

    func testRulesModelDeclinesTimerRefreshOnlyWhileExtraPagesAreShown() async throws {
        let model = RulesModel(client: nil) { offset, limit in
            self.rulePage(offset: offset, limit: limit)
        }

        XCTAssertTrue(model.allowsTimerRefresh)
        try await model.loadRulesFirstPage()
        XCTAssertTrue(model.allowsTimerRefresh, "the first window still uses the refresh timer")
        try await model.loadMoreRules()
        XCTAssertFalse(model.allowsTimerRefresh, "a timer tick would discard the appended window")
        try await model.loadRulesFirstPage()
        XCTAssertTrue(model.allowsTimerRefresh, "polling resumes when the list is back to one window")
    }

    func testRulesModelRereadsTheFirstPageWhenTheSnapshotVersionChanges() async throws {
        let log = RulePageLog()
        let model = RulesModel(client: nil) { offset, limit in
            log.offsets.append(offset)
            log.limits.append(limit)
            return self.rulePage(offset: offset, limit: limit, version: log.offsets.count >= 2 ? 2 : 1)
        }

        try await model.loadRulesFirstPage()
        try await model.loadMoreRules()
        XCTAssertEqual(log.offsets, [0, 200, 0], "a changed snapshot must be read again from offset 0")
        XCTAssertEqual(model.rules.count, 200)
        XCTAssertEqual(model.rulePagination.source?.version, 2)
        XCTAssertTrue(model.rulePagination.hasMore)
        XCTAssertNil(model.rulePagination.currentPageFailure)
    }
}

/// Records the offsets and limits a rules loader was asked for. A class so the injected
/// closure can append without capturing a mutable variable.
private final class RulePageLog {
    var offsets: [Int] = []
    var limits: [Int] = []
}
