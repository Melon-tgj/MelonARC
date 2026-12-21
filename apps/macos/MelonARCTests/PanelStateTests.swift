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
}
