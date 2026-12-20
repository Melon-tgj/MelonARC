import XCTest

final class APIModelsTests: XCTestCase {
    private func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    func testConfigurationDecodesAllFiveProxyStates() throws {
        let raw = """
        {"log_level":"info","system_proxy":true,
         "system_proxy_state":{"state":"recovery_failed","configured":true,
         "pending_restart":false,"applied":false,"recovery_failed":true,
         "detail":"a takeover record was kept"},"pending_restart":[]}
        """
        let view = try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.systemProxyState?.state, .recoveryFailed)
        XCTAssertEqual(view.systemProxyState?.configured, true)
        XCTAssertEqual(view.systemProxyState?.recoveryFailed, true)
        XCTAssertEqual(view.systemProxyState?.detail, "a takeover record was kept")
        XCTAssertEqual(view.systemProxyState?.state.localizationKey, "system_proxy.state.recovery_failed")
    }

    func testAConfigWithoutSystemProxyStateKeepsItUnknown() throws {
        let raw = #"{"log_level":"info","system_proxy":false,"pending_restart":[]}"#
        let view = try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
        XCTAssertNil(view.systemProxyState)
    }

    func testConfigurationDecodesRoutingSummary() throws {
        let raw = """
        {"log_level":"info","system_proxy":false,"pending_restart":[],"routing_summary":{"has_final":true,"default_target":"DIRECT"}}
        """
        let view = try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.routingSummary?.hasFinal, true)
        XCTAssertEqual(view.routingSummary?.defaultTarget, "DIRECT")
    }

    func testAnOlderCoreWithoutRoutingSummaryDecodes() throws {
        let raw = #"{"log_level":"info","system_proxy":false,"pending_restart":[]}"#
        let view = try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
        XCTAssertNil(view.routingSummary)
    }

    func testAnUnknownStateIsNotReportedAsOff() throws {
        let raw = #"{"state":"new_state_from_a_future_core"}"#
        let value = try decoder().decode(SystemProxyStateView.self, from: Data(raw.utf8))
        XCTAssertEqual(value.state, .unknown)
        XCTAssertEqual(value.state.localizationKey, "system_proxy.state.unknown")
    }

    func testCoreErrorCodesStayStableForLocalization() {
        XCTAssertEqual(APIError.api("unknown_subscription", 404, nil).code, "unknown_subscription")
        XCTAssertEqual(APIError.status(500, nil).code, "http_status")
        XCTAssertEqual(APIError.unauthorized.code, "unauthorized")
        XCTAssertEqual(APIError.api("bad_request", 400, nil).code, "bad_request")
    }

    func testDefaultRouteErrorCodesStayStableForLocalization() {
        for code in [
            "config_not_file_backed", "invalid_default_route_target", "config_not_readable",
            "default_route_not_editable", "config_not_valid", "unknown_default_route_target",
            "config_changed", "default_route_apply_failed", "config_not_written",
            "default_route_missing_final", "default_route_ambiguous_final",
            "default_route_final_not_last", "default_route_unavailable",
        ] {
            XCTAssertEqual(APIError.api(code, 409, "detail").code, code)
        }
    }

    func testDefaultRoutePreviewDecodesTheExactTargetAndFileVersion() throws {
        let raw = #"{"version":"abc","current_target":"manual","target":"backup","front_rule_count":2}"#
        let view = try decoder().decode(DefaultRoutePreviewView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.version, "abc")
        XCTAssertEqual(view.currentTarget, "manual")
        XCTAssertEqual(view.target, "backup")
        XCTAssertEqual(view.frontRuleCount, 2)
        XCTAssertEqual(view.id, "abc-backup")
    }

    func testDefaultRoutePreviewToleratesAnOlderCoreWithoutOptionalFields() throws {
        let raw = #"{"version":"abc","target":"DIRECT"}"#
        let view = try decoder().decode(DefaultRoutePreviewView.self, from: Data(raw.utf8))
        XCTAssertNil(view.currentTarget)
        XCTAssertEqual(view.frontRuleCount, 0)
        XCTAssertEqual(view.target, "DIRECT")
    }

    func testDefaultRouteApplyDecodesTheReadbackSummary() throws {
        let raw = """
        {"target":"backup","applied":true,
         "routing_summary":{"has_final":true,"default_target":"backup"}}
        """
        let view = try decoder().decode(DefaultRouteApplyView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.target, "backup")
        XCTAssertTrue(view.applied)
        XCTAssertEqual(view.routingSummary?.hasFinal, true)
        XCTAssertEqual(view.routingSummary?.defaultTarget, "backup")
    }

    func testDefaultRouteApplyWithoutSummaryStillDecodes() throws {
        let raw = #"{"target":"backup","applied":false}"#
        let view = try decoder().decode(DefaultRouteApplyView.self, from: Data(raw.utf8))
        XCTAssertFalse(view.applied)
        XCTAssertNil(view.routingSummary)
    }

    func testDefaultRouteRequestsUseTheCoreFieldNames() throws {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let preview = try JSONSerialization.jsonObject(
            with: encoder.encode(DefaultRoutePreviewRequest(target: "backup"))
        ) as? [String: Any]
        XCTAssertEqual(preview?["target"] as? String, "backup")
        XCTAssertEqual(preview?.count, 1)

        let apply = try JSONSerialization.jsonObject(
            with: encoder.encode(DefaultRouteApplyRequest(version: "abc", currentTarget: "manual", target: "backup"))
        ) as? [String: Any]
        XCTAssertEqual(apply?["version"] as? String, "abc")
        XCTAssertEqual(apply?["current_target"] as? String, "manual")
        XCTAssertEqual(apply?["target"] as? String, "backup")
        XCTAssertEqual(apply?.count, 3)
    }

    func testNamesInRefreshPathsAreEscapedAsOneSegment() {
        XCTAssertEqual(APIEndpoint.escapedSegment("a/b c"), "a%2Fb%20c")
        XCTAssertEqual(
            APIEndpoint.subscriptionRefresh("a/b"),
            "/v1/subscriptions/a%2Fb/refresh"
        )
    }

    func testConnectionPagesDecodeBothEmptyAndPopulatedBodies() throws {
        let empty = try decoder().decode(ConnectionListView.self, from: Data(#"{"count":0,"connections":[]}"#.utf8))
        XCTAssertEqual(empty.count, 0)
        XCTAssertTrue(empty.connections.isEmpty)

        let raw = """
        {"count":1,"connections":[{"time":"2026-11-21T10:00:00Z","protocol":"HTTP",
        "target":"example.org:443","network":"tcp","rule":"final","policy":"direct",
        "outbound":"direct","up":12,"down":34,"duration_ms":7.5}]}
        """
        let page = try decoder().decode(ConnectionListView.self, from: Data(raw.utf8))
        XCTAssertEqual(page.connections.count, 1)
        XCTAssertEqual(page.connections.first?.protocolName, "HTTP")
        XCTAssertEqual(page.connections.first?.durationMs, 7.5)
    }

    func testSubscriptionCreateRequestUsesTheCoreFieldName() throws {
        let request = SubscriptionCreateRequest(name: "demo", url: "https://example.org/feed", intervalSeconds: 21600)
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        let object = try JSONSerialization.jsonObject(with: encoder.encode(request)) as? [String: Any]
        XCTAssertEqual(object?["name"] as? String, "demo")
        XCTAssertEqual(object?["url"] as? String, "https://example.org/feed")
        XCTAssertEqual(object?["interval_seconds"] as? Int, 21600)
    }

    func testRefreshFailureCodesDecodeWithAFallback() throws {
        let coded = """
        {"subscription":"demo","refreshed":false,"reloaded":false,"nodes":3,
         "skipped":0,"fetched_at":"2026-11-30T00:00:00Z","attempts":2,
         "error":"the server answered 503 Service Unavailable","error_code":"upstream_status"}
        """
        let view = try decoder().decode(SubscriptionRefreshView.self, from: Data(coded.utf8))
        XCTAssertEqual(view.failureCode, "upstream_status")

        let old = """
        {"subscription":"demo","refreshed":false,"reloaded":false,"nodes":3,
         "skipped":0,"attempts":2,"error":"the server answered 503 Service Unavailable"}
        """
        let legacy = try decoder().decode(SubscriptionRefreshView.self, from: Data(old.utf8))
        XCTAssertEqual(legacy.failureCode, "subscription_refresh_failed")

        let clean = """
        {"subscription":"demo","refreshed":true,"reloaded":true,"nodes":3,
         "skipped":0,"attempts":2}
        """
        let success = try decoder().decode(SubscriptionRefreshView.self, from: Data(clean.utf8))
        XCTAssertNil(success.failureCode)
    }

    func testTransportFailuresKeepTheirCategory() {
        XCTAssertEqual(APIError.transport(.timedOut, "detail").code, "request_timeout")
        XCTAssertEqual(APIError.transport(.connectionRefused, "detail").code, "connection_refused")
        XCTAssertEqual(APIError.transport(.other, "detail").code, "unreachable")
        XCTAssertEqual(APIClient.transportFailure(URLError(.timedOut)), .timedOut)
        XCTAssertEqual(APIClient.transportFailure(URLError(.cannotConnectToHost)), .connectionRefused)
    }

    func testErrorDetailsAreRedactedBeforeDisplay() {
        XCTAssertEqual(
            Formatting.redactedDetail("request failed: Get \"https://user:secret@example.org/feed\": timed out"),
            "request failed: Get \"[URL]\": timed out"
        )
        XCTAssertNil(Formatting.redactedDetail(nil))
    }

    func testProxyDraftKeepsAnEditUntilTheCoreConfirmsIt() throws {
        func configuration(_ enabled: Bool, state: SystemProxyState) throws -> ConfigurationView {
            let raw = """
            {"system_proxy":\(enabled),"system_proxy_state":{"state":"\(state.rawValue)"},"pending_restart":[]}
            """
            return try decoder().decode(ConfigurationView.self, from: Data(raw.utf8))
        }

        let off = try configuration(false, state: .off)
        let on = try configuration(true, state: .applied)
        let first = CoreIdentity(pid: 1, startedAt: Date(timeIntervalSince1970: 1))
        let second = CoreIdentity(pid: 2, startedAt: Date(timeIntervalSince1970: 2))

        var draft = ProxyDraft()
        XCTAssertFalse(draft.hasConfiguration)
        draft.observe(off, identity: first, source: "off|off")
        XCTAssertFalse(draft.enabled)
        XCTAssertTrue(draft.canSave == false)

        draft.edit(true)
        XCTAssertTrue(draft.isDirty)
        draft.observe(off, identity: first, source: "off|off")
        XCTAssertTrue(draft.enabled)
        XCTAssertFalse(draft.needsConfirmation)

        draft.observe(on, identity: second, source: "on|applied")
        XCTAssertTrue(draft.needsConfirmation)
        XCTAssertTrue(draft.canSave)

        draft.edit(true)
        XCTAssertTrue(draft.needsConfirmation)
        XCTAssertTrue(draft.canSave)
        XCTAssertEqual(draft.beginApply(), true)
        XCTAssertEqual(draft.phase, .applying)
        draft.finishApply(on, identity: second, source: "on|applied")
        XCTAssertEqual(draft.phase, .applied)
        XCTAssertFalse(draft.needsConfirmation)
        XCTAssertFalse(draft.isDirty)
    }

    func testAnEditedProxyDraftSurvivesThreeRoundsOfTheSameOldConfiguration() throws {
        let rawOff = #"{"system_proxy":false,"system_proxy_state":{"state":"off"},"pending_restart":[]}"#
        let rawOn = #"{"system_proxy":true,"system_proxy_state":{"state":"applied"},"pending_restart":[]}"#
        let off = try decoder().decode(ConfigurationView.self, from: Data(rawOff.utf8))
        let on = try decoder().decode(ConfigurationView.self, from: Data(rawOn.utf8))
        let identity = CoreIdentity(pid: 1, startedAt: Date(timeIntervalSince1970: 1))
        var draft = ProxyDraft()

        draft.observe(off, identity: identity, source: "off|off")
        draft.edit(true)
        for _ in 0..<3 {
            draft.observe(off, identity: identity, source: "off|off")
            XCTAssertTrue(draft.enabled)
            XCTAssertTrue(draft.isDirty)
            XCTAssertFalse(draft.needsConfirmation)
            XCTAssertTrue(draft.canSave)
        }
        XCTAssertTrue(draft.enabled, "three rounds of the same old readout must not erase the input")

        draft.observe(on, identity: identity, source: "off|off")
        XCTAssertTrue(draft.enabled)
        XCTAssertFalse(draft.isDirty)
        XCTAssertFalse(draft.needsConfirmation)
    }

    func testACleanProxyDraftFollowsExternalChanges() throws {
        let rawOff = #"{"system_proxy":false,"system_proxy_state":{"state":"off"},"pending_restart":[]}"#
        let rawOn = #"{"system_proxy":true,"system_proxy_state":{"state":"applied"},"pending_restart":[]}"#
        let off = try decoder().decode(ConfigurationView.self, from: Data(rawOff.utf8))
        let on = try decoder().decode(ConfigurationView.self, from: Data(rawOn.utf8))
        var draft = ProxyDraft()
        draft.observe(off, identity: nil, source: "off")
        XCTAssertFalse(draft.enabled)
        draft.observe(on, identity: nil, source: "on")
        XCTAssertTrue(draft.enabled)
        XCTAssertFalse(draft.isDirty)
    }

    func testPolicyMemberProbeStatesDistinguishUncheckedAvailableFailed() {
        let unchecked = PolicyView.Member(name: "a", healthy: false, checked: false, latencyMs: 0, checkedAt: nil, failures: 0, error: nil)
        XCTAssertEqual(unchecked.probeState, .unchecked)
        XCTAssertFalse(unchecked.hasLatency)

        let available = PolicyView.Member(name: "b", healthy: true, checked: true, latencyMs: 42, checkedAt: "2026-11-30T00:00:00Z", failures: 0, error: nil)
        XCTAssertEqual(available.probeState, .available)
        XCTAssertTrue(available.hasLatency)

        let failed = PolicyView.Member(name: "c", healthy: false, checked: true, latencyMs: 0, checkedAt: "2026-11-30T00:00:00Z", failures: 1, error: "timeout")
        XCTAssertEqual(failed.probeState, .failed)
    }

    func testPolicyGroupCountsUncheckedSeparately() {
        let group = PolicyView(
            name: "g",
            type: "select",
            active: "b",
            healthyMembers: 1,
            allUnhealthy: false,
            members: [
                PolicyView.Member(name: "a", healthy: false, checked: false, latencyMs: 0, checkedAt: nil, failures: 0, error: nil),
                PolicyView.Member(name: "b", healthy: true, checked: true, latencyMs: 10, checkedAt: "2026-11-30T00:00:00Z", failures: 0, error: nil),
                PolicyView.Member(name: "c", healthy: false, checked: true, latencyMs: 0, checkedAt: "2026-11-30T00:00:00Z", failures: 1, error: "timeout"),
            ]
        )
        XCTAssertEqual(group.uncheckedMembers, 1)
        XCTAssertEqual(group.availableMembers, 1)
        XCTAssertEqual(group.failedMembers, 1)
     }
}
