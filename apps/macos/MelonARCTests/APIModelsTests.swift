import XCTest

final class APIModelsTests: XCTestCase {
    private func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }

    private func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        return encoder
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

    // MARK: - Subscription update and removal

    func testSubscriptionItemPathEscapesTheNameAsOneSegment() {
        XCTAssertEqual(APIEndpoint.subscription("a/b"), "/v1/subscriptions/a%2Fb")
        XCTAssertEqual(APIEndpoint.subscription("a/b c"), "/v1/subscriptions/a%2Fb%20c")
        XCTAssertEqual(APIEndpoint.subscriptionRefresh("a/b"), "/v1/subscriptions/a%2Fb/refresh")
        XCTAssertEqual(
            APIEndpoint.subscriptionSkipped("a/b", offset: 8, limit: 50),
            "/v1/subscriptions/a%2Fb/skipped?offset=8&limit=50"
        )
    }

    func testSubscriptionUpdateRequestUsesTheCoreFieldNames() throws {
        let object = try JSONSerialization.jsonObject(
            with: encoder().encode(SubscriptionUpdateRequest(url: "https://example.org/feed", intervalSeconds: 3600))
        ) as? [String: Any]
        XCTAssertEqual(object?["url"] as? String, "https://example.org/feed")
        XCTAssertEqual(object?["interval_seconds"] as? Int, 3600)
        XCTAssertEqual(object?.count, 2, "the name belongs to the path, not the body")
    }

    func testSubscriptionUpdateRequestOmitsIntervalForTheCoreDefault() throws {
        let object = try JSONSerialization.jsonObject(
            with: encoder().encode(SubscriptionUpdateRequest(url: "https://example.org/feed", intervalSeconds: nil))
        ) as? [String: Any]
        XCTAssertEqual(object?["url"] as? String, "https://example.org/feed")
        XCTAssertNil(object?["interval_seconds"])
        XCTAssertEqual(object?.count, 1)
    }

    func testSubscriptionDeleteViewDecodesRemovedNameAndNodeCount() throws {
        let raw = #"{"subscription":"a/b","nodes":7}"#
        let view = try decoder().decode(SubscriptionDeleteView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.subscription, "a/b")
        XCTAssertEqual(view.nodes, 7)
    }

    func testErrorEnvelopeDecodesAndMapsStructuredReferences() throws {
        let raw = """
        {"error":{"code":"subscription_in_use","message":"3 places still use daily",
         "references":[{"kind":"group","name":"streaming","target":"daily/node-a"},
         {"kind":"rule","name":"DOMAIN,example.org","target":"daily"}]}}
        """
        let envelope = try decoder().decode(APIErrorEnvelope.self, from: Data(raw.utf8))
        let references = [
            SubscriptionReference(kind: "group", name: "streaming", target: "daily/node-a"),
            SubscriptionReference(kind: "rule", name: "DOMAIN,example.org", target: "daily"),
        ]
        XCTAssertEqual(envelope.error.code, "subscription_in_use")
        XCTAssertEqual(envelope.error.references, references)
        XCTAssertEqual(envelope.error.references?.first?.id, "group|streaming|daily/node-a")

        let error = envelope.apiError(status: 409)
        XCTAssertEqual(error.code, "subscription_in_use")
        XCTAssertEqual(error.references, references)
        XCTAssertTrue(error.detail.contains("409"))
        XCTAssertTrue(error.detail.contains("3 places still use daily"))
    }

    func testAnOlderCoreErrorBodyWithoutReferencesStillDecodes() throws {
        let raw = #"{"error":{"code":"unknown_subscription","message":"unknown subscription"}}"#
        let envelope = try decoder().decode(APIErrorEnvelope.self, from: Data(raw.utf8))
        XCTAssertNil(envelope.error.references)

        let error = envelope.apiError(status: 404)
        XCTAssertEqual(error.code, "unknown_subscription")
        XCTAssertTrue(error.references.isEmpty)
        XCTAssertEqual(error.detail, "the core answered HTTP 404 with unknown_subscription: unknown subscription")
    }

    func testSubscriptionWriteErrorCodesStayStableForLocalization() {
        for code in [
            "unknown_subscription", "subscription_in_use", "invalid_subscription",
            "subscription_import_failed", "subscription_apply_failed",
            "config_changed", "config_not_written",
        ] {
            XCTAssertEqual(APIError.api(code, 409, "detail").code, code)
            XCTAssertTrue(APIError.api(code, 409, "detail").references.isEmpty)
        }
    }

    func testReferencesAccessorIsEmptyForOtherErrorKinds() {
        XCTAssertTrue(APIError.status(409, nil).references.isEmpty)
        XCTAssertTrue(APIError.transport(.timedOut, "detail").references.isEmpty)
        XCTAssertEqual(
            APIError.api("subscription_in_use", 409, nil, references: [
                SubscriptionReference(kind: "rule", name: "FINAL", target: "daily"),
            ]).references.count,
            1
        )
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

    func testPolicyCapabilityUsesCoreBitWhenPresent() {
        let manual = PolicyView(name: "m", type: "select", active: "a", healthyMembers: 1, allUnhealthy: false, members: [], canSelect: true)
        XCTAssertTrue(manual.supportsManualSelection)

        let autoFallback = PolicyView(name: "f", type: "url-test", active: "a", healthyMembers: 1, allUnhealthy: false, members: [], canSelect: false)
        XCTAssertFalse(autoFallback.supportsManualSelection)

        let autoURLTest = PolicyView(name: "u", type: "fallback", active: "a", healthyMembers: 1, allUnhealthy: false, members: [], canSelect: false)
        XCTAssertFalse(autoURLTest.supportsManualSelection)

        let unknown = PolicyView(name: "x", type: "future-kind", active: "a", healthyMembers: 1, allUnhealthy: false, members: [], canSelect: false)
        XCTAssertFalse(unknown.supportsManualSelection)
    }

    func testPolicyCapabilityFallsBackWhenCoreDoesNotReportIt() {
        let manual = PolicyView(name: "m", type: "select", active: "a", healthyMembers: 1, allUnhealthy: false, members: [])
        XCTAssertTrue(manual.supportsManualSelection)

        let selectUpper = PolicyView(name: "m2", type: "SELECT", active: "a", healthyMembers: 1, allUnhealthy: false, members: [])
        XCTAssertTrue(selectUpper.supportsManualSelection)

        let urlTest = PolicyView(name: "u", type: "url-test", active: "a", healthyMembers: 1, allUnhealthy: false, members: [])
        XCTAssertFalse(urlTest.supportsManualSelection)

        let fallback = PolicyView(name: "f", type: "fallback", active: "a", healthyMembers: 1, allUnhealthy: false, members: [])
        XCTAssertFalse(fallback.supportsManualSelection)

        let unknown = PolicyView(name: "x", type: "future-kind", active: "a", healthyMembers: 1, allUnhealthy: false, members: [])
        XCTAssertFalse(unknown.supportsManualSelection)
    }

    func testPolicyDecodesCanSelectWhenPresentAndToleratesMissing() throws {
        let raw = """
        {"name":"manual","type":"select","active":"a","healthy_members":1,"all_unhealthy":false,"can_select":true,"members":[]}
        """
        let view = try decoder().decode(PolicyView.self, from: Data(raw.utf8))
        XCTAssertEqual(view.canSelect, true)
        XCTAssertTrue(view.supportsManualSelection)

        let oldRaw = """
        {"name":"manual","type":"select","active":"a","healthy_members":1,"all_unhealthy":false,"members":[]}
        """
        let old = try decoder().decode(PolicyView.self, from: Data(oldRaw.utf8))
        XCTAssertNil(old.canSelect)
        XCTAssertTrue(old.supportsManualSelection)

        let autoRaw = """
        {"name":"auto","type":"url-test","active":"a","healthy_members":1,"all_unhealthy":false,"can_select":false,"members":[]}
        """
        let auto = try decoder().decode(PolicyView.self, from: Data(autoRaw.utf8))
        XCTAssertEqual(auto.canSelect, false)
        XCTAssertFalse(auto.supportsManualSelection)
    }

    func testNotSelectableErrorCodeIsStable() {
        XCTAssertEqual(APIError.api("not_selectable", 409, nil).code, "not_selectable")
    }

    func testNotSelectableSelectionRefreshDecisionUsesErrorCode() {
        XCTAssertTrue(PolicyView.shouldRefreshAfterSelectionErrorCode("not_selectable"))
        XCTAssertFalse(PolicyView.shouldRefreshAfterSelectionErrorCode("config_changed"))
        XCTAssertFalse(PolicyView.shouldRefreshAfterSelectionErrorCode("unauthorized"))
    }

    private func skippedView(
        subscription: String = "demo",
        refreshed: Bool = true,
        fetchedAt: String? = "2026-12-21T00:00:00Z",
        total: Int,
        offset: Int,
        skipped: [Int]
    ) -> SubscriptionSkippedView {
        SubscriptionSkippedView(
            subscription: subscription,
            refreshed: refreshed,
            fetchedAt: fetchedAt,
            total: total,
            offset: offset,
            limit: SubscriptionSkippedPagination.pageSize,
            skipped: skipped.map { SubscriptionSkippedEntryView(item: $0, reason: "unsupported") }
        )
    }

    func testSkippedPaginationShowsNoRefreshResult() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        let result = state.receive(skippedView(refreshed: false, fetchedAt: nil, total: 0, offset: 0, skipped: []), generation: gen)
        XCTAssertEqual(result, .applied)
        XCTAssertTrue(state.showsNoRefreshResult)
        XCTAssertFalse(state.showsNoSkippedEntries)
        XCTAssertFalse(state.hasMore)
        XCTAssertEqual(state.shown, 0)
    }

    func testSkippedPaginationShowsZeroSkippedAfterRefresh() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 0, offset: 0, skipped: []), generation: gen)
        XCTAssertTrue(state.showsNoSkippedEntries)
        XCTAssertFalse(state.showsNoRefreshResult)
        XCTAssertFalse(state.hasMore)
    }

    func testSkippedPaginationLoadsSingleFullPage() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 50, offset: 0, skipped: Array(1...50)), generation: gen)
        XCTAssertEqual(state.shown, 50)
        XCTAssertEqual(state.total, 50)
        XCTAssertFalse(state.hasMore)
    }

    func testSkippedPaginationLoadsAcrossPageBoundary() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 51, offset: 0, skipped: Array(1...50)), generation: gen)
        XCTAssertTrue(state.hasMore)
        XCTAssertEqual(state.nextOffset, 50)

        let nextGen = state.beginLoadingMore()
        XCTAssertEqual(nextGen, gen)
        _ = state.receive(skippedView(total: 51, offset: 50, skipped: [57]), generation: gen)
        XCTAssertEqual(state.shown, 51)
        XCTAssertFalse(state.hasMore)
        XCTAssertEqual(state.entries.last?.item, 57)
    }

    func testSkippedPaginationHandlesFiftyFiveEntriesAndTwoNextPresses() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 55, offset: 0, skipped: Array(1...50)), generation: gen)
        XCTAssertEqual(state.beginLoadingMore(), gen)
        XCTAssertNil(state.beginLoadingMore())
        _ = state.receive(skippedView(total: 55, offset: 50, skipped: Array(51...55)), generation: gen)
        XCTAssertEqual(state.shown, 55)
        XCTAssertEqual(state.entries.map(\.item), Array(1...55))
        XCTAssertFalse(state.hasMore)
        XCTAssertNil(state.beginLoadingMore())
    }

    func testSkippedPaginationKeepsEntriesOnSecondPageFailureAndRetries() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 55, offset: 0, skipped: Array(1...50)), generation: gen)
        _ = state.beginLoadingMore()
        let error = APIError.transport(.timedOut, "timeout")
        state.fail(error, generation: gen)
        XCTAssertEqual(state.shown, 50)
        XCTAssertEqual(state.currentPageFailure, error)
        XCTAssertTrue(state.hasMore)

        let retryGen = state.beginRetry()
        XCTAssertEqual(retryGen, gen)
        _ = state.receive(skippedView(total: 55, offset: 50, skipped: Array(51...55)), generation: gen)
        XCTAssertEqual(state.shown, 55)
        XCTAssertNil(state.currentPageFailure)
    }

    func testSkippedPaginationDiscardsStaleLatePageAfterRefresh() {
        var state = SubscriptionSkippedPagination()
        let oldGen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(total: 55, offset: 0, skipped: Array(1...50)), generation: oldGen)
        _ = state.beginLoadingMore()

        let newGen = state.beginLoadingFirst(subscription: "demo")
        XCTAssertNotEqual(oldGen, newGen)
        let stale = state.receive(skippedView(total: 55, offset: 50, skipped: Array(51...55)), generation: oldGen)
        XCTAssertEqual(stale, .ignored)
        XCTAssertEqual(state.shown, 0)
        XCTAssertTrue(state.isLoadingFirst)

        _ = state.receive(skippedView(total: 1, offset: 0, skipped: [99]), generation: newGen)
        XCTAssertEqual(state.shown, 1)
        XCTAssertEqual(state.entries.first?.item, 99)
    }

    func testSkippedPaginationRereadsWhenSourceChangesAcrossPages() {
        var state = SubscriptionSkippedPagination()
        let gen = state.beginLoadingFirst(subscription: "demo")
        _ = state.receive(skippedView(fetchedAt: "2026-12-21T00:00:00Z", total: 55, offset: 0, skipped: Array(1...50)), generation: gen)
        _ = state.beginLoadingMore()
        let changed = state.receive(
            skippedView(fetchedAt: "2026-12-21T00:10:00Z", total: 2, offset: 50, skipped: [7]),
            generation: gen
        )
        XCTAssertEqual(changed, SubscriptionSkippedPagination.ReceiveResult.sourceChanged)
        XCTAssertEqual(state.shown, 0)
        XCTAssertTrue(state.isLoadingFirst)
        XCTAssertNil(state.currentPageFailure)
    }

    // MARK: - Rule pagination

    private func rule(_ index: Int, type: String = "DOMAIN", target: String = "DIRECT") -> RuleView {
        RuleView(index: index, type: type, payload: nil, target: target, source: nil, line: nil, noResolve: nil)
    }

    private func rules(_ indices: [Int]) -> [RuleView] {
        indices.map { rule($0, type: $0 == 205 ? "FINAL" : "DOMAIN") }
    }

    private func rulePage(
        total: Int,
        offset: Int,
        limit: Int = RulePagination.pageSize,
        version: Int? = 1,
        rules: [RuleView],
        reportsOffset: Bool = true
    ) -> RulePage {
        RulePage(
            total: total,
            offset: offset,
            limit: limit,
            version: version,
            rules: rules,
            reportsOffset: reportsOffset
        )
    }

    func testRulePageDecodesOffsetAndSnapshotVersion() throws {
        let raw = """
        {"total":206,"offset":200,"limit":200,"version":3,
         "rules":[{"index":205,"type":"FINAL","target":"DIRECT"}]}
        """
        let page = try decoder().decode(RulePage.self, from: Data(raw.utf8))
        XCTAssertEqual(page.total, 206)
        XCTAssertEqual(page.offset, 200)
        XCTAssertEqual(page.limit, 200)
        XCTAssertEqual(page.version, 3)
        XCTAssertEqual(page.rules.count, 1)
        XCTAssertEqual(page.rules.first?.index, 205)
        XCTAssertEqual(RulePagination.Source(view: page), RulePagination.Source(version: 3, total: 206))
    }

    func testAnOlderCoreRulePageWithoutOffsetOrVersionStillDecodes() throws {
        let raw = #"{"total":206,"limit":200,"rules":[]}"#
        let page = try decoder().decode(RulePage.self, from: Data(raw.utf8))
        XCTAssertEqual(page.offset, 0)
        XCTAssertNil(page.version)
        XCTAssertFalse(page.reportsOffset)
        XCTAssertEqual(RulePagination.Source(view: page).version, 0)
        XCTAssertEqual(RulePagination.Source(view: page).total, 206)

        let paged = #"{"total":206,"offset":0,"limit":200,"rules":[]}"#
        let firstPage = try decoder().decode(RulePage.self, from: Data(paged.utf8))
        XCTAssertTrue(firstPage.reportsOffset)
    }

    func testRulePaginationShowsOnlyTheLoadedRangeOnAnOlderCore() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        let applied = state.receive(
            rulePage(total: 206, offset: 0, version: nil, rules: rules(Array(0..<200)), reportsOffset: false),
            generation: gen
        )
        XCTAssertEqual(applied, .applied)
        XCTAssertEqual(state.shown, 200)
        XCTAssertEqual(state.total, 206)
        XCTAssertFalse(state.supportsPaging)
        XCTAssertTrue(state.showsLimitedRange)
        XCTAssertFalse(state.hasMore)
        XCTAssertNil(state.beginLoadingMore(), "an older core cannot serve a later window")

        _ = state.beginLoadingFirst()
        XCTAssertTrue(state.supportsPaging, "a new first read may come from a newer core")
        XCTAssertFalse(state.showsLimitedRange)
    }

    func testRulePaginationStillPagesWhenTheCoreEchoesOffsetZero() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        let applied = state.receive(
            rulePage(total: 206, offset: 0, version: nil, rules: rules(Array(0..<200))),
            generation: gen
        )
        XCTAssertEqual(applied, .applied)
        XCTAssertTrue(state.supportsPaging)
        XCTAssertFalse(state.showsLimitedRange)
        XCTAssertTrue(state.hasMore)
        XCTAssertEqual(state.beginLoadingMore(), gen)
    }

    func testRulesPathKeepsTheOldLimitOnlyShapeAndAddsOffsetForLaterPages() {
        XCTAssertEqual(APIEndpoint.rules(limit: 200), "/v1/rules?limit=200")
        XCTAssertEqual(APIEndpoint.rules(limit: 200, offset: 0), "/v1/rules?limit=200")
        XCTAssertEqual(APIEndpoint.rules(limit: 200, offset: 200), "/v1/rules?offset=200&limit=200")
        XCTAssertEqual(APIEndpoint.rules(limit: 1, offset: 205), "/v1/rules?offset=205&limit=1")
    }

    func testRulePaginationMergesTwoHundredSixRulesWithoutDuplicatesAndReachesFinal() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        let first = state.receive(rulePage(total: 206, offset: 0, rules: rules(Array(0..<200))), generation: gen)
        XCTAssertEqual(first, .applied)
        XCTAssertEqual(state.shown, 200)
        XCTAssertTrue(state.hasMore)
        XCTAssertEqual(state.nextOffset, 200)

        XCTAssertEqual(state.beginLoadingMore(), gen)
        let second = state.receive(rulePage(total: 206, offset: 200, rules: rules(Array(200..<206))), generation: gen)
        XCTAssertEqual(second, .applied)
        XCTAssertEqual(state.shown, 206)
        XCTAssertEqual(state.total, 206)
        XCTAssertEqual(state.rules.map(\.index), Array(0..<206))
        XCTAssertEqual(state.nextOffset, 206)
        XCTAssertFalse(state.hasMore)
        XCTAssertEqual(state.rules.last?.type, "FINAL")
        XCTAssertEqual(state.rules.last?.index, 205)
    }

    func testRulePaginationCanReadTheLastRuleDirectlyFromItsOffset() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        let result = state.receive(
            rulePage(total: 206, offset: 205, limit: 1, rules: rules([205])),
            generation: gen
        )
        XCTAssertEqual(result, .applied)
        XCTAssertEqual(state.shown, 1)
        XCTAssertEqual(state.rules.last?.type, "FINAL")
        XCTAssertEqual(state.nextOffset, 206)
        XCTAssertFalse(state.hasMore)
    }

    func testRulePaginationRefusesASecondConcurrentNextPage() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        _ = state.receive(rulePage(total: 206, offset: 0, rules: rules(Array(0..<200))), generation: gen)
        XCTAssertEqual(state.beginLoadingMore(), gen)
        XCTAssertNil(state.beginLoadingMore())
    }

    func testRulePaginationKeepsReadRulesOnPageFailureAndRetriesSuccessfully() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        _ = state.receive(rulePage(total: 206, offset: 0, rules: rules(Array(0..<200))), generation: gen)
        _ = state.beginLoadingMore()
        let error = APIError.transport(.timedOut, "timeout")
        state.fail(error, generation: gen)
        XCTAssertEqual(state.shown, 200)
        XCTAssertEqual(state.currentPageFailure, error)
        XCTAssertTrue(state.hasMore)
        XCTAssertNil(state.beginLoadingMore(), "a failed page must be retried, not appended to")

        XCTAssertEqual(state.beginRetry(), gen)
        let applied = state.receive(rulePage(total: 206, offset: 200, rules: rules(Array(200..<206))), generation: gen)
        XCTAssertEqual(applied, .applied)
        XCTAssertEqual(state.shown, 206)
        XCTAssertEqual(state.rules.last?.type, "FINAL")
        XCTAssertNil(state.currentPageFailure)
    }

    func testRulePaginationRereadsWhenTheSnapshotVersionChangesAcrossPages() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        _ = state.receive(rulePage(total: 206, offset: 0, version: 1, rules: rules(Array(0..<200))), generation: gen)
        _ = state.beginLoadingMore()
        let changed = state.receive(
            rulePage(total: 206, offset: 200, version: 2, rules: rules(Array(200..<206))),
            generation: gen
        )
        XCTAssertEqual(changed, .sourceChanged)
        XCTAssertEqual(state.shown, 0)
        XCTAssertTrue(state.isLoadingFirst)
        XCTAssertNil(state.currentPageFailure)
        XCTAssertEqual(state.nextOffset, 0)

        // The model bumps the generation and reads offset 0 again; a late page
        // from the dropped snapshot must not be appended.
        let newGen = state.beginLoadingFirst()
        XCTAssertNotEqual(newGen, gen)
        let stale = state.receive(
            rulePage(total: 206, offset: 200, version: 2, rules: rules(Array(200..<206))),
            generation: gen
        )
        XCTAssertEqual(stale, .ignored)
        XCTAssertEqual(state.shown, 0)
    }

    func testRulePaginationTreatsATotalChangeAsASourceChangeWithoutAVersion() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        _ = state.receive(rulePage(total: 206, offset: 0, version: nil, rules: rules(Array(0..<200))), generation: gen)
        _ = state.beginLoadingMore()
        let changed = state.receive(
            rulePage(total: 208, offset: 200, version: nil, rules: rules(Array(200..<208))),
            generation: gen
        )
        XCTAssertEqual(changed, .sourceChanged)
        XCTAssertEqual(state.shown, 0)
        XCTAssertTrue(state.isLoadingFirst)
    }

    func testRulePaginationDiscardsAnUnexpectedOffsetAsASourceChange() {
        var state = RulePagination()
        let gen = state.beginLoadingFirst()
        _ = state.receive(rulePage(total: 206, offset: 0, rules: rules(Array(0..<200))), generation: gen)
        _ = state.beginLoadingMore()
        let changed = state.receive(rulePage(total: 206, offset: 100, rules: rules(Array(100..<300))), generation: gen)
        XCTAssertEqual(changed, .sourceChanged)
        XCTAssertEqual(state.shown, 0)
        XCTAssertTrue(state.isLoadingFirst)
    }
}
