import Foundation

// The wire format of the local API, and only the fields this build shows.
//
// The views are declared here rather than by decoding everything: a field that is
// not drawn is still decoded (and would then have to be kept in step with the
// daemon), and a field that is drawn but missing from the model is the bug this
// file exists to prevent. Each type is a subset of the Go view of the same name;
// extra keys in the JSON are ignored.

/// `GET /v1/status`.
struct StatusView: Decodable, Equatable {
    let version: String
    let uptimeSeconds: Double
    let configPath: String?
    let ruleCount: Int
    let policyCount: Int
}

/// The stable display state of the desktop proxy takeover.
///
/// The core chooses the value so precedence is decided in one place. An unknown
/// value from a newer core is kept rather than mapped onto a known state: showing
/// "off" for a state this build cannot name would be a lie.
enum SystemProxyState: String, Decodable, Equatable {
    case off
    case configured
    case pendingRestart = "pending_restart"
    case applied
    case recoveryFailed = "recovery_failed"
    case unknown

    init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = SystemProxyState(rawValue: raw) ?? .unknown
    }

    var localizationKey: String {
        switch self {
        case .off: return "system_proxy.state.off"
        case .configured: return "system_proxy.state.configured"
        case .pendingRestart: return "system_proxy.state.pending_restart"
        case .applied: return "system_proxy.state.applied"
        case .recoveryFailed: return "system_proxy.state.recovery_failed"
        case .unknown: return "system_proxy.state.unknown"
        }
    }
}

/// The four-state proxy report carried by `GET /v1/config`.
struct SystemProxyStateView: Decodable, Equatable {
    let state: SystemProxyState
    let configured: Bool
    let pendingRestart: Bool
    let applied: Bool
    let recoveryFailed: Bool
    let detail: String

    private enum CodingKeys: String, CodingKey {
        case state, configured, pendingRestart, applied, recoveryFailed, detail
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        state = try container.decodeIfPresent(SystemProxyState.self, forKey: .state) ?? .off
        configured = try container.decodeIfPresent(Bool.self, forKey: .configured) ?? false
        pendingRestart = try container.decodeIfPresent(Bool.self, forKey: .pendingRestart) ?? false
        applied = try container.decodeIfPresent(Bool.self, forKey: .applied) ?? false
        recoveryFailed = try container.decodeIfPresent(Bool.self, forKey: .recoveryFailed) ?? false
        detail = try container.decodeIfPresent(String.self, forKey: .detail) ?? ""
    }

    init(
        state: SystemProxyState,
        configured: Bool = false,
        pendingRestart: Bool = false,
        applied: Bool = false,
        recoveryFailed: Bool = false,
        detail: String = ""
    ) {
        self.state = state
        self.configured = configured
        self.pendingRestart = pendingRestart
        self.applied = applied
        self.recoveryFailed = recoveryFailed
        self.detail = detail
    }
}

/// The default routing target read from the compiled program.
///
/// A missing view means the core did not report it; a view with `hasFinal == false`
/// means the core confirmed there is no FINAL rule.
struct RoutingSummaryView: Decodable, Equatable {
    let hasFinal: Bool
    let defaultTarget: String?

    private enum CodingKeys: String, CodingKey {
        case hasFinal, defaultTarget
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        hasFinal = try container.decodeIfPresent(Bool.self, forKey: .hasFinal) ?? false
        defaultTarget = try container.decodeIfPresent(String.self, forKey: .defaultTarget)
    }

    init(hasFinal: Bool, defaultTarget: String? = nil) {
        self.hasFinal = hasFinal
        self.defaultTarget = defaultTarget
    }
}

/// The part of `GET /v1/config` the shell reports and writes.
struct ConfigurationView: Decodable, Equatable {
    let path: String?
    let logLevel: String
    let httpListen: String?
    let socks5Listen: String?
    let systemProxy: Bool
    let systemProxyState: SystemProxyStateView?
    let pendingRestart: [String]
    let routingSummary: RoutingSummaryView?

    private enum CodingKeys: String, CodingKey {
        case path, logLevel, httpListen, socks5Listen, systemProxy, systemProxyState, pendingRestart, routingSummary
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        path = try container.decodeIfPresent(String.self, forKey: .path)
        logLevel = try container.decodeIfPresent(String.self, forKey: .logLevel) ?? ""
        httpListen = try container.decodeIfPresent(String.self, forKey: .httpListen)
        socks5Listen = try container.decodeIfPresent(String.self, forKey: .socks5Listen)
        systemProxy = try container.decodeIfPresent(Bool.self, forKey: .systemProxy) ?? false
        systemProxyState = try container.decodeIfPresent(SystemProxyStateView.self, forKey: .systemProxyState)
        pendingRestart = try container.decodeIfPresent([String].self, forKey: .pendingRestart) ?? []
        routingSummary = try container.decodeIfPresent(RoutingSummaryView.self, forKey: .routingSummary)
    }

    init(
        path: String? = nil,
        logLevel: String = "",
        httpListen: String? = nil,
        socks5Listen: String? = nil,
        systemProxy: Bool = false,
        systemProxyState: SystemProxyStateView? = SystemProxyStateView(state: .off),
        pendingRestart: [String] = [],
        routingSummary: RoutingSummaryView? = nil
    ) {
        self.path = path
        self.logLevel = logLevel
        self.httpListen = httpListen
        self.socks5Listen = socks5Listen
        self.systemProxy = systemProxy
        self.systemProxyState = systemProxyState
        self.pendingRestart = pendingRestart
        self.routingSummary = routingSummary
    }
}

/// One policy group, as `GET /v1/policies` reports it.
struct PolicyView: Decodable, Equatable, Identifiable {
    struct Member: Decodable, Equatable, Identifiable {
        enum ProbeState: Equatable {
            case unchecked
            case available
            case failed
        }

        let name: String
        let healthy: Bool
        let checked: Bool
        let latencyMs: Double
        let checkedAt: String?
        let failures: Int
        let error: String?

        var id: String { name }

        var probeState: ProbeState {
            if !checked { return .unchecked }
            return healthy ? .available : .failed
        }

        var hasLatency: Bool { checked && latencyMs >= 0 }
    }

    let name: String
    let type: String
    /// The member in force: the one a rule naming this group reaches.
    let active: String
    let healthyMembers: Int
    let allUnhealthy: Bool
    let members: [Member]
    /// Optional capability bit from the core. Missing means an old core that does
    /// not report it; selection falls back to the recognized manual type only.
    let canSelect: Bool?

    private enum CodingKeys: String, CodingKey {
        case name, type, active, healthyMembers, allUnhealthy, members, canSelect
    }

    init(
        name: String,
        type: String,
        active: String,
        healthyMembers: Int,
        allUnhealthy: Bool,
        members: [Member],
        canSelect: Bool? = nil
    ) {
        self.name = name
        self.type = type
        self.active = active
        self.healthyMembers = healthyMembers
        self.allUnhealthy = allUnhealthy
        self.members = members
        self.canSelect = canSelect
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        name = try container.decode(String.self, forKey: .name)
        type = try container.decode(String.self, forKey: .type)
        active = try container.decode(String.self, forKey: .active)
        healthyMembers = try container.decode(Int.self, forKey: .healthyMembers)
        allUnhealthy = try container.decode(Bool.self, forKey: .allUnhealthy)
        members = try container.decode([Member].self, forKey: .members)
        canSelect = try container.decodeIfPresent(Bool.self, forKey: .canSelect)
    }

    var id: String { name }

    var checkedMembers: Int { members.filter(\.checked).count }
    var uncheckedMembers: Int { members.count - checkedMembers }
    var availableMembers: Int { members.filter { $0.probeState == .available }.count }
    var failedMembers: Int { members.filter { $0.probeState == .failed }.count }

    /// Whether this client may offer a manual selection action for the group.
    /// The core capability bit wins; when absent (old core) only a recognized
    /// select group is treated as manually selectable, unknown types stay read-only.
    var supportsManualSelection: Bool {
        if let canSelect { return canSelect }
        return type.caseInsensitiveCompare("select") == .orderedSame
    }

    static func shouldRefreshAfterSelectionErrorCode(_ code: String) -> Bool {
        code == "not_selectable"
    }
}

/// One page of `GET /v1/rules`.
///
/// `offset` and `version` are new in the paged endpoint. A core that does not
/// send them is still readable: the window starts at zero and the snapshot has
/// no identity beyond its total. `version` is optional on the wire because the
/// core omits zero, and clients only ever compare it with the value carried by
/// the previous page. `reportsOffset` records whether `offset` was actually on
/// the wire: an older core neither echoes it nor accepts it, so its window
/// cannot be advanced even though `total` is larger than the page it returned.
struct RulePage: Decodable, Equatable {
    let total: Int
    let offset: Int
    let limit: Int
    let version: Int?
    let rules: [RuleView]
    let reportsOffset: Bool

    private enum CodingKeys: String, CodingKey {
        case total, offset, limit, version, rules
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        total = try container.decode(Int.self, forKey: .total)
        let reportedOffset = try container.decodeIfPresent(Int.self, forKey: .offset)
        offset = reportedOffset ?? 0
        reportsOffset = reportedOffset != nil
        limit = try container.decode(Int.self, forKey: .limit)
        version = try container.decodeIfPresent(Int.self, forKey: .version)
        rules = try container.decode([RuleView].self, forKey: .rules)
    }

    init(
        total: Int,
        offset: Int = 0,
        limit: Int = RulePagination.pageSize,
        version: Int? = nil,
        rules: [RuleView],
        reportsOffset: Bool = true
    ) {
        self.total = total
        self.offset = offset
        self.limit = limit
        self.version = version
        self.rules = rules
        self.reportsOffset = reportsOffset
    }
}

struct RuleView: Decodable, Equatable, Identifiable {
    let index: Int
    let type: String
    let payload: String?
    let target: String
    let source: String?
    let line: Int?
    let noResolve: Bool?

    var id: Int { index }
}

/// Pure pagination state for the compiled rule table.
///
/// The same shape as `SubscriptionSkippedPagination`: a Foundation-only value
/// type that owns generation, single-flight, source consistency and the next
/// offset, so a view only renders it. `RuleView.index` is global, which makes
/// `offset + rules.count` on the last received page the exact start of the next
/// window, including when a caller jumped straight to a later offset.
///
/// `Source` is the identity of what is being paged. A different `version` means
/// the core installed another compiled program, so rows already read belong to
/// a different table; a different `total` is treated the same way, which also
/// protects cores that never send `version`. Either change discards the rows
/// and returns `.sourceChanged`, and the model reads the first page again.
struct RulePagination: Equatable {
    struct Source: Equatable {
        /// Zero for a core that omits the field, matching the wire default.
        let version: Int
        let total: Int

        init(version: Int, total: Int) {
            self.version = version
            self.total = total
        }

        init(view: RulePage) {
            self.init(version: view.version ?? 0, total: view.total)
        }
    }

    enum LoadPhase: Equatable {
        case idle
        case loadingFirst
        case loadingMore
        case loaded
        case failed
    }

    enum ReceiveResult: Equatable {
        case ignored
        case applied
        case sourceChanged
    }

    /// The window the rules panel asks for; the core caps it with its own policy.
    static let pageSize = 200

    private(set) var generation = 0
    private(set) var phase: LoadPhase = .idle
    private(set) var rules: [RuleView] = []
    private(set) var source: Source?
    private(set) var nextOffset = 0
    private(set) var pageFailure: APIError?
    private(set) var hasLoadedFirstPage = false
    /// False once a core is seen that does not echo `offset`: it cannot serve
    /// a later window, even when `total` is larger than the page it returned.
    private(set) var supportsPaging = true

    var total: Int { source?.total ?? 0 }
    var shown: Int { rules.count }
    var isLoadingFirst: Bool { phase == .loadingFirst }
    var isLoadingMore: Bool { phase == .loadingMore }
    var hasPageFailure: Bool { pageFailure != nil }
    var currentPageFailure: APIError? { pageFailure }
    /// The readable explanation is only needed when rows are actually missing.
    var showsLimitedRange: Bool { !supportsPaging && total > shown }

    var hasMore: Bool {
        guard supportsPaging, let source else { return false }
        return nextOffset < source.total
    }

    mutating func beginLoadingFirst() -> Int {
        generation += 1
        phase = .loadingFirst
        rules = []
        source = nil
        nextOffset = 0
        pageFailure = nil
        hasLoadedFirstPage = false
        supportsPaging = true
        return generation
    }

    mutating func beginLoadingMore() -> Int? {
        guard !isLoadingFirst, !isLoadingMore, hasMore, pageFailure == nil else { return nil }
        phase = .loadingMore
        return generation
    }

    mutating func beginRetry() -> Int? {
        guard pageFailure != nil, !isLoadingFirst, !isLoadingMore else { return nil }
        pageFailure = nil
        if hasLoadedFirstPage {
            guard hasMore else { return nil }
            phase = .loadingMore
        } else {
            phase = .loadingFirst
        }
        return generation
    }

    mutating func receive(_ view: RulePage, generation: Int) -> ReceiveResult {
        guard generation == self.generation else { return .ignored }

        let incoming = Source(view: view)
        if hasLoadedFirstPage, let source, source != incoming {
            resetForSourceChange()
            return .sourceChanged
        }

        supportsPaging = view.reportsOffset

        if view.offset == 0 || !hasLoadedFirstPage {
            rules = view.rules
            source = incoming
            nextOffset = view.offset + view.rules.count
            hasLoadedFirstPage = true
            pageFailure = nil
            phase = .loaded
            return .applied
        }

        guard view.offset == nextOffset else {
            resetForSourceChange()
            return .sourceChanged
        }

        rules.append(contentsOf: view.rules)
        source = incoming
        nextOffset = view.offset + view.rules.count
        pageFailure = nil
        phase = .loaded
        return .applied
    }

    mutating func fail(_ error: APIError, generation: Int) {
        guard generation == self.generation else { return }
        pageFailure = error
        phase = .failed
    }

    private mutating func resetForSourceChange() {
        rules = []
        source = nil
        nextOffset = 0
        pageFailure = nil
        hasLoadedFirstPage = false
        supportsPaging = true
        phase = .loadingFirst
    }
}

/// One subscription's refresh state, without the skipped detail.
struct SubscriptionView: Decodable, Equatable, Identifiable {
    let name: String
    let nodes: Int
    let skipped: Int
    let fetchedAt: String?
    let nextAt: String?
    let attempts: Int
    let error: String?

    var id: String { name }
}

struct SubscriptionListView: Decodable, Equatable {
    let subscriptions: [SubscriptionView]
}

struct SubscriptionCreateRequest: Encodable, Equatable {
    let name: String
    let url: String
    let intervalSeconds: Int64?
}

/// The body of `PUT /v1/subscriptions/{name}`. The name is the path, not a
/// field: a declaration is replaced as a whole. Omitting `intervalSeconds`
/// omits `interval_seconds` on the wire, which selects the core's six-hour
/// default just as it does on create.
struct SubscriptionUpdateRequest: Encodable, Equatable {
    let url: String
    let intervalSeconds: Int64?
}

/// The answer to a successful `DELETE /v1/subscriptions/{name}`. `nodes` is how
/// many imported nodes the removed declaration contributed.
struct SubscriptionDeleteView: Decodable, Equatable {
    let subscription: String
    let nodes: Int
}

/// One place in the compiled configuration that keeps a subscription in use.
/// `kind` is "group" or "rule"; `name` is that group or rule; `target` is the
/// name it points at. Carried by a `subscription_in_use` error so an interface
/// can name what has to be edited before a removal can be retried.
struct SubscriptionReference: Decodable, Equatable, Identifiable {
    let kind: String
    let name: String
    let target: String

    var id: String { "\(kind)|\(name)|\(target)" }
}

struct SubscriptionSkippedEntryView: Decodable, Equatable {
    let item: Int
    let reason: String
}

struct SubscriptionSkippedView: Decodable, Equatable {
    let subscription: String
    let refreshed: Bool
    let fetchedAt: String?
    let total: Int
    let offset: Int
    let limit: Int
    let skipped: [SubscriptionSkippedEntryView]
}

/// Pure pagination state for one subscription's skipped-entry detail.
///
/// The state owns generation, source consistency and next-offset calculation so
/// UI code only renders it. It uses only the response fields the core already
/// returns (refreshed/fetched_at/total/offset/skipped), so no extra core field
/// is required to detect a changed refresh result across pages.
struct SubscriptionSkippedPagination: Equatable {
    struct Source: Equatable {
        let subscription: String
        let refreshed: Bool
        let fetchedAt: String?
        let total: Int

        init(view: SubscriptionSkippedView) {
            subscription = view.subscription
            refreshed = view.refreshed
            fetchedAt = view.fetchedAt
            total = view.total
        }
    }

    enum LoadPhase: Equatable {
        case idle
        case loadingFirst
        case loadingMore
        case loaded
        case failed
    }

    enum ReceiveResult: Equatable {
        case ignored
        case applied
        case sourceChanged
    }

    static let pageSize = 50

    private(set) var subscription = ""
    private(set) var generation = 0
    private(set) var phase: LoadPhase = .idle
    private(set) var entries: [SubscriptionSkippedEntryView] = []
    private(set) var source: Source?
    private(set) var nextOffset = 0
    private(set) var pageFailure: APIError?
    private(set) var hasLoadedFirstPage = false

    var total: Int { source?.total ?? 0 }
    var shown: Int { entries.count }
    var isLoadingFirst: Bool { phase == .loadingFirst }
    var isLoadingMore: Bool { phase == .loadingMore }
    var hasPageFailure: Bool { pageFailure != nil }
    var currentPageFailure: APIError? { pageFailure }

    var hasMore: Bool {
        guard let source, source.refreshed else { return false }
        return nextOffset < source.total
    }

    var showsNoRefreshResult: Bool {
        hasLoadedFirstPage && source?.refreshed == false
    }

    var showsNoSkippedEntries: Bool {
        hasLoadedFirstPage && source?.refreshed == true && total == 0 && entries.isEmpty
    }

    mutating func beginLoadingFirst(subscription: String) -> Int {
        self.subscription = subscription
        generation += 1
        phase = .loadingFirst
        entries = []
        source = nil
        nextOffset = 0
        pageFailure = nil
        hasLoadedFirstPage = false
        return generation
    }

    mutating func beginLoadingMore() -> Int? {
        guard !isLoadingFirst, !isLoadingMore, hasMore, pageFailure == nil else { return nil }
        phase = .loadingMore
        return generation
    }

    mutating func beginRetry() -> Int? {
        guard let _ = pageFailure, !isLoadingFirst, !isLoadingMore else { return nil }
        pageFailure = nil
        if hasLoadedFirstPage {
            guard hasMore else { return nil }
            phase = .loadingMore
        } else {
            phase = .loadingFirst
        }
        return generation
    }

    mutating func receive(_ view: SubscriptionSkippedView, generation: Int) -> ReceiveResult {
        guard generation == self.generation else { return .ignored }
        guard view.subscription == subscription else { return .ignored }

        let incoming = Source(view: view)
        if hasLoadedFirstPage, let source, source != incoming {
            resetForSourceChange()
            return .sourceChanged
        }

        if view.offset == 0 || !hasLoadedFirstPage {
            entries = view.skipped
            source = incoming
            nextOffset = view.offset + view.skipped.count
            hasLoadedFirstPage = true
            pageFailure = nil
            phase = .loaded
            return .applied
        }

        guard view.offset == nextOffset else {
            resetForSourceChange()
            return .sourceChanged
        }

        entries.append(contentsOf: view.skipped)
        source = incoming
        nextOffset = view.offset + view.skipped.count
        pageFailure = nil
        phase = .loaded
        return .applied
    }

    mutating func fail(_ error: APIError, generation: Int) {
        guard generation == self.generation else { return }
        pageFailure = error
        phase = .failed
    }

    private mutating func resetForSourceChange() {
        entries = []
        source = nil
        nextOffset = 0
        pageFailure = nil
        hasLoadedFirstPage = false
        phase = .loadingFirst
    }
}

struct SubscriptionRefreshView: Decodable, Equatable {
    let subscription: String
    let refreshed: Bool
    let reloaded: Bool
    let nodes: Int
    let skipped: Int
    let fetchedAt: String?
    let attempts: Int
    let error: String?
    let errorCode: String?

    var failureCode: String? {
        if let errorCode, !errorCode.isEmpty { return errorCode }
        if let error, !error.isEmpty { return "subscription_refresh_failed" }
        return nil
    }
}

/// One carried connection, from `GET /v1/history/connections`.
struct ConnectionView: Decodable, Equatable, Identifiable {
    let time: String
    let protocolName: String
    let target: String
    let network: String
    let rule: String?
    let policy: String?
    let outbound: String?
    let up: Int64
    let down: Int64
    let durationMs: Double

    enum CodingKeys: String, CodingKey {
        case time, target, network, rule, policy, outbound, up, down
        case protocolName = "protocol"
        case durationMs
    }

    var id: String { "\(time)-\(protocolName)-\(target)-\(network)" }
}

struct ConnectionListView: Decodable, Equatable {
    let count: Int
    let connections: [ConnectionView]
}

/// One daemon event, from `GET /v1/history/events`.
struct EventView: Decodable, Equatable, Identifiable {
    let time: String
    let kind: String
    let name: String?
    let detail: String?
    let ok: Bool

    var id: String { "\(time)-\(kind)-\(name ?? "")-\(detail ?? "")" }
}

struct EventListView: Decodable, Equatable {
    let count: Int
    let events: [EventView]
}

/// The outcome of pinning a manual policy group.
struct SelectView: Decodable, Equatable {
    let group: String
    let previous: String?
    let active: String
}

struct DefaultRoutePreviewRequest: Encodable, Equatable {
    let target: String
}

struct DefaultRoutePreviewView: Decodable, Equatable, Identifiable {
    let version: String
    let currentTarget: String?
    let target: String
    let frontRuleCount: Int

    private enum CodingKeys: String, CodingKey {
        case version, currentTarget, target, frontRuleCount
    }

    var id: String { "\(version)-\(target)" }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decodeIfPresent(String.self, forKey: .version) ?? ""
        currentTarget = try container.decodeIfPresent(String.self, forKey: .currentTarget)
        target = try container.decodeIfPresent(String.self, forKey: .target) ?? ""
        frontRuleCount = try container.decodeIfPresent(Int.self, forKey: .frontRuleCount) ?? 0
    }

    init(version: String, currentTarget: String? = nil, target: String, frontRuleCount: Int = 0) {
        self.version = version
        self.currentTarget = currentTarget
        self.target = target
        self.frontRuleCount = frontRuleCount
    }
}

struct DefaultRouteApplyRequest: Encodable, Equatable {
    let version: String
    let currentTarget: String
    let target: String
}

struct DefaultRouteApplyView: Decodable, Equatable {
    let target: String
    let applied: Bool
    let routingSummary: RoutingSummaryView?

    private enum CodingKeys: String, CodingKey {
        case target, applied, routingSummary
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        target = try container.decodeIfPresent(String.self, forKey: .target) ?? ""
        applied = try container.decodeIfPresent(Bool.self, forKey: .applied) ?? false
        routingSummary = try container.decodeIfPresent(RoutingSummaryView.self, forKey: .routingSummary)
    }

    init(target: String, applied: Bool, routingSummary: RoutingSummaryView? = nil) {
        self.target = target
        self.applied = applied
        self.routingSummary = routingSummary
    }
}

/// The outcome of re-reading the configuration file.
struct ReloadView: Decodable, Equatable {
    let ok: Bool
    let path: String?
    let ruleCount: Int
    let proxyCount: Int
    let groupCount: Int
    let hostCount: Int
    let restartRequired: [String]
    let pendingRestart: [String]
}

/// The body and answer of `POST /v1/config/update`.
struct ConfigUpdateRequest: Encodable, Equatable {
    let logLevel: String?
    let systemProxy: Bool?
}

struct ConfigUpdateView: Decodable, Equatable {
    let path: String?
    let logLevel: String?
    let systemProxy: Bool
    let restartRequired: [String]
}

/// The shape every error response uses: `{"error":{"code":…,"message":…}}`.
/// A refusal that can name its causes adds an optional `references` array; an
/// older core simply omits it, and decoding still succeeds.
struct APIErrorEnvelope: Decodable, Equatable {
    struct Body: Decodable, Equatable {
        let code: String
        let message: String
        let references: [SubscriptionReference]?
    }

    let error: Body

    /// The only mapping from a structured core error to the error the
    /// interface works with. The HTTP status comes from the response, never
    /// from the body. Keeping it pure makes the reference payload testable
    /// without a network call.
    func apiError(status: Int) -> APIError {
        APIError.api(error.code, status, error.message, references: error.references ?? [])
    }
}
