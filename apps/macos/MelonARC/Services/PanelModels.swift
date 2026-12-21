import Combine
import Foundation

enum PanelLoadPhase: Equatable {
    case idle
    case loading
    case loaded
    case empty
    case failed(APIError)
}

enum PanelLoadSnapshot {
    case policies([PolicyView])
    case subscriptions([SubscriptionView])
    case rules([RuleView], total: Int)
    case connections([ConnectionView])
    case logs([EventView])

    var hasContent: Bool {
        switch self {
        case .policies(let values): return !values.isEmpty
        case .subscriptions(let values): return !values.isEmpty
        case .rules(let values, _): return !values.isEmpty
        case .connections(let values): return !values.isEmpty
        case .logs(let values): return !values.isEmpty
        }
    }
}

class BoundedPanelModel: ObservableObject {
    static let defaultPageSize = 200
    static let defaultInterval: TimeInterval = 5

    let api: APIClient?
    let pageSize: Int
    let interval: TimeInterval

    @Published private(set) var phase: PanelLoadPhase = .idle
    @Published private(set) var failure: APIError?
    @Published private(set) var writeFailure: APIError?
    @Published private(set) var lastUpdated: Date?

    private var timer: Timer?
    private var generation = 0
    private var inFlight = false
    private var hasLoaded = false

    init(
        client: APIClient?,
        pageSize: Int = BoundedPanelModel.defaultPageSize,
        interval: TimeInterval = BoundedPanelModel.defaultInterval
    ) {
        self.api = client
        self.pageSize = pageSize
        self.interval = interval
    }

    var isRunning: Bool { timer != nil }

    /// A repeating refresh reads the first window again. Panels that append
    /// pages can decline it while their extra windows are on screen; manual
    /// `refresh(force:)` and `start()` keep their existing behaviour, and the
    /// default leaves every other panel unchanged.
    var allowsTimerRefresh: Bool { true }

    func start() {
        guard timer == nil, api != nil else { return }
        inFlight = false
        refresh()
        let timer = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            guard let self, self.allowsTimerRefresh else { return }
            self.refresh()
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        generation += 1
        inFlight = false
    }

    func refresh(force: Bool = false) {
        guard let api, !inFlight || force else { return }
        generation += 1
        let current = generation
        inFlight = true
        if !hasLoaded { phase = .loading }
        Task { [weak self] in
            guard let self else { return }
            do {
                let snapshot = try await self.load(api)
                await MainActor.run {
                    guard current == self.generation else { return }
                    self.inFlight = false
                    self.hasLoaded = true
                    self.failure = nil
                    self.lastUpdated = Date()
                    self.apply(snapshot)
                    self.phase = snapshot.hasContent ? .loaded : .empty
                }
            } catch let error as APIError {
                await MainActor.run {
                    guard current == self.generation else { return }
                    self.inFlight = false
                    self.failure = error
                    if !self.hasLoaded { self.phase = .failed(error) }
                }
            } catch {
                let error = APIError.unreachable(error.localizedDescription)
                await MainActor.run {
                    guard current == self.generation else { return }
                    self.inFlight = false
                    self.failure = error
                    if !self.hasLoaded { self.phase = .failed(error) }
                }
            }
        }
    }

    func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        _ = api
        return .subscriptions([])
    }

    func apply(_ snapshot: PanelLoadSnapshot) {
        _ = snapshot
    }

    func recordWriteFailure(_ error: Error) {
        let mapped: APIError
        if let error = error as? APIError {
            mapped = error
        } else {
            mapped = .unreachable(error.localizedDescription)
        }
        Task { @MainActor in self.writeFailure = mapped }
    }

    func clearWriteFailure() {
        Task { @MainActor in self.writeFailure = nil }
    }
}

final class PoliciesModel: BoundedPanelModel {
    @Published private(set) var policies: [PolicyView] = []

    override func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        let all = try await api.policies()
        return .policies(Array(all.prefix(pageSize)))
    }

    override func apply(_ snapshot: PanelLoadSnapshot) {
        guard case .policies(let values) = snapshot else { return }
        policies = values
    }

    static func shouldRefreshAfterSelectionError(_ error: Error) -> Bool {
        guard let apiError = error as? APIError else { return false }
        return PolicyView.shouldRefreshAfterSelectionErrorCode(apiError.code)
    }

    func select(group: String, member: String) async throws {
        guard let api else { return }
        clearWriteFailure()
        do {
            _ = try await api.selectPolicy(group: group, member: member)
            refresh(force: true)
        } catch {
            if Self.shouldRefreshAfterSelectionError(error) {
                refresh(force: true)
            }
            recordWriteFailure(error)
            throw error
        }
    }

    func previewDefaultRoute(target: String) async throws -> DefaultRoutePreviewView {
        guard let api else { throw APIError.unreachable("the API client is not available") }
        clearWriteFailure()
        do {
            return try await api.previewDefaultRoute(DefaultRoutePreviewRequest(target: target))
        } catch {
            recordWriteFailure(error)
            throw error
        }
    }

    func applyDefaultRoute(_ preview: DefaultRoutePreviewView) async throws -> DefaultRouteApplyView {
        guard let api else { throw APIError.unreachable("the API client is not available") }
        clearWriteFailure()
        let request = DefaultRouteApplyRequest(
            version: preview.version,
            currentTarget: preview.currentTarget ?? "",
            target: preview.target
        )
        do {
            let view = try await api.applyDefaultRoute(request)
            refresh(force: true)
            return view
        } catch {
            recordWriteFailure(error)
            throw error
        }
    }
}

struct SubscriptionRefreshRecord: Equatable {
    enum Phase: Equatable {
        case refreshing
        case succeeded
        case failed
        case unknown
    }

    let phase: Phase
    let view: SubscriptionRefreshView?
    let failure: APIError?
    let at: Date
}

final class SubscriptionsModel: BoundedPanelModel {
    typealias RefreshLoader = (String) async throws -> SubscriptionRefreshView
    typealias SkippedLoader = (String, Int, Int) async throws -> SubscriptionSkippedView

    @Published private(set) var subscriptions: [SubscriptionView] = []
    @Published private(set) var refreshing: Set<String> = []
    @Published private(set) var results: [String: SubscriptionRefreshRecord] = [:]
    @Published private(set) var lastCreatedName: String?
    @Published private(set) var creating = false
    @Published private(set) var skippedPagination = SubscriptionSkippedPagination()

    private let configurationURL: URL?
    private let refreshLoader: RefreshLoader?
    private let skippedLoader: SkippedLoader?

    init(
        client: APIClient?,
        configurationURL: URL? = nil,
        refreshLoader: RefreshLoader? = nil,
        skippedLoader: SkippedLoader? = nil
    ) {
        self.configurationURL = configurationURL
        self.refreshLoader = refreshLoader
        self.skippedLoader = skippedLoader
        super.init(client: client)
    }

    func result(for name: String) -> SubscriptionRefreshRecord? { results[name] }

    override func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        let view = try await api.subscriptions()
        return .subscriptions(Array(view.subscriptions.prefix(pageSize)))
    }

    override func apply(_ snapshot: PanelLoadSnapshot) {
        guard case .subscriptions(let values) = snapshot else { return }
        subscriptions = values
    }

    func create(name: String, url: String, intervalSeconds: Int64?) async throws -> SubscriptionView {
        guard let api else { throw APIError.unreachable("the API client is not available") }
        await MainActor.run { creating = true }
        clearWriteFailure()
        defer {
            Task { @MainActor in self.creating = false }
        }
        do {
            let request = SubscriptionCreateRequest(
                name: name,
                url: url,
                intervalSeconds: intervalSeconds
            )
            let view = try await api.createSubscription(request)
            await MainActor.run { lastCreatedName = view.name }
            refresh(force: true)
            return view
        } catch {
            recordWriteFailure(error)
            throw error
        }
    }

    /// The values the edit form starts from. The declaration is read once, when
    /// the sheet opens; the core remains the authority for the write.
    func editDraft(named name: String) -> SubscriptionEditDraft {
        SubscriptionEditDraft(
            name: name,
            declaration: SubscriptionDeclarationReader.declaration(named: name, at: configurationURL)
        )
    }

    /// Replaces one declaration. On success the list is read again so the panel
    /// shows the new refresh state; failures travel back to the form and are
    /// also recorded as a write failure, as on every other write.
    func update(name: String, url: String, intervalSeconds: Int64?) async throws -> SubscriptionView {
        guard let api else { throw APIError.unreachable("the API client is not available") }
        clearWriteFailure()
        do {
            let view = try await api.updateSubscription(
                name,
                request: SubscriptionUpdateRequest(url: url, intervalSeconds: intervalSeconds)
            )
            refresh(force: true)
            return view
        } catch {
            recordWriteFailure(error)
            throw error
        }
    }

    /// Removes one declaration. The answer reports how many nodes the removed
    /// group held before deletion; failures go back to the caller so the panel
    /// can name the references that have to be edited first.
    func remove(name: String) async throws -> SubscriptionDeleteView {
        guard let api else { throw APIError.unreachable("the API client is not available") }
        clearWriteFailure()
        do {
            let view = try await api.deleteSubscription(name)
            refresh(force: true)
            return view
        } catch {
            recordWriteFailure(error)
            throw error
        }
    }

    func refreshNow(_ name: String) async throws {
        guard let api, refreshing.contains(name) == false else { return }
        if results[name]?.phase == .refreshing { return }
        await MainActor.run {
            refreshing.insert(name)
            results[name] = SubscriptionRefreshRecord(
                phase: .refreshing,
                view: nil,
                failure: nil,
                at: Date()
            )
        }
        defer {
            Task { @MainActor in self.refreshing.remove(name) }
        }
        var recordedBusinessFailure = false
        do {
            let result: SubscriptionRefreshView
            if let loader = refreshLoader {
                result = try await loader(name)
            } else {
                result = try await api.refreshSubscription(name)
            }
            if let code = result.failureCode {
                let error = APIError.api(code, 200, result.error)
                await MainActor.run {
                    results[name] = SubscriptionRefreshRecord(
                        phase: .failed,
                        view: result,
                        failure: error,
                        at: Date()
                    )
                }
                recordedBusinessFailure = true
                recordWriteFailure(error)
                refresh(force: true)
                throw error
            }
            await MainActor.run {
                results[name] = SubscriptionRefreshRecord(
                    phase: result.refreshed ? .succeeded : .unknown,
                    view: result,
                    failure: nil,
                    at: Date()
                )
            }
            refresh(force: true)
        } catch let error as APIError {
            if recordedBusinessFailure { throw error }
            let phase: SubscriptionRefreshRecord.Phase
            if case .transport(let kind, _) = error, kind == .timedOut {
                phase = .unknown
            } else {
                phase = .failed
            }
            await MainActor.run {
                results[name] = SubscriptionRefreshRecord(
                    phase: phase,
                    view: nil,
                    failure: error,
                    at: Date()
                )
            }
            recordWriteFailure(error)
            throw error
        } catch {
            let error = APIError.unreachable(error.localizedDescription)
            await MainActor.run {
                results[name] = SubscriptionRefreshRecord(
                    phase: .failed,
                    view: nil,
                    failure: error,
                    at: Date()
                )
            }
            recordWriteFailure(error)
            throw error
        }
    }

    func loadSkippedDetail(subscription name: String) {
        let generation = skippedPagination.beginLoadingFirst(subscription: name)
        fetchSkippedPage(name: name, offset: 0, generation: generation)
    }

    func loadMoreSkippedDetail() {
        guard let generation = skippedPagination.beginLoadingMore() else { return }
        let name = skippedPagination.subscription
        let offset = skippedPagination.nextOffset
        fetchSkippedPage(name: name, offset: offset, generation: generation)
    }

    func retrySkippedDetail() {
        guard let generation = skippedPagination.beginRetry() else { return }
        let name = skippedPagination.subscription
        let offset = skippedPagination.nextOffset
        fetchSkippedPage(name: name, offset: offset, generation: generation)
    }

    private func fetchSkippedPage(name: String, offset: Int, generation: Int) {
        guard let api else {
            let error = APIError.unreachable("the API client is not available")
            skippedPagination.fail(error, generation: generation)
            return
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                let view: SubscriptionSkippedView
                if let loader = self.skippedLoader {
                    view = try await loader(name, offset, SubscriptionSkippedPagination.pageSize)
                } else {
                    view = try await api.subscriptionSkipped(name, offset: offset, limit: SubscriptionSkippedPagination.pageSize)
                }
                await MainActor.run {
                    let result = self.skippedPagination.receive(view, generation: generation)
                    if result == .sourceChanged {
                        self.loadSkippedDetail(subscription: name)
                    }
                }
            } catch let error as APIError {
                await MainActor.run {
                    self.skippedPagination.fail(error, generation: generation)
                }
            } catch {
                let error = APIError.unreachable(error.localizedDescription)
                await MainActor.run {
                    self.skippedPagination.fail(error, generation: generation)
                }
            }
        }
    }
}

final class RulesModel: BoundedPanelModel {
    /// Loads one window of the compiled rule table (offset, limit). Production
    /// uses `APIClient.rules(limit:offset:)`; tests and previews inject their own
    /// loader without needing a running core, in the same way as the
    /// subscription detail model.
    typealias RuleLoader = (Int, Int) async throws -> RulePage

    private struct PageRequest {
        let generation: Int
        let offset: Int
    }

    @Published private(set) var rules: [RuleView] = []
    @Published private(set) var total = 0
    @Published private(set) var rulePagination = RulePagination()

    private let ruleLoader: RuleLoader?

    init(client: APIClient?, ruleLoader: RuleLoader? = nil) {
        self.ruleLoader = ruleLoader
        super.init(client: client, pageSize: RulePagination.pageSize)
    }

    /// Only the first window may be polled. Once another window has been read,
    /// a timer tick would call `loadRulesFirstPage()` and throw the appended
    /// rows away; a source change resets `nextOffset`, so polling resumes by
    /// itself when the list is back to its first window.
    override var allowsTimerRefresh: Bool {
        let pagination = rulePagination
        return pagination.nextOffset <= pageSize
            && !pagination.isLoadingFirst
            && !pagination.isLoadingMore
    }

    /// The refresh timer, the panel's first read and a source change all use the
    /// same first-page path, so the rows on screen and the pagination state are
    /// never two sources of truth.
    override func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        _ = api
        return try await loadRulesFirstPage()
    }

    override func apply(_ snapshot: PanelLoadSnapshot) {
        guard case .rules(let values, let total) = snapshot else { return }
        rules = values
        self.total = total
    }

    /// Reads the first window and returns the snapshot the bounded model keeps
    /// applying to its existing phase, failure and timer machinery.
    @discardableResult
    func loadRulesFirstPage() async throws -> PanelLoadSnapshot {
        let request = await MainActor.run { () -> PageRequest in
            let generation = rulePagination.beginLoadingFirst()
            publishPagination()
            return PageRequest(generation: generation, offset: 0)
        }
        return try await receivePage(request)
    }

    /// Appends the next window. A second call while one is in flight is refused
    /// by the state machine and issues no request.
    func loadMoreRules() async throws {
        guard let request = await beginMore() else { return }
        _ = try await receivePage(request)
    }

    /// Repeats only the failed window; rows already read stay on screen.
    func retryRules() async throws {
        guard let request = await beginRetry() else { return }
        _ = try await receivePage(request)
    }

    private func beginMore() async -> PageRequest? {
        await MainActor.run { () -> PageRequest? in
            guard let generation = rulePagination.beginLoadingMore() else { return nil }
            let request = PageRequest(generation: generation, offset: rulePagination.nextOffset)
            publishPagination()
            return request
        }
    }

    private func beginRetry() async -> PageRequest? {
        await MainActor.run { () -> PageRequest? in
            guard let generation = rulePagination.beginRetry() else { return nil }
            let request = PageRequest(generation: generation, offset: rulePagination.nextOffset)
            publishPagination()
            return request
        }
    }

    private func receivePage(_ request: PageRequest) async throws -> PanelLoadSnapshot {
        let page: RulePage
        do {
            page = try await fetchRulePage(offset: request.offset, limit: pageSize)
        } catch let error as APIError {
            await MainActor.run {
                rulePagination.fail(error, generation: request.generation)
                publishPagination()
            }
            throw error
        } catch {
            let mapped = APIError.unreachable(error.localizedDescription)
            await MainActor.run {
                rulePagination.fail(mapped, generation: request.generation)
                publishPagination()
            }
            throw mapped
        }

        let outcome = await MainActor.run { () -> RulePagination.ReceiveResult in
            let result = rulePagination.receive(page, generation: request.generation)
            publishPagination()
            return result
        }
        if outcome == .sourceChanged {
            // The rows belonged to another snapshot (or an unexpected offset).
            // A new generation discards late pages from the one just dropped.
            return try await loadRulesFirstPage()
        }
        return await MainActor.run {
            .rules(rulePagination.rules, total: rulePagination.total)
        }
    }

    private func fetchRulePage(offset: Int, limit: Int) async throws -> RulePage {
        if let ruleLoader { return try await ruleLoader(offset, limit) }
        guard let api else { throw APIError.unreachable("the API client is not available") }
        return try await api.rules(limit: limit, offset: offset)
    }

    /// Mirrors the state machine into the two published values the existing
    /// rules view reads. Called on the main actor, where every mutation above
    /// happens as well.
    private func publishPagination() {
        rules = rulePagination.rules
        total = rulePagination.total
    }
}

final class ConnectionsModel: BoundedPanelModel {
    @Published private(set) var connections: [ConnectionView] = []

    override func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        let page = try await api.connections(limit: pageSize)
        return .connections(Array(page.connections.suffix(pageSize)))
    }

    override func apply(_ snapshot: PanelLoadSnapshot) {
        guard case .connections(let values) = snapshot else { return }
        connections = values
    }
}

final class LogsModel: BoundedPanelModel {
    @Published private(set) var events: [EventView] = []

    override func load(_ api: APIClient) async throws -> PanelLoadSnapshot {
        let page = try await api.events(limit: pageSize)
        return .logs(Array(page.events.suffix(pageSize)))
    }

    override func apply(_ snapshot: PanelLoadSnapshot) {
        guard case .logs(let values) = snapshot else { return }
        events = values
    }
}
