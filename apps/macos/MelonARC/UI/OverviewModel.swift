import Combine
import Foundation

struct RefreshGate {
    private(set) var generation = 0
    private(set) var inFlight = false

    mutating func begin() -> Int {
        generation += 1
        inFlight = true
        return generation
    }

    mutating func stop() -> Int {
        generation += 1
        inFlight = false
        return generation
    }

    func isValid(_ token: Int) -> Bool { token == generation }

    @discardableResult
    mutating func finish(_ token: Int) -> Bool {
        guard isValid(token) else { return false }
        inFlight = false
        return true
    }
}

final class OverviewModel: ObservableObject {
    static let refreshInterval: TimeInterval = 2

    @Published private(set) var status: StatusView?
    @Published private(set) var configuration: ConfigurationView?
    @Published private(set) var statusFailure: APIError?
    @Published private(set) var configurationFailure: APIError?
    @Published private(set) var lastStatusSuccess: Date?
    @Published private(set) var lastConfigurationSuccess: Date?

    private let canRefresh: Bool
    private let statusLoader: () async throws -> StatusView
    private let configurationLoader: () async throws -> ConfigurationView
    private var gate = RefreshGate()
    private var timer: Timer?

    init(client: APIClient?) {
        self.canRefresh = client != nil
        self.statusLoader = {
            guard let client else { throw APIError.unreachable("the API client is not available") }
            return try await client.status()
        }
        self.configurationLoader = {
            guard let client else { throw APIError.unreachable("the API client is not available") }
            return try await client.configuration()
        }
    }

    internal init(
        statusLoader: @escaping () async throws -> StatusView,
        configurationLoader: @escaping () async throws -> ConfigurationView
    ) {
        self.canRefresh = true
        self.statusLoader = statusLoader
        self.configurationLoader = configurationLoader
    }

    var isRunning: Bool { timer != nil }

    func start() {
        guard timer == nil, canRefresh else { return }
        refresh()
        let timer = Timer(timeInterval: OverviewModel.refreshInterval, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        _ = gate.stop()
    }

    func refresh() {
        guard canRefresh, !gate.inFlight else { return }
        let current = gate.begin()
        let statusLoader = self.statusLoader
        let configurationLoader = self.configurationLoader
        Task { [weak self] in
            guard let self else { return }
            async let status = statusLoader()
            async let configuration = configurationLoader()
            let statusResult: Result<StatusView, Error>
            do {
                statusResult = .success(try await status)
            } catch {
                statusResult = .failure(error)
            }
            let configurationResult: Result<ConfigurationView, Error>
            do {
                configurationResult = .success(try await configuration)
            } catch {
                configurationResult = .failure(error)
            }
            await MainActor.run {
                guard self.gate.isValid(current) else { return }
                self.gate.finish(current)
                switch statusResult {
                case .success(let value):
                    self.status = value
                    self.statusFailure = nil
                    self.lastStatusSuccess = Date()
                case .failure(let error):
                    self.statusFailure = self.map(error)
                }
                switch configurationResult {
                case .success(let value):
                    self.configuration = value
                    self.configurationFailure = nil
                    self.lastConfigurationSuccess = Date()
                case .failure(let error):
                    self.configurationFailure = self.map(error)
                }
            }
        }
    }

    private func map(_ error: Error) -> APIError {
        if let error = error as? APIError { return error }
        return .unreachable(error.localizedDescription)
    }
}
