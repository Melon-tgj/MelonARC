import Foundation

struct CoreIdentity: Equatable {
    let pid: Int32?
    let startedAt: Date?
}

enum ProxyDraftPhase: Equatable {
    case idle
    case applying
    case applied
    case failed
}

struct ProxyDraft: Equatable {
    var enabled = false
    private(set) var baseline: Bool?
    private(set) var state = SystemProxyStateView(state: .off)
    private(set) var phase: ProxyDraftPhase = .idle
    private(set) var needsConfirmation = false
    private var identity: CoreIdentity?
    private var source: String?

    var hasConfiguration: Bool { baseline != nil }

    var isDirty: Bool {
        guard let baseline else { return false }
        return enabled != baseline
    }

    var canSave: Bool {
        hasConfiguration && (isDirty || needsConfirmation) && phase != .applying
    }

    mutating func observe(
        _ configuration: ConfigurationView?,
        identity: CoreIdentity?,
        source: String?
    ) {
        guard let configuration else { return }
        let previousIdentity = self.identity
        let previousSource = self.source
        let dirty = isDirty
        let target = enabled

        if baseline == nil {
            baseline = configuration.systemProxy
            enabled = configuration.systemProxy
        } else {
            baseline = configuration.systemProxy
            if !dirty {
                enabled = configuration.systemProxy
            } else if previousIdentity != nil
                        && (previousIdentity != identity || previousSource != source) {
                needsConfirmation = true
            } else if configuration.systemProxy == target {
                needsConfirmation = false
            }
        }

        state = configuration.systemProxyState ?? SystemProxyStateView(state: .off)
        self.identity = identity
        self.source = source
    }

    mutating func edit(_ value: Bool) {
        enabled = value
        phase = .idle
    }

    mutating func beginApply() -> Bool? {
        guard canSave else { return nil }
        phase = .applying
        return enabled
    }

    mutating func finishApply(
        _ configuration: ConfigurationView?,
        identity: CoreIdentity?,
        source: String?
    ) {
        observe(configuration, identity: identity, source: source)
        phase = .applied
        needsConfirmation = false
    }

    mutating func failApply() {
        phase = .failed
    }
}
