import SwiftUI

enum PanelDetailRoute: Hashable {
    case overview
    case policyGroup(String)
    case subscription(String)
    case connection(String)
}

struct PanelDetailView: View {
    let route: PanelDetailRoute
    @ObservedObject var environment: AppEnvironment

    var body: some View {
        Group {
            switch route {
            case .overview:
                OverviewDetailView(environment: environment)
            case .policyGroup(let name):
                PolicyDetailView(name: name, model: environment.policies)
            case .subscription(let name):
                SubscriptionDetailView(name: name, model: environment.subscriptions)
            case .connection(let id):
                ConnectionDetailView(id: id, model: environment.connections)
            }
        }
    }
}

private struct OverviewDetailView: View {
    @ObservedObject var environment: AppEnvironment

    var body: some View {
        List {
            Section(Localization.text("overview.section.runtime")) {
                InfoRow(titleKey: "overview.detail.pid", value: environment.snapshot.pid.map(String.init) ?? Localization.text("common.none"), labelWidth: 120)
                InfoRow(titleKey: "overview.detail.restarts", value: String(environment.snapshot.restarts), labelWidth: 120)
                InfoRow(titleKey: "overview.detail.version", value: environment.overview.status?.version ?? Localization.text("common.none"), labelWidth: 120)
            }
            Section(Localization.text("overview.section.takeover")) {
                InfoRow(titleKey: "overview.detail.config", value: environment.settings?.configurationPath.path ?? Localization.text("common.none"), labelWidth: 120)
                InfoRow(titleKey: "overview.detail.system_proxy", value: overviewProxyDetailText, labelWidth: 120)
                if let event = environment.bootstrapEvent {
                    InfoRow(titleKey: "overview.detail.bootstrap", value: event.path, labelWidth: 120)
                }
                if let failure = environment.snapshot.failure {
                    Text(Localization.format("overview.core_failure", Localization.text(failure.localizationKey), failure.detail))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .listStyle(.inset)
        .navigationTitle(Localization.text("overview.detail.title"))
    }

    private var overviewProxyDetailText: String {
        guard let configuration = environment.overview.configuration else {
            return Localization.text("common.none")
        }
        guard let state = configuration.systemProxyState else {
            return Localization.text("overview.proxy_source.unknown")
        }
        switch state.state {
        case .off: return Localization.text("overview.proxy_source.not_taken_over")
        case .configured: return Localization.text("overview.proxy_source.configured")
        case .pendingRestart: return Localization.text("overview.proxy_source.pending_restart")
        case .applied: return Localization.text("overview.proxy_source.applied")
        case .recoveryFailed: return Localization.text("overview.proxy_source.recovery_failed")
        case .unknown: return Localization.text("overview.proxy_source.unknown")
        }
    }
}

private struct PolicyDetailView: View {
    let name: String
    @ObservedObject var model: PoliciesModel

    var body: some View {
        Group {
            if let group = model.policies.first(where: { $0.name == name }) {
                List(group.members) { member in
                    let state = member.probeState
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Image(systemName: policyDetailSymbol(for: state))
                            .foregroundStyle(policyDetailColor(for: state))
                            .accessibilityLabel(Text(member.accessibilityLabel))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(member.name)
                            Text(policyDetailStatus(for: member))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let error = member.error, !error.isEmpty, state == .failed {
                                Text(error)
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            if state != .unchecked, member.hasLatency {
                                Text(Formatting.latency(member.latencyMs))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            if let checkedAt = member.checkedAt, !checkedAt.isEmpty {
                                Text(checkedAt)
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityLabel(Text(member.accessibilityLabel))
                }
                .listStyle(.inset)
            } else {
                Text(Localization.text("detail.policy.missing"))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(name)
    }
}

private struct SubscriptionDetailView: View {
    let name: String
    @ObservedObject var model: SubscriptionsModel

    @State private var detail: SubscriptionSkippedView?
    @State private var failure: APIError?
    @State private var loading = true
    @State private var refreshing = false

    var body: some View {
        List {
            Section {
                if let subscription = model.subscriptions.first(where: { $0.id == name }) {
                    InfoRow(
                        titleKey: "detail.subscription.nodes",
                        value: String(subscription.nodes),
                        labelWidth: 120
                    )
                    InfoRow(
                        titleKey: "detail.subscription.skipped",
                        value: String(subscription.skipped),
                        labelWidth: 120
                    )
                    InfoRow(
                        titleKey: "detail.subscription.fetched",
                        value: subscription.fetchedAt ?? Localization.text("common.none"),
                        labelWidth: 120
                    )
                    if let error = subscription.error, !error.isEmpty {
                        Text(error)
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    SubscriptionRefreshResultView(record: model.result(for: name))
                    if let record = model.result(for: name),
                       record.phase == .failed || record.phase == .unknown {
                        Text(Localization.format(
                            "subscriptions.kept",
                            String(subscription.nodes),
                            subscription.fetchedAt ?? Localization.text("common.none")
                        ))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    }
                }
                Button {
                    Task { await refresh() }
                } label: {
                    if refreshing || model.result(for: name)?.phase == .refreshing {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(Localization.text("subscriptions.refresh"))
                    }
                }
                .disabled(refreshing || model.result(for: name)?.phase == .refreshing)
            } header: {
                Text(Localization.text("detail.subscription.summary"))
            }
            Section {
                if loading {
                    ProgressView(Localization.text("panel.state.loading"))
                } else if let failure {
                    Text(Localization.format("panel.error", Localization.text("error.\(failure.code)")))
                        .foregroundStyle(.red)
                } else if let detail, !detail.skipped.isEmpty {
                    ForEach(detail.skipped, id: \.item) { entry in
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Text("#\(entry.item)")
                                .foregroundStyle(.tertiary)
                            Text(entry.reason)
                                .font(.caption)
                        }
                    }
                } else {
                    Text(Localization.text("detail.subscription.no_skipped"))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text(Localization.text("detail.subscription.skipped"))
            }
        }
        .listStyle(.inset)
        .navigationTitle(name)
        .task { await load() }
    }

    private func load() async {
        guard let client = model.api else { return }
        loading = true
        failure = nil
        do {
            let value = try await client.subscriptionSkipped(name, offset: 0, limit: 50)
            await MainActor.run {
                detail = value
                loading = false
            }
        } catch let error as APIError {
            await MainActor.run {
                failure = error
                loading = false
            }
        } catch {
            await MainActor.run {
                failure = .unreachable(error.localizedDescription)
                loading = false
            }
        }
    }

    private func refresh() async {
        refreshing = true
        do {
            try await model.refreshNow(name)
            await load()
        } catch {
            model.recordWriteFailure(error)
        }
        await MainActor.run { refreshing = false }
    }
}

private func policyDetailSymbol(for state: PolicyView.Member.ProbeState) -> String {
    switch state {
    case .unchecked: return "questionmark.circle"
    case .available: return "checkmark.circle"
    case .failed: return "xmark.circle"
    }
}

private func policyDetailColor(for state: PolicyView.Member.ProbeState) -> Color {
    switch state {
    case .unchecked: return .secondary
    case .available: return .green
    case .failed: return .orange
    }
}

private func policyDetailStatus(for member: PolicyView.Member) -> String {
    switch member.probeState {
    case .unchecked:
        return Localization.text("policies.unchecked")
    case .available:
        return Localization.text("policies.available")
    case .failed:
        return Localization.text("policies.failed")
    }
}

private struct ConnectionDetailView: View {
    let id: String
    @ObservedObject var model: ConnectionsModel

    var body: some View {
        Group {
            if let item = model.connections.first(where: { $0.id == id }) {
                List {
                    InfoRow(titleKey: "detail.connection.target", value: item.target, labelWidth: 120)
                    InfoRow(titleKey: "detail.connection.protocol", value: item.protocolName, labelWidth: 120)
                    InfoRow(titleKey: "detail.connection.network", value: item.network, labelWidth: 120)
                    InfoRow(titleKey: "detail.connection.rule", value: item.rule ?? Localization.text("common.none"), labelWidth: 120)
                    InfoRow(titleKey: "detail.connection.policy", value: item.policy ?? Localization.text("common.none"), labelWidth: 120)
                    InfoRow(titleKey: "detail.connection.outbound", value: item.outbound ?? Localization.text("common.none"), labelWidth: 120)
                    InfoRow(
                        titleKey: "detail.connection.bytes",
                        value: Localization.format(
                            "connections.bytes",
                            Formatting.bytes(item.up),
                            Formatting.bytes(item.down)
                        ),
                        labelWidth: 120
                    )
                    InfoRow(
                        titleKey: "detail.connection.duration",
                        value: Localization.format("detail.connection.duration_ms", String(Int(item.durationMs))),
                        labelWidth: 120
                    )
                    InfoRow(titleKey: "detail.connection.time", value: item.time, labelWidth: 120)
                }
                .listStyle(.inset)
            } else {
                Text("detail.connection.missing")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle(Localization.text("detail.connection.title"))
    }
}
