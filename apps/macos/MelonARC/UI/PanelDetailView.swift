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
                InfoRow(titleKey: "overview.detail.version", value: (environment.snapshot.state.presentsLiveValues ? environment.overview.status?.version : nil) ?? Localization.text("common.none"), labelWidth: 120)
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
        guard environment.snapshot.state.presentsLiveValues, let configuration = environment.overview.configuration else {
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
                List {
                    Section {
                        InfoRow(
                            titleKey: "detail.policy.mode",
                            value: policyModeText(group),
                            labelWidth: 120
                        )
                        InfoRow(
                            titleKey: "detail.policy.current",
                            value: group.active,
                            labelWidth: 120
                        )
                    }
                    Section {
                        ForEach(group.members) { member in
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
                                    if member.name == group.active {
                                        Text(Localization.text("policies.active"))
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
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
                    } header: {
                        Text(Localization.text("detail.policy.members"))
                    }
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

    private func policyModeText(_ group: PolicyView) -> String {
        if group.supportsManualSelection {
            return Localization.text("detail.policy.mode.manual")
        }
        return Localization.text("detail.policy.mode.automatic")
    }
}

private struct SubscriptionDetailView: View {
    let name: String
    @ObservedObject var model: SubscriptionsModel

    @State private var refreshing = false
    @State private var refreshFailure: APIError?
    @State private var editDraft: SubscriptionEditDraft?

    private var shownCountText: String {
        Localization.format(
            "detail.subscription.shown_count",
            String(model.skippedPagination.shown),
            String(model.skippedPagination.total)
        )
    }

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
                        value: Formatting.userTime(
                            subscription.fetchedAt ?? Localization.text("common.none")
                        ),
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
                .accessibilityIdentifier("subscription.skipped.refresh")
                if let refreshFailure {
                    PanelRowError(error: refreshFailure)
                }
                Button(Localization.text("subscriptions.action.edit")) {
                    editDraft = model.editDraft(named: name)
                }
                .accessibilityIdentifier("subscription.detail.edit")
            } header: {
                Text(Localization.text("detail.subscription.summary"))
            }
            Section {
                skippedContent
            } header: {
                HStack {
                    Text(Localization.text("detail.subscription.skipped"))
                    Spacer()
                    if model.skippedPagination.hasLoadedFirstPage, model.skippedPagination.source?.refreshed == true {
                        // Merged into one accessibility element for the same
                        // reason as rules.shown_count in PanelViews.
                        Text(shownCountText)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel(shownCountText)
                            .accessibilityIdentifier("subscription.skipped.shown_count")
                    }
                }
            }
        }
        .listStyle(.inset)
        .navigationTitle(name)
        .sheet(item: $editDraft) { draft in
            SubscriptionEditorView(model: model, draft: draft)
        }
        .task(id: name) {
            model.loadSkippedDetail(subscription: name)
        }
    }

    @ViewBuilder
    private var skippedContent: some View {
        let pagination = model.skippedPagination
        if pagination.isLoadingFirst && !pagination.hasLoadedFirstPage {
            ProgressView(Localization.text("panel.state.loading"))
                .accessibilityIdentifier("subscription.skipped.loading")
        } else if pagination.showsNoRefreshResult {
            Text(Localization.text("detail.subscription.no_refresh_result"))
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("subscription.skipped.no_refresh_result")
        } else if pagination.showsNoSkippedEntries {
            Text(Localization.text("detail.subscription.no_skipped"))
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("subscription.skipped.empty")
        } else if !pagination.hasLoadedFirstPage, let failure = pagination.currentPageFailure {
            VStack(alignment: .leading, spacing: 6) {
                Text(Localization.format("panel.error", Localization.errorText(failure.code)))
                    .foregroundStyle(.red)
                    .accessibilityIdentifier("subscription.skipped.page_error")
                Button {
                    model.retrySkippedDetail()
                } label: {
                    Text(Localization.text("detail.subscription.retry"))
                }
                .accessibilityIdentifier("subscription.skipped.retry")
            }
        } else {
            ForEach(pagination.entries, id: \.item) { entry in
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("#\(entry.item)")
                        .foregroundStyle(.tertiary)
                        .accessibilityIdentifier("subscription.skipped.item.\(entry.item)")
                    VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                        Text(Localization.text(Formatting.skippedReasonKey(entry.reason)))
                            .font(.caption)
                        Text(entry.reason)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }

            if let failure = pagination.currentPageFailure {
                VStack(alignment: .leading, spacing: 6) {
                    Text(Localization.format("detail.subscription.page_error", Localization.errorText(failure.code)))
                        .font(.caption)
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("subscription.skipped.page_error")
                    if let detail = Formatting.redactedDetail(failure.detail) {
                        Text(detail)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Button {
                        model.retrySkippedDetail()
                    } label: {
                        Text(Localization.text("detail.subscription.retry"))
                    }
                    .accessibilityIdentifier("subscription.skipped.retry")
                }
            }

            if pagination.hasMore && !pagination.hasPageFailure {
                Button {
                    model.loadMoreSkippedDetail()
                } label: {
                    if pagination.isLoadingMore {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(Localization.text("detail.subscription.next_page"))
                    }
                }
                .disabled(pagination.isLoadingMore)
                .accessibilityIdentifier("subscription.skipped.next_page")
            }
        }
    }

    private func refresh() async {
        refreshing = true
        do {
            try await model.refreshNow(name)
            refreshFailure = nil
            model.loadSkippedDetail(subscription: name)
        } catch {
            refreshFailure = error as? APIError ?? .unreachable(error.localizedDescription)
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
                    InfoRow(
                        titleKey: "detail.connection.time",
                        value: Formatting.userTime(item.time),
                        labelWidth: 120
                    )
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
