import SwiftUI

struct SubscriptionRefreshResultView: View {
    let record: SubscriptionRefreshRecord?

    private var reason: String {
        Localization.errorText(record?.failure?.code ?? "subscription_refresh_failed")
    }

    var body: some View {
        if let record, record.phase != .refreshing {
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                switch record.phase {
                case .refreshing:
                    EmptyView()
                case .succeeded:
                    Text(Localization.format("subscriptions.result", String(record.view?.nodes ?? 0)))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .unknown:
                    Text(Localization.text("subscriptions.result_unknown"))
                        .font(.caption)
                        .foregroundStyle(.orange)
                case .failed:
                    Text(Localization.format("subscriptions.result_failed", reason))
                        .font(.caption)
                        .foregroundStyle(.orange)
                    if let detail = Formatting.redactedDetail(record.failure?.detail ?? record.view?.error) {
                        Text(detail)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
        }
    }
}

/// One fixed inset table for every row and section header in a panel list.
/// Rows never report their geometry back to the container: the container does
/// not need it, and measuring it was what let a short list move down the page.
private struct PanelRowInsets: ViewModifier {
    func body(content: Content) -> some View {
        content
            .listRowInsets(
                EdgeInsets(
                    top: LayoutMetrics.PanelList.rowInsetY,
                    leading: LayoutMetrics.PanelList.rowInsetX,
                    bottom: LayoutMetrics.PanelList.rowInsetY,
                    trailing: LayoutMetrics.PanelList.rowInsetX
                )
            )
    }
}

/// The shared list container of all panels. The list is laid out from the top
/// of its proposed height with one fixed inset, so two panels with different
/// row counts have the same starting point under the title or the summary.
private struct PanelList<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        List {
            content
        }
        .listStyle(.plain)
        .environment(\.defaultMinListRowHeight, 0)
        .padding(.top, LayoutMetrics.PanelList.topInset)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .accessibilityIdentifier("panel.list")
    }
}

private struct PanelPage<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .panelPageInsets()
    }
}

struct PanelStatus: View {
    let failure: APIError?
    let lastUpdated: Date?

    var body: some View {
        VStack(alignment: .leading, spacing: LayoutMetrics.statusGap) {
            if let failure {
                VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                    Text(Localization.format("panel.error", Localization.errorText(failure.code)))
                        .foregroundStyle(.red)
                    Text(failure.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            if let lastUpdated {
                Text(Localization.format("panel.updated", Formatting.userTime(lastUpdated)))
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
    }
}

/// The one inline presentation of a failed write. A write belongs to the row
/// or form that started it, so panels attach this view there rather than
/// stacking every write error at the bottom of the page.
struct PanelRowError: View {
    let error: APIError

    var body: some View {
        Text(Localization.format("panel.write_error", Localization.errorText(error.code)))
            .font(.caption)
            .foregroundStyle(.orange)
            .accessibilityIdentifier("panel.row_error")
    }
}

/// A failed write is shown on the row whose control started it. The pair of
/// names is the row's identity; the error stays in the panel that owns it.
private struct PolicyRowFailure {
    let group: String
    let member: String
    let error: APIError
}

struct PoliciesView: View {
    @ObservedObject var model: PoliciesModel
    @ObservedObject var overview: OverviewModel
    @Binding var selection: String?
    @Binding var path: NavigationPath

    @State private var defaultRoutePreview: DefaultRoutePreviewView?
    @State private var defaultRouteBusy = false
    @State private var rowFailure: PolicyRowFailure?

    private var isInitialFailure: Bool {
        if case .failed = model.phase { return true }
        return false
    }

    var body: some View {
        PanelPage {
            PanelStateView(
                phase: model.phase,
                titleKey: "policies.empty.title",
                descriptionKey: "policies.empty.description",
                symbol: "arrow.triangle.branch",
                retry: { model.refresh(force: true) },
                content: {
                    PanelList {
                        if let summary = overview.configuration?.routingSummary, let target = defaultTargetLabel(summary) {
                            Section {
                                Text(target)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .modifier(PanelRowInsets())
                            } header: {
                                Text(Localization.text("overview.field.default_target"))
                                    .modifier(PanelRowInsets())
                            }
                        } else if overview.configuration != nil {
                            Section {
                                HStack(spacing: LayoutMetrics.actionGap) {
                                    Text(Localization.text("overview.default_target.unknown"))
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button(Localization.text("overview.default_target.view_rules")) { selection = PanelRegistry.rules.id }
                                        .buttonStyle(.link)
                                    Button(Localization.text("overview.default_target.view_connections")) { selection = PanelRegistry.connections.id }
                                        .buttonStyle(.link)
                                }
                                .modifier(PanelRowInsets())
                            } header: {
                                Text(Localization.text("overview.field.default_target"))
                                    .modifier(PanelRowInsets())
                            }
                        }
                        ForEach(model.policies) { group in
                            Section {
                                ForEach(group.members) { member in
                                    let state = member.probeState
                                    VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                                        HStack(spacing: LayoutMetrics.actionGap) {
                                        Image(systemName: policySymbol(for: state))
                                            .foregroundStyle(policyColor(for: state))
                                            .accessibilityLabel(Text(member.accessibilityLabel))
                                        Text(member.name)
                                        Spacer()
                                        if state != .unchecked {
                                            if member.hasLatency {
                                                Text(Formatting.latency(member.latencyMs))
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                            }
                                            if let checkedAt = member.checkedAt, !checkedAt.isEmpty {
                                                Text(Localization.format("policies.checked_at", checkedAt))
                                                    .font(.caption2)
                                                    .foregroundStyle(.tertiary)
                                            }
                                        } else {
                                            Text(Localization.text("policies.unchecked"))
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        if member.name == group.active {
                                            Text(Localization.text("policies.active"))
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        } else if group.supportsManualSelection {
                                            Button(Localization.text("policies.use")) {
                                                Task {
                                                    do {
                                                        try await model.select(group: group.name, member: member.name)
                                                        if rowFailure?.group == group.name, rowFailure?.member == member.name {
                                                            rowFailure = nil
                                                        }
                                                    } catch {
                                                        rowFailure = PolicyRowFailure(
                                                            group: group.name,
                                                            member: member.name,
                                                            error: error as? APIError ?? .unreachable(error.localizedDescription)
                                                        )
                                                    }
                                                }
                                            }
                                            .accessibilityIdentifier("policies.member.use")
                                        }
                                        }
                                        if let rowFailure,
                                           rowFailure.group == group.name,
                                           rowFailure.member == member.name {
                                            PanelRowError(error: rowFailure.error)
                                        }
                                    }
                                    .accessibilityElement(children: .combine)
                                    .accessibilityLabel(Text(member.accessibilityLabel))
                                    .modifier(PanelRowInsets())
                                }
                            } header: {
                                HStack(spacing: LayoutMetrics.actionGap) {
                                    NavigationLink(value: PanelDetailRoute.policyGroup(group.name)) {
                                        HStack(spacing: LayoutMetrics.actionGap) {
                                            Text(group.name)
                                                .font(.headline)
                                            Text(group.type)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                            if isDefaultTarget(group.name) {
                                                Text(Localization.text("policies.default_target"))
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            Text(policyGroupSummary(group))
                                                .foregroundStyle(group.failedMembers > 0 ? .orange : .secondary)
                                                .accessibilityLabel(Text(policyGroupSummary(group)))
                                        }
                                    }
                                    if !isDefaultTarget(group.name) {
                                        Button {
                                            requestDefaultRoute(for: group.name)
                                        } label: {
                                            Text(Localization.text("policies.default_route.use"))
                                        }
                                        .buttonStyle(.borderless)
                                        .disabled(defaultRouteBusy)
                                        .accessibilityIdentifier("policies.default_route.button")
                                    }
                                }
                                .modifier(PanelRowInsets())
                            }
                        }
                        if model.policies.count >= model.pageSize {
                            Text(Localization.format("policies.limit_hint", String(model.pageSize)))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("policies.limit_hint")
                                .modifier(PanelRowInsets())
                        }
                    }
                },
                actions: {
                    Button(Localization.text("policies.action.subscriptions")) {
                        selection = PanelRegistry.subscriptions.id
                    }
                }
            )
            if !isInitialFailure {
                PanelStatus(failure: model.failure, lastUpdated: model.lastUpdated)
                    .padding(.top, LayoutMetrics.statusGap)
            }
        }
        .navigationTitle(Text("panel.policies.title"))
        .sheet(item: $defaultRoutePreview) { preview in
            DefaultRouteConfirmationView(preview: preview, model: model) {
                overview.refresh()
            }
        }
    }

    private func requestDefaultRoute(for group: String) {
        guard !defaultRouteBusy else { return }
        defaultRouteBusy = true
        Task {
            do {
                let preview = try await model.previewDefaultRoute(target: group)
                await MainActor.run { defaultRoutePreview = preview }
            } catch {}
            await MainActor.run { defaultRouteBusy = false }
        }
    }

    private func defaultTargetLabel(_ summary: RoutingSummaryView) -> String? {
        guard summary.hasFinal, let target = summary.defaultTarget, !target.isEmpty else {
            return Localization.text("overview.default_target.unset")
        }
        if target.caseInsensitiveCompare("DIRECT") == .orderedSame {
            return Localization.text("overview.default_target.direct")
        }
        if model.policies.contains(where: { $0.name.caseInsensitiveCompare(target) == .orderedSame }) {
            return Localization.format("overview.default_target.group", target)
        }
        return Localization.format("overview.default_target.group_unknown", target)
    }

    private func isDefaultTarget(_ groupName: String) -> Bool {
        guard let target = overview.configuration?.routingSummary?.defaultTarget else { return false }
        return target.caseInsensitiveCompare(groupName) == .orderedSame
    }
}

private struct DefaultRouteConfirmationView: View {
    let preview: DefaultRoutePreviewView
    @ObservedObject var model: PoliciesModel
    let onApplied: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var applying = false
    @State private var failure: APIError?

    var body: some View {
        VStack(alignment: .leading, spacing: LayoutMetrics.formGap) {
            Text(Localization.text("policies.default_route.sheet.title"))
                .font(.headline)
            Text(Localization.format(
                "policies.default_route.sheet.from",
                preview.currentTarget ?? Localization.text("overview.default_target.unset")
            ))
            .accessibilityIdentifier("policies.default_route.current")
            Text(Localization.format("policies.default_route.sheet.to", preview.target))
                .accessibilityIdentifier("policies.default_route.new")
            Text(Localization.format("policies.default_route.sheet.front_count", String(preview.frontRuleCount)))
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("policies.default_route.front_count")
            if let failure {
                Text(Localization.errorText(failure.code))
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .accessibilityIdentifier("policies.default_route.error")
                if failure.code == "config_changed" {
                    Text(Localization.text("policies.default_route.retry_after_change"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let detail = Formatting.redactedDetail(failure.detail) {
                    Text(detail)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            HStack {
                Spacer()
                Button(Localization.text("policies.default_route.cancel")) { dismiss() }
                    .accessibilityIdentifier("policies.default_route.cancel")
                    .disabled(applying)
                Button(Localization.text("policies.default_route.confirm")) {
                    Task { await apply() }
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("policies.default_route.confirm")
                .disabled(applying || preview.version.isEmpty)
            }
        }
        .padding(LayoutMetrics.sheetInset)
        .accessibilityIdentifier("policies.default_route.sheet")
    }

    private func apply() async {
        await MainActor.run {
            applying = true
            failure = nil
        }
        do {
            _ = try await model.applyDefaultRoute(preview)
            await MainActor.run {
                applying = false
                onApplied()
                dismiss()
            }
        } catch let error as APIError {
            await MainActor.run {
                applying = false
                failure = error
            }
        } catch {
            await MainActor.run {
                applying = false
                failure = .unreachable(error.localizedDescription)
            }
        }
    }
}

private func policySymbol(for state: PolicyView.Member.ProbeState) -> String {
    switch state {
    case .unchecked: return "questionmark.circle"
    case .available: return "checkmark.circle"
    case .failed: return "xmark.circle"
    }
}

private func policyColor(for state: PolicyView.Member.ProbeState) -> Color {
    switch state {
    case .unchecked: return .secondary
    case .available: return .green
    case .failed: return .red
    }
}

extension PolicyView.Member {
    var accessibilityLabel: String {
        switch probeState {
        case .unchecked:
            return Localization.format("policies.member.unchecked_a11y", name)
        case .available:
            return Localization.format("policies.member.available_a11y", name, Formatting.latency(latencyMs))
        case .failed:
            let detail = error ?? Localization.text("policies.member.failed_detail")
            return Localization.format("policies.member.failed_a11y", name, detail)
        }
    }
}

private func policyGroupSummary(_ group: PolicyView) -> String {
    var parts: [String] = []
    parts.append(Localization.format("policies.summary.available", String(group.availableMembers)))
    if group.uncheckedMembers > 0 {
        parts.append(Localization.format("policies.summary.unchecked", String(group.uncheckedMembers)))
    }
    if group.failedMembers > 0 {
        parts.append(Localization.format("policies.summary.failed", String(group.failedMembers)))
    }
    return parts.joined(separator: " · ")
}

/// A failed write is shown on the row whose control started it. The name is
/// the row's identity; the error stays in the panel that owns it.
private struct SubscriptionRowFailure {
    let name: String
    let error: APIError
}

/// A refused removal, kept as a value so the sheet can render the core's
/// structured references without the panel owning them.
private struct SubscriptionDeleteFailure: Identifiable {
    let name: String
    let error: APIError

    var id: String { name }
}

struct SubscriptionsView: View {
    @ObservedObject var model: SubscriptionsModel
    @Binding var path: NavigationPath

    /// The single presentation point of the panel. A new action adds a case
    /// here; there is never more than one sheet attached to this view.
    private enum SubscriptionSheet: Identifiable {
        case create
        case edit(SubscriptionEditDraft)
        case deleteFailure(SubscriptionDeleteFailure)

        var id: String {
            switch self {
            case .create: return "create"
            case .edit(let draft): return "edit-\(draft.name)"
            case .deleteFailure(let failure): return "delete-failure-\(failure.name)"
            }
        }
    }

    @State private var sheet: SubscriptionSheet?
    @State private var pendingDelete: String?
    @State private var confirmingDelete = false
    @State private var deleteReceipt: String?
    @State private var rowFailure: SubscriptionRowFailure?

    var body: some View {
        PanelPage {
            PanelStateView(
                phase: model.phase,
                titleKey: "subscriptions.empty.title",
                descriptionKey: "subscriptions.empty.description",
                symbol: "arrow.triangle.2.circlepath",
                retry: { model.refresh(force: true) },
                content: {
                    PanelList {
                        if let deleteReceipt {
                            Text(deleteReceipt)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("subscriptions.delete.receipt")
                                .modifier(PanelRowInsets())
                        }
                        ForEach(model.subscriptions) { subscription in
                            HStack(alignment: .top, spacing: LayoutMetrics.formGap) {
                                NavigationLink(value: PanelDetailRoute.subscription(subscription.name)) {
                                    VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                                        HStack(spacing: LayoutMetrics.actionGap) {
                                            Text(subscription.name)
                                                .font(.headline)
                                            if model.lastCreatedName == subscription.name {
                                                Text(Localization.text("subscriptions.new"))
                                                    .font(.caption)
                                                    .foregroundStyle(.green)
                                            }
                                        }
                                        Text(Localization.format(
                                            "subscriptions.summary",
                                            String(subscription.nodes),
                                            String(subscription.skipped)
                                        ))
                                        .font(.callout)
                                        .foregroundStyle(.secondary)
                                        if let error = subscription.error, !error.isEmpty {
                                            Text(Localization.format("subscriptions.last_error", error))
                                                .font(.caption)
                                                .foregroundStyle(.orange)
                                        }
                                        SubscriptionRefreshResultView(record: model.result(for: subscription.name))
                                        if let rowFailure, rowFailure.name == subscription.name {
                                            PanelRowError(error: rowFailure.error)
                                        }
                                        if let record = model.result(for: subscription.name),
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
                                }
                                Spacer(minLength: 0)
                                if model.result(for: subscription.name)?.phase == .refreshing {
                                    ProgressView()
                                        .controlSize(.small)
                                }
                                Button(Localization.text("subscriptions.action.edit")) {
                                    sheet = .edit(model.editDraft(named: subscription.name))
                                }
                                .accessibilityIdentifier("subscription.edit")
                                Button(Localization.text("subscriptions.action.delete")) {
                                    pendingDelete = subscription.name
                                    confirmingDelete = true
                                }
                                .accessibilityIdentifier("subscription.delete")
                                Button(Localization.text("subscriptions.refresh")) {
                                    Task {
                                        do {
                                            try await model.refreshNow(subscription.name)
                                            if rowFailure?.name == subscription.name { rowFailure = nil }
                                        } catch {
                                            rowFailure = SubscriptionRowFailure(
                                                name: subscription.name,
                                                error: error as? APIError ?? .unreachable(error.localizedDescription)
                                            )
                                        }
                                    }
                                }
                                .disabled(model.result(for: subscription.name)?.phase == .refreshing)
                            }
                            .modifier(PanelRowInsets())
                        }
                        if model.subscriptions.count >= model.pageSize {
                            Text(Localization.format("subscriptions.limit_hint", String(model.pageSize)))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("subscriptions.limit_hint")
                                .modifier(PanelRowInsets())
                        }
                    }
                },
                actions: {
                    Button(Localization.text("subscriptions.action.add")) { sheet = .create }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("subscriptions.action.add")
                }
            )
            PanelStatus(failure: model.failure, lastUpdated: model.lastUpdated)
                .padding(.top, LayoutMetrics.statusGap)
        }
        .navigationTitle(Text("panel.subscriptions.title"))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                if model.phase == .loaded {
                    Button(Localization.text("subscriptions.action.add")) { sheet = .create }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("subscriptions.toolbar.add")
                }
            }
        }
        .alert(
            Text(Localization.text("subscriptions.delete.confirm_title")),
            isPresented: $confirmingDelete,
            presenting: pendingDelete
        ) { name in
            Button(Localization.text("subscriptions.action.delete"), role: .destructive) {
                confirmingDelete = false
                performDelete(name)
            }
            .accessibilityIdentifier("subscription.delete.confirm")
            Button(Localization.text("subscriptions.action.cancel"), role: .cancel) {
                pendingDelete = nil
            }
            .accessibilityIdentifier("subscription.delete.cancel")
        } message: { name in
            Text(Localization.format("subscriptions.delete.confirm_message", name))
        }
        .sheet(item: $sheet) { item in
            switch item {
            case .create:
                SubscriptionEditorView(model: model)
            case .edit(let draft):
                SubscriptionEditorView(model: model, draft: draft)
            case .deleteFailure(let failure):
                SubscriptionDeleteFailureView(failure: failure)
            }
        }
    }

    private func performDelete(_ name: String) {
        pendingDelete = nil
        deleteReceipt = nil
        Task {
            do {
                let view = try await model.remove(name: name)
                let text = Localization.format("subscriptions.delete.success", view.subscription, String(view.nodes))
                await MainActor.run { deleteReceipt = text }
            } catch {
                let apiError = error as? APIError ?? .unreachable(error.localizedDescription)
                await MainActor.run {
                    sheet = .deleteFailure(SubscriptionDeleteFailure(name: name, error: apiError))
                }
            }
        }
    }
}

/// A refused removal and the places that caused it. `errorText` is the same
/// runtime family every panel uses; the reference list is shown only when the
/// core actually sent one, so no error-code table is duplicated here.
private struct SubscriptionDeleteFailureView: View {
    @Environment(\.dismiss) private var dismiss
    let failure: SubscriptionDeleteFailure

    var body: some View {
        VStack(alignment: .leading, spacing: LayoutMetrics.headerGap) {
            Text(Localization.text("subscriptions.delete.failure_title"))
                .font(.title2.weight(.semibold))
            Text(Localization.errorText(failure.error.code))
                .font(.callout)
                .accessibilityIdentifier("subscription.delete.error")
            if !failure.error.references.isEmpty {
                Text(Localization.text("subscriptions.delete.references_header"))
                    .font(.headline)
                List {
                    ForEach(failure.error.references.indices, id: \.self) { index in
                        let reference = failure.error.references[index]
                        VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                            Text(Localization.text("subscriptions.delete.kind.\(reference.kind)"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(reference.name)
                            Text(reference.target)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .accessibilityIdentifier("subscription.delete.reference.\(index)")
                    }
                }
                .accessibilityIdentifier("subscription.delete.references")
                // The core puts the total number of references in its message,
                // while the list above is capped. Show that diagnostic line here
                // rather than inventing a count the wire never sent.
                if let detail = Formatting.redactedDetail(failure.error.detail) {
                    Text(detail)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("subscription.delete.detail")
                }
            }
            HStack {
                Spacer(minLength: 0)
                Button(Localization.text("common.close")) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("subscription.delete.dismiss")
            }
        }
        .padding(LayoutMetrics.sheetInset)
        .frame(
            minWidth: LayoutMetrics.Sheet.minWidth,
            idealWidth: LayoutMetrics.Sheet.defaultWidth,
            maxWidth: LayoutMetrics.Sheet.maxWidth,
            minHeight: LayoutMetrics.Sheet.minHeight,
            maxHeight: LayoutMetrics.Sheet.maxHeight
        )
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("subscription.delete.failure_root")
    }
}

struct RulesView: View {
    @ObservedObject var model: RulesModel

    private var shownCountText: String {
        Localization.format(
            "rules.shown_count",
            String(model.rulePagination.shown),
            String(model.rulePagination.total)
        )
    }

    /// A retry of the first read goes through the pagination model, which does
    /// not own the bounded model's phase. Once its rows are back the list has
    /// to be shown again; an empty table still uses the existing empty state.
    private var visiblePhase: PanelLoadPhase {
        let pagination = model.rulePagination
        if pagination.hasLoadedFirstPage, !pagination.rules.isEmpty { return .loaded }
        if pagination.isLoadingFirst, !pagination.hasLoadedFirstPage { return .loading }
        return model.phase
    }

    var body: some View {
        PanelPage {
            HStack(alignment: .firstTextBaseline) {
                Text(Localization.format("rules.total", String(model.total)))
                    .foregroundStyle(.secondary)
                Spacer()
                if model.rulePagination.hasLoadedFirstPage {
                    // One merged accessibility element: a bare Text exposes
                    // duplicate static-text elements carrying the same
                    // identifier on macOS, which breaks identifier lookup
                    // and double-announces in VoiceOver.
                    Text(shownCountText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel(shownCountText)
                        .accessibilityIdentifier("rules.shown_count")
                }
            }
            .padding(.bottom, LayoutMetrics.PanelList.headerGap)
            .accessibilityIdentifier("rules.summary")
            PanelStateView(
                phase: visiblePhase,
                titleKey: "rules.empty.title",
                descriptionKey: "rules.empty.description",
                symbol: "list.bullet",
                retry: { retryFirstPage() },
                content: {
                    PanelList {
                        ForEach(model.rules) { rule in
                            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                                HStack(spacing: LayoutMetrics.formGap) {
                                    Text(Localization.format("rules.index_format", String(rule.index)))
                                        .foregroundStyle(.tertiary)
                                    if rule.type.lowercased() == "final" {
                                        Text(Localization.format("rules.final", rule.type.uppercased(), rule.target))
                                            .font(.headline)
                                    } else {
                                        Text(rule.type)
                                            .font(.headline)
                                        Spacer()
                                        Text(rule.target)
                                    }
                                }
                                if let payload = rule.payload, !payload.isEmpty {
                                    Text(payload)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                                if let source = rule.source, !source.isEmpty {
                                    Text(Localization.format("rules.source", source, String(rule.line ?? 0)))
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            .modifier(PanelRowInsets())
                        }
                        paginationFooter
                    }
                },
                actions: { EmptyView() }
            )
            PanelStatus(failure: model.failure, lastUpdated: model.lastUpdated)
                .padding(.top, LayoutMetrics.statusGap)
        }
        .navigationTitle(Text("panel.rules.title"))
    }

    /// Page-tail controls stay inside the same list as the rows, so a failed
    /// page never replaces what was already read. The first read itself keeps
    /// the bounded model's window (`RulePagination.pageSize`), and the view
    /// only renders the state machine's decision.
    @ViewBuilder
    private var paginationFooter: some View {
        let pagination = model.rulePagination
        if let failure = pagination.currentPageFailure {
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                Text(Localization.format("rules.page_error", Localization.errorText(failure.code)))
                    .font(.caption)
                    .foregroundStyle(.red)
                    .accessibilityIdentifier("rules.page_error")
                if let detail = Formatting.redactedDetail(failure.detail) {
                    Text(detail)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Button {
                    Task { try? await model.retryRules() }
                } label: {
                    Text(Localization.text("rules.retry"))
                }
                .disabled(pagination.isLoadingFirst || pagination.isLoadingMore)
                .accessibilityIdentifier("rules.retry")
            }
            .padding(.vertical, LayoutMetrics.PanelList.rowInsetY)
        } else if pagination.showsLimitedRange {
            Text(Localization.text("rules.paging_unavailable"))
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("rules.paging_unavailable")
                .padding(.vertical, LayoutMetrics.PanelList.rowInsetY)
        } else if pagination.hasMore {
            Button {
                Task { try? await model.loadMoreRules() }
            } label: {
                if pagination.isLoadingMore {
                    ProgressView().controlSize(.small)
                } else {
                    Text(Localization.text("rules.next_page"))
                }
            }
            .disabled(pagination.isLoadingMore)
            .accessibilityIdentifier("rules.next_page")
            .padding(.vertical, LayoutMetrics.PanelList.rowInsetY)
        }
    }

    /// The state view's retry covers the first read, where no rows exist to
    /// keep; repeat only that failed window through the model's retry entry.
    private func retryFirstPage() {
        let pagination = model.rulePagination
        if !pagination.hasLoadedFirstPage, pagination.hasPageFailure {
            Task { try? await model.retryRules() }
        } else {
            model.refresh(force: true)
        }
    }
}

struct ConnectionsView: View {
    @ObservedObject var model: ConnectionsModel
    @Binding var path: NavigationPath

    var body: some View {
        PanelPage {
            PanelStateView(
                phase: model.phase,
                titleKey: "connections.empty.title",
                descriptionKey: "connections.empty.description",
                symbol: "network",
                retry: { model.refresh(force: true) },
                content: {
                    PanelList {
                        ForEach(model.connections) { connection in
                            NavigationLink(value: PanelDetailRoute.connection(connection.id)) {
                                VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                                    HStack(spacing: LayoutMetrics.actionGap) {
                                        Text(connection.protocolName)
                                            .font(.headline)
                                        Text(connection.network)
                                            .foregroundStyle(.secondary)
                                        Spacer()
                                        Text(Localization.format(
                                            "connections.bytes",
                                            Formatting.bytes(connection.up),
                                            Formatting.bytes(connection.down)
                                        ))
                                        .font(.caption)
                                        .monospacedDigit()
                                    }
                                    Text(connection.target)
                                        .font(.callout)
                                        .textSelection(.enabled)
                                    if let policy = connection.policy, !policy.isEmpty {
                                        Text(Localization.format("connections.policy", policy))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .modifier(PanelRowInsets())
                        }
                    }
                },
                actions: { EmptyView() }
            )
            PanelStatus(failure: model.failure, lastUpdated: model.lastUpdated)
                .padding(.top, LayoutMetrics.statusGap)
        }
        .navigationTitle(Text("panel.connections.title"))
    }
}

struct LogsView: View {
    @ObservedObject var model: LogsModel

    var body: some View {
        PanelPage {
            PanelStateView(
                phase: model.phase,
                titleKey: "logs.empty.title",
                descriptionKey: "logs.empty.description",
                symbol: "text.alignleft",
                retry: { model.refresh(force: true) },
                content: {
                    PanelList {
                        ForEach(model.events) { event in
                            HStack(alignment: .firstTextBaseline, spacing: LayoutMetrics.formGap) {
                                Image(systemName: event.ok ? "checkmark.circle" : "exclamationmark.triangle")
                                    .foregroundStyle(event.ok ? .green : .orange)
                                    .frame(width: 20)
                                VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                                    Text(Localization.text(Formatting.eventKindKey(event.kind)))
                                        .font(.callout.weight(.semibold))
                                    if let detail = event.detail, !detail.isEmpty {
                                        Text(detail)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .textSelection(.enabled)
                                    }
                                }
                                Spacer()
                                Text(Formatting.userTime(event.time))
                                    .font(.caption)
                                    .foregroundStyle(.tertiary)
                                    .monospacedDigit()
                            }
                            .modifier(PanelRowInsets())
                        }
                    }
                },
                actions: { EmptyView() }
            )
            PanelStatus(failure: model.failure, lastUpdated: model.lastUpdated)
                .padding(.top, LayoutMetrics.statusGap)
        }
        .navigationTitle(Text("panel.logs.title"))
    }
}
