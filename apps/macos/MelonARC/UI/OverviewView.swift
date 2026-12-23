import SwiftUI

struct InfoRow: View {
    let titleKey: String
    let value: String
    var labelWidth: CGFloat = LayoutMetrics.infoLabelWidth

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: LayoutMetrics.formGap) {
                Text(Localization.text(titleKey))
                    .foregroundStyle(.secondary)
                    .frame(width: labelWidth, alignment: .leading)
                Text(value)
                    .textSelection(.enabled)
                Spacer(minLength: 0)
            }
            .frame(minWidth: labelWidth + LayoutMetrics.formGap + 80)
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                Text(Localization.text(titleKey))
                    .foregroundStyle(.secondary)
                Text(value)
                    .textSelection(.enabled)
            }
        }
    }
}

struct OverviewView: View {
    @ObservedObject var model: OverviewModel
    @ObservedObject var environment: AppEnvironment
    @Binding var selection: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LayoutMetrics.cardGap) {
                header
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: LayoutMetrics.cardGap) {
                        runtimeCard
                        takeoverCard
                        routingCard
                    }
                    .frame(minWidth: LayoutMetrics.threeColumnThreshold)
                    VStack(alignment: .leading, spacing: LayoutMetrics.cardGap) {
                        runtimeCard
                        takeoverCard
                        routingCard
                    }
                }
                if model.statusFailure != nil || model.configurationFailure != nil || model.subscriptionsFailure != nil {
                    problemCard
                }
                footer
            }
            .panelPageInsets()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(Text("panel.overview.title"))
    }

    private var header: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: LayoutMetrics.formGap) {
                stateSummary
                Spacer(minLength: LayoutMetrics.actionGap)
                headerActions
            }
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                stateSummary
                headerActions
            }
        }
    }

    private var stateSummary: some View {
        VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
            HStack(spacing: LayoutMetrics.fieldGap) {
                Circle()
                    .fill(stateColor)
                    .frame(width: 9, height: 9)
                Text(Localization.text(environment.snapshot.state.localizationKey))
                    .font(.title2.weight(.semibold))
            }
            Text(subtitle)
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    private var headerActions: some View {
        HStack(spacing: LayoutMetrics.formGap) {
            NavigationLink(Localization.text("overview.action.details"), value: PanelDetailRoute.overview)
                .buttonStyle(.bordered)
            Button(Localization.text("overview.action.restart")) {
                environment.restartCore()
            }
            .disabled(environment.supervisor == nil)
        }
    }

    private var runtimeCard: some View {
        PanelCard(
            titleKey: "overview.section.runtime",
            symbol: "gauge",
            actions: { EmptyView() }
        ) {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                InfoRow(titleKey: "overview.field.status", value: coreStatusText)
                InfoRow(titleKey: "overview.field.version", value: liveStatus?.version ?? unknownValue)
                InfoRow(
                    titleKey: "overview.field.uptime",
                    value: liveStatus.map { Formatting.uptime($0.uptimeSeconds) } ?? unknownValue
                )
                if let statusFailure = model.statusFailure {
                    Text(Localization.format("overview.status.error", Localization.errorText(statusFailure.code)))
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                if liveStatus != nil, let updated = model.lastStatusSuccess {
                    Text(Localization.format("overview.updated.status", Formatting.userTime(updated)))
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
        }
    }

    private var takeoverCard: some View {
        PanelCard(
            titleKey: "overview.section.takeover",
            symbol: "network",
            actions: { EmptyView() }
        ) {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                InfoRow(titleKey: "overview.field.proxy_source", value: proxyStateText)
                InfoRow(titleKey: "overview.field.inbound", value: inboundText)
                InfoRow(titleKey: "overview.field.tun", value: Localization.text("common.not_implemented"))
                if let hint = proxyManualHint {
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let configurationFailure = model.configurationFailure {
                    Text(Localization.format(
                        "overview.config.error",
                        Localization.errorText(configurationFailure.code)
                    ))
                    .font(.caption)
                    .foregroundStyle(.red)
                }
                if liveConfiguration != nil, let updated = model.lastConfigurationSuccess {
                    Text(Localization.format("overview.updated.config", Formatting.userTime(updated)))
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
        }
    }

    private var routingCard: some View {
        PanelCard(
            titleKey: "overview.section.routing",
            symbol: "arrow.triangle.branch",
            actions: { EmptyView() }
        ) {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                InfoRow(titleKey: "overview.field.default_target", value: defaultTargetText)
                defaultTargetActions
                InfoRow(
                    titleKey: "overview.field.rules",
                    value: liveStatus.map { String($0.ruleCount) } ?? unknownValue
                )
                InfoRow(
                    titleKey: "overview.field.policies",
                    value: liveStatus.map { String($0.policyCount) } ?? unknownValue
                )
                InfoRow(
                    titleKey: "overview.field.pending_restart",
                    value: pendingRestartText
                )
            }
        }
    }

    @ViewBuilder
    private var defaultTargetActions: some View {
        if let summary = liveConfiguration?.routingSummary {
            if !summary.hasFinal {
                HStack(spacing: LayoutMetrics.actionGap) {
                    Button(Localization.text("overview.default_target.view_rules")) { selection = PanelRegistry.rules.id }
                        .buttonStyle(.link)
                    Button(Localization.text("overview.default_target.view_connections")) { selection = PanelRegistry.connections.id }
                        .buttonStyle(.link)
                }
            }
        } else if liveConfiguration != nil {
            HStack(spacing: LayoutMetrics.actionGap) {
                Button(Localization.text("overview.default_target.view_rules")) { selection = PanelRegistry.rules.id }
                    .buttonStyle(.link)
                Button(Localization.text("overview.default_target.view_connections")) { selection = PanelRegistry.connections.id }
                    .buttonStyle(.link)
            }
        }
    }

    private var defaultTargetText: String {
        guard let configuration = liveConfiguration else {
            return unknownValue
        }
        guard let summary = configuration.routingSummary else {
            return Localization.text("overview.default_target.unknown")
        }
        guard summary.hasFinal, let target = summary.defaultTarget, !target.isEmpty else {
            return Localization.text("overview.default_target.unset")
        }
        if target.caseInsensitiveCompare("DIRECT") == .orderedSame {
            return Localization.text("overview.default_target.direct")
        }
        if model.policies?.contains(where: { $0.name.caseInsensitiveCompare(target) == .orderedSame }) == true {
            return Localization.format("overview.default_target.group", target)
        }
        return Localization.format("overview.default_target.group_unknown", target)
    }

    private var problemCard: some View {
        PanelCard(
            titleKey: "overview.section.problem",
            symbol: "exclamationmark.triangle",
            actions: { EmptyView() }
        ) {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                if let statusFailure = model.statusFailure {
                    Text(Localization.format("overview.status.error", Localization.errorText(statusFailure.code)))
                        .foregroundStyle(.red)
                }
                if let configurationFailure = model.configurationFailure {
                    Text(Localization.format(
                        "overview.config.error",
                        Localization.errorText(configurationFailure.code)
                    ))
                    .foregroundStyle(.red)
                }
                if let subscriptionsFailure = model.subscriptionsFailure {
                    Text(Localization.format("overview.config.error", Localization.errorText(subscriptionsFailure.code)))
                        .foregroundStyle(.red)
                }
                if let failure = environment.snapshot.failure {
                    Text(environmentFailureText(failure))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private var footer: some View {
        if let notice = environment.bootstrapNotice {
            Text(notice)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        if showFirstUseAction {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                Text(Localization.text("overview.first_use.subtitle"))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: LayoutMetrics.actionGap) {
                    Button(Localization.text("overview.action.add_subscription")) { selection = PanelRegistry.subscriptions.id }
                    Button(Localization.text("overview.action.view_rules")) { selection = PanelRegistry.rules.id }
                        .buttonStyle(.link)
                }
            }
        }
    }

    private var showFirstUseAction: Bool {
        guard environment.snapshot.state.presentsLiveValues, model.hasLoadedSubscriptions, model.subscriptionsFailure == nil else { return false }
        return model.subscriptions?.subscriptions.isEmpty == true
    }

    /// The last readings, but only while they still describe the core. When
    /// the core is starting, stopped or crashed the kept values are a
    /// previous core's, so the cards show unknown instead of contradicting
    /// the header state.
    private var liveStatus: StatusView? {
        environment.snapshot.state.presentsLiveValues ? model.status : nil
    }

    private var liveConfiguration: ConfigurationView? {
        environment.snapshot.state.presentsLiveValues ? model.configuration : nil
    }

    private var unknownValue: String {
        Localization.text("overview.state.unknown")
    }

    private var subtitle: String {
        var parts: [String] = []
        if let pid = environment.snapshot.pid {
            parts.append(Localization.format("overview.subtitle.pid_format", String(pid)))
        }
        if environment.snapshot.restarts > 0 {
            parts.append(Localization.format("overview.restarts", String(environment.snapshot.restarts)))
        }
        if environment.snapshot.state == .starting, environment.snapshot.failures > 0 {
            parts.append(Localization.format("overview.failures", String(environment.snapshot.failures)))
        }
        if parts.isEmpty {
            parts.append(Localization.text("overview.subtitle.idle"))
        }
        return parts.joined(separator: " · ")
    }

    private var stateColor: Color {
        switch environment.snapshot.state {
        case .running: return .green
        case .starting: return .orange
        case .crashed: return .red
        case .stopped: return .secondary
        }
    }

    private var coreStatusText: String {
        switch environment.snapshot.state {
        case .starting: return Localization.text("overview.core.starting")
        case .stopped: return Localization.text("overview.core.stopped")
        case .crashed: return Localization.text("overview.core.crashed")
        case .running:
            if model.status != nil {
                return Localization.text("overview.core.running")
            }
            if model.statusFailure != nil {
                return Localization.text("overview.core.api_unreadable")
            }
            return Localization.text("overview.core.running")
        }
    }

    private var proxyStateText: String {
        guard let configuration = liveConfiguration else {
            return Localization.text("overview.state.unknown")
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

    private var proxyManualHint: String? {
        guard let configuration = liveConfiguration else { return nil }
        guard configuration.systemProxyState?.state == .off else { return nil }
        let listen = configuration.httpListen ?? configuration.socks5Listen
        guard let listen, !listen.isEmpty else { return nil }
        return Localization.format("overview.proxy_source.hint_manual", listen)
    }

    private var pendingRestartText: String {
        guard let pending = liveConfiguration?.pendingRestart, !pending.isEmpty else {
            return liveConfiguration == nil
                ? Localization.text("overview.state.unknown")
                : Localization.text("common.none")
        }
        return pending.joined(separator: ", ")
    }

    private var inboundText: String {
        guard let configuration = liveConfiguration else { return Localization.text("overview.state.unknown") }
        let http = configuration.httpListen ?? Localization.text("common.off")
        let socks = configuration.socks5Listen ?? Localization.text("common.off")
        return Localization.format("overview.inbound_format", http, socks)
    }

    private func environmentFailureText(_ failure: CoreFailure) -> String {
        let reason = Localization.text(failure.localizationKey)
        return Localization.format("overview.core_failure", reason, failure.detail)
    }
}
