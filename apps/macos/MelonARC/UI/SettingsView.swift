import AppKit
import Combine
import SwiftUI

/// The settings window.
///
/// The data directory is shown but deliberately not editable: M4 fixed the
/// policy at "refuse a change" because the proxy snapshot, history, token and
/// subscription cache would otherwise be split across two directories. The
/// proxy switch is the setting that can be applied while the app is running:
/// save, reload, restart only when the core says a restart is needed, then read
/// the state back from the core.
struct SettingsView: View {
    @ObservedObject var environment: AppEnvironment
    @ObservedObject var update: UpdateModel
    @State private var draft = ProxyDraft()
    @State private var notice: String?
    @State private var failure: APIError?
    @State private var busy = false
    @State private var reloadNotice: String?
    @State private var reloadFailure: String?
    @State private var reloadBusy = false
    @State private var diagnosticsExpanded = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: LayoutMetrics.headerGap) {
                proxyGroup
                aboutGroup
                capabilitiesGroup
                if let settings = environment.settings {
                    diagnosticsDisclosure(settings)
                    if let notice = settings.notice {
                        Text(notice)
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    }
                } else {
                    UnavailableView(
                        titleKey: "startup.failed.title",
                        message: environment.launchFailure ?? environment.settingsFailure ?? "",
                        symbol: "exclamationmark.triangle"
                    )
                }
            }
            .padding(LayoutMetrics.pageInset)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(width: 580, height: 480)
        .onAppear {
            environment.overview.refresh()
            adopt(environment.overview.configuration)
        }
        .onReceive(environment.overview.$configuration) { configuration in
            adopt(configuration)
        }
        .onReceive(environment.$snapshot) { _ in
            adopt(environment.overview.configuration)
        }
    }

    private var proxyGroup: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                Toggle(
                    Localization.text("settings.system_proxy.enabled"),
                    isOn: Binding(get: { draft.enabled }, set: { draft.edit($0) })
                )
                .disabled(busy || environment.apiClient == nil)
                InfoRow(
                    titleKey: "settings.system_proxy.state",
                    value: Localization.text(draft.state.state.localizationKey),
                    labelWidth: LayoutMetrics.infoLabelWidth
                )
                if !draft.state.detail.isEmpty {
                    Text(Localization.format("settings.system_proxy.detail", draft.state.detail))
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .textSelection(.enabled)
                }
                if draft.phase == .applying || busy {
                    Text("settings.proxy.applying")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if draft.phase == .applied {
                    Text("settings.proxy.applied")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if draft.needsConfirmation {
                    Text("settings.proxy.confirm")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else if draft.isDirty {
                    Text("settings.proxy.unsaved")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Button(action: saveProxy) {
                    if busy {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("settings.action.save")
                    }
                }
                .disabled(!draft.canSave || busy || environment.apiClient == nil)
                if let notice {
                    Text(notice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let failure {
                    Text(Localization.format("settings.error", Localization.errorText(failure.code)))
                        .foregroundStyle(.red)
                    Text(failure.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 2)
        } label: {
            Label {
                Text("settings.section.network")
            } icon: {
                Image(systemName: "network")
            }
        }
    }

    private var capabilitiesGroup: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                InfoRow(
                    titleKey: "overview.field.tun",
                    value: Localization.text("common.not_implemented"),
                    labelWidth: LayoutMetrics.infoLabelWidth
                )
                Text("settings.tun.note")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 2)
        } label: {
            Label {
                Text("settings.section.capabilities")
            } icon: {
                Image(systemName: "info.circle")
            }
        }
    }

    /// Files and local diagnostics are one native disclosure group, collapsed
    /// until someone is diagnosing. The launch-path sentence sits inside it so
    /// the window states it once, next to the paths it describes.
    private func diagnosticsDisclosure(_ settings: ShellSettings) -> some View {
        DisclosureGroup(isExpanded: $diagnosticsExpanded) {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                Text("settings.footer")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("settings.footer")
                InfoRow(titleKey: "settings.field.data_dir", value: settings.dataDirectory.path, labelWidth: 120)
                Text("settings.data_dir.note")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                InfoRow(titleKey: "settings.field.config", value: settings.configurationPath.path, labelWidth: 120)
                InfoRow(titleKey: "settings.field.token", value: settings.tokenPath.path, labelWidth: 120)
                InfoRow(titleKey: "settings.field.log", value: settings.logPath.path, labelWidth: 120)
                InfoRow(titleKey: "settings.field.core",
                        value: settings.corePath?.path ?? Localization.text("settings.missing"),
                        labelWidth: 120)
                InfoRow(titleKey: "settings.field.api", value: settings.apiAddress.label, labelWidth: 120)
                Divider()
                Text("settings.diagnostics.title")
                    .font(.headline)
                if let event = environment.bootstrapEvent {
                    InfoRow(titleKey: "settings.field.bootstrap", value: event.path, labelWidth: 120)
                    Text(event.detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                } else {
                    Text("settings.bootstrap.none")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let configuration = environment.overview.configuration, let path = configuration.path, !path.isEmpty {
                    InfoRow(titleKey: "settings.config_file.title", value: path, labelWidth: 120)
                    HStack(spacing: LayoutMetrics.actionGap) {
                        Button(Localization.text("settings.action.reveal_config")) {
                            revealConfiguration(path)
                        }
                        Button(action: reloadConfiguration) {
                            if reloadBusy {
                                ProgressView().controlSize(.small)
                            } else {
                                Text(Localization.text("settings.action.reload_config"))
                            }
                        }
                        .disabled(reloadBusy || environment.apiClient == nil)
                    }
                    if let reloadNotice {
                        Text(reloadNotice)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let reloadFailure {
                        Text(reloadFailure)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
                if let failure = environment.overview.configurationFailure {
                    Text(Localization.format("settings.error", Localization.errorText(failure.code)))
                        .foregroundStyle(.red)
                    Button(Localization.text("panel.state.retry")) {
                        environment.overview.refresh()
                    }
                }
                Button(Localization.text("panel.state.reopen")) {
                    environment.showMainWindow()
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, LayoutMetrics.fieldGap)
        } label: {
            Label {
                Text("settings.section.diagnostics")
            } icon: {
                Image(systemName: "folder")
            }
        }
        .padding(LayoutMetrics.cardInset)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .accessibilityIdentifier("settings.diagnostics.disclosure")
    }

    private var aboutGroup: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: LayoutMetrics.fieldGap) {
                InfoRow(
                    titleKey: "settings.about.version",
                    value: update.appVersionText,
                    labelWidth: 120
                )
                .accessibilityIdentifier("settings.about.version")
                InfoRow(
                    titleKey: "settings.about.build",
                    value: update.appBuildText,
                    labelWidth: 120
                )
                .accessibilityIdentifier("settings.about.build")
                InfoRow(
                    titleKey: "settings.about.channel",
                    value: Localization.text("settings.about.channel_value"),
                    labelWidth: 120
                )
                UpdateView(model: update)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 2)
        } label: {
            Label {
                Text("settings.section.about")
            } icon: {
                Image(systemName: "info.circle")
            }
        }
    }

    private var coreIdentity: CoreIdentity {
        CoreIdentity(pid: environment.snapshot.pid, startedAt: environment.snapshot.startedAt)
    }

    private func configurationSource(_ configuration: ConfigurationView?) -> String {
        guard let configuration else { return "" }
        return "\(configuration.path ?? "")|\(configuration.systemProxyState?.state.rawValue ?? "unknown")"
    }

    private func adopt(_ configuration: ConfigurationView?) {
        draft.observe(
            configuration,
            identity: coreIdentity,
            source: configurationSource(configuration)
        )
    }

    private func saveProxy() {
        guard let intent = draft.beginApply() else { return }
        busy = true
        notice = nil
        failure = nil
        Task {
            do {
                let configuration = try await environment.setSystemProxy(intent)
                await MainActor.run {
                    draft.finishApply(
                        configuration,
                        identity: coreIdentity,
                        source: configurationSource(configuration)
                    )
                    notice = Localization.text("settings.saved")
                    busy = false
                }
            } catch let error as APIError {
                await MainActor.run {
                    draft.failApply()
                    failure = error
                    busy = false
                }
            } catch {
                await MainActor.run {
                    draft.failApply()
                    failure = .unreachable(error.localizedDescription)
                    busy = false
                }
            }
        }
    }

    private func revealConfiguration(_ path: String) {
        let url = URL(fileURLWithPath: path)
        guard FileManager.default.fileExists(atPath: path) else {
            reloadFailure = Localization.text("settings.reveal.failed")
            return
        }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    private func reloadConfiguration() {
        reloadBusy = true
        reloadNotice = nil
        reloadFailure = nil
        Task {
            do {
                let view = try await environment.reloadConfiguration()
                await MainActor.run {
                    reloadBusy = false
                    if view.pendingRestart.isEmpty {
                        reloadNotice = Localization.text("settings.reload.ok")
                    } else {
                        reloadNotice = Localization.format(
                            "settings.reload.pending_restart",
                            view.pendingRestart.joined(separator: ", ")
                        )
                    }
                }
            } catch let error as APIError {
                await MainActor.run {
                    reloadBusy = false
                    reloadFailure = Localization.format(
                        "settings.reload.failed",
                        Localization.errorText(error.code)
                    )
                }
            } catch {
                await MainActor.run {
                    reloadBusy = false
                    reloadFailure = Localization.format("settings.reload.failed", error.localizedDescription)
                }
            }
        }
    }
}
