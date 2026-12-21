import SwiftUI

struct RootView: View {
    @EnvironmentObject private var environment: AppEnvironment
    @Environment(\.openWindow) private var openWindow
    @Environment(\.sidebarRowSize) private var rowSize
    @State private var selection: String? = PanelRegistry.overview.id
    @State private var path = NavigationPath()
    @FocusState private var focusedPanel: String?

    private let panels = PanelRegistry.navigation()

    var body: some View {
        NavigationSplitView {
            ScrollView {
                ScrollViewReader { proxy in
                    VStack(spacing: LayoutMetrics.Sidebar.limits(for: rowSize).gap) {
                        ForEach(panels) { panel in
                            SidebarPanelButton(
                                panelID: panel.id,
                                titleKey: panel.titleKey,
                                symbol: panel.symbol,
                                rowHeight: LayoutMetrics.Sidebar.limits(for: rowSize).row,
                                selected: panel.id == selection,
                                focused: panel.id == focusedPanel,
                                focus: $focusedPanel
                            ) {
                                selection = panel.id
                            }
                            .id(panel.id)
                        }
                    }
                    .padding(LayoutMetrics.Sidebar.inset)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .onChange(of: selection) { newValue in
                        guard let newValue else { return }
                        focusedPanel = newValue
                        proxy.scrollTo(newValue)
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .navigationSplitViewColumnWidth(
                min: LayoutMetrics.Sidebar.minWidth,
                ideal: LayoutMetrics.Sidebar.idealWidth,
                max: LayoutMetrics.Sidebar.maxWidth
            )
            .onMoveCommand { direction in
                moveSelection(direction)
            }
            .onChange(of: focusedPanel) { newValue in
                if let newValue, panels.contains(where: { $0.id == newValue }) {
                    selection = newValue
                }
            }
            .onAppear {
                focusedPanel = selection
            }
        } detail: {
            NavigationStack(path: $path) {
                panelContent
                    .navigationDestination(for: PanelDetailRoute.self) { route in
                        PanelDetailView(route: route, environment: environment)
                    }
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("panel.\(selection ?? "none").root")
        }
        .onAppear {
            environment.attachWindowOpener { identifier in
                openWindow(id: identifier)
            }
            environment.startPanel(selection)
        }
        .onChange(of: selection) { _ in
            path = NavigationPath()
            environment.stopAllPanels()
            environment.startPanel(selection)
        }
        .onDisappear {
            environment.stopAllPanels()
        }
        .modifier(UpdateAlertModifier(model: environment.update))
    }

    @ViewBuilder
    private var panelContent: some View {
        if environment.settings == nil || environment.launchFailure != nil {
            UnavailableView(
                titleKey: "startup.failed.title",
                message: environment.launchFailure ?? environment.settingsFailure ?? "",
                symbol: "exclamationmark.triangle"
            )
        } else {
            switch selection {
            case PanelRegistry.overview.id:
                OverviewView(model: environment.overview, environment: environment, selection: $selection)
            case PanelRegistry.policies.id:
                PoliciesView(model: environment.policies, overview: environment.overview, selection: $selection, path: $path)
            case PanelRegistry.subscriptions.id:
                SubscriptionsView(model: environment.subscriptions, path: $path)
            case PanelRegistry.rules.id:
                RulesView(model: environment.rules)
            case PanelRegistry.connections.id:
                ConnectionsView(model: environment.connections, path: $path)
            case PanelRegistry.logs.id:
                LogsView(model: environment.logs)
            default:
                PanelPlaceholderView(panel: PanelRegistry.overview)
            }
        }
    }

    private func moveSelection(_ direction: MoveCommandDirection) {
        guard !panels.isEmpty else { return }
        let current = panels.firstIndex { $0.id == selection } ?? 0
        let target: Int
        switch direction {
        case .up:
            target = max(0, current - 1)
        case .down:
            target = min(panels.count - 1, current + 1)
        case .left, .right:
            return
        @unknown default:
            return
        }
        selection = panels[target].id
    }
}

struct UnavailableView: View {
    let titleKey: String
    let message: String
    let symbol: String

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: symbol)
                .font(.system(size: 32))
                .foregroundStyle(.secondary)
            Text(Localization.text(titleKey))
                .font(.title3.weight(.semibold))
            Text(message)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .textSelection(.enabled)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
