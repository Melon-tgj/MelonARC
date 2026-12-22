import SwiftUI

struct PanelStateView<Content: View, Actions: View>: View {
    let phase: PanelLoadPhase
    let titleKey: String
    let descriptionKey: String
    let symbol: String
    let retry: () -> Void
    let content: Content
    let actions: Actions

    init(
        phase: PanelLoadPhase,
        titleKey: String,
        descriptionKey: String,
        symbol: String,
        retry: @escaping () -> Void,
        @ViewBuilder content: () -> Content,
        @ViewBuilder actions: () -> Actions
    ) {
        self.phase = phase
        self.titleKey = titleKey
        self.descriptionKey = descriptionKey
        self.symbol = symbol
        self.retry = retry
        self.content = content()
        self.actions = actions()
    }

    var body: some View {
        Group {
            switch phase {
            case .idle, .loading:
                ProgressView(Localization.text("panel.state.loading"))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .loaded:
                content
            case .empty:
                unavailable(
                    title: Localization.text(titleKey),
                    description: Localization.text(descriptionKey)
                )
            case .failed(let error):
                failed(error)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// An empty result is a normal state: the description explains when rows
    /// appear and `actions` is the panel's single primary action. A retry is
    /// only offered by `failed(_:)`, so an empty connection or log list never
    /// suggests that a read went wrong.
    @ViewBuilder
    private func unavailable(title: String, description: String) -> some View {
        if #available(macOS 14.0, *) {
            ContentUnavailableView {
                Label(title, systemImage: symbol)
            } description: {
                Text(description)
            } actions: {
                actions
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("panel.state.empty")
        } else {
            VStack(spacing: 0) {
                Image(systemName: symbol)
                    .font(.system(size: 30))
                    .foregroundStyle(.secondary)
                    .padding(.bottom, LayoutMetrics.formGap)
                Text(title)
                    .font(.title3.weight(.semibold))
                    .padding(.bottom, LayoutMetrics.detailGap)
                Text(description)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
                HStack(spacing: LayoutMetrics.actionGap) {
                    actions
                }
                .padding(.top, LayoutMetrics.headerGap)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("panel.state.empty")
        }
    }

    /// The first read failed: name the reason and offer the one action that
    /// can recover it. No primary action is repeated here.
    private func failed(_ error: APIError) -> some View {
        VStack(spacing: 0) {
            Image(systemName: "exclamationmark.triangle")
                .font(.system(size: 30))
                .foregroundStyle(.orange)
                .padding(.bottom, LayoutMetrics.formGap)
            Text(Localization.format("panel.error", Localization.errorText(error.code)))
                .font(.headline)
                .multilineTextAlignment(.center)
            Button(Localization.text("panel.state.retry"), action: retry)
                .accessibilityIdentifier("panel.state.retry")
                .padding(.top, LayoutMetrics.headerGap)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("panel.state.failed")
    }
}
