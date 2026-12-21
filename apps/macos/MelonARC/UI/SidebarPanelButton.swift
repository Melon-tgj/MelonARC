import SwiftUI

/// One navigation row. `panelID` is the selection value and the focus value:
/// the same stable key drives the accessibility identifier, the selected
/// state and the focus ring, so adding a panel needs no per-panel styling.
struct SidebarPanelButton: View {
    let panelID: String
    let titleKey: String
    let symbol: String
    let rowHeight: CGFloat
    let selected: Bool
    let focused: Bool
    let focus: FocusState<String?>.Binding
    let action: () -> Void

    @Environment(\.sidebarRowSize) private var rowSize
    @State private var hovering = false

    private var iconSize: CGFloat {
        LayoutMetrics.Sidebar.limits(for: rowSize).icon
    }

    private var labelFont: Font {
        switch rowSize {
        case .small:
            return .callout
        case .large:
            return .title3
        case .medium:
            return .body
        @unknown default:
            return .body
        }
    }

    var body: some View {
        Button(action: action) {
            HStack(spacing: LayoutMetrics.Sidebar.iconGap) {
                Image(systemName: symbol)
                    .font(.system(size: iconSize, weight: .semibold))
                    .frame(width: LayoutMetrics.Sidebar.iconColumn)
                Text(Localization.text(titleKey))
                    .font(labelFont.weight(selected ? .semibold : .regular))
                    .lineLimit(2)
                Spacer(minLength: LayoutMetrics.Sidebar.iconGap)
                Image(systemName: "checkmark")
                    .font(.caption.weight(.bold))
                    .frame(width: LayoutMetrics.Sidebar.checkSlot)
                    .opacity(selected ? 1 : 0)
                    .allowsHitTesting(false)
                    .accessibilityHidden(true)
            }
            .padding(.leading, LayoutMetrics.Sidebar.labelLeading)
            .padding(.trailing, LayoutMetrics.Sidebar.labelTrailing)
            .padding(.vertical, LayoutMetrics.Sidebar.labelVertical)
            .frame(maxWidth: .infinity, minHeight: rowHeight, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(SidebarPanelButtonStyle(selected: selected, focused: focused, hovering: hovering))
        .onHover { hovering = $0 }
        .foregroundStyle(Color.primary)
        .focused(focus, equals: panelID)
        .accessibilityIdentifier("panel.\(panelID)")
        .accessibilityLabel(Localization.text(titleKey))
        .accessibilityAddTraits(selected ? AccessibilityTraits.isSelected : AccessibilityTraits())
    }
}

/// Selection is one accent-tinted background plus one checkmark; keyboard
/// focus is a separate ring. Unselected rows have no persistent fill or
/// border, so hover and press are the only transient states they show.
struct SidebarPanelButtonStyle: ButtonStyle {
    let selected: Bool
    let focused: Bool
    let hovering: Bool

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: LayoutMetrics.Sidebar.cornerRadius, style: .continuous)
        return configuration.label
            .background {
                shape.fill(fill(pressed: configuration.isPressed))
            }
            .overlay {
                if focused {
                    shape
                        .stroke(
                            contrast == .increased ? Color.primary : Color.accentColor,
                            lineWidth: contrast == .increased
                                ? LayoutMetrics.Sidebar.focusRingWidth + 1
                                : LayoutMetrics.Sidebar.focusRingWidth
                        )
                        .padding(-LayoutMetrics.Sidebar.focusRingOutset)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
    }

    private func fill(pressed: Bool) -> Color {
        if selected {
            let strength: CGFloat = reduceTransparency ? 0.24 : 0.16
            if pressed { return Color.accentColor.opacity(strength + 0.08) }
            if hovering { return Color.accentColor.opacity(strength + 0.04) }
            return Color.accentColor.opacity(strength)
        }
        if pressed { return Color.primary.opacity(0.12) }
        if hovering { return Color.primary.opacity(0.06) }
        return .clear
    }
}
