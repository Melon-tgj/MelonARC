import SwiftUI

enum LayoutMetrics {
    static let pageInset: CGFloat = 24
    static let sheetInset: CGFloat = 24
    static let sectionGap: CGFloat = 24

    static let headerGap: CGFloat = 16
    static let cardGap: CGFloat = 16
    static let cardInset: CGFloat = 16

    static let rowInsetX: CGFloat = 12
    static let statusGap: CGFloat = 12
    static let formGap: CGFloat = 12

    static let rowInsetY: CGFloat = 8
    static let fieldGap: CGFloat = 8
    static let actionGap: CGFloat = 8

    static let detailGap: CGFloat = 4

    static let cardOuterInset: CGFloat = 0
    static let listOuterInsetWithinPage: CGFloat = 0

    static let threeColumnThreshold: CGFloat = 872
    static let overviewColumnWidth: CGFloat = 280
    static let infoLabelWidth: CGFloat = 120

    /// Fixed geometry shared by every panel list. A short list starts exactly
    /// where a long one does: below the page title (or the in-page summary),
    /// with the same header gap and row insets. No part of the unused height is
    /// redistributed into the list's top inset, so the origin cannot drift with
    /// the number of rows. New panels register here instead of adding their own
    /// padding arithmetic.
    enum PanelList {
        static let topInset: CGFloat = 0
        static let headerGap: CGFloat = LayoutMetrics.headerGap
        static let rowInsetX: CGFloat = LayoutMetrics.rowInsetX
        static let rowInsetY: CGFloat = LayoutMetrics.rowInsetY
    }

    enum Sidebar {
        static let minWidth: CGFloat = 208
        static let idealWidth: CGFloat = 236
        static let maxWidth: CGFloat = 304
        static let inset: CGFloat = 12
        static let cornerRadius: CGFloat = 8
        static let labelLeading: CGFloat = 12
        static let labelTrailing: CGFloat = 10
        static let labelVertical: CGFloat = 6
        static let iconColumn: CGFloat = 22
        static let iconGap: CGFloat = 8
        static let checkSlot: CGFloat = 16
        static let focusRingWidth: CGFloat = 2
        static let focusRingOutset: CGFloat = 2

        /// Row height, gap and icon size for the system sidebar row size.
        /// Rows stay in the compact 40...48 pt band with a 6...8 pt gap, so
        /// the navigation reads as one list instead of six bordered cards.
        static func limits(for size: SidebarRowSize) -> (row: CGFloat, gap: CGFloat, icon: CGFloat) {
            switch size {
            case .small:
                return (40, 6, 16)
            case .large:
                return (48, 8, 20)
            case .medium:
                return (44, 7, 18)
            @unknown default:
                return (44, 7, 18)
            }
        }
    }

    enum Sheet {
        static let minWidth: CGFloat = 448
        static let minHeight: CGFloat = 240
        static let defaultWidth: CGFloat = 520
        static let defaultHeight: CGFloat = 248
        static let expandedHeight: CGFloat = 288
        static let maxWidth: CGFloat = 640
        static let maxHeight: CGFloat = 480
        static let labelColumn: CGFloat = 120
        static let minimumInputWidth: CGFloat = 240
        static let controlHeight: CGFloat = 28
    }
}

extension View {
    func panelPageInsets() -> some View {
        padding(.horizontal, LayoutMetrics.pageInset)
            .padding(.vertical, LayoutMetrics.pageInset)
    }
}
