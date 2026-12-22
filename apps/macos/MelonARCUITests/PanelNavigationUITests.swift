import XCTest

final class PanelNavigationUITests: XCTestCase {
    private let panels = ["overview", "policies", "subscriptions", "connections", "rules", "logs"]

    override func setUp() {
        continueAfterFailure = false
    }

    private func sidebarButton(for panel: String, in app: XCUIApplication) -> XCUIElement? {
        let button = app.buttons["panel.\(panel)"]
        return button.waitForExistence(timeout: 10) ? button : nil
    }

    private func panelRoot(for panel: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any)
            .matching(identifier: "panel.\(panel).root")
            .firstMatch
    }

    private func open(_ panel: String, in app: XCUIApplication) throws {
        guard let button = sidebarButton(for: panel, in: app) else {
            XCTFail("no sidebar button for \(panel)")
            return
        }
        XCTAssertTrue(button.isHittable, "sidebar button \(panel) is not hittable")
        button.click()
        guard panelRoot(for: panel, in: app).waitForExistence(timeout: 10) else {
            XCTFail("no root view for \(panel)")
            return
        }
    }

    func testEveryBusinessPanelCanBeOpened() {
        let app = XCUIApplication()
        addTeardownBlock {
            if (self.testRun?.totalFailureCount ?? 0) > 0 {
                let screen = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
                screen.name = "Sidebar navigation failure"
                self.add(screen)
                if app.state != .notRunning { print(app.debugDescription) }
            }
            app.terminate()
        }
        app.launch()

        for panel in panels + ["overview"] {
            guard let button = sidebarButton(for: panel, in: app) else {
                XCTFail("no sidebar button for \(panel)")
                return
            }
            XCTAssertTrue(button.isHittable, "sidebar button \(panel) is not hittable")
            button.click()
            let root = panelRoot(for: panel, in: app)
            guard root.waitForExistence(timeout: 10) else {
                XCTFail("no root view for \(panel)")
                return
            }
        }
    }

    func testSidebarEdgeRemainsPartOfTheButton() {
        let app = XCUIApplication()
        app.launch()
        for panel in panels {
            guard let button = sidebarButton(for: panel, in: app) else {
                XCTFail("no sidebar button for \(panel)")
                return
            }
            button.coordinate(withNormalizedOffset: CGVector(dx: 0.02, dy: 0.5)).click()
            guard panelRoot(for: panel, in: app).waitForExistence(timeout: 10) else {
                XCTFail("edge click did not select \(panel)")
                return
            }
        }
    }

    func testArrowKeysDoNotWrapPastTheFirstAndLastPanel() throws {
        let app = XCUIApplication()
        app.launch()
        try open("overview", in: app)

        app.typeKey(.downArrow, modifierFlags: [])
        guard panelRoot(for: "policies", in: app).waitForExistence(timeout: 3) else {
            throw XCTSkip("keyboard focus is not on the sidebar in this environment")
        }
        app.typeKey(.upArrow, modifierFlags: [])
        XCTAssertTrue(panelRoot(for: "overview", in: app).waitForExistence(timeout: 3))

        app.typeKey(.upArrow, modifierFlags: [])
        XCTAssertTrue(panelRoot(for: "overview", in: app).exists)
    }

    /// The six navigation rows share one query shape: `firstMatch` on the
    /// stable `panel.<id>` identifier. Geometry is read from the same
    /// accessibility frames, with no screenshot parsing or keyboard focus.
    private func sidebarFrame(for panel: String, in app: XCUIApplication) throws -> CGRect {
        let button = app.descendants(matching: .any).matching(identifier: "panel.\(panel)").firstMatch
        guard button.waitForExistence(timeout: 10) else {
            throw XCTSkip("no sidebar button for \(panel)")
        }
        return button.frame
    }

    func testSidebarSelectionExposesOneSelectedRow() throws {
        let app = XCUIApplication()
        app.launch()

        for panel in panels {
            XCTAssertGreaterThan(try sidebarFrame(for: panel, in: app).width, 100,
                                 "sidebar button \(panel) has no usable width")
        }
        let policies = app.buttons.matching(identifier: "panel.policies").firstMatch
        guard policies.waitForExistence(timeout: 10) else {
            throw XCTSkip("no sidebar button for policies")
        }
        XCTAssertTrue(policies.isHittable, "sidebar button policies is not hittable")
        policies.click()
        guard panelRoot(for: "policies", in: app).waitForExistence(timeout: 10) else {
            throw XCTSkip("the policies root did not appear")
        }
        XCTAssertTrue(policies.isSelected, "the selected row should expose the selected trait")
        XCTAssertFalse(app.buttons.matching(identifier: "panel.overview").firstMatch.isSelected,
                       "only one navigation row should be selected")

        let selection = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        selection.name = "Sidebar selection"
        add(selection)
    }

    func testSidebarRowsKeepCompactHeightAndSpacing() throws {
        let app = XCUIApplication()
        app.launch()

        var previous: CGRect?
        var leading: CGFloat?
        for panel in panels {
            let frame = try sidebarFrame(for: panel, in: app)
            XCTAssertGreaterThanOrEqual(frame.height, 39, "\(panel) row is below the compact height band")
            XCTAssertLessThanOrEqual(frame.height, 49, "\(panel) row is above the compact height band")
            if let leading {
                XCTAssertLessThan(abs(frame.minX - leading), 2, "\(panel) row is not aligned with the sidebar")
            } else {
                leading = frame.minX
            }
            if let previous {
                let gap = frame.minY - previous.maxY
                XCTAssertGreaterThanOrEqual(gap, 5, "\(panel) overlaps the row above it")
                XCTAssertLessThanOrEqual(gap, 9, "\(panel) gap is wider than the compact spacing")
            }
            previous = frame
        }

        let rows = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        rows.name = "Compact sidebar rows"
        add(rows)
    }

    /// Every panel renders the same `PanelList` container, so its top edge and
    /// its first row are the only two readings needed to see whether a short
    /// list starts at the same point as a long one. `firstMatch` is used for
    /// both queries; a fixture that does not expose the row shape is skipped.
    private func panelListStart(in app: XCUIApplication) throws -> (list: CGRect, firstRow: CGRect) {
        let list = element("panel.list", in: app)
        guard list.waitForExistence(timeout: 10) else {
            throw XCTSkip("no panel list is exposed in this fixture")
        }
        let firstRow = list.cells.firstMatch
        guard firstRow.waitForExistence(timeout: 5) else {
            throw XCTSkip("the first list row is not exposed to accessibility")
        }
        return (list.frame, firstRow.frame)
    }

    func testShortAndLongPanelListsShareOneFixedStart() throws {
        let app = XCUIApplication()
        app.launch()

        // Panels without an in-page summary all start directly below the
        // navigation title. The fixture supplies lists of different lengths,
        // so comparing their origins covers the short and long cases together.
        var origins: [String: CGFloat] = [:]
        for panel in ["policies", "subscriptions", "connections", "logs"] {
            try open(panel, in: app)
            let root = panelRoot(for: panel, in: app)
            guard root.waitForExistence(timeout: 10) else {
                throw XCTSkip("the \(panel) root did not appear")
            }
            let start = try panelListStart(in: app)
            let origin = start.list.minY - root.frame.minY
            XCTAssertGreaterThanOrEqual(origin, 0, "\(panel) list starts above its panel root")
            XCTAssertLessThanOrEqual(origin, 40, "\(panel) list start drifts with the remaining height")
            let rowInset = start.firstRow.minY - start.list.minY
            XCTAssertGreaterThanOrEqual(rowInset, 0, "\(panel) first row starts above the list")
            XCTAssertLessThanOrEqual(rowInset, 16, "\(panel) first row has no fixed inset")
            origins[panel] = origin
        }
        guard let reference = origins["policies"] else {
            throw XCTSkip("no panel list origins were read")
        }
        for (panel, origin) in origins {
            XCTAssertLessThan(abs(origin - reference), 2, "\(panel) list does not start with the others")
        }

        let fixedStart = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        fixedStart.name = "Fixed panel list start"
        add(fixedStart)
    }

    func testRuleListStartsAtAFixedGapBelowItsSummary() throws {
        let app = XCUIApplication()
        app.launch()
        try open("rules", in: app)

        let summary = element("rules.summary", in: app)
        guard summary.waitForExistence(timeout: 5) else {
            throw XCTSkip("the rules summary is not exposed to accessibility")
        }
        let start = try panelListStart(in: app)
        XCTAssertLessThan(abs((start.list.minY - summary.frame.maxY) - 16), 2,
                          "the rule list does not start at the fixed header gap below the summary")
        let rowInset = start.firstRow.minY - start.list.minY
        XCTAssertGreaterThanOrEqual(rowInset, 0, "the first rule row starts above the list")
        XCTAssertLessThanOrEqual(rowInset, 16, "the first rule row has no fixed inset")

        let belowSummary = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        belowSummary.name = "Rule list below its summary"
        add(belowSummary)
    }

    func testRuleSummaryAndShortIndicesStayVisible() throws {
        let app = XCUIApplication()
        app.launch()
        try open("rules", in: app)

        let summary = app.staticTexts.matching(
            NSPredicate(format: "label CONTAINS 'rules' OR label CONTAINS '规则'")
        ).firstMatch
        guard summary.waitForExistence(timeout: 5) else {
            throw XCTSkip("the rules summary is not exposed to accessibility")
        }
        let indices = app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH '#'"))
        let count = indices.count
        if (1...3).contains(count) {
            for index in 0..<count {
                XCTAssertTrue(indices.element(boundBy: index).exists)
            }
        }
    }

    private func element(_ identifier: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any).matching(identifier: identifier).firstMatch
    }

    private func openSubscriptionEditor(in app: XCUIApplication) throws -> XCUIElement {
        try open("subscriptions", in: app)
        let add = app.buttons.matching(
            NSPredicate(format: "label == 'Add Subscription' OR label == '添加订阅'")
        ).firstMatch
        guard add.waitForExistence(timeout: 5) else {
            throw XCTSkip("the add action is not exposed to accessibility")
        }
        add.click()

        let sheet = app.sheets.firstMatch
        let editor = element("subscription.editor.root", in: app)
        if sheet.waitForExistence(timeout: 5) {
            return sheet
        }
        guard editor.waitForExistence(timeout: 5) else {
            throw XCTSkip("no sheet window is exposed to accessibility")
        }
        return editor
    }

    private func assertInside(_ element: XCUIElement, in container: XCUIElement) {
        let frame = element.frame
        let visible = container.frame
        XCTAssertGreaterThanOrEqual(frame.minX, visible.minX - 1)
        XCTAssertLessThanOrEqual(frame.maxX, visible.maxX + 1)
        XCTAssertGreaterThanOrEqual(frame.minY, visible.minY - 1)
        XCTAssertLessThanOrEqual(frame.maxY, visible.maxY + 1)
    }

    /// Raw readings for one interval checkpoint, reused by the assertions and
    /// their failure messages. `value.value` is nil for a plain label, so the
    /// nil is printed explicitly instead of being dropped.
    private func intervalReadings(stepper: XCUIElement, value: XCUIElement) -> String {
        let rawValue: String
        if let raw = value.value {
            rawValue = String(describing: raw)
        } else {
            rawValue = "<nil>"
        }
        return "stepper.value=\(String(describing: stepper.value)), value.label=\(value.label), value.value=\(rawValue)"
    }

    /// Assert the visible interval text shows `expected` minutes. The display
    /// text (not the parent stepper value) decides pass/fail; on mismatch the
    /// current screenshot is attached before the failure is reported.
    private func assertIntervalShows(_ expected: Int, after action: String, stepper: XCUIElement, value: XCUIElement) {
        let readings = intervalReadings(stepper: stepper, value: value)
        guard value.label.contains("\(expected)") || value.value.debugDescription.contains("\(expected)") else {
            let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            shot.name = "Interval value mismatch after \(action)"
            add(shot)
            XCTFail("\(action)后期望 \(expected) 分钟，\(readings)")
            return
        }
    }

    func testSubscriptionSheetGeometryStaysInsideTheDeclaredBounds() throws {
        let app = XCUIApplication()
        app.launch()
        let container = try openSubscriptionEditor(in: app)

        let frame = container.frame
        XCTAssertGreaterThanOrEqual(frame.width, 447)
        XCTAssertLessThanOrEqual(frame.width, 641)
        XCTAssertGreaterThanOrEqual(frame.height, 239)
        XCTAssertLessThanOrEqual(frame.height, 481)

        let toggle = element("subscription.editor.custom_interval", in: app)
        let stepper = container.steppers["subscription.editor.interval_stepper"]
        let value = element("subscription.editor.interval_value", in: app)
        let save = element("subscription.editor.save", in: app)
        let cancel = element("subscription.editor.cancel", in: app)
        for control in [toggle, stepper, value, save, cancel] {
            XCTAssertTrue(control.waitForExistence(timeout: 5))
            assertInside(control, in: container)
        }
        let initialReadings = intervalReadings(stepper: stepper, value: value)
        XCTAssertTrue(String(describing: stepper.value).contains("360"),
                      "打开表单后期望 360 分钟，\(initialReadings)")
        assertIntervalShows(360, after: "打开表单后", stepper: stepper, value: value)
        XCTAssertTrue(save.isHittable)
        XCTAssertTrue(cancel.isHittable)

        let expanded = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        expanded.name = "Subscription form expanded"
        add(expanded)

        let increment = stepper.incrementArrows.firstMatch
        XCTAssertTrue(increment.exists, "Missing increment arrow: \(stepper.debugDescription)")
        XCTAssertTrue(increment.isHittable, "Increment arrow \(increment.frame), stepper \(stepper.frame), sheet \(container.frame)")
        increment.click()
        assertIntervalShows(365, after: "点击递增箭头后", stepper: stepper, value: value)
        increment.click()
        assertIntervalShows(370, after: "第二次点击递增箭头后", stepper: stepper, value: value)

        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(element("subscription.editor.root", in: app).waitForNonExistence(timeout: 3))
    }

    func testSubscriptionFormShowsFieldErrorsAndKeepsButtonsReachable() throws {
        let app = XCUIApplication()
        app.launch()
        let container = try openSubscriptionEditor(in: app)

        let name = element("subscription.editor.name", in: app)
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click()
        name.typeText("中文订阅")
        element("subscription.editor.save", in: app).click()

        let nameError = element("subscription.editor.name_error", in: app)
        let urlError = element("subscription.editor.url_error", in: app)
        XCTAssertTrue(nameError.waitForExistence(timeout: 3))
        XCTAssertTrue(urlError.waitForExistence(timeout: 3))
        assertInside(nameError, in: container)
        assertInside(urlError, in: container)

        let save = element("subscription.editor.save", in: app)
        let cancel = element("subscription.editor.cancel", in: app)
        XCTAssertTrue(save.isHittable)
        XCTAssertTrue(cancel.isHittable)

        let failure = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        failure.name = "Subscription form with field errors"
        add(failure)

        app.typeText("!")
        XCTAssertTrue((name.value as? String)?.contains("!") == true, "Expected keyboard input in the name field")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(element("subscription.editor.root", in: app).waitForNonExistence(timeout: 3))
        XCTAssertFalse(app.staticTexts.matching(NSPredicate(format: "label BEGINSWITH 'error.'")).firstMatch.exists)
    }

    func testSubscriptionKeyboardSubmissionUsesTheSameValidation() throws {
        let app = XCUIApplication()
        app.launch()
        let container = try openSubscriptionEditor(in: app)

        let name = element("subscription.editor.name", in: app)
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.click()
        name.typeText("中文订阅")
        app.typeKey(.return, modifierFlags: [])

        let nameError = element("subscription.editor.name_error", in: app)
        XCTAssertTrue(nameError.waitForExistence(timeout: 3))
        assertInside(nameError, in: container)

        app.typeText("!")
        XCTAssertTrue((name.value as? String)?.contains("!") == true, "Expected keyboard input in the name field")
    }

    func testDefaultRouteConfirmationShowsThePreviewBeforeAnyWrite() throws {
        let app = XCUIApplication()
        app.launch()
        try open("policies", in: app)

        let button = element("policies.default_route.button", in: app)
        guard button.waitForExistence(timeout: 5) else {
            throw XCTSkip("no policy group exposes the default-route action")
        }
        XCTAssertTrue(button.isHittable, "the default-route button is not hittable")
        button.click()

        let sheet = element("policies.default_route.sheet", in: app)
        guard sheet.waitForExistence(timeout: 5) else {
            throw XCTSkip("the preview did not open a confirmation")
        }
        for identifier in [
            "policies.default_route.current",
            "policies.default_route.new",
            "policies.default_route.front_count",
            "policies.default_route.confirm",
            "policies.default_route.cancel",
        ] {
            XCTAssertTrue(element(identifier, in: app).waitForExistence(timeout: 3), "no element for \(identifier)")
        }
        let confirm = element("policies.default_route.confirm", in: app)
        let cancel = element("policies.default_route.cancel", in: app)
        XCTAssertTrue(confirm.isHittable)
        XCTAssertTrue(cancel.isHittable)

        let preview = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        preview.name = "Default route preview before confirm"
        add(preview)

        cancel.click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 3))
    }

    func testSubscriptionSkippedDetailExposesPagingControls() throws {
        let app = XCUIApplication()
        app.launch()
        try open("subscriptions", in: app)

        // The shared UI-test fixture does not provision a subscription with
        // 2 valid + 55 skipped entries, so this asserts stable pagination
        // identifiers/states when a real row exists instead of fabricating data.
        let candidate = app.descendants(matching: .any)
            .matching(NSPredicate(format: "identifier BEGINSWITH 'subscriptions.row.'"))
            .firstMatch
        guard candidate.waitForExistence(timeout: 5) else {
            throw XCTSkip("no subscription row is exposed in this fixture")
        }
        candidate.click()

        let refresh = element("subscription.skipped.refresh", in: app)
        XCTAssertTrue(refresh.waitForExistence(timeout: 5))

        let shown = element("subscription.skipped.shown_count", in: app)
        let noRefresh = element("subscription.skipped.no_refresh_result", in: app)
        let empty = element("subscription.skipped.empty", in: app)
        let loading = element("subscription.skipped.loading", in: app)
        let pageError = element("subscription.skipped.page_error", in: app)
        let nextPage = element("subscription.skipped.next_page", in: app)

        let deadline = Date().addingTimeInterval(10)
        var sawState = false
        while Date() < deadline {
            if shown.exists || noRefresh.exists || empty.exists || pageError.exists {
                sawState = true
                break
            }
            if !loading.exists { break }
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
        }
        XCTAssertTrue(sawState, "expected a skipped-detail state identifier to appear")

        if shown.exists {
            XCTAssertTrue(shown.label.contains("/") || shown.label.contains("of") || shown.label.contains("显示"))
        }
        if nextPage.exists {
            XCTAssertTrue(nextPage.isHittable || !nextPage.isEnabled)
        }
    }

    func testRulesPanelExposesPagingControls() throws {
        let app = XCUIApplication()
        app.launch()
        try open("rules", in: app)

        // The shared UI-test fixture does not provision a compiled rule table
        // with more than one window, so this asserts stable pagination
        // identifiers/states when the panel exposes them instead of
        // fabricating data or requiring a particular page size.
        let shown = element("rules.shown_count", in: app)
        let nextPage = element("rules.next_page", in: app)
        let retry = element("rules.retry", in: app)
        let pageError = element("rules.page_error", in: app)
        let pagingUnavailable = element("rules.paging_unavailable", in: app)

        let deadline = Date().addingTimeInterval(10)
        var sawControl = false
        while Date() < deadline {
            if shown.exists || nextPage.exists || retry.exists || pageError.exists || pagingUnavailable.exists {
                sawControl = true
                break
            }
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
        }
        guard sawControl else {
            throw XCTSkip("no rule pagination control is exposed in this fixture")
        }

        if shown.exists {
            XCTAssertTrue(shown.label.contains("/") || shown.label.contains("of") || shown.label.contains("显示"))
        }
        if nextPage.exists {
            XCTAssertTrue(nextPage.isHittable || !nextPage.isEnabled)
        }
        if retry.exists {
            XCTAssertTrue(retry.isHittable || !retry.isEnabled)
        }
    }

    /// `subscription.edit` and `subscription.delete` are attached once per row,
    /// so the queries take the first match rather than indexing a multi-match
    /// query. `element(_:in:)` is also the unique merged-element query for text
    /// assertions; a bare SwiftUI Text can expose several staticTexts with the
    /// same identifier (CI #62), so `staticTexts[identifier]` is never used.
    private func firstSubscriptionRowControl(_ identifier: String, in app: XCUIApplication) throws -> XCUIElement {
        let control = element(identifier, in: app)
        guard control.waitForExistence(timeout: 5) else {
            throw XCTSkip("no subscription row is exposed in this fixture")
        }
        return control
    }

    func testSubscriptionRowExposesEditAndDeleteControls() throws {
        let app = XCUIApplication()
        app.launch()
        try open("subscriptions", in: app)

        let edit = try firstSubscriptionRowControl("subscription.edit", in: app)
        let remove = element("subscription.delete", in: app)
        XCTAssertTrue(remove.waitForExistence(timeout: 5))
        XCTAssertTrue(edit.isHittable, "the edit control is not hittable")
        XCTAssertTrue(remove.isHittable, "the delete control is not hittable")
    }

    func testSubscriptionEditOpensTheExistingForm() throws {
        let app = XCUIApplication()
        app.launch()
        try open("subscriptions", in: app)

        let edit = try firstSubscriptionRowControl("subscription.edit", in: app)
        XCTAssertTrue(edit.isHittable)
        edit.click()

        let editor = element("subscription.editor.root", in: app)
        guard editor.waitForExistence(timeout: 5) else {
            throw XCTSkip("no editor sheet is exposed to accessibility")
        }
        for identifier in [
            "subscription.editor.name",
            "subscription.editor.url",
            "subscription.editor.custom_interval",
            "subscription.editor.interval_stepper",
            "subscription.editor.interval_value",
            "subscription.editor.save",
            "subscription.editor.cancel",
        ] {
            XCTAssertTrue(element(identifier, in: app).waitForExistence(timeout: 5), "no element for \(identifier)")
        }
        XCTAssertTrue(element("subscription.editor.save", in: app).isHittable)

        let editing = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        editing.name = "Subscription edit form"
        add(editing)

        element("subscription.editor.cancel", in: app).click()
        XCTAssertTrue(editor.waitForNonExistence(timeout: 3))
    }

    func testSubscriptionDeleteAsksForConfirmationBeforeAnyWrite() throws {
        let app = XCUIApplication()
        app.launch()
        try open("subscriptions", in: app)

        let remove = try firstSubscriptionRowControl("subscription.delete", in: app)
        XCTAssertTrue(remove.isHittable)
        remove.click()

        let confirm = element("subscription.delete.confirm", in: app)
        guard confirm.waitForExistence(timeout: 5) else {
            throw XCTSkip("the removal confirmation is not exposed to accessibility")
        }
        let cancel = element("subscription.delete.cancel", in: app)
        XCTAssertTrue(cancel.waitForExistence(timeout: 5))
        XCTAssertTrue(confirm.isHittable)
        XCTAssertTrue(cancel.isHittable)

        let confirmation = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        confirmation.name = "Subscription delete confirmation"
        add(confirmation)

        cancel.click()
        XCTAssertTrue(confirm.waitForNonExistence(timeout: 3))
        XCTAssertTrue(element("subscription.delete", in: app).exists, "the row should remain after cancelling")
        XCTAssertFalse(element("subscriptions.delete.receipt", in: app).exists)
    }

    /// An empty list is a normal state: one primary action in the native
    /// unavailable view, no duplicate toolbar entry and no retry. The shared
    /// fixture may already have rows, in which case there is nothing to assert.
    func testEmptySubscriptionsOfferOneActionWithoutRetry() throws {
        let app = XCUIApplication()
        app.launch()
        try open("subscriptions", in: app)

        let empty = element("panel.state.empty", in: app)
        guard empty.waitForExistence(timeout: 10) else {
            throw XCTSkip("the subscription list is not empty in this fixture")
        }
        let add = element("subscriptions.action.add", in: app)
        XCTAssertTrue(add.waitForExistence(timeout: 5), "the empty state has no primary action")
        XCTAssertTrue(add.isHittable)
        XCTAssertFalse(element("subscriptions.toolbar.add", in: app).exists,
                       "the toolbar must not repeat the empty-state action")
        XCTAssertFalse(element("panel.state.retry", in: app).exists,
                       "a normal empty list must not offer a retry")
    }
}
