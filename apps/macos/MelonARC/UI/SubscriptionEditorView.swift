import AppKit
import SwiftUI

private struct SheetSizing: NSViewRepresentable {
    let idealHeight: CGFloat

    func makeNSView(context: Context) -> SheetSizingNSView {
        SheetSizingNSView(idealHeight: idealHeight)
    }

    func updateNSView(_ nsView: SheetSizingNSView, context: Context) {
        nsView.idealHeight = idealHeight
        nsView.applyIfNeeded()
    }
}

private extension View {
    @ViewBuilder
    func subscriptionSheetSizing(idealHeight: CGFloat) -> some View {
        if #available(macOS 15.0, *) {
            presentationSizing(.fitted)
        } else {
            background(SheetSizing(idealHeight: idealHeight))
        }
    }
}

private final class SheetSizingNSView: NSView {
    var idealHeight: CGFloat = LayoutMetrics.Sheet.defaultHeight
    private var appliedHeight: CGFloat = 0

    init(idealHeight: CGFloat) {
        self.idealHeight = idealHeight
        super.init(frame: .zero)
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        appliedHeight = 0
        applyIfNeeded()
    }

    func applyIfNeeded() {
        guard let window else { return }
        window.contentMinSize = NSSize(
            width: LayoutMetrics.Sheet.minWidth,
            height: LayoutMetrics.Sheet.minHeight
        )
        window.contentMaxSize = NSSize(
            width: LayoutMetrics.Sheet.maxWidth,
            height: LayoutMetrics.Sheet.maxHeight
        )
        let clamped = min(max(idealHeight, LayoutMetrics.Sheet.minHeight), LayoutMetrics.Sheet.maxHeight)
        let userHeight = window.frame.height
        let targetHeight = max(clamped, userHeight)
        guard abs(appliedHeight - targetHeight) > 0.5 else { return }
        appliedHeight = targetHeight
        let width = max(LayoutMetrics.Sheet.defaultWidth, window.frame.width)
        window.setContentSize(NSSize(
            width: min(max(width, LayoutMetrics.Sheet.minWidth), LayoutMetrics.Sheet.maxWidth),
            height: targetHeight
        ))
    }
}

private enum SubscriptionField: Hashable {
    case name
    case url
    case interval
}

struct SubscriptionEditorView: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var model: SubscriptionsModel
    /// Nil is the existing create form. An edit form carries the values read
    /// from the declaration, and its name is display-only because PUT names the
    /// subscription in the path.
    let draft: SubscriptionEditDraft?

    @State private var name = ""
    @State private var url = ""
    @State private var usesCustomInterval = true
    @State private var intervalMinutes = 360
    @State private var nameError: String?
    @State private var urlError: String?
    @State private var intervalError: String?
    @State private var formError: String?
    @State private var submitting = false
    @FocusState private var focusedField: SubscriptionField?

    init(model: SubscriptionsModel, draft: SubscriptionEditDraft? = nil) {
        self.model = model
        self.draft = draft
        _name = State(initialValue: draft?.name ?? "")
        _url = State(initialValue: draft?.url ?? "")
        _usesCustomInterval = State(initialValue: true)
        _intervalMinutes = State(initialValue: draft?.intervalMinutes ?? 360)
    }

    private var isEditing: Bool { draft != nil }

    private var title: String {
        if isEditing { return Localization.text("subscriptions.editor.edit_title") }
        return Localization.text("subscriptions.action.add")
    }

    private var saveLabel: String {
        if isEditing { return Localization.text("subscriptions.action.save_changes") }
        return Localization.text("subscriptions.action.save")
    }

    private var idealHeight: CGFloat {
        var height = LayoutMetrics.Sheet.defaultHeight
        if usesCustomInterval { height = LayoutMetrics.Sheet.expandedHeight }
        let errorLines = [nameError, urlError, intervalError, formError].compactMap { $0 }.count
        if errorLines > 0 {
            height += CGFloat(errorLines) * 28
        }
        return min(height, LayoutMetrics.Sheet.maxHeight)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: LayoutMetrics.headerGap) {
            Text(title)
                .font(.title2.weight(.semibold))
                .frame(minHeight: 24)
            ScrollViewReader { proxy in
                ScrollView {
                    Grid(horizontalSpacing: LayoutMetrics.formGap, verticalSpacing: LayoutMetrics.formGap) {
                        nameRow
                        urlRow
                        intervalToggleRow
                        if usesCustomInterval {
                            intervalRow
                        }
                        formErrorRow
                    }
                    .padding(.vertical, LayoutMetrics.detailGap)
                }
                .onChange(of: nameError) { _ in scrollToError(proxy) }
                .onChange(of: urlError) { _ in scrollToError(proxy) }
                .onChange(of: intervalError) { _ in scrollToError(proxy) }
                .onChange(of: formError) { _ in scrollToError(proxy) }
            }
            HStack(spacing: LayoutMetrics.actionGap) {
                Spacer(minLength: 0)
                Button(Localization.text("subscriptions.action.cancel")) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("subscription.editor.cancel")
                saveButton
            }
            .frame(minHeight: LayoutMetrics.Sheet.controlHeight)
        }
        .padding(LayoutMetrics.sheetInset)
        .frame(
            minWidth: LayoutMetrics.Sheet.minWidth,
            idealWidth: LayoutMetrics.Sheet.defaultWidth,
            maxWidth: LayoutMetrics.Sheet.maxWidth,
            minHeight: LayoutMetrics.Sheet.minHeight,
            idealHeight: idealHeight,
            maxHeight: LayoutMetrics.Sheet.maxHeight
        )
        .subscriptionSheetSizing(idealHeight: idealHeight)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("subscription.editor.root")
    }

    private var nameRow: some View {
        GridRow {
            Text(Localization.text("subscriptions.field.name"))
                .gridColumnAlignment(.trailing)
                .frame(width: LayoutMetrics.Sheet.labelColumn, alignment: .trailing)
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                if isEditing {
                    Text(name)
                        .frame(
                            minWidth: LayoutMetrics.Sheet.minimumInputWidth,
                            minHeight: LayoutMetrics.Sheet.controlHeight,
                            alignment: .leading
                        )
                        .textSelection(.enabled)
                        .accessibilityIdentifier("subscription.editor.name")
                } else {
                    TextField(Localization.text("subscriptions.field.name"), text: $name)
                        .focused($focusedField, equals: .name)
                        .frame(minWidth: LayoutMetrics.Sheet.minimumInputWidth)
                        .frame(minHeight: LayoutMetrics.Sheet.controlHeight)
                        .accessibilityIdentifier("subscription.editor.name")
                        .onSubmit { save() }
                }
                if let nameError {
                    Text(nameError)
                        .foregroundStyle(.red)
                        .font(.caption)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("subscription.editor.name_error")
                }
            }
        }
        .id(SubscriptionField.name)
    }

    private var urlRow: some View {
        GridRow {
            Text(Localization.text("subscriptions.field.url"))
                .gridColumnAlignment(.trailing)
                .frame(width: LayoutMetrics.Sheet.labelColumn, alignment: .trailing)
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                TextField(Localization.text("subscriptions.field.url"), text: $url)
                    .focused($focusedField, equals: .url)
                    .autocorrectionDisabled()
                    .frame(minWidth: LayoutMetrics.Sheet.minimumInputWidth)
                    .frame(minHeight: LayoutMetrics.Sheet.controlHeight)
                    .accessibilityIdentifier("subscription.editor.url")
                    .onSubmit { save() }
                if let urlError {
                    Text(urlError)
                        .foregroundStyle(.red)
                        .font(.caption)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("subscription.editor.url_error")
                }
            }
        }
        .id(SubscriptionField.url)
    }

    private var intervalToggleRow: some View {
        GridRow {
            Color.clear
                .frame(width: LayoutMetrics.Sheet.labelColumn)
                .accessibilityHidden(true)
            Toggle(Localization.text("subscriptions.field.custom_interval"), isOn: $usesCustomInterval)
                .frame(minHeight: LayoutMetrics.Sheet.controlHeight)
                .accessibilityIdentifier("subscription.editor.custom_interval")
        }
    }

    private var intervalRow: some View {
        GridRow {
            Color.clear
                .frame(width: LayoutMetrics.Sheet.labelColumn)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: LayoutMetrics.detailGap) {
                Stepper(
                    value: $intervalMinutes,
                    in: 5...10080,
                    step: 5
                ) {
                    Text(Localization.format(
                        "subscriptions.field.interval_minutes",
                        String(intervalMinutes)
                    ))
                    .accessibilityIdentifier("subscription.editor.interval_value")
                }
                .focused($focusedField, equals: .interval)
                .frame(minHeight: LayoutMetrics.Sheet.controlHeight)
                .accessibilityIdentifier("subscription.editor.interval_stepper")
                .accessibilityValue(Text(String(intervalMinutes)))
                if let intervalError {
                    Text(intervalError)
                        .foregroundStyle(.red)
                        .font(.caption)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("subscription.editor.interval_error")
                }
            }
        }
        .id(SubscriptionField.interval)
    }

    @ViewBuilder
    private var formErrorRow: some View {
        if let formError {
            GridRow {
                Text(formError)
                    .foregroundStyle(.red)
                    .font(.caption)
                    .textSelection(.enabled)
                    .gridCellColumns(2)
                    .accessibilityIdentifier("subscription.editor.form_error")
            }
        }
    }

    @ViewBuilder
    private var saveButton: some View {
        if #available(macOS 26.0, *) {
            Button(saveLabel, action: save)
                .buttonStyle(.glassProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(submitting)
                .accessibilityIdentifier("subscription.editor.save")
        } else {
            Button(saveLabel, action: save)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(submitting)
                .accessibilityIdentifier("subscription.editor.save")
        }
    }

    private func scrollToError(_ proxy: ScrollViewProxy) {
        let target: SubscriptionField?
        if nameError != nil { target = .name }
        else if urlError != nil { target = .url }
        else if intervalError != nil { target = .interval }
        else { target = nil }
        guard let target else { return }
        DispatchQueue.main.async {
            withAnimation { proxy.scrollTo(target, anchor: .center) }
        }
    }

    private func validate() -> Bool {
        nameError = nil
        urlError = nil
        intervalError = nil
        formError = nil

        if !isEditing {
            let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
            if let err = SubscriptionNameValidator.validate(trimmedName) {
                nameError = message(for: err)
            }
        }

        if url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            urlError = Localization.text("subscriptions.error.url_required")
        } else if !validURL {
            urlError = Localization.text("subscriptions.error.url_invalid")
        }

        if usesCustomInterval && !(5...10080).contains(intervalMinutes) {
            intervalError = Localization.text("subscriptions.error.interval_invalid")
        }

        if nameError != nil { focusedField = .name }
        else if urlError != nil { focusedField = .url }
        else if intervalError != nil { focusedField = .interval }
        return nameError == nil && urlError == nil && intervalError == nil
    }

    private var validURL: Bool {
        guard let components = URLComponents(string: url),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              components.host != nil else { return false }
        return true
    }

    private func message(for error: SubscriptionNameValidationError) -> String {
        switch error {
        case .empty:
            return Localization.text("subscriptions.error.name_empty")
        case .tooLong:
            return Localization.text("subscriptions.error.name_too_long")
        case .invalidFirstCharacter:
            return Localization.text("subscriptions.error.name_invalid_start")
        case .invalidCharacter:
            return Localization.text("subscriptions.error.name_invalid_character")
        }
    }

    private func save() {
        guard !submitting else { return }
        guard validate() else { return }
        submitting = true
        let interval = usesCustomInterval ? Int64(intervalMinutes * 60) : nil
        let submittedURL = url
        let submittedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                if let draft {
                    _ = try await model.update(
                        name: draft.name,
                        url: submittedURL,
                        intervalSeconds: interval
                    )
                } else {
                    _ = try await model.create(
                        name: submittedName,
                        url: submittedURL,
                        intervalSeconds: interval
                    )
                }
                await MainActor.run { dismiss() }
            } catch let error as APIError {
                await MainActor.run {
                    apply(error)
                    submitting = false
                }
            } catch {
                await MainActor.run {
                    formError = Localization.text("error.unreachable")
                    submitting = false
                }
            }
        }
    }

    private func apply(_ error: APIError) {
        switch error.code {
        case "invalid_subscription":
            if !isEditing, nameError == nil,
               let err = SubscriptionNameValidator.validate(name.trimmingCharacters(in: .whitespacesAndNewlines)) {
                nameError = message(for: err)
                focusedField = .name
            } else if !validURL {
                urlError = Localization.text("subscriptions.error.url_invalid")
                focusedField = .url
            } else {
                formError = Localization.text("subscriptions.error.invalid_subscription")
            }
        case "subscription_conflict" where !isEditing:
            nameError = Localization.text("subscriptions.error.conflict")
            focusedField = .name
        case "config_changed":
            formError = Localization.text("subscriptions.error.config_changed")
        case "method_not_allowed", "not_found":
            formError = Localization.text("subscriptions.unsupported")
        case "bad_request":
            formError = Localization.text("error.bad_request")
        default:
            if isEditing {
                formError = Localization.format("subscriptions.update_failed", Localization.errorText(error.code))
            } else {
                formError = Localization.format("subscriptions.create_failed", Localization.errorText(error.code))
            }
        }
    }
}
