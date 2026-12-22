import SwiftUI

struct UpdateView: View {
    @ObservedObject var model: UpdateModel

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                InfoRow(
                    titleKey: "updates.field.status",
                    value: model.statusText,
                    labelWidth: 120
                )
                .accessibilityIdentifier("updates.status")
                if model.showsInstallNote {
                    Text("updates.note.manual_install")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("updates.note.manual_install")
                }
                HStack(spacing: 8) {
                    // While a known rate-limit deadline is active the action is
                    // suppressed instead of offering a click that cannot succeed.
                    if model.isBusy || model.canCheck {
                        Button(Localization.text(model.isBusy ? "updates.action.cancel" : "updates.action.check")) {
                            if model.isBusy {
                                model.cancel()
                            } else {
                                model.check()
                            }
                        }
                        .accessibilityIdentifier("updates.action.check")
                    }
                    if model.canDownload {
                        Button(Localization.text("updates.action.download")) {
                            model.download()
                        }
                        .accessibilityIdentifier("updates.action.download")
                    }
                    if model.canSave {
                        Button(Localization.text("updates.action.save")) {
                            Task { await model.saveDownload() }
                        }
                        .accessibilityIdentifier("updates.action.save")
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, 2)
        } label: {
            Label {
                Text("updates.section.title")
            } icon: {
                Image(systemName: "arrow.triangle.2.circlepath")
            }
        }
        .accessibilityIdentifier("updates.root")
    }
}

struct UpdateAlertModifier: ViewModifier {
    @ObservedObject var model: UpdateModel

    func body(content: Content) -> some View {
        content.alert(Text(Localization.text("updates.alert.title")), isPresented: $model.alertPresented) {
            if model.canDownload {
                Button(Localization.text("updates.action.download")) {
                    model.download()
                }
            }
            if model.canSave {
                Button(Localization.text("updates.action.save")) {
                    Task { await model.saveDownload() }
                }
            }
            Button(Localization.text("common.close"), role: .cancel) {}
        } message: {
            Text(model.alertMessage)
        }
    }
}
