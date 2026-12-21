import Foundation

enum SubscriptionNameValidationError: Equatable {
    case empty
    case tooLong
    case invalidFirstCharacter
    case invalidCharacter
}

enum SubscriptionNameValidator {
    static let maxBytes = 128

    static func validate(_ raw: String) -> SubscriptionNameValidationError? {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return .empty }
        guard name.utf8.count <= maxBytes else { return .tooLong }

        let bytes = Array(name.utf8)
        guard let first = bytes.first else { return .empty }
        guard isInitial(first) else { return .invalidFirstCharacter }
        for byte in bytes.dropFirst() {
            guard isAllowed(byte) else { return .invalidCharacter }
        }
        return nil
    }

    private static func isInitial(_ byte: UInt8) -> Bool {
        isLetter(byte) || isDigit(byte) || byte == UInt8(ascii: "_")
    }

    private static func isAllowed(_ byte: UInt8) -> Bool {
        isInitial(byte)
            || byte == UInt8(ascii: "-")
            || byte == UInt8(ascii: ".")
            || byte == UInt8(ascii: "/")
    }

    private static func isLetter(_ byte: UInt8) -> Bool {
        (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
            || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }
}

/// One `[Subscription]` line as it is written in the configuration file.
///
/// The local API reports only a subscription's refresh state, not the address
/// and interval it declares. The file the core itself writes is therefore the
/// one place an edit form can read back the values it is about to replace.
struct SubscriptionDeclaration: Equatable {
    let name: String
    let url: String
    /// Nil when the line has no `interval=` option: the core's six-hour
    /// default then applies.
    let intervalSeconds: Int64?
}

/// The starting values of the edit form. It lives beside the declaration
/// reader, not in a UI file, because the panel model is shared with the test
/// target and must never reference a view-only type.
struct SubscriptionEditDraft: Identifiable, Equatable {
    let name: String
    let url: String
    let intervalMinutes: Int

    var id: String { name }

    init(name: String, declaration: SubscriptionDeclaration?) {
        self.name = name
        url = declaration?.url ?? ""
        let seconds = declaration?.intervalSeconds ?? SubscriptionDeclarationReader.defaultIntervalSeconds
        intervalMinutes = min(max(Int(seconds / 60), 5), 10080)
    }
}

enum SubscriptionDeclarationReader {
    static let defaultIntervalSeconds: Int64 = 6 * 60 * 60

    /// Reads one declaration from the configuration file the shell owns.
    /// An unreadable file simply has no declaration to prefill.
    static func declaration(named name: String, at url: URL?) -> SubscriptionDeclaration? {
        guard let url, let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return declaration(named: name, in: text)
    }

    /// Finds the declaration whose key is `name` inside the `[Subscription]`
    /// section. Only whole-second intervals are read: that is the form the core
    /// writes when it replaces a line.
    static func declaration(named name: String, in text: String) -> SubscriptionDeclaration? {
        var inSection = false
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("["), line.hasSuffix("]") {
                let header = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                inSection = header.caseInsensitiveCompare("Subscription") == .orderedSame
                continue
            }
            guard inSection, !isComment(line), let equals = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<equals]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard key.caseInsensitiveCompare(name) == .orderedSame else { continue }

            let value = String(line[line.index(after: equals)...])
            let fields = value.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard let rawURL = fields.first else { return nil }
            var seconds: Int64?
            for field in fields.dropFirst() {
                let option = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                guard option.count == 2,
                      String(option[0]).lowercased() == "interval",
                      let parsed = Int64(option[1]) else { continue }
                seconds = parsed
            }
            return SubscriptionDeclaration(name: name, url: unquote(rawURL), intervalSeconds: seconds)
        }
        return nil
    }

    private static func isComment(_ line: String) -> Bool {
        line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//")
    }

    /// Removes one layer of matching double quotes, as the config parser does.
    private static func unquote(_ raw: String) -> String {
        guard raw.count >= 2, raw.hasPrefix("\""), raw.hasSuffix("\"") else { return raw }
        return String(raw.dropFirst().dropLast())
    }
}
