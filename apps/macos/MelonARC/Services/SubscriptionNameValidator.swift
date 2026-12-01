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
