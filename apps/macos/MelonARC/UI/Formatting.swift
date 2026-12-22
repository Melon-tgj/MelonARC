import Foundation

/// Small formatters the panels share.
enum Formatting {
    /// An uptime as `3h 07m`, `4m 12s` or `9s`.
    ///
    /// Deliberately not a `DateComponentsFormatter`: the panel wants the same three
    /// shapes at every length, and a localized "about 1 hour" is less useful next to
    /// a process that has been up for 61 seconds.
    static func uptime(_ seconds: Double) -> String {
        guard seconds.isFinite, seconds >= 0 else { return "—" }
        let total = Int(seconds.rounded())
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let remainder = total % 60
        if hours > 0 { return String(format: "%dh %02dm", hours, minutes) }
        if minutes > 0 { return String(format: "%dm %02ds", minutes, remainder) }
        return String(format: "%ds", remainder)
    }

    /// A byte count for a connection row: exact below a kilobyte, then three
    /// significant digits with a binary unit. The panel shows totals, not a
    /// rate, so one formatter serves both directions.
    static func bytes(_ value: Int64) -> String {
        guard value >= 0 else { return "—" }
        if value < 1_024 { return "\(value) B" }
        let units = ["KiB", "MiB", "GiB", "TiB"]
        var amount = Double(value) / 1_024
        var unit = 0
        while amount >= 1_024 && unit + 1 < units.count {
            amount /= 1_024
            unit += 1
        }
        return String(format: amount < 10 ? "%.1f %@" : "%.0f %@", amount, units[unit])
    }

    static func latency(_ milliseconds: Double) -> String {
        guard milliseconds.isFinite, milliseconds >= 0 else { return "—" }
        if milliseconds < 1 { return "<1 ms" }
        if milliseconds < 10 { return String(format: "%.1f ms", milliseconds) }
        return "\(Int(milliseconds.rounded())) ms"
    }

    /// A path shortened for a table cell, keeping the last components.
    static func path(_ value: String?) -> String {
        guard let value, !value.isEmpty else { return "—" }
        let parts = value.split(separator: "/", omittingEmptySubsequences: true)
        guard parts.count > 4 else { return value }
        return "…/" + parts.suffix(3).joined(separator: "/")
    }

    /// The core writes every timestamp as an RFC 3339 UTC string.
    /// `ISO8601DateFormatter` with `.withInternetDateTime` is the system parser
    /// for exactly that shape (Apple Developer Documentation › Foundation).
    private static let coreTimeParser: ISO8601DateFormatter = {
        let parser = ISO8601DateFormatter()
        parser.formatOptions = [.withInternetDateTime]
        return parser
    }()

    /// Turns a core timestamp into an absolute instant. The caller decides the
    /// locale and time zone used to display it; nothing here prints UTC text.
    static func parseCoreTime(_ raw: String) -> Date? {
        coreTimeParser.date(from: raw)
    }

    /// The one format entry for a time a person reads. `PanelStatus`, the
    /// overview and every core timestamp go through this overload (or the
    /// string one below), so the system locale and time zone decide the shape
    /// once. Copyable diagnostics keep the core's original UTC string instead.
    static func userTime(
        _ date: Date,
        locale: Locale = .autoupdatingCurrent,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .none
        formatter.timeStyle = .medium
        formatter.locale = locale
        formatter.timeZone = timeZone
        return formatter.string(from: date)
    }

    /// The same entry for a core timestamp. Text that is not a timestamp is
    /// returned untouched, so a diagnostic line never loses its raw value.
    static func userTime(
        _ raw: String,
        locale: Locale = .autoupdatingCurrent,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> String {
        guard let date = parseCoreTime(raw) else { return raw }
        return userTime(date, locale: locale, timeZone: timeZone)
    }

    /// Catalog prefix for a daemon event kind. The core spells its kinds out
    /// (`failure`, `reload`, `subscription`, `policy`); a new one needs a
    /// `logs.event.kind.<kind>` entry in the catalog and in `RUNTIME_FAMILIES`.
    /// As with every other runtime family, an entry that is not there shows the
    /// key itself, so the missing translation is visible without a branch.
    static let eventKindFamily = "logs.event.kind"

    /// Catalog prefix for a subscription skip reason. The core reports a
    /// free-form rejection sentence; `skippedReasonType` reduces it to one
    /// stable type, and the raw sentence stays in the copyable detail line.
    static let skippedReasonFamily = "subscriptions.skipped.reason"

    /// The only registry of importer rejection wording. First match wins, as
    /// in the routing rules: adding a reason shape means adding one marker and
    /// one catalog key, not a new branch in a panel.
    private static let skippedReasonMarkers: [(marker: String, type: String)] = [
        ("the link is empty", "empty"),
        ("unsupported link type", "unsupported_type"),
        ("is not a uuid", "invalid_uuid"),
        ("outside 1-65535", "invalid_port"),
        ("longer than", "invalid_host"),
        ("holds a control character", "invalid_host"),
        ("holds ", "invalid_host"),
        ("is not host:port", "invalid_address"),
        ("not supported", "unsupported"),
        ("unsupported", "unsupported"),
        ("has no ", "missing_field"),
        ("needs ", "missing_field"),
        ("is required", "missing_field"),
        ("neither", "malformed"),
        ("the link is not", "malformed"),
        ("starts with", "malformed"),
    ]

    static func eventKindKey(_ kind: String) -> String {
        "\(eventKindFamily).\(kind)"
    }

    static func skippedReasonKey(_ reason: String) -> String {
        "\(skippedReasonFamily).\(skippedReasonType(reason))"
    }

    static func skippedReasonType(_ reason: String) -> String {
        let text = reason.lowercased()
        for marker in skippedReasonMarkers where text.contains(marker.marker) {
            return marker.type
        }
        return "unknown"
    }

    static func redactedDetail(_ value: String?) -> String? {
        guard let value, !value.isEmpty else { return nil }
        guard let pattern = try? NSRegularExpression(pattern: #"[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+"#) else {
            return value
        }
        let span = NSRange(value.startIndex..., in: value)
        return pattern.stringByReplacingMatches(in: value, range: span, withTemplate: "[URL]")
    }
}
