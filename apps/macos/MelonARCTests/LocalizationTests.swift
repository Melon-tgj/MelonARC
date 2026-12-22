import Foundation
import XCTest

final class LocalizationTests: XCTestCase {
    private func catalog() throws -> [String: Any] {
        let source = URL(fileURLWithPath: #filePath)
        let root = source.deletingLastPathComponent().deletingLastPathComponent()
        let path = root.appendingPathComponent("MelonARC/Resources/Localizable.xcstrings")
        let data = try Data(contentsOf: path)
        let parsed = try JSONSerialization.jsonObject(with: data)
        return try XCTUnwrap(parsed as? [String: Any])
    }

    private func value(_ key: String, language: String, in strings: [String: Any]) throws -> String {
        let entry = try XCTUnwrap(strings[key] as? [String: Any], "missing key \(key)")
        let localizations = try XCTUnwrap(entry["localizations"] as? [String: Any], "no localizations for \(key)")
        let localization = try XCTUnwrap(localizations[language] as? [String: Any], "no \(language) for \(key)")
        let unit = try XCTUnwrap(localization["stringUnit"] as? [String: Any], "no string unit for \(key)")
        return try XCTUnwrap(unit["value"] as? String, "no value for \(key)")
    }

    func testTheCatalogHasBothLanguagesForEveryNewStateAndCode() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        let keys = [
            "system_proxy.state.off", "system_proxy.state.configured",
            "system_proxy.state.pending_restart", "system_proxy.state.applied",
            "system_proxy.state.recovery_failed", "system_proxy.state.unknown",
            "error.unknown_subscription", "error.subscription_in_use",
            "error.subscription_import_failed", "error.subscription_apply_failed",
            "error.bad_request", "error.conflict",
            "error.unprocessable_entity", "error.internal_error",
            "error.data_directory_changed", "common.not_implemented",
            "settings.system_proxy.enabled", "settings.tun.note",
            "subscriptions.action.add", "subscriptions.action.edit",
            "subscriptions.editor.edit_title", "subscriptions.action.save_changes",
            "subscriptions.update_failed", "subscriptions.action.delete",
            "subscriptions.delete.confirm_title", "subscriptions.delete.confirm_message",
            "subscriptions.delete.failure_title", "subscriptions.delete.references_header",
            "subscriptions.delete.kind.group", "subscriptions.delete.kind.rule",
            "subscriptions.delete.success", "subscriptions.empty.title",
            "connections.empty.title", "panel.state.loading", "panel.state.retry",
            "overview.proxy_source.unknown", "overview.state.unknown",
            "overview.default_target.unknown", "overview.default_target.unset",
            "settings.action.reveal_config", "settings.action.reload_config",
            "settings.section.network", "settings.section.diagnostics",
            "settings.section.about", "error.subscription_refresh_failed",
            "error.invalid_subscription", "error.subscription_conflict",
            "error.config_changed", "error.unknown",
            "subscriptions.error.name_empty", "subscriptions.error.name_too_long",
            "subscriptions.error.name_invalid_start", "subscriptions.error.name_invalid_character",
            "subscriptions.error.url_required", "subscriptions.error.url_invalid",
            "subscriptions.error.interval_invalid", "subscriptions.error.invalid_subscription",
            "subscriptions.error.conflict", "subscriptions.error.config_changed",
            "error.config_not_file_backed", "error.invalid_default_route_target",
            "error.config_not_readable", "error.default_route_not_editable",
            "error.config_not_valid", "error.unknown_default_route_target",
            "error.default_route_apply_failed",
            "error.config_not_written", "error.default_route_missing_final",
            "error.default_route_ambiguous_final", "error.default_route_final_not_last",
            "error.default_route_unavailable",
            "policies.default_route.use", "policies.default_route.sheet.title",
            "policies.default_route.sheet.from", "policies.default_route.sheet.to",
            "policies.default_route.sheet.front_count", "policies.default_route.retry_after_change",
            "policies.default_route.confirm", "policies.default_route.cancel",
            "error.not_selectable",
            "detail.policy.mode", "detail.policy.mode.manual", "detail.policy.mode.automatic",
            "detail.policy.current", "detail.policy.members",
        ]
        for key in keys {
            XCTAssertFalse(try value(key, language: "en", in: strings).isEmpty, key)
            XCTAssertFalse(try value(key, language: "zh-Hans", in: strings).isEmpty, key)
        }
        XCTAssertEqual(try value("common.not_implemented", language: "zh-Hans", in: strings), "尚未实现")
    }

    func testPlaceholdersAgreeBetweenLanguages() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        for key in [
            "subscriptions.delete.confirm_message", "subscriptions.delete.success",
            "connections.bytes", "settings.error",
            "policies.default_route.sheet.from", "policies.default_route.sheet.to",
            "policies.default_route.sheet.front_count",
        ] {
            let en = try value(key, language: "en", in: strings)
            let zh = try value(key, language: "zh-Hans", in: strings)
            XCTAssertEqual(en.components(separatedBy: "%@").count, zh.components(separatedBy: "%@").count, key)
        }
    }

    // The fallback contract for unknown error codes, checked through the
    // catalog: Localization.errorText is not called here on purpose. The test
    // target does not compile UI/Localization.swift (CI #52: a test-target
    // file that references Localization fails CI with "cannot find
    // 'Localization' in scope"), so the guarantee this target can check is
    // that the fallback key exists with a real human-readable value in both
    // languages and that the unknown code itself has no entry.
    // The two format entries and the two key families live in Formatting.swift,
    // which the unit-test target compiles. Locale and time zone are always
    // injected so these assertions do not depend on the machine running them.
    private let utc = TimeZone(secondsFromGMT: 0)!
    private let shanghai = TimeZone(secondsFromGMT: 8 * 3600)!
    private let posix = Locale(identifier: "en_US_POSIX")
    private let stamp = "2026-11-14T08:22:36Z"

    // ICU uses a narrow no-break space before AM/PM on some platforms and a
    // plain space on others; the shape being asserted is the clock, not the gap.
    private func asciiTime(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\u{202F}", with: " ")
            .replacingOccurrences(of: "\u{00A0}", with: " ")
    }

    func testCoreTimestampParsesAsAnAbsoluteUTCInstant() throws {
        let date = try XCTUnwrap(Formatting.parseCoreTime(stamp))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = utc
        let expected = try XCTUnwrap(calendar.date(from: DateComponents(
            year: 2026, month: 11, day: 14, hour: 8, minute: 22, second: 36
        )))
        XCTAssertEqual(date, expected)
    }

    func testCoreTimestampRejectsTextThatIsNotATimestamp() {
        XCTAssertNil(Formatting.parseCoreTime(""))
        XCTAssertNil(Formatting.parseCoreTime("08:22:36Z"))
        XCTAssertNil(Formatting.parseCoreTime("not a time"))
    }

    func testUserTimeUsesTheGivenLocaleAndTimeZone() {
        XCTAssertEqual(asciiTime(Formatting.userTime(stamp, locale: posix, timeZone: utc)), "8:22:36 AM")
        XCTAssertEqual(asciiTime(Formatting.userTime(stamp, locale: posix, timeZone: shanghai)), "4:22:36 PM")
        XCTAssertEqual(
            Formatting.userTime(stamp, locale: Locale(identifier: "zh_CN"), timeZone: shanghai),
            "16:22:36"
        )
    }

    func testUserTimeOfATimestampMatchesTheDateEntry() throws {
        let date = try XCTUnwrap(Formatting.parseCoreTime(stamp))
        XCTAssertEqual(
            Formatting.userTime(date, locale: posix, timeZone: shanghai),
            Formatting.userTime(stamp, locale: posix, timeZone: shanghai)
        )
    }

    func testUserTimeKeepsNonTimestampTextUntouched() {
        XCTAssertEqual(Formatting.userTime("08:22:36Z", locale: posix, timeZone: shanghai), "08:22:36Z")
    }

    func testEventKindKeysUseTheRegisteredFamily() {
        for kind in ["failure", "reload", "subscription", "policy"] {
            XCTAssertEqual(Formatting.eventKindKey(kind), "logs.event.kind.\(kind)")
        }
    }

    func testSkippedReasonTypesFollowTheFirstMatchingMarker() {
        let cases = [
            ("share link: the link is empty", "empty"),
            ("vless link: unsupported link type", "unsupported_type"),
            ("vless link: the account identifier is not a uuid", "invalid_uuid"),
            ("vmess link: port \"0\" is outside 1-65535", "invalid_port"),
            ("ss link: the host is longer than 253 bytes", "invalid_host"),
            ("the address \"nope\" is not host:port", "invalid_address"),
            ("ss link: unsupported cipher \"aes-999\"", "unsupported"),
            ("tuic link: the link has no password", "missing_field"),
            ("trojan link: obfs-password is required", "missing_field"),
            ("ss link: the link is neither base64 nor method:password@host:port", "malformed"),
            ("a reason the importer has not spelled this way", "unknown"),
        ]
        for (reason, type) in cases {
            XCTAssertEqual(Formatting.skippedReasonType(reason), type, reason)
            XCTAssertEqual(
                Formatting.skippedReasonKey(reason),
                "subscriptions.skipped.reason.\(type)",
                reason
            )
        }
    }

    func testRuntimeKeyFamiliesHaveBothLanguages() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        let kinds = ["failure", "reload", "subscription", "policy"]
        let reasons = [
            "empty", "unsupported_type", "invalid_uuid", "invalid_port", "invalid_host",
            "invalid_address", "unsupported", "missing_field", "malformed", "unknown",
        ]
        let keys = kinds.map { "logs.event.kind.\($0)" }
            + reasons.map { "subscriptions.skipped.reason.\($0)" }
        for key in keys {
            XCTAssertFalse(try value(key, language: "en", in: strings).isEmpty, key)
            XCTAssertFalse(try value(key, language: "zh-Hans", in: strings).isEmpty, key)
        }
    }

    func testEmptyStateCopyExplainsWhenRecordsAppear() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        XCTAssertNil(strings["panel.state.retry_hint"], "the stale empty-state retry hint must be gone")
        for key in ["connections.empty.description", "logs.empty.description"] {
            XCTAssertFalse(try value(key, language: "en", in: strings).isEmpty, key)
            XCTAssertFalse(try value(key, language: "zh-Hans", in: strings).isEmpty, key)
        }
        for language in ["en", "zh-Hans"] {
            XCTAssertTrue(try value("panel.write_error", language: language, in: strings).contains("%@"))
        }
    }

    func testSettingsVersionAndRateLimitCopyStayTranslated() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        for key in [
            "settings.about.version", "settings.about.build", "settings.footer",
            "updates.state.rate_limited", "updates.state.rate_limited_until",
            "updates.note.manual_install", "updates.action.check",
        ] {
            XCTAssertFalse(try value(key, language: "en", in: strings).isEmpty, key)
            XCTAssertFalse(try value(key, language: "zh-Hans", in: strings).isEmpty, key)
        }
        for language in ["en", "zh-Hans"] {
            XCTAssertTrue(try value("updates.state.rate_limited_until", language: language, in: strings).contains("%@"))
            XCTAssertTrue(try value("settings.footer", language: language, in: strings).contains("-data-dir"))
        }
    }

    func testErrorTextFallsBackForUnknownCode() throws {
        let root = try catalog()
        let strings = try XCTUnwrap(root["strings"] as? [String: Any])
        XCTAssertNil(strings["totally_unknown_code"])
        let en = try value("error.unknown", language: "en", in: strings)
        let zh = try value("error.unknown", language: "zh-Hans", in: strings)
        XCTAssertFalse(en.isEmpty)
        XCTAssertFalse(zh.isEmpty)
        XCTAssertNotEqual(en, "error.unknown")
        XCTAssertNotEqual(zh, "error.unknown")
    }
}
