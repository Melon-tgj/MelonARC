import XCTest

final class SubscriptionNameValidatorTests: XCTestCase {
    func testAcceptsNamesThatMatchTheServerContract() {
        let valid = [
            "daily",
            "Daily-1",
            "under_score",
            "team/feed",
            "a.b/c_d-e",
            "A1",
            String(repeating: "a", count: 128),
        ]
        for name in valid {
            XCTAssertNil(SubscriptionNameValidator.validate(name), name)
        }
    }

    func testRejectsNamesTheServerRejects() {
        XCTAssertEqual(SubscriptionNameValidator.validate(""), .empty)
        XCTAssertEqual(SubscriptionNameValidator.validate("   "), .empty)
        XCTAssertEqual(SubscriptionNameValidator.validate("中文订阅"), .invalidFirstCharacter)
        XCTAssertEqual(SubscriptionNameValidator.validate("internal space"), .invalidCharacter)
        XCTAssertEqual(SubscriptionNameValidator.validate("_ok"), nil)
        XCTAssertEqual(SubscriptionNameValidator.validate("-bad"), .invalidFirstCharacter)
        XCTAssertEqual(SubscriptionNameValidator.validate(".bad"), .invalidFirstCharacter)
        XCTAssertEqual(SubscriptionNameValidator.validate("/bad"), .invalidFirstCharacter)
        XCTAssertEqual(SubscriptionNameValidator.validate(String(repeating: "a", count: 129)), .tooLong)
    }

    func testTrimsBeforeValidation() {
        XCTAssertNil(SubscriptionNameValidator.validate("  daily  "))
        XCTAssertEqual(SubscriptionNameValidator.validate("  -bad  "), .invalidFirstCharacter)
    }

    func testDeclarationReaderFindsTheNamedLineAndItsInterval() {
        let text = """
        [General]
        log-level = info
        daily = https://example.org/not-a-subscription

        [Subscription]
        ; a comment
        other = https://example.org/other interval=600
        DAILY = "https://example.org/feed" interval=1800 # trailing note

        [Rule]
        FINAL,DIRECT
        """
        let declaration = SubscriptionDeclarationReader.declaration(named: "daily", in: text)
        XCTAssertEqual(declaration?.name, "daily")
        XCTAssertEqual(declaration?.url, "https://example.org/feed")
        XCTAssertEqual(declaration?.intervalSeconds, 1800)
    }

    func testDeclarationReaderIgnoresOtherSectionsAndUnknownNames() {
        let text = """
        [Policy]
        daily = select, other

        [Subscription]
        weekly = https://example.org/weekly interval=600
        """
        XCTAssertNil(SubscriptionDeclarationReader.declaration(named: "daily", in: text))
        XCTAssertNil(SubscriptionDeclarationReader.declaration(named: "missing", in: text))
    }

    func testEditDraftPrefillsTheDeclarationAndUsesTheSixHourDefault() {
        let declaration = SubscriptionDeclaration(name: "daily", url: "https://example.org/feed", intervalSeconds: 600)
        let draft = SubscriptionEditDraft(name: "daily", declaration: declaration)
        XCTAssertEqual(draft.name, "daily")
        XCTAssertEqual(draft.url, "https://example.org/feed")
        XCTAssertEqual(draft.intervalMinutes, 10)

        let withoutInterval = SubscriptionEditDraft(
            name: "daily",
            declaration: SubscriptionDeclaration(name: "daily", url: "https://example.org/plain", intervalSeconds: nil)
        )
        XCTAssertEqual(withoutInterval.intervalMinutes, 360)
        XCTAssertEqual(SubscriptionDeclarationReader.defaultIntervalSeconds, 21600)
    }

    func testEditDraftKeepsMinutesInsideTheStepperRange() {
        let short = SubscriptionEditDraft(
            name: "daily",
            declaration: SubscriptionDeclaration(name: "daily", url: "https://example.org/a", intervalSeconds: 60)
        )
        XCTAssertEqual(short.intervalMinutes, 5)

        let long = SubscriptionEditDraft(
            name: "daily",
            declaration: SubscriptionDeclaration(name: "daily", url: "https://example.org/b", intervalSeconds: 9000000)
        )
        XCTAssertEqual(long.intervalMinutes, 10080)
    }
}
