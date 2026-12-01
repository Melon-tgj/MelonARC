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
}
