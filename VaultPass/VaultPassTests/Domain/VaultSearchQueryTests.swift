import XCTest
@testable import VaultPass

/// Folding and query parsing for vault search.
final class VaultSearchQueryTests: XCTestCase {

    // MARK: - Folding

    func testFoldingIgnoresCaseDiacriticsAndWidth() {
        XCTAssertEqual(SearchFolding.fold("ＧｉｔＨｕｂ"), "github")
        XCTAssertEqual(SearchFolding.fold("Café Crème"), SearchFolding.fold("cafe creme"))
        XCTAssertEqual(SearchFolding.fold("ÅNGSTRÖM"), SearchFolding.fold("angstrom"))
    }

    func testKatakanaHiraganaAndHalfwidthKanaFoldTogether() {
        XCTAssertEqual(SearchFolding.fold("カード"), SearchFolding.fold("かーど"))
        XCTAssertEqual(SearchFolding.fold("ｶｰﾄﾞ"), SearchFolding.fold("カード"))
    }

    func testDecomposedHangulFoldsToSyllables() {
        let decomposed = "국민은행".decomposedStringWithCanonicalMapping
        XCTAssertNotEqual(Array(decomposed.utf8), Array("국민은행".utf8))
        XCTAssertEqual(SearchFolding.fold(decomposed), "국민은행")
    }

    func testFoldingNeverEmitsTheFieldSeparator() {
        XCTAssertFalse(SearchFolding.foldedBytes("a\u{1F}b\nc").contains(SearchFolding.fieldSeparator))
        XCTAssertFalse(SearchFolding.foldedBytes("한\u{1F}글").contains(SearchFolding.fieldSeparator))
    }

    func testInitialConsonantProjectionKeepsOffsets() throws {
        let bytes = Array("a국민b".utf8)
        let projection = try XCTUnwrap(SearchFolding.initialConsonantProjection(bytes))
        XCTAssertEqual(String(decoding: projection, as: UTF8.self), "aㄱㅁb")
        XCTAssertEqual(projection.count, bytes.count)
        XCTAssertNil(SearchFolding.initialConsonantProjection(Array("plain".utf8)))
    }

    func testDigitRunsDropSeparatorsButKeepNumbersApart() {
        func runs(_ text: String) -> String {
            String(decoding: SearchFolding.digitRuns(SearchFolding.foldedBytes(text)), as: UTF8.self)
        }
        XCTAssertEqual(runs("4242-4242 4242.4242"), "4242424242424242")
        XCTAssertEqual(runs("(02) 1234–5678"), "0212345678")
        XCTAssertEqual(runs("１２３"), "123", "fullwidth digits")
        XCTAssertEqual(runs("Room 12, floor 34"), "12\u{1F}34")
    }

    func testFindHonoursStartOffset() {
        let hay = Array("abcabc".utf8)
        XCTAssertEqual(SearchFolding.find(Array("abc".utf8), in: hay), 0)
        XCTAssertEqual(SearchFolding.find(Array("abc".utf8), in: hay, from: 1), 3)
        XCTAssertNil(SearchFolding.find(Array("abc".utf8), in: hay, from: 4))
        XCTAssertNil(SearchFolding.find([], in: hay))
    }

    // MARK: - Parsing

    private func texts(_ query: VaultSearchQuery) -> [String] {
        query.terms.map { String(decoding: $0.text.bytes, as: UTF8.self) }
    }

    func testWordsAreSeparateTermsAndPhrasesStayTogether() {
        XCTAssertEqual(texts(VaultSearchQuery("  GitHub   work ")), ["github", "work"])
        XCTAssertEqual(texts(VaultSearchQuery("\"bank of korea\" seoul")), ["bank of korea", "seoul"])
        XCTAssertEqual(texts(VaultSearchQuery("“Smart Quotes” 「東京 駅」")), ["smart quotes", "東京 駅"])
        XCTAssertEqual(texts(VaultSearchQuery("\"unclosed phrase")), ["unclosed phrase"])
        XCTAssertTrue(VaultSearchQuery("   ").isEmpty)
        XCTAssertTrue(VaultSearchQuery("\"\"").isEmpty)
    }

    func testKnownOperatorsBecomeFilters() {
        let query = VaultSearchQuery("type:card folder:\"Work 2\" url:github user:octo has:otp has:passkey has:files is:fav is:shared")
        XCTAssertTrue(query.terms.isEmpty)
        XCTAssertEqual(query.filters.count, 9)
        XCTAssertEqual(query.filters[1], .folder(VaultSearchQuery.Needle("work 2")!))
        XCTAssertTrue(query.filters.contains(.has(.oneTimeCode)))
        XCTAssertTrue(query.filters.contains(.has(.passkey)))
        XCTAssertTrue(query.filters.contains(.has(.attachment)))
        XCTAssertTrue(query.filters.contains(.flag(.favorite)))
        XCTAssertTrue(query.filters.contains(.flag(.shared)))
        XCTAssertEqual(VaultSearchQuery("TYPE:Login").filters, [.type(VaultSearchQuery.Needle("login")!)])
    }

    func testTagOperatorKeepsNestedPathsAndQuotedNames() throws {
        XCTAssertEqual(VaultSearchQuery("tag:Work/Clients").filters, [.tag(try XCTUnwrap(VaultSearchQuery.Needle("work/clients")))])
        let quoted = VaultSearchQuery("tag:\"Home Stuff\" bank")
        XCTAssertEqual(quoted.filters, [.tag(try XCTUnwrap(VaultSearchQuery.Needle("Home Stuff")))])
        XCTAssertEqual(texts(quoted), ["bank"])
        guard case .tag(let needle)? = VaultSearchQuery("tag:Café").filters.first else { return XCTFail("tag filter") }
        XCTAssertEqual(needle.text, "Café", "the typed spelling is kept for tag matching")
        XCTAssertEqual(texts(VaultSearchQuery("tag:")), ["tag:"], "no value is text")
    }

    func testUnknownOperatorsAndValuesAreText() {
        XCTAssertEqual(texts(VaultSearchQuery("note:x has:cake is:nice https://a.example")),
                       ["note:x", "has:cake", "is:nice", "https://a.example"])
        XCTAssertTrue(VaultSearchQuery("note:x").filters.isEmpty)
        XCTAssertEqual(texts(VaultSearchQuery("\"type:card\"")), ["type:card"], "a quoted operator is text")
        XCTAssertEqual(texts(VaultSearchQuery("type:")), ["type:"], "an operator without a value is text")
    }

    func testNumberWordsMergeIntoOneNumber() throws {
        let query = VaultSearchQuery("visa 4242 4242")
        XCTAssertEqual(texts(query), ["visa", "4242 4242"])
        let number = try XCTUnwrap(query.terms.last)
        XCTAssertEqual(number.parts.count, 2)
        XCTAssertEqual(number.digits, [Array("42424242".utf8)])
        XCTAssertEqual(VaultSearchQuery("12").terms.first?.digits, [], "too short to search without separators")
        XCTAssertEqual(VaultSearchQuery("\"4242\" 4242").terms.count, 2, "a quoted number is not merged")
    }

    func testInternationalNumbersAlsoSearchTheirNationalForms() throws {
        let term = try XCTUnwrap(VaultSearchQuery("+82 10-1234-5678").terms.first)
        let forms = term.digits.map { String(decoding: $0, as: UTF8.self) }
        XCTAssertEqual(forms, ["821012345678", "1012345678", "01012345678"])
    }

    func testInitialConsonantNeedleKeepsItsSyllables() throws {
        let needle = try XCTUnwrap(VaultSearchQuery.Needle("국ㅁ"))
        XCTAssertEqual(needle.initials.map { String(decoding: $0, as: UTF8.self) }, "ㄱㅁ")
        XCTAssertEqual(needle.syllables, [0..<3])
        XCTAssertNil(VaultSearchQuery.Needle("국민")?.initials, "full syllables search the text directly")
    }

    func testTermsAreCappedForTheConcealedMask() {
        let words = (0..<80).map { "w\($0)" }.joined(separator: " ")
        XCTAssertEqual(VaultSearchQuery(words).terms.count, VaultSearchQuery.maxTerms)
    }
}
