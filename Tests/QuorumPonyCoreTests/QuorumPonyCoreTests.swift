// SPDX-License-Identifier: Apache-2.0
//
//  QuorumPonyCoreTests.swift
//

import XCTest
@testable import QuorumPonyCore

final class QuorumPonyCoreTests: XCTestCase {

    // MARK: GF(256)

    func testFieldInverse() {
        for a in 1...255 {
            let ua = UInt8(a)
            XCTAssertEqual(GF256.mul(ua, GF256.inv(ua)), 1, "a=\(a)")
        }
    }

    func testFieldMulIdentityAndZero() {
        for a in 0...255 {
            XCTAssertEqual(GF256.mul(UInt8(a), 1), UInt8(a))
            XCTAssertEqual(GF256.mul(UInt8(a), 0), 0)
        }
    }

    // MARK: Round trip

    func testRoundTripAllSubsets() throws {
        let cases: [(Data, Int, Int)] = [
            (Data("hello world".utf8), 2, 3),
            (Data(), 2, 3),
            (Data("A".utf8), 1, 1),
            (Data(0..<32), 3, 5),
            (Data(repeating: 0x78, count: 47), 4, 6),
            (Data(repeating: 0x5A, count: 64), 5, 5),
        ]
        for (secret, k, n) in cases {
            let shares = try Quorum.split(secret: secret, threshold: k, total: n)
            for combo in combinations(Array(0..<n), choose: k) {
                let subset = combo.map { shares[$0] }
                XCTAssertEqual(try Quorum.combine(shares: subset), secret,
                               "secret=\(secret as NSData) k=\(k) n=\(n) combo=\(combo)")
            }
        }
    }

    func testReorderedSharesReconstruct() throws {
        let secret = Data("order independence".utf8)
        let shares = try Quorum.split(secret: secret, threshold: 3, total: 5)
        let picked = [shares[4], shares[0], shares[2]]
        XCTAssertEqual(try Quorum.combine(shares: picked), secret)
    }

    // MARK: Error paths

    func testInvalidThreshold() {
        XCTAssertThrowsError(try Quorum.split(secret: Data([1]), threshold: 4, total: 3)) {
            XCTAssertEqual($0 as? QuorumError, .invalidThreshold)
        }
    }

    func testInsufficientShares() throws {
        let shares = try Quorum.split(secret: Data("x".utf8), threshold: 3, total: 5)
        XCTAssertThrowsError(try Quorum.combine(shares: Array(shares.prefix(2)))) {
            XCTAssertEqual($0 as? QuorumError, .insufficientShares)
        }
    }

    func testCorruptedShareFailsChecksum() throws {
        let shares = try Quorum.split(secret: Data("damage me".utf8), threshold: 2, total: 3)
        var bytes = [UInt8](shares[0].rawData)
        bytes[30] ^= 0xFF
        XCTAssertThrowsError(try Share(rawData: Data(bytes))) {
            XCTAssertEqual($0 as? QuorumError, .shareChecksumFailed)
        }
    }

    func testMismatchedSet() throws {
        let a = try Quorum.split(secret: Data("one".utf8), threshold: 2, total: 3)
        let b = try Quorum.split(secret: Data("two".utf8), threshold: 2, total: 3)
        XCTAssertThrowsError(try Quorum.combine(shares: [a[0], b[1]])) {
            XCTAssertEqual($0 as? QuorumError, .mismatchedSet)
        }
    }

    func testDuplicateIndex() throws {
        let shares = try Quorum.split(secret: Data("dup".utf8), threshold: 2, total: 3)
        XCTAssertThrowsError(try Quorum.combine(shares: [shares[0], shares[0]])) {
            XCTAssertEqual($0 as? QuorumError, .duplicateShareIndex)
        }
    }

    func testGarbageShareData() {
        XCTAssertThrowsError(try Share(rawData: Data([0, 1, 2, 3]))) {
            XCTAssertEqual($0 as? QuorumError, .invalidShareData)
        }
    }

    // MARK: Encodings

    func testArmoredRoundTrip() throws {
        let shares = try Quorum.split(secret: Data(0..<40), threshold: 3, total: 5)
        for s in shares {
            let restored = try Share.parse(armored: s.armored())
            XCTAssertEqual(restored.rawData, s.rawData)
        }
    }

    func testArmoredIsCaseInsensitiveAndAmbiguityTolerant() throws {
        let shares = try Quorum.split(secret: Data("typeable".utf8), threshold: 2, total: 3)
        let armored = shares[0].armored()
        // lowercasing must not change the decoded bytes
        let restored = try Share.parse(armored: armored.lowercased())
        XCTAssertEqual(restored.rawData, shares[0].rawData)
    }

    func testQRRoundTrip() throws {
        let shares = try Quorum.split(secret: Data(0..<20), threshold: 2, total: 4)
        for s in shares {
            let restored = try Share.parse(qrPayload: s.qrPayload())
            XCTAssertEqual(restored.rawData, s.rawData)
        }
    }

    func testEndToEndViaArmored() throws {
        let secret = Data("recover me from cards".utf8)
        let shares = try Quorum.split(secret: secret, threshold: 3, total: 5)
        let cards = shares.map { $0.armored() }
        let chosen = [cards[1], cards[3], cards[4]]
        let parsed = try chosen.map { try Share.parse(armored: $0) }
        XCTAssertEqual(try Quorum.combine(shares: parsed), secret)
    }

    // MARK: Helpers

    private func combinations(_ items: [Int], choose k: Int) -> [[Int]] {
        if k == 0 { return [[]] }
        if items.count < k { return [] }
        guard let first = items.first else { return [] }
        let rest = Array(items.dropFirst())
        let withFirst = combinations(rest, choose: k - 1).map { [first] + $0 }
        let withoutFirst = combinations(rest, choose: k)
        return withFirst + withoutFirst
    }
}
