// SPDX-License-Identifier: Apache-2.0
//
//  VectorTests.swift
//
//  Pins this implementation byte-for-byte against the canonical vectors in
//  Resources/test_vectors.json. The Kotlin port must verify against the same
//  file. If these pass on every platform, the implementations interoperate;
//  if a port diverges, the failing vector pinpoints where.
//

import XCTest
@testable import QuorumPonyCore

final class VectorTests: XCTestCase {

    struct Vectors: Decodable {
        struct KAT: Decodable { let input: String; let digest: String }
        struct Vector: Decodable {
            struct Input: Decodable {
                let secretHex: String
                let threshold: Int
                let total: Int
                let seedHex: String
            }
            struct ShareVec: Decodable {
                let index: Int
                let rawHex: String
                let base64: String
                let armored: String
            }
            let name: String
            let input: Input
            let setIDHex: String
            let wrappedHex: String
            let shares: [ShareVec]
        }
        let sha256_kat: KAT
        let vectors: [Vector]
    }

    func loadVectors() throws -> Vectors {
        guard let url = Bundle.module.url(forResource: "test_vectors", withExtension: "json") else {
            XCTFail("test_vectors.json not found in test bundle"); throw QuorumError.invalidShareData
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(Vectors.self, from: data)
    }

    func testSHA256KnownAnswer() throws {
        let v = try loadVectors()
        let digest = SHA256Hash.digest(Data(v.sha256_kat.input.utf8))
        XCTAssertEqual(hex(digest), v.sha256_kat.digest)
    }

    func testSplitMatchesVectorsByteForByte() throws {
        let v = try loadVectors()
        for vec in v.vectors {
            var rng = SeededRandomSource(seed: try data(hex: vec.input.seedHex))
            let secret = try data(hex: vec.input.secretHex)
            let shares = try Quorum.split(secret: secret,
                                          threshold: vec.input.threshold,
                                          total: vec.input.total,
                                          using: &rng)
            XCTAssertEqual(shares.count, vec.shares.count, vec.name)
            for (i, expected) in vec.shares.enumerated() {
                let got = shares[i]
                XCTAssertEqual(got.index, expected.index, "\(vec.name) share \(i) index")
                XCTAssertEqual(hex(got.rawData), expected.rawHex, "\(vec.name) share \(i) raw")
                XCTAssertEqual(got.qrPayload(), expected.base64, "\(vec.name) share \(i) base64")
                XCTAssertEqual(got.armored(), expected.armored, "\(vec.name) share \(i) armored")
            }
        }
    }

    func testCombineFromVectorsRecoversSecret() throws {
        let v = try loadVectors()
        for vec in v.vectors {
            let secret = try data(hex: vec.input.secretHex)
            let parsed = try vec.shares.map { try Share(rawData: try data(hex: $0.rawHex)) }
            // first K
            let firstK = Array(parsed.prefix(vec.input.threshold))
            XCTAssertEqual(try Quorum.combine(shares: firstK), secret, "\(vec.name) firstK")
            // a different K-subset (last K) when N > K
            if vec.input.total > vec.input.threshold {
                let lastK = Array(parsed.suffix(vec.input.threshold))
                XCTAssertEqual(try Quorum.combine(shares: lastK), secret, "\(vec.name) lastK")
            }
        }
    }

    // MARK: hex helpers

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private func data(hex: String) throws -> Data {
        var bytes = [UInt8]()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let b = UInt8(hex[idx..<next], radix: 16) else {
                throw QuorumError.invalidShareData
            }
            bytes.append(b)
            idx = next
        }
        return Data(bytes)
    }
}
