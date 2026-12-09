// SPDX-License-Identifier: Apache-2.0
//
//  Share.swift
//  QuorumPonyCore
//
//  A single QuorumPony share ("QPS1"). This is the unit that becomes a QR
//  code, a printed card, or an armored string.
//
//  Layout:
//
//      magic       "QPS1"                               4 bytes
//      version     0x01                                 1 byte
//      setID       random, identical across one split   16 bytes
//      threshold   K                                    1 byte
//      total       N                                    1 byte
//      index       x-coordinate, 1...N                  1 byte
//      payloadLen  uint16 big-endian                    2 bytes
//      payload     y-values, one per wrapped byte       payloadLen bytes
//      checksum    SHA-256(everything above)[0..<4]     4 bytes
//
//  The `setID` lets the app group shares from one split and refuse to mix
//  shares from two different backups. The 4-byte checksum is a corruption /
//  typo guard (Concern A); it is intentionally a checksum, not an
//  authenticated MAC — see the threat model in README.
//

import Foundation

public struct Share: Equatable {
    static let magic: [UInt8] = Array("QPS1".utf8)
    static let version: UInt8 = 1
    static let headerFixedSize = 4 + 1 + 16 + 1 + 1 + 1 + 2   // before payload
    static let checksumSize = 4

    /// 16-byte identifier shared by every share produced in one split.
    public let setID: Data
    /// Number of shares required to reconstruct (K).
    public let threshold: Int
    /// Total number of shares produced (N).
    public let total: Int
    /// This share's x-coordinate, 1...N.
    public let index: Int
    /// The full QPS1 blob (used for the QR form).
    public let rawData: Data

    /// y-values, one per wrapped-plaintext byte. Internal to the module.
    let payload: [UInt8]

    /// Parse and verify a raw QPS1 blob.
    public init(rawData: Data) throws {
        let bytes = [UInt8](rawData)
        guard bytes.count >= Share.headerFixedSize + Share.checksumSize else {
            throw QuorumError.invalidShareData
        }
        guard Array(bytes[0..<4]) == Share.magic else { throw QuorumError.invalidShareData }
        guard bytes[4] == Share.version else { throw QuorumError.invalidShareData }

        let setIDBytes = Array(bytes[5..<21])
        let k = Int(bytes[21])
        let n = Int(bytes[22])
        let idx = Int(bytes[23])
        let payloadLen = Int(readBigEndianUInt16(bytes, at: 24))

        let headerEnd = 26 + payloadLen
        guard headerEnd + Share.checksumSize == bytes.count else {
            throw QuorumError.invalidShareData
        }

        let head = Array(bytes[0..<headerEnd])
        let providedChecksum = Array(bytes[headerEnd...])
        let computed = Array([UInt8](SHA256Hash.digest(Data(head)))[0..<4])
        guard constantTimeEqual(computed, providedChecksum) else {
            throw QuorumError.shareChecksumFailed
        }

        self.setID = Data(setIDBytes)
        self.threshold = k
        self.total = n
        self.index = idx
        self.payload = Array(bytes[26..<headerEnd])
        self.rawData = rawData
    }

    /// Internal constructor used by `Quorum.split`. Builds the framed blob
    /// and its checksum from already-validated components.
    init(setID: [UInt8], threshold: Int, total: Int, index: Int, payload: [UInt8]) {
        var head: [UInt8] = Share.magic
        head.append(Share.version)
        head.append(contentsOf: setID)
        head.append(UInt8(threshold))
        head.append(UInt8(total))
        head.append(UInt8(index))
        head.append(contentsOf: bigEndianBytes(UInt16(payload.count)))
        head.append(contentsOf: payload)

        let checksum = Array([UInt8](SHA256Hash.digest(Data(head)))[0..<4])
        var raw = head
        raw.append(contentsOf: checksum)

        self.setID = Data(setID)
        self.threshold = threshold
        self.total = total
        self.index = index
        self.payload = payload
        self.rawData = Data(raw)
    }

    // MARK: - Encodings

    /// Crockford base32, grouped — for printed cards and hand entry.
    public func armored() -> String {
        return Base32.encode([UInt8](rawData))
    }

    /// Dense form for QR codes.
    public func qrPayload() -> String {
        return rawData.base64EncodedString()
    }

    /// Parse a share from its armored (Crockford base32) form.
    public static func parse(armored: String) throws -> Share {
        let bytes = try Base32.decode(armored)
        return try Share(rawData: Data(bytes))
    }

    /// Parse a share from its base64 (QR) form.
    public static func parse(qrPayload: String) throws -> Share {
        guard let data = Data(base64Encoded: qrPayload) else {
            throw QuorumError.invalidShareData
        }
        return try Share(rawData: data)
    }
}
