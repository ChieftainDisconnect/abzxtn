// SPDX-License-Identifier: Apache-2.0
//
//  Envelope.swift
//  QuorumPonyCore
//
//  The "QPW1" envelope is the blob that actually gets Shamir-split. It adds
//  two things on top of the raw secret:
//
//    * an explicit length, so padding can be stripped cleanly on recovery; and
//    * a SHA-256 of (magic || length || secret), placed INSIDE the wrapped
//      blob so it is protected by the secret sharing itself and only revealed
//      once K shares are combined.
//
//  Layout (the bytes that are split, one Shamir polynomial per byte):
//
//      magic      "QPW1"                                   4 bytes
//      secretLen  uint32 big-endian                        4 bytes
//      secret     secretLen bytes
//      pad        random, to the next 16-byte boundary
//      hash       SHA-256(magic || secretLen || secret)   32 bytes
//
//  Padding to a 16-byte boundary means the split leaks the secret length only
//  to 16-byte granularity rather than exactly. The hash is the "envelope"
//  integrity check (Concern B): after combining, it confirms the assembled
//  set of shares reconstructed the original secret.
//

import Foundation

#if canImport(CryptoKit)
import CryptoKit
#endif

enum SHA256Hash {
    static func digest(_ data: Data) -> Data {
        #if canImport(CryptoKit)
        return Data(SHA256.hash(data: data))
        #else
        fatalError("SHA-256 unavailable: CryptoKit required")
        #endif
    }
}

enum Envelope {
    static let magic: [UInt8] = Array("QPW1".utf8)

    /// Wrap a secret into the QPW1 blob, drawing pad bytes from `rng`.
    static func wrap<R: RandomSource>(secret: [UInt8], rng: inout R) -> [UInt8] {
        let secretLen = UInt32(secret.count)
        var header: [UInt8] = magic
        header.append(contentsOf: bigEndianBytes(secretLen))
        header.append(contentsOf: secret)                 // 8 + secretLen bytes

        let padLen = (16 - (header.count % 16)) % 16
        let pad = padLen > 0 ? [UInt8](rng.nextBytes(padLen)) : []

        var hashInput: [UInt8] = magic
        hashInput.append(contentsOf: bigEndianBytes(secretLen))
        hashInput.append(contentsOf: secret)
        let hash = [UInt8](SHA256Hash.digest(Data(hashInput)))

        var out = header
        out.append(contentsOf: pad)
        out.append(contentsOf: hash)
        return out                                        // multiple of 16
    }

    /// Verify and strip the QPW1 envelope, returning the original secret.
    /// Throws `.reconstructionFailed` if the blob is malformed or the hash
    /// does not match (Concern B).
    static func unwrap(_ blob: [UInt8]) throws -> [UInt8] {
        guard blob.count >= 8 + 32 else { throw QuorumError.reconstructionFailed }
        guard Array(blob[0..<4]) == magic else { throw QuorumError.reconstructionFailed }

        let secretLen = Int(readBigEndianUInt32(blob, at: 4))
        guard 8 + secretLen <= blob.count - 32 else { throw QuorumError.reconstructionFailed }

        let secret = Array(blob[8..<(8 + secretLen)])
        let expected = [UInt8](SHA256Hash.digest(Data(blob[0..<(8 + secretLen)])))
        let actual = Array(blob[(blob.count - 32)...])
        guard constantTimeEqual(expected, actual) else { throw QuorumError.reconstructionFailed }
        return secret
    }
}

// MARK: - Byte helpers

@inline(__always)
func bigEndianBytes(_ value: UInt32) -> [UInt8] {
    return [
        UInt8((value >> 24) & 0xFF),
        UInt8((value >> 16) & 0xFF),
        UInt8((value >> 8) & 0xFF),
        UInt8(value & 0xFF)
    ]
}

@inline(__always)
func readBigEndianUInt32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
    return (UInt32(bytes[offset]) << 24)
         | (UInt32(bytes[offset + 1]) << 16)
         | (UInt32(bytes[offset + 2]) << 8)
         | UInt32(bytes[offset + 3])
}

@inline(__always)
func bigEndianBytes(_ value: UInt16) -> [UInt8] {
    return [UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
}

@inline(__always)
func readBigEndianUInt16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
    return (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
}

/// Length-independent constant-time comparison for fixed-size digests.
@inline(__always)
func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count { diff |= a[i] ^ b[i] }
    return diff == 0
}
