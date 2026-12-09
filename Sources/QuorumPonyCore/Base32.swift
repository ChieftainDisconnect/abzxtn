// SPDX-License-Identifier: Apache-2.0
//
//  Base32.swift
//  QuorumPonyCore
//
//  Crockford base32 for the printable / typeable share form. The alphabet
//  excludes I, L, O, and U, and decoding maps the look-alikes I/L -> 1 and
//  O -> 0, so a share re-keyed by hand off a paper card a year later does not
//  fight 0-vs-O or 1-vs-I. The dense QR form uses base64 instead; both encode
//  the same `rawData`.
//

import Foundation

enum Base32 {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ".utf8)

    private static let decodeTable: [UInt8: UInt8] = {
        var table: [UInt8: UInt8] = [:]
        for (i, c) in alphabet.enumerated() { table[c] = UInt8(i) }
        // Crockford normalization
        table[UInt8(ascii: "I")] = 1
        table[UInt8(ascii: "L")] = 1
        table[UInt8(ascii: "O")] = 0
        return table
    }()

    /// Encode bytes, grouping every `group` characters with a hyphen for
    /// readability. Pass group = 0 for an ungrouped string.
    static func encode(_ data: [UInt8], group: Int = 5) -> String {
        var bits: UInt32 = 0
        var nbits = 0
        var chars: [UInt8] = []
        for byte in data {
            bits = (bits << 8) | UInt32(byte)
            nbits += 8
            while nbits >= 5 {
                nbits -= 5
                chars.append(alphabet[Int((bits >> UInt32(nbits)) & 0x1F)])
            }
        }
        if nbits > 0 {
            chars.append(alphabet[Int((bits << UInt32(5 - nbits)) & 0x1F)])
        }
        let raw = String(decoding: chars, as: UTF8.self)
        guard group > 0 else { return raw }
        var grouped: [Substring] = []
        var idx = raw.startIndex
        while idx < raw.endIndex {
            let end = raw.index(idx, offsetBy: group, limitedBy: raw.endIndex) ?? raw.endIndex
            grouped.append(raw[idx..<end])
            idx = end
        }
        return grouped.joined(separator: "-")
    }

    /// Decode a (possibly grouped, possibly lowercase) Crockford string.
    static func decode(_ string: String) throws -> [UInt8] {
        let normalized = string.uppercased()
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "\n", with: "")
        var bits: UInt32 = 0
        var nbits = 0
        var out: [UInt8] = []
        for scalar in normalized.utf8 {
            guard let v = decodeTable[scalar] else { throw QuorumError.invalidShareData }
            bits = (bits << 5) | UInt32(v)
            nbits += 5
            if nbits >= 8 {
                nbits -= 8
                out.append(UInt8((bits >> UInt32(nbits)) & 0xFF))
            }
        }
        return out
    }
}
