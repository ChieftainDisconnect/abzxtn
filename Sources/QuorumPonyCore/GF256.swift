// SPDX-License-Identifier: Apache-2.0
//
//  GF256.swift
//  QuorumPonyCore
//
//  Arithmetic in GF(2^8) using the AES reduction polynomial 0x11B
//  (x^8 + x^4 + x^3 + x + 1).
//
//  Multiplication is constant-time: no data-dependent branches and no
//  table lookups, so it does not leak operand values through cache or
//  branch-timing side channels. This is deliberate — the core is public
//  and meant to be audited, and a split happens exactly once, so the
//  small speed cost of avoiding log/exp tables is irrelevant here.
//

import Foundation

enum GF256 {

    /// Constant-time multiply in GF(2^8).
    @inline(__always)
    static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a
        var b = b
        var p: UInt8 = 0
        for _ in 0..<8 {
            // mask = 0xFF if low bit of b is set, else 0x00
            let addMask = UInt8(0) &- (b & 1)
            p ^= a & addMask
            // hiMask = 0xFF if high bit of a is set, else 0x00
            let hiMask = UInt8(0) &- (a >> 7)
            a = a &<< 1
            a ^= 0x1B & hiMask
            b = b &>> 1
        }
        return p
    }

    /// Constant-time exponentiation by a fixed exponent (square-and-multiply).
    /// The multiply runs every iteration and the result is selected with a
    /// mask, so the timing does not depend on `a`.
    @inline(__always)
    static func pow(_ a: UInt8, _ exponent: UInt8) -> UInt8 {
        var result: UInt8 = 1
        var base = a
        var e = exponent
        for _ in 0..<8 {
            let selMask = UInt8(0) &- (e & 1)
            let multiplied = mul(result, base)
            result = (multiplied & selMask) | (result & ~selMask)
            base = mul(base, base)
            e &>>= 1
        }
        return result
    }

    /// Multiplicative inverse in GF(2^8): a^(254) = a^(-1), since the
    /// multiplicative group has order 255 (a^255 = 1 for a != 0).
    /// inv(0) is not defined; callers guarantee a nonzero argument by
    /// requiring distinct, nonzero share indices.
    @inline(__always)
    static func inv(_ a: UInt8) -> UInt8 {
        return pow(a, 254)
    }
}
