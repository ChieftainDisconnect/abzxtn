// SPDX-License-Identifier: Apache-2.0
//
//  Quorum.swift
//  QuorumPonyCore
//
//  Shamir's Secret Sharing over GF(2^8): split a secret into N shares such
//  that any K reconstruct it and any K-1 reveal nothing about it.
//
//  The secret is first wrapped in the QPW1 envelope (see Envelope.swift),
//  then each byte of the wrapped blob is shared independently with its own
//  random degree-(K-1) polynomial whose constant term is that byte.
//

import Foundation

public enum Quorum {

    // MARK: - Public API

    /// Split `secret` into `total` shares, any `threshold` of which
    /// reconstruct it. Uses the system CSPRNG.
    public static func split(secret: Data, threshold: Int, total: Int) throws -> [Share] {
        var rng = SystemRandomSource()
        return try split(secret: secret, threshold: threshold, total: total, using: &rng)
    }

    /// Reconstruct the secret from `shares`. Requires at least `threshold`
    /// distinct shares from the same split.
    public static func combine(shares: [Share]) throws -> Data {
        guard let first = shares.first else { throw QuorumError.insufficientShares }

        let setID = first.setID
        for s in shares where s.setID != setID { throw QuorumError.mismatchedSet }

        let indices = shares.map { $0.index }
        if Set(indices).count != indices.count { throw QuorumError.duplicateShareIndex }

        let k = first.threshold
        guard shares.count >= k else { throw QuorumError.insufficientShares }

        let use = Array(shares.prefix(k))
        let payloadLen = use[0].payload.count
        for s in use where s.payload.count != payloadLen {
            throw QuorumError.reconstructionFailed
        }

        let xs = use.map { UInt8($0.index) }
        var wrapped = [UInt8](repeating: 0, count: payloadLen)

        for j in 0..<payloadLen {
            var acc: UInt8 = 0
            for i in 0..<k {
                let xi = xs[i]
                let yi = use[i].payload[j]
                // Lagrange basis L_i(0) = prod_{m != i} x_m / (x_i - x_m).
                // In GF(2^8): -x_m = x_m and x_i - x_m = x_i ^ x_m.
                var num: UInt8 = 1
                var den: UInt8 = 1
                for m in 0..<k where m != i {
                    let xm = xs[m]
                    num = GF256.mul(num, xm)
                    den = GF256.mul(den, xi ^ xm)
                }
                let li = GF256.mul(num, GF256.inv(den))
                acc ^= GF256.mul(yi, li)
            }
            wrapped[j] = acc
        }

        let secret = try Envelope.unwrap(wrapped)
        return Data(secret)
    }

    // MARK: - Testing seam (deterministic randomness)

    /// Split using a caller-provided randomness source. Production code uses
    /// the `split(secret:threshold:total:)` overload; this exists so tests
    /// and cross-implementation vectors can inject a deterministic source.
    ///
    /// Randomness consumption order (must match every port):
    ///   1. setID — 16 bytes
    ///   2. envelope padding — drawn inside `Envelope.wrap`
    ///   3. for each wrapped byte j: (K-1) coefficient bytes
    static func split<R: RandomSource>(
        secret: Data,
        threshold: Int,
        total: Int,
        using rng: inout R
    ) throws -> [Share] {
        guard threshold >= 1, total >= 1, threshold <= total, total <= 255 else {
            throw QuorumError.invalidThreshold
        }

        let setID = [UInt8](rng.nextBytes(16))                 // 1
        let wrapped = Envelope.wrap(secret: [UInt8](secret), rng: &rng)  // 2
        let length = wrapped.count

        var payloads = [[UInt8]](repeating: [UInt8](repeating: 0, count: length), count: total)

        for j in 0..<length {
            let coeffs = threshold > 1 ? [UInt8](rng.nextBytes(threshold - 1)) : []  // 3
            for si in 0..<total {
                let x = UInt8(si + 1)
                var y = wrapped[j]
                var xp: UInt8 = 1
                for c in coeffs {
                    xp = GF256.mul(xp, x)
                    y ^= GF256.mul(c, xp)
                }
                payloads[si][j] = y
            }
        }

        return (0..<total).map { si in
            Share(setID: setID, threshold: threshold, total: total,
                  index: si + 1, payload: payloads[si])
        }
    }
}
