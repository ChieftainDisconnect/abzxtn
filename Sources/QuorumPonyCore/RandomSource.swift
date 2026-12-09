// SPDX-License-Identifier: Apache-2.0
//
//  RandomSource.swift
//  QuorumPonyCore
//
//  Randomness is injected so that production uses the system CSPRNG while
//  tests can use a deterministic source to reproduce the committed test
//  vectors. Real splits MUST use `SystemRandomSource`.
//

import Foundation
import Security

#if canImport(CryptoKit)
import CryptoKit
#endif

/// A source of bytes used during splitting (for the random polynomial
/// coefficients, the set identifier, and the envelope padding).
public protocol RandomSource {
    /// Returns exactly `count` bytes.
    mutating func nextBytes(_ count: Int) -> Data
}

/// Production randomness backed by the platform CSPRNG (SecRandomCopyBytes).
public struct SystemRandomSource: RandomSource {
    public init() {}

    public func nextBytes(_ count: Int) -> Data {
        if count == 0 { return Data() }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed (\(status))")
        return Data(bytes)
    }
}

/// Deterministic randomness for tests and cross-implementation vectors.
///
/// Defines a continuous keystream as the concatenation of
/// `SHA256(seed || counter_be64)` for counter = 0, 1, 2, …, with bytes
/// served sequentially. Any implementation (Swift, Kotlin, the Python
/// reference) that follows this definition produces identical output, which
/// is what makes the vectors reproducible across platforms.
///
/// This is NOT a CSPRNG and must never be used for real key splitting.
public struct SeededRandomSource: RandomSource {
    private let seed: Data
    private var counter: UInt64 = 0
    private var buffer: Data = Data()

    public init(seed: Data) {
        self.seed = seed
    }

    public mutating func nextBytes(_ count: Int) -> Data {
        while buffer.count < count {
            var input = seed
            withUnsafeBytes(of: counter.bigEndian) { input.append(contentsOf: $0) }
            buffer.append(Self.sha256(input))
            counter &+= 1
        }
        let out = Data(buffer.prefix(count))
        buffer.removeFirst(count)
        return out
    }

    private static func sha256(_ data: Data) -> Data {
        #if canImport(CryptoKit)
        return Data(SHA256.hash(data: data))
        #else
        fatalError("SHA-256 unavailable: CryptoKit required")
        #endif
    }
}
