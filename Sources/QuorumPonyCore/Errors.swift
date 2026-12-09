// SPDX-License-Identifier: Apache-2.0
//
//  Errors.swift
//  QuorumPonyCore
//
//  Errors map one-to-one onto user-facing copy. The two-layer integrity
//  design is what lets the app distinguish "this one share is damaged"
//  (shareChecksumFailed, Concern A — detectable the instant a share is
//  scanned) from "the assembled set does not reconstruct a valid secret"
//  (reconstructionFailed, Concern B — only knowable after combining K).
//

import Foundation

public enum QuorumError: Error, Equatable {
    /// threshold (K) exceeds total (N), or values are out of the 1...255 range.
    case invalidThreshold
    /// Bytes are not a well-formed QuorumPony share (bad magic, version, or length).
    case invalidShareData
    /// A single share's checksum failed: it is corrupted or mistyped. (Concern A)
    case shareChecksumFailed
    /// Shares come from different backups (their set identifiers differ).
    case mismatchedSet
    /// Fewer than K distinct shares were supplied.
    case insufficientShares
    /// The same share index was supplied more than once.
    case duplicateShareIndex
    /// K shares were combined but the recovered secret failed its envelope
    /// hash: the set does not form a valid backup. (Concern B)
    case reconstructionFailed
}

extension QuorumError {
    /// Suggested user-facing message. The app may localize or override these.
    public var message: String {
        switch self {
        case .invalidThreshold:    return "Threshold can't exceed the number of shares."
        case .invalidShareData:    return "This doesn't look like a QuorumPony share."
        case .shareChecksumFailed: return "This share looks damaged — re-scan or re-type it."
        case .mismatchedSet:       return "These shares are from different backups."
        case .insufficientShares:  return "You need more shares to recover this secret."
        case .duplicateShareIndex: return "You added the same share twice."
        case .reconstructionFailed: return "These shares don't form a valid backup."
        }
    }
}
