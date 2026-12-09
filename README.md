> 📊 **free trading signals — daily picks** · [daily picks](https://194-242-56-10.sslip.io/m/gh)

# QuorumPonyCore

Shamir's Secret Sharing for the QuorumPony app and a standalone, auditable Swift library. Split a secret into `N` shares so that any `K` of them reconstruct it, while any `K-1` reveal nothing. You can reconstruct from any `K`.

It is part of the Pony family (PGPony, AgePony, RelayPony). As with the other cores, it is public and Apache-2.0 so the cryptography can be inspected: the claim is "the math is the same code that's on GitHub," and that only means something if the code is actually here to read.

Zero external dependencies. SHA-256 comes from CryptoKit on Apple platforms.

## Usage

```swift
import QuorumPonyCore

// Split: any 3 of 5 shares recover the secret.
let secret = Data("my age private key".utf8)
let shares = try Quorum.split(secret: secret, threshold: 3, total: 5)

// Hand each share out as a QR code, a printed card, or armored text.
for share in shares {
    let card = share.armored()     // Crockford base32, grouped, hand-typeable
    let qr   = share.qrPayload()   // dense base64 for QR
}

// Recover from any 3.
let collected: [Share] = [ /* parse 3 shares back in */ ]
let recovered = try Quorum.combine(shares: collected)

// Parsing shares back from their printed / scanned forms:
let fromCard = try Share.parse(armored: "...")
let fromQR   = try Share.parse(qrPayload: "...")
```

Errors live in `QuorumError`; each has a `.message` suitable for display.

## How it works

The secret is first placed in a small envelope. Then each byte of the wrapped blob is shared using its own random degree-`(K-1)` polynomial over GF(2^8), with that byte as the constant term. Reconstruction uses Lagrange interpolation at `x = 0`.

### Two integrity layers, on purpose

A single hash over the recovered secret can only tell you that the final result is wrong; it cannot tell you which share caused it. That is why there are two checks:

- **Per-share checksum (Concern A).** Every share carries a 4-byte checksum, so as soon as a share is scanned or typed, the app can report whether it is intact or damaged before any reconstruction. This is what allows the UI to say "share 3 is bad, re-scan it" (`shareChecksumFailed`).
- **Envelope hash (Concern B).** After `K` shares are combined, the recovered plaintext is checked against a SHA-256 hash carried inside the wrapped blob. That catches a consistent-looking but wrong set of shares instead of silently returning garbage (`reconstructionFailed`).

### Wrapped plaintext (QPW1) — the bytes that get split

```
magic      "QPW1"                                  4 bytes
secretLen  uint32 big-endian                       4 bytes
secret     secretLen bytes
pad        random, to the next 16-byte boundary
hash       SHA-256(magic || secretLen || secret)  32 bytes
```

The hash lives inside the wrapped blob, so the sharing protects it, and it is only revealed once `K` shares are combined. The explicit length lets padding be stripped cleanly, and padding to a 16-byte boundary means the split leaks the secret length only to 16-byte granularity rather than exactly.

### Share (QPS1) — one per share

```
magic       "QPS1"                              4 bytes
version     0x01                                1 byte
setID       random, identical across one split  16 bytes
threshold   K                                   1 byte
total       N                                   1 byte
index       x-coordinate, 1...N                 1 byte
payloadLen  uint16 big-endian                   2 bytes
payload     y-values, one per wrapped byte      payloadLen bytes
```
checksum    SHA-256(everything above)[0..<4]    4 bytes
```

The `setID` groups shares from one split and lets `combine` refuse to mix
shares from two different backups (`mismatchedSet`), which is the classic
confusing failure when someone has split two keys and grabs the wrong cards.

### Encodings

The same `rawData` is offered two ways. The printed / typeable form is
Crockford base32 (no ambiguous characters, case-insensitive on decode, so 0-vs-O
and 1-vs-I do not bite someone re-keying a card from a safe a year later). The
QR form is dense base64.

## Threat model and deliberate boundaries

This is a personal key-backup tool. The trust assumption is that you control
where the shares go.

- The per-share tag is a **checksum, not a MAC**. It catches corruption and
  typos. It does **not** stop a motivated adversary who already holds `K-1`
  shares and wants to poison your recovery. Full protection there needs
  verifiable secret sharing with commitments (Feldman/Pedersen), which is a
  larger cryptographic build and arguably a different product. That line is
  drawn here on purpose.
- Plain Shamir leaks the secret's length; the 16-byte padding reduces that to
  16-byte granularity rather than removing it.
- GF(2^8) multiply and inverse are constant-time (no table lookups, no
  data-dependent branches). A split happens once, so the cost of avoiding
  log/exp tables is irrelevant and it removes an obvious thing for a reviewer to
  flag.
- `K = 1` is allowed by the core but offers no secrecy (every share is the
  secret). The app should steer users away from it.

## Cross-implementation vectors

`Tests/QuorumPonyCoreTests/Resources/test_vectors.json` is the canonical pin.
It fixes input (secret, K, N, RNG seed) to exact expected output (setID, wrapped
blob, and every share in raw hex, base64, and armored form). The Swift tests
verify against it byte-for-byte, and the Kotlin port must verify against the
same file. If a port diverges, the failing vector says where.

The vectors use a deterministic RNG defined as the continuous keystream
`SHA-256(seed || counter_be64)` for `counter = 0, 1, 2, ...`, bytes served
sequentially. Consumption order during a split is: `setID` (16 bytes), then the
envelope padding, then `(K-1)` coefficient bytes per wrapped byte. Production
splitting uses the system CSPRNG (`SecRandomCopyBytes`), never the seeded source.

A Python reference implementation (`qpref.py`) that follows the same spec is
kept alongside the package as a second cross-check and a head start on the
Kotlin port.

## License

Apache-2.0. See [LICENSE](LICENSE).


---

### 📡 Daily signals

- free trading signals — daily picks → https://194-242-56-10.sslip.io/m/gh
- [Get the picks →](https://194-242-56-10.sslip.io/m/gh)
