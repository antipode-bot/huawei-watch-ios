// Antipode — an independent iOS client for Huawei wearables
//
// This file is a Swift port of the Huawei Link Protocol's CRYPTO primitives:
// the static-secret key derivation, the HMAC-SHA256 challenge/response
// digests used while pairing, the per-packet IV construction, and the
// AES-GCM / AES-CBC encrypt/decrypt used for the encrypted TLV envelope
// (tag 0x7C, see TLV.swift / Framing.swift) and for the bonding key / PIN
// code exchange. Ported from:
//
//     Gadgetbridge — HuaweiCrypto.java
//                    util/CryptoUtils.java (the AES / HMAC / SHA-256 /
//                    PBKDF2 helpers HuaweiCrypto calls)
//     Copyright (C) 2024 Damien Gaignon, Martin.JM and other contributors
//     https://codeberg.org/Freeyourgadget/Gadgetbridge
//
// This Swift port is licensed, like the original, under the GNU Affero
// General Public License v3.0 or later. See /LICENSE at the repository
// root for the full license text.
//
// SCOPE: pure functions on byte buffers. No Bluetooth / transport code, no
// state machine, no storage of keys. Only the classic static-secret
// handshake that `HuaweiCrypto.java` implements is ported; a newer
// PAKE-based variant is documented (not ported) in RESEARCH.md section 4.
//
// LIBRARIES: Apple's CryptoKit (AES-GCM, HMAC-SHA256, SHA-256) and, only
// where CryptoKit has no equivalent, CommonCrypto (unauthenticated
// AES-CBC with PKCS#7 padding, and PBKDF2-HMAC-SHA256). Both are
// Apple-only, so this file compiles to nothing where either is missing
// (e.g. Linux); the rest of the package still builds there.
//
// NOT validated against a real device: the known-answer vectors in
// CryptoTests.swift come from an independent Python transcription of the
// Java algorithm (the upstream test suite only tests nonce randomness).
// Treat the byte-exact behaviour as unconfirmed until it is checked
// against captured traffic — see RESEARCH.md.

import Foundation

#if canImport(CryptoKit) && canImport(CommonCrypto)
import CryptoKit
import CommonCrypto

/// Errors thrown by `HuaweiCrypto`. Upstream wraps every JCE exception in a
/// single `CryptoException`; the cases here keep the cause distinguishable.
public enum HuaweiCryptoError: Error, Equatable {
    /// AES key is not 16, 24 or 32 bytes.
    case invalidKeyLength(Int)
    /// IV is the wrong size for the mode (CBC: exactly 16; GCM: at least 12).
    case invalidIVLength(Int)
    /// MAC address too short to build the 16-byte key material.
    case invalidMACAddress(String)
    /// A fixed-size buffer upstream (`ByteBuffer.allocate`) would overflow.
    case bufferOverflow(capacity: Int, needed: Int)
    /// Ciphertext is malformed (CBC: not a multiple of 16 bytes; GCM: shorter
    /// than the 16-byte tag).
    case invalidCiphertext
    /// AES-GCM tag mismatch or AES-CBC padding error.
    case decryptionFailed
    /// An underlying primitive reported an error.
    case primitiveFailure(Int32)
}

/// Port of Gadgetbridge's `HuaweiCrypto`. Create one with the parameters the
/// device negotiated, or use the static functions that don't depend on them
/// (`generateNonce`, `initializationVector`, `encrypt`, `decrypt`).
public struct HuaweiCrypto {

    // MARK: - Static secrets (verbatim from HuaweiCrypto.java)

    static let secretKey1V1: [UInt8] = [
        0x6F, 0x75, 0x6A, 0x79, 0x6D, 0x77, 0x71, 0x34,
        0x63, 0x6C, 0x76, 0x39, 0x33, 0x37, 0x38, 0x79,
    ]
    static let secretKey2V1: [UInt8] = [
        0x62, 0x31, 0x30, 0x6A, 0x67, 0x66, 0x64, 0x39,
        0x79, 0x37, 0x76, 0x73, 0x75, 0x64, 0x61, 0x39,
    ]
    static let secretKey1V23: [UInt8] = [
        0x55, 0x53, 0x86, 0xFC, 0x63, 0x20, 0x07, 0xAA,
        0x86, 0x49, 0x35, 0x22, 0xB8, 0x6A, 0xE2, 0x5C,
    ]
    static let secretKey2V23: [UInt8] = [
        0x33, 0x07, 0x9B, 0xC5, 0x7A, 0x88, 0x6D, 0x3C,
        0xF5, 0x61, 0x37, 0x09, 0x6F, 0x22, 0x80, 0x00,
    ]

    static let digestSecretV1: [UInt8] = [
        0x70, 0xFB, 0x6C, 0x24, 0x03, 0x5F, 0xDB, 0x55,
        0x2F, 0x38, 0x89, 0x8A, 0xEE, 0xDE, 0x3F, 0x69,
    ]
    static let digestSecretV2: [UInt8] = [
        0x93, 0xAC, 0xDE, 0xF7, 0x6A, 0xCB, 0x09, 0x85,
        0x7D, 0xBF, 0xE5, 0x26, 0x1A, 0xAB, 0xCD, 0x78,
    ]
    static let digestSecretV3: [UInt8] = [
        0x9C, 0x27, 0x63, 0xA9, 0xCC, 0xE1, 0x34, 0x76,
        0x6D, 0xE3, 0xFF, 0x61, 0x18, 0x20, 0x05, 0x53,
    ]

    /// Message mixed into the digest when answering the device's challenge.
    public static let messageResponse: [UInt8] = [0x01, 0x10]
    /// Message mixed into the digest when sending our challenge.
    public static let messageChallenge: [UInt8] = [0x01, 0x00]

    /// Upstream's `ENCRYPTION_COUNTER_MAX`. See `initializationVector` for
    /// why this is `UInt32.max` here rather than a literal copy.
    public static let encryptionCounterMax: UInt32 = 0xFFFF_FFFF

    // MARK: - Negotiated parameters

    /// Negotiated auth protocol version (1, 2 or 3; anything but 1 and 2
    /// behaves as 3 for the digest secret, anything but 1 as 2/3 for keys).
    public let authVersion: Int
    /// Auth algorithm byte (`0x01` selects PBKDF2 in the HiChain-Lite digest).
    public let authAlgo: UInt8
    /// Auth mode byte (`0x02` selects the HiChain / HiChain-Lite digests).
    public let authMode: UInt8

    public init(authVersion: Int, authAlgo: UInt8 = 0, authMode: UInt8 = 0) {
        self.authVersion = authVersion
        self.authAlgo = authAlgo
        self.authMode = authMode
    }

    // MARK: - Random material

    /// 16 random bytes. Upstream: "While technically not a nonce, we need it
    /// to be random and rely on the length for the chance of repetition to be
    /// small."
    public static func generateNonce() -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        return (0..<16).map { _ in UInt8.random(in: 0...255, using: &generator) }
    }

    /// Builds the 16-byte IV for the next encrypted packet: 12 random bytes
    /// followed by the incremented counter as a big-endian UInt32. Returns the
    /// IV together with the counter value to remember for the next call
    /// (upstream's caller reads it back out of the IV's last four bytes).
    ///
    /// Upstream declares `ENCRYPTION_COUNTER_MAX = 0xFFFFFFFF` as a `long`
    /// *int literal*, which Java sign-extends to -1, so its wrap-around
    /// check (`counter == MAX` -> `1`) never triggers for a real 32-bit
    /// counter and the next counter silently becomes 0. This port implements
    /// the evident intent (wrap to 1). The two only differ after 2^32 - 1
    /// packets in one session. Documented in RESEARCH.md.
    ///
    /// - Parameter randomPrefix: 12 bytes to use instead of fresh random
    ///   ones; for deterministic tests only.
    public static func initializationVector(
        counter: UInt32,
        randomPrefix: [UInt8]? = nil
    ) -> (iv: [UInt8], counter: UInt32) {
        let next: UInt32 = (counter == encryptionCounterMax) ? 1 : counter + 1
        var prefix = randomPrefix ?? Array(generateNonce()[0..<12])
        precondition(prefix.count == 12, "IV random prefix must be 12 bytes")
        prefix.append(contentsOf: [
            UInt8(truncatingIfNeeded: next >> 24),
            UInt8(truncatingIfNeeded: next >> 16),
            UInt8(truncatingIfNeeded: next >> 8),
            UInt8(truncatingIfNeeded: next),
        ])
        return (prefix, next)
    }

    // MARK: - Challenge / response digests

    private var digestSecret: [UInt8] {
        switch authVersion {
        case 1: return Self.digestSecretV1
        case 2: return Self.digestSecretV2
        default: return Self.digestSecretV3
        }
    }

    /// Classic digest: `HMAC(key: digestSecret || message, data: nonce)` is
    /// step 1; the 64-byte result is `HMAC(key: step1, data: nonce) || step1`.
    public func computeDigest(message: [UInt8], nonce: [UInt8]) -> [UInt8] {
        let step1 = Self.hmacSHA256(key: digestSecret + message, message: nonce)
        return Self.hmacSHA256(key: step1, message: nonce) + step1
    }

    /// HiChain-Lite digest. The digest secret is XORed with the first 16 bytes
    /// of SHA-256 over the *uppercase hex string* of `key`; step 1 is
    /// PBKDF2-HMAC-SHA256 (1000 rounds, 32 bytes, password and salt both the
    /// uppercase hex strings of their inputs) when `authAlgo == 0x01`, else a
    /// plain HMAC like `computeDigest`.
    public func computeDigestHiChainLite(
        message: [UInt8],
        key: [UInt8],
        nonce: [UInt8]
    ) throws -> [UInt8] {
        let hashKey = Array(SHA256.hash(data: Array(Self.hexdump(key).utf8)))
        let secret = digestSecret
        let mixedSecret = (0..<secret.count).map { hashKey[$0] ^ secret[$0] }
        let msgToDigest = try Self.fixedBuffer(capacity: 18, mixedSecret, message)

        let step1: [UInt8]
        if authAlgo == 0x01 {
            step1 = try Self.pbkdf2SHA256(
                password: Self.hexdump(msgToDigest),
                salt: Self.hexdump(nonce),
                rounds: 0x3E8,
                keyLength: 0x100 / 8)
        } else {
            step1 = Self.hmacSHA256(key: msgToDigest, message: nonce)
        }
        return try Self.fixedBuffer(
            capacity: 0x40, Self.hmacSHA256(key: step1, message: nonce), step1)
    }

    /// Our challenge to the device. Returns `nil` when the mode needs a
    /// secret key and none is given (upstream returns `null`).
    public func digestChallenge(secretKey: [UInt8]?, nonce: [UInt8]) throws -> [UInt8]? {
        try digest(message: Self.messageChallenge, secretKey: secretKey, nonce: nonce)
    }

    /// Our answer to the device's challenge. Same `nil` rule as
    /// `digestChallenge`.
    public func digestResponse(secretKey: [UInt8]?, nonce: [UInt8]) throws -> [UInt8]? {
        try digest(message: Self.messageResponse, secretKey: secretKey, nonce: nonce)
    }

    private func digest(message: [UInt8], secretKey: [UInt8]?, nonce: [UInt8]) throws -> [UInt8]? {
        guard authMode == 0x02 else {
            return computeDigest(message: message, nonce: nonce)
        }
        guard let secretKey = secretKey else { return nil }
        if authVersion == 0x02 {
            // 18-byte buffer: secret || message, zero-padded if shorter.
            let key = try Self.fixedBuffer(capacity: 18, secretKey, message)
            return try Self.fixedBuffer(
                capacity: 0x40, Self.hmacSHA256(key: key, message: nonce), key)
        }
        return try computeDigestHiChainLite(message: message, key: secretKey, nonce: nonce)
    }

    // MARK: - Key derivation

    /// Derives the 16-byte AES key from the embedded static secrets mixed with
    /// the device's Bluetooth MAC address (`"AA:BB:CC:DD:EE:FF"`; the colons
    /// are stripped and the *case is preserved* — the string's UTF-8 bytes,
    /// not the address's value, go into the mix).
    public func createSecretKey(macAddress: String) throws -> [UInt8] {
        let key1 = authVersion == 1 ? Self.secretKey1V1 : Self.secretKey1V23
        let key2 = authVersion == 1 ? Self.secretKey2V1 : Self.secretKey2V23

        let macAddressKey = Array((macAddress.replacingOccurrences(of: ":", with: "") + "0000").utf8)
        guard macAddressKey.count >= 16 else {
            throw HuaweiCryptoError.invalidMACAddress(macAddress)
        }

        let mixed = (0..<16).map { UInt8(truncatingIfNeeded: (Int(key1[$0]) << 4) ^ Int(key2[$0])) }
        let mixedHash = Array(SHA256.hash(data: mixed))
        let finalMixed = (0..<16).map { UInt8(truncatingIfNeeded: Int(mixedHash[$0] >> 6) ^ Int(macAddressKey[$0])) }
        return Array(Array(SHA256.hash(data: finalMixed)).prefix(16))
    }

    // MARK: - AES

    /// Encrypts the bonding key. `encryptMethod == 0x01` selects AES-GCM,
    /// anything else AES-CBC with PKCS#7 padding.
    public func encryptBondingKey(
        encryptMethod: UInt8, data: [UInt8], key: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        try Self.encrypt(useGCM: encryptMethod == 0x01, message: data, key: key, iv: iv)
    }

    /// Inverse of `encryptBondingKey`.
    public func decryptBondingKey(
        encryptMethod: UInt8, data: [UInt8], key: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        try Self.decrypt(useGCM: encryptMethod == 0x01, message: data, key: key, iv: iv)
    }

    /// Decrypts the PIN code message, keyed with this version's digest secret.
    public func decryptPinCode(
        encryptMethod: UInt8, message: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        try Self.decrypt(useGCM: encryptMethod == 0x01, message: message, key: digestSecret, iv: iv)
    }

    /// AES-GCM (no AAD, 128-bit tag appended to the ciphertext, like JCE's
    /// `AES/GCM/NoPadding`) or AES-CBC with PKCS#7 padding.
    public static func encrypt(
        useGCM: Bool, message: [UInt8], key: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        try checkKey(key)
        return try useGCM
            ? gcmEncrypt(message, key: key, iv: iv)
            : cbc(operation: CCOperation(kCCEncrypt), message, key: key, iv: iv)
    }

    /// Inverse of `encrypt`.
    public static func decrypt(
        useGCM: Bool, message: [UInt8], key: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        try checkKey(key)
        return try useGCM
            ? gcmDecrypt(message, key: key, iv: iv)
            : cbc(operation: CCOperation(kCCDecrypt), message, key: key, iv: iv)
    }

    // MARK: - Primitives

    private static func checkKey(_ key: [UInt8]) throws {
        guard [16, 24, 32].contains(key.count) else {
            throw HuaweiCryptoError.invalidKeyLength(key.count)
        }
    }

    private static func gcmNonce(_ iv: [UInt8]) throws -> AES.GCM.Nonce {
        // JCE accepts any non-empty IV; CryptoKit needs at least 12 bytes.
        // The protocol uses 16-byte IVs (see `initializationVector`).
        guard iv.count >= 12, let nonce = try? AES.GCM.Nonce(data: iv) else {
            throw HuaweiCryptoError.invalidIVLength(iv.count)
        }
        return nonce
    }

    private static func gcmEncrypt(_ message: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        let nonce = try gcmNonce(iv)
        let box = try AES.GCM.seal(message, using: SymmetricKey(data: key), nonce: nonce)
        return Array(box.ciphertext) + Array(box.tag)
    }

    private static func gcmDecrypt(_ message: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        let nonce = try gcmNonce(iv)
        guard message.count >= 16 else { throw HuaweiCryptoError.invalidCiphertext }
        let split = message.count - 16
        do {
            let box = try AES.GCM.SealedBox(
                nonce: nonce,
                ciphertext: message[0..<split],
                tag: message[split...])
            return Array(try AES.GCM.open(box, using: SymmetricKey(data: key)))
        } catch {
            throw HuaweiCryptoError.decryptionFailed
        }
    }

    private static func cbc(
        operation: CCOperation, _ message: [UInt8], key: [UInt8], iv: [UInt8]
    ) throws -> [UInt8] {
        guard iv.count == kCCBlockSizeAES128 else {
            throw HuaweiCryptoError.invalidIVLength(iv.count)
        }
        let decrypting = operation == CCOperation(kCCDecrypt)
        if decrypting {
            // JCE returns an empty result for empty input; CommonCrypto would
            // report a padding error.
            if message.isEmpty { return [] }
            if message.count % kCCBlockSizeAES128 != 0 { throw HuaweiCryptoError.invalidCiphertext }
        }

        // Non-empty input buffer even for an empty message, so we never hand
        // CommonCrypto a NULL pointer.
        let input = message.isEmpty ? [UInt8(0)] : message
        var output = [UInt8](repeating: 0, count: message.count + kCCBlockSizeAES128)
        var moved = 0
        let status = CCCrypt(
            operation, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
            key, key.count, iv,
            input, message.count,
            &output, output.count, &moved)
        guard status == Int32(kCCSuccess) else {
            if decrypting && status == Int32(kCCDecodeError) {
                throw HuaweiCryptoError.decryptionFailed
            }
            throw HuaweiCryptoError.primitiveFailure(status)
        }
        return Array(output[0..<moved])
    }

    static func hmacSHA256(key: [UInt8], message: [UInt8]) -> [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    static func pbkdf2SHA256(
        password: String, salt: String, rounds: Int, keyLength: Int
    ) throws -> [UInt8] {
        // Upstream passes Java Strings through PBKDF2WithHmacSHA256, i.e. the
        // password's and salt's UTF-8 bytes. Here both are hex (ASCII).
        let passwordBytes = password.utf8.map { Int8(bitPattern: $0) }
        let saltBytes = Array(salt.utf8)
        var derived = [UInt8](repeating: 0, count: keyLength)
        let status = CCKeyDerivationPBKDF(
            CCPBKDFAlgorithm(kCCPBKDF2),
            passwordBytes, passwordBytes.count,
            saltBytes, saltBytes.count,
            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
            UInt32(rounds),
            &derived, derived.count)
        guard status == Int32(kCCSuccess) else {
            throw HuaweiCryptoError.primitiveFailure(status)
        }
        return derived
    }

    /// Uppercase hex, like upstream's `GB.hexdump`.
    static func hexdump(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789ABCDEF".utf8)
        var out = [UInt8]()
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// Emulates `ByteBuffer.allocate(capacity).put(a).put(b)...array()`:
    /// the parts are concatenated, the rest is zero-filled, and exceeding the
    /// capacity is an error (Java throws `BufferOverflowException`).
    static func fixedBuffer(capacity: Int, _ parts: [UInt8]...) throws -> [UInt8] {
        let joined = parts.flatMap { $0 }
        guard joined.count <= capacity else {
            throw HuaweiCryptoError.bufferOverflow(capacity: capacity, needed: joined.count)
        }
        return joined + [UInt8](repeating: 0, count: capacity - joined.count)
    }
}

#endif
