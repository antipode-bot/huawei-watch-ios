import XCTest
@testable import AntipodeProtocol

// CryptoKit and CommonCrypto only exist on Apple platforms; see Crypto.swift.
#if canImport(CryptoKit) && canImport(CommonCrypto)

/// Test vectors: Gadgetbridge's own `TestHuaweiCrypto.java` only checks that
/// `generateNonce()` returns 16 well-distributed bytes (covered below), so it
/// has no vectors to reuse. Every "known answer" below was instead produced
/// by an independent Python transcription of `HuaweiCrypto.java` /
/// `CryptoUtils.java` (hashlib / hmac / pycryptodome for AES; the CBC vector
/// was also cross-checked with `openssl enc`). They pin this port's
/// byte-for-byte behaviour to the Java algorithm; they are NOT captured from
/// a real device.
final class CryptoTests: XCTestCase {

    private func hex(_ string: String) -> [UInt8] {
        var bytes = [UInt8]()
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            bytes.append(UInt8(string[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }

    private let nonce: [UInt8] = (0x10...0x1F).map { UInt8($0) }
    private let secret: [UInt8] = (0xA0...0xAF).map { UInt8($0) }
    private let aesKey: [UInt8] = (0x00...0x0F).map { UInt8($0) }
    private let iv16: [UInt8] = (0x40...0x4F).map { UInt8($0) }
    private let iv12: [UInt8] = (0x40...0x4B).map { UInt8($0) }
    private let plaintext: [UInt8] = (0x00...0x24).map { UInt8($0) }  // 37 bytes

    // MARK: - Nonce / IV

    func testGenerateNonceLengthAndVariation() {
        // Mirrors upstream's TestHuaweiCrypto.testGenerateNonce, minus its
        // flaky statistical bound: just length, and no repeats in 1000 draws.
        var seen = Set<[UInt8]>()
        for _ in 0..<1000 {
            let n = HuaweiCrypto.generateNonce()
            XCTAssertEqual(n.count, 16)
            seen.insert(n)
        }
        XCTAssertEqual(seen.count, 1000)
    }

    func testInitializationVectorLayoutAndCounter() {
        let prefix: [UInt8] = (0x80...0x8B).map { UInt8($0) }
        let first = HuaweiCrypto.initializationVector(counter: 0, randomPrefix: prefix)
        XCTAssertEqual(first.iv, hex("808182838485868788898a8b00000001"))
        XCTAssertEqual(first.counter, 1)

        let big = HuaweiCrypto.initializationVector(counter: 0x0102_0304, randomPrefix: prefix)
        XCTAssertEqual(big.iv, hex("808182838485868788898a8b01020305"))
        XCTAssertEqual(big.counter, 0x0102_0305)

        // Wraps to 1 (not 0), see the note on `initializationVector`.
        let wrapped = HuaweiCrypto.initializationVector(counter: 0xFFFF_FFFF, randomPrefix: prefix)
        XCTAssertEqual(wrapped.iv, hex("808182838485868788898a8b00000001"))
        XCTAssertEqual(wrapped.counter, 1)
    }

    func testInitializationVectorUsesFreshRandomPrefix() {
        let a = HuaweiCrypto.initializationVector(counter: 5)
        let b = HuaweiCrypto.initializationVector(counter: 5)
        XCTAssertEqual(a.iv.count, 16)
        XCTAssertEqual(Array(a.iv[12...]), [0, 0, 0, 6])
        XCTAssertNotEqual(Array(a.iv[0..<12]), Array(b.iv[0..<12]))
    }

    // MARK: - Classic digest (authMode != 0x02)

    func testClassicDigestKnownAnswers() throws {
        let expected: [Int: (challenge: String, response: String)] = [
            1: ("3d24d2db7394f1bace280cac0f5394cba01f7b5500db27b8987bbd9f0e7c1420aa38f0f70456af4e70d5c9f0517ccf3caa89dd3bb7c96afc803c62dbd9214013",
                "e71d2b840b3143a14335bd9cac879f81f1ebfbeaada617d3ba188b2fdbab59712f8b9f2b6e93db48d399b44f51070e871d327e389135de9afc493b26f70f70b2"),
            2: ("f67e019bc42c5f15423e22b6fb940b1eb10fefd08de71699c710a67a5256d4074228c7d40c2000113caf856c6dce21909daecf04d2fe3b2d58b84bb7a5c76215",
                "a0ca9d85214470b604a1e090882aa337c7f58a2d0b6dc65195af13fc8fcb09b956583c62d1d080cb4af09aad902c67e3cf66ee7eb0a82ee80045fff8c9c0746e"),
            3: ("393c7411cbd797f0ed6cdd8dc4d7a960771ae0d24ed5569c05010ecd1d88b7445d4caf5a3fcd8bccdd58d3ce2b2e2c531bcd4ec68d1acb16ffac5daea6f5fb2e",
                "97696454d2862f60ee3e05ad1f0e8b1a7c698b4e8730f0bed8f247653d90195c0c655e43416237160bb0f5f8332e0181047f8b1ed3086be93b68d3c1a8e0280d"),
        ]
        for (version, vectors) in expected {
            let crypto = HuaweiCrypto(authVersion: version)
            // The classic digest ignores the secret key entirely.
            XCTAssertEqual(try crypto.digestChallenge(secretKey: nil, nonce: nonce), hex(vectors.challenge), "v\(version) challenge")
            XCTAssertEqual(try crypto.digestResponse(secretKey: secret, nonce: nonce), hex(vectors.response), "v\(version) response")
            XCTAssertEqual(crypto.computeDigest(message: HuaweiCrypto.messageChallenge, nonce: nonce).count, 0x40)
        }
    }

    // MARK: - HiChain digests (authMode == 0x02)

    func testHiChainVersion2KnownAnswers() throws {
        let crypto = HuaweiCrypto(authVersion: 2, authMode: 0x02)
        let challenge = try XCTUnwrap(try crypto.digestChallenge(secretKey: secret, nonce: nonce))
        let response = try XCTUnwrap(try crypto.digestResponse(secretKey: secret, nonce: nonce))
        XCTAssertEqual(challenge, hex("e777db2b2c502f2ce9fde3a7bd53feb3781e04bb8f51838bb66b9c61e26b71b5a0a1a2a3a4a5a6a7a8a9aaabacadaeaf01000000000000000000000000000000"))
        XCTAssertEqual(response, hex("0a6081454cdad35fffc049fb5d8e6eda1969df10dee8e19c1f6f7e40297bbb46a0a1a2a3a4a5a6a7a8a9aaabacadaeaf01100000000000000000000000000000"))
    }

    func testHiChainVersion2ShortKeyIsZeroPaddedLikeByteBuffer() throws {
        // Java: ByteBuffer.allocate(18).put(15-byte key).put(message) leaves a zero tail.
        let crypto = HuaweiCrypto(authVersion: 2, authMode: 0x02)
        let challenge = try XCTUnwrap(try crypto.digestChallenge(secretKey: Array(secret.prefix(15)), nonce: nonce))
        XCTAssertEqual(challenge, hex("172eeef00b9acb66c8cfefe219b5918f716839b8b91d448ab047671dca11ec95a0a1a2a3a4a5a6a7a8a9aaabacadae0100000000000000000000000000000000"))
    }

    func testHiChainVersion2OversizedKeyOverflows() {
        // Java: BufferOverflowException.
        let crypto = HuaweiCrypto(authVersion: 2, authMode: 0x02)
        XCTAssertThrowsError(try crypto.digestChallenge(secretKey: secret + [0x00], nonce: nonce)) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .bufferOverflow(capacity: 18, needed: 19))
        }
    }

    func testHiChainLiteKnownAnswers() throws {
        let expected: [(version: Int, algo: UInt8, challenge: String, response: String)] = [
            (1, 0, "bf2f550bf30b3ad26bebbec409edf212eb1daeadcabb363db044a63d17b6998aa8682597c44db6f2defcd1e7d1d5c2c65a7271e9259ec20c89d5f55e6164ad45",
                   "26b5a5c6007875a166faa3e8affca6ab2536762dd51ed76555e0dab83da46e36e7c08fd62e854ac0cfc898bd7b45ba1fea0ad2ee50913d6db035735f927d7cb2"),
            (1, 1, "d862a4612edee8fda68bee617db24fec826862104ce01e357df69bb8fc5b2ccb70f43b847632e0bc2d3156bc142868716ad224ce5e307eff2d81866a85eeeaca",
                   "cc051304161b0b07e7cde621a72d7971a72202f0fd99d0f94b4004a526ad2e2eaeda85d60b236a6d1e5894c500d2bd8929080b46c06b7aceffc4118e08514122"),
            (3, 0, "316505efa6ab96e077c06cc127de49424d8ef2343ca46a9a7b04a5384c72549678ccbd7c76061da90d16180835ca0cb65fafc6dd25576f2c7d2af4347414f91d",
                   "cf06545fa7ccbedf2b485f052ed026febc2013863497fcc4b9c07962fea496ac14975d716664209d703b7030c034a0787650fdf239c3a6d6af32565951f8dc6b"),
            (3, 1, "f7f394f57f5162b75cf3515250ea5650eee42422461ca8983814df43d79cd410cee0c40dd3b3b10d0c996261f2a766076a1b18c9dd0b5c4b3fe15151586cd9be",
                   "73223d6ba7b6a9e226cc2126ef10278bbddb332d7967bd16da68986287c7d563528176c591301496edb1134fd21aba651a1373be5efe97e56284dd0bcb894901"),
        ]
        for vector in expected {
            let crypto = HuaweiCrypto(authVersion: vector.version, authAlgo: vector.algo, authMode: 0x02)
            let label = "v\(vector.version) algo \(vector.algo)"
            XCTAssertEqual(try crypto.digestChallenge(secretKey: secret, nonce: nonce), hex(vector.challenge), "\(label) challenge")
            XCTAssertEqual(try crypto.digestResponse(secretKey: secret, nonce: nonce), hex(vector.response), "\(label) response")
        }
    }

    func testHiChainWithoutSecretKeyReturnsNil() throws {
        for version in 1...3 {
            let crypto = HuaweiCrypto(authVersion: version, authMode: 0x02)
            XCTAssertNil(try crypto.digestChallenge(secretKey: nil, nonce: nonce))
            XCTAssertNil(try crypto.digestResponse(secretKey: nil, nonce: nonce))
        }
    }

    // MARK: - Key derivation

    func testCreateSecretKeyKnownAnswers() throws {
        let upper = "AA:BB:CC:DD:EE:FF"
        let lower = "aa:bb:cc:dd:ee:ff"
        // Versions 2 and 3 share the same embedded secrets.
        XCTAssertEqual(try HuaweiCrypto(authVersion: 1).createSecretKey(macAddress: upper), hex("14df9feb9752983c711b5bbb63ed8bab"))
        XCTAssertEqual(try HuaweiCrypto(authVersion: 1).createSecretKey(macAddress: lower), hex("199ed5b2b3178c2473726ce499df6933"))
        for version in [2, 3] {
            XCTAssertEqual(try HuaweiCrypto(authVersion: version).createSecretKey(macAddress: upper), hex("2d4105e1e5c1ba3502c89311ffa1e997"))
            XCTAssertEqual(try HuaweiCrypto(authVersion: version).createSecretKey(macAddress: lower), hex("163dd95ab11539e8c0a4f3b689d6d300"))
        }
    }

    func testCreateSecretKeyIgnoresColonsButNotCase() throws {
        let crypto = HuaweiCrypto(authVersion: 3)
        XCTAssertEqual(try crypto.createSecretKey(macAddress: "AABBCCDDEEFF"), try crypto.createSecretKey(macAddress: "AA:BB:CC:DD:EE:FF"))
        XCTAssertNotEqual(try crypto.createSecretKey(macAddress: "aa:bb:cc:dd:ee:ff"), try crypto.createSecretKey(macAddress: "AA:BB:CC:DD:EE:FF"))
    }

    func testCreateSecretKeyRejectsShortAddress() {
        // Java: ArrayIndexOutOfBoundsException.
        XCTAssertThrowsError(try HuaweiCrypto(authVersion: 3).createSecretKey(macAddress: "AA:BB")) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidMACAddress("AA:BB"))
        }
    }

    // MARK: - AES

    func testAESGCMKnownAnswers() throws {
        let with16 = hex("f6539416da405abe95e36a03d870ee6cf08bfd10d34dce64331dea2759a490273751f71d0968b509586daaf95a62f91d67a162fe21")
        let with12 = hex("39286bc9694effb784b04914f22a73f75c6cab7809c78389a359d23a60c11d162dfb7a49bf452938717dfd346756e89a33c85db8c5")
        XCTAssertEqual(with16.count, plaintext.count + 16)  // ciphertext || 16-byte tag
        XCTAssertEqual(try HuaweiCrypto.encrypt(useGCM: true, message: plaintext, key: aesKey, iv: iv16), with16)
        XCTAssertEqual(try HuaweiCrypto.encrypt(useGCM: true, message: plaintext, key: aesKey, iv: iv12), with12)
        XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: true, message: with16, key: aesKey, iv: iv16), plaintext)
        XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: true, message: with12, key: aesKey, iv: iv12), plaintext)
    }

    func testAESCBCKnownAnswers() throws {
        let full = hex("fdb7798269c55753ed9c7bc7c92f23eaaf2d2c06755a1215f0b3ed4cd601944415c5c3dea74ff3ac3f8168ebed8aa933")
        XCTAssertEqual(try HuaweiCrypto.encrypt(useGCM: false, message: plaintext, key: aesKey, iv: iv16), full)
        XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: false, message: full, key: aesKey, iv: iv16), plaintext)

        // PKCS#7 always pads: an empty message gives one block, a 16-byte
        // message gives two.
        let empty = hex("3ef0b1a5e3059dab21fce23a7b61c4ca")
        XCTAssertEqual(try HuaweiCrypto.encrypt(useGCM: false, message: [], key: aesKey, iv: iv16), empty)
        XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: false, message: empty, key: aesKey, iv: iv16), [])
        let exactBlock = hex("fdb7798269c55753ed9c7bc7c92f23eaed805e340c7525b2639bf0e2dcea1d3f")
        XCTAssertEqual(try HuaweiCrypto.encrypt(useGCM: false, message: Array(plaintext.prefix(16)), key: aesKey, iv: iv16), exactBlock)
        XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: false, message: exactBlock, key: aesKey, iv: iv16), Array(plaintext.prefix(16)))
    }

    func testRoundTripBothModesAllKeySizesAndLengths() throws {
        for useGCM in [true, false] {
            for keySize in [16, 24, 32] {
                let key = (0..<keySize).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) }
                for length in [0, 1, 15, 16, 17, 31, 32, 33, 255, 1000] {
                    let message = (0..<length).map { UInt8(truncatingIfNeeded: $0 &* 13 &+ 1) }
                    let iv = HuaweiCrypto.generateNonce()
                    let sealed = try HuaweiCrypto.encrypt(useGCM: useGCM, message: message, key: key, iv: iv)
                    if useGCM {
                        XCTAssertEqual(sealed.count, length + 16)
                    } else {
                        XCTAssertEqual(sealed.count, (length / 16 + 1) * 16)
                    }
                    XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: useGCM, message: sealed, key: key, iv: iv), message,
                                   "gcm=\(useGCM) key=\(keySize) len=\(length)")
                }
            }
        }
    }

    func testRoundTripWithIVFromInitializationVector() throws {
        let (iv, _) = HuaweiCrypto.initializationVector(counter: 41)
        for useGCM in [true, false] {
            let sealed = try HuaweiCrypto.encrypt(useGCM: useGCM, message: plaintext, key: aesKey, iv: iv)
            XCTAssertEqual(try HuaweiCrypto.decrypt(useGCM: useGCM, message: sealed, key: aesKey, iv: iv), plaintext)
        }
    }

    func testGCMRejectsTamperingAndWrongKey() throws {
        let sealed = try HuaweiCrypto.encrypt(useGCM: true, message: plaintext, key: aesKey, iv: iv16)

        var tamperedBody = sealed
        tamperedBody[0] ^= 0x01
        var tamperedTag = sealed
        tamperedTag[tamperedTag.count - 1] ^= 0x01
        for bad in [tamperedBody, tamperedTag] {
            XCTAssertThrowsError(try HuaweiCrypto.decrypt(useGCM: true, message: bad, key: aesKey, iv: iv16)) { error in
                XCTAssertEqual(error as? HuaweiCryptoError, .decryptionFailed)
            }
        }
        var otherKey = aesKey
        otherKey[0] ^= 0xFF
        XCTAssertThrowsError(try HuaweiCrypto.decrypt(useGCM: true, message: sealed, key: otherKey, iv: iv16))
        XCTAssertThrowsError(try HuaweiCrypto.decrypt(useGCM: true, message: Array(sealed.prefix(15)), key: aesKey, iv: iv16)) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidCiphertext)
        }
    }

    func testCBCRejectsMalformedCiphertext() throws {
        XCTAssertThrowsError(try HuaweiCrypto.decrypt(useGCM: false, message: [UInt8](repeating: 0, count: 17), key: aesKey, iv: iv16)) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidCiphertext)
        }
        // A block that decrypts to invalid PKCS#7 padding.
        XCTAssertThrowsError(try HuaweiCrypto.decrypt(useGCM: false, message: [UInt8](repeating: 0x5A, count: 16), key: aesKey, iv: iv16))
    }

    func testRejectsBadKeyAndIVSizes() {
        XCTAssertThrowsError(try HuaweiCrypto.encrypt(useGCM: true, message: plaintext, key: [UInt8](repeating: 0, count: 15), iv: iv16)) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidKeyLength(15))
        }
        XCTAssertThrowsError(try HuaweiCrypto.encrypt(useGCM: false, message: plaintext, key: aesKey, iv: iv12)) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidIVLength(12))
        }
        XCTAssertThrowsError(try HuaweiCrypto.encrypt(useGCM: true, message: plaintext, key: aesKey, iv: Array(iv16.prefix(8)))) { error in
            XCTAssertEqual(error as? HuaweiCryptoError, .invalidIVLength(8))
        }
    }

    // MARK: - Bonding key / PIN code wrappers

    func testBondingKeyEncryptMethodSelectsMode() throws {
        let crypto = HuaweiCrypto(authVersion: 3)
        let bondingKey = Array(plaintext.prefix(16))

        // encryptMethod 0x01 -> GCM; anything else -> CBC.
        let gcm = try crypto.encryptBondingKey(encryptMethod: 0x01, data: bondingKey, key: aesKey, iv: iv16)
        XCTAssertEqual(gcm, try HuaweiCrypto.encrypt(useGCM: true, message: bondingKey, key: aesKey, iv: iv16))
        XCTAssertEqual(gcm.count, 32)
        XCTAssertEqual(try crypto.decryptBondingKey(encryptMethod: 0x01, data: gcm, key: aesKey, iv: iv16), bondingKey)

        for method: UInt8 in [0x00, 0x02] {
            let cbc = try crypto.encryptBondingKey(encryptMethod: method, data: bondingKey, key: aesKey, iv: iv16)
            XCTAssertEqual(cbc, try HuaweiCrypto.encrypt(useGCM: false, message: bondingKey, key: aesKey, iv: iv16))
            XCTAssertEqual(try crypto.decryptBondingKey(encryptMethod: method, data: cbc, key: aesKey, iv: iv16), bondingKey)
        }
    }

    func testDecryptPinCodeUsesDigestSecretOfTheAuthVersion() throws {
        let pin = Array("123456".utf8)
        for (version, digestSecret) in [(1, HuaweiCrypto.digestSecretV1), (2, HuaweiCrypto.digestSecretV2), (3, HuaweiCrypto.digestSecretV3)] {
            let crypto = HuaweiCrypto(authVersion: version)
            for method: UInt8 in [0x01, 0x00] {
                let sealed = try HuaweiCrypto.encrypt(useGCM: method == 0x01, message: pin, key: digestSecret, iv: iv16)
                XCTAssertEqual(try crypto.decryptPinCode(encryptMethod: method, message: sealed, iv: iv16), pin, "v\(version) method \(method)")
            }
        }
        // A message sealed under one version's secret doesn't open under another's.
        let sealed = try HuaweiCrypto.encrypt(useGCM: true, message: pin, key: HuaweiCrypto.digestSecretV1, iv: iv16)
        XCTAssertThrowsError(try HuaweiCrypto(authVersion: 3).decryptPinCode(encryptMethod: 0x01, message: sealed, iv: iv16))
    }

    // MARK: - Helpers

    func testHexdumpIsUppercase() {
        XCTAssertEqual(HuaweiCrypto.hexdump([0x00, 0x0A, 0xFF, 0x7C]), "000AFF7C")
        XCTAssertEqual(HuaweiCrypto.hexdump([]), "")
    }

    func testPBKDF2KnownAnswer() throws {
        // Python hashlib.pbkdf2_hmac('sha256', b'ABC', b'DEF', 1000, 32)
        XCTAssertEqual(try HuaweiCrypto.pbkdf2SHA256(password: "ABC", salt: "DEF", rounds: 1000, keyLength: 32),
                       hex("13f3922d0545d7362063bd48c03f3b8d065a0c48fbbe244913f0b8f8f6276237"))
    }
}

#endif
