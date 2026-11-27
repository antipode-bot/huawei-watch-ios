import XCTest
@testable import AntipodeProtocol

final class TLVTests: XCTestCase {

    // VarInt encode/decode is validated against the original Java
    // algorithm's test vectors (see RESEARCH.md / commit history for
    // the Python cross-check used during porting).
    func testVarIntRoundTrip() throws {
        let values = [0, 1, 5, 127, 128, 129, 300, 16383, 16384, 2_097_151, 2_097_152, 123_456_789]
        for value in values {
            let encoded = VarInt.encode(value)
            let (decoded, size) = try VarInt.decode(encoded, offset: 0)
            XCTAssertEqual(decoded, value, "round-trip mismatch for \(value)")
            XCTAssertEqual(size, encoded.count)
            XCTAssertEqual(VarInt.size(of: value), encoded.count)
        }
    }

    func testVarIntKnownEncodings() {
        // Cross-checked against the Java implementation's output.
        XCTAssertEqual(VarInt.encode(0), [0x00])
        XCTAssertEqual(VarInt.encode(127), [0x7F])
        XCTAssertEqual(VarInt.encode(128), [0x81, 0x00])
        XCTAssertEqual(VarInt.encode(300), [0x82, 0x2C])
        XCTAssertEqual(VarInt.encode(16384), [0x81, 0x80, 0x00])
    }

    func testSimpleElementRoundTrip() throws {
        let tlv = HuaweiTLV()
        tlv.put(0x01, UInt8(0x2A))
        tlv.put(0x02, "hello")
        tlv.put(0x03, true)

        let serialized = tlv.serialize()
        let parsed = try HuaweiTLV().parse(serialized)

        XCTAssertEqual(try parsed.byte(0x01), 0x2A)
        XCTAssertEqual(try parsed.string(0x02), "hello")
        XCTAssertEqual(try parsed.bool(0x03), true)
    }

    func testNestedObjectRoundTrip() throws {
        let inner = HuaweiTLV()
        inner.put(0x10, Int32(42))

        let outer = HuaweiTLV()
        outer.put(0x01, object: inner)

        let serialized = outer.serialize()
        let parsed = try HuaweiTLV().parse(serialized)
        let nested = try parsed.object(0x01)

        XCTAssertEqual(try nested.int32(0x10), 42)
    }

    func testMissingTagThrows() {
        let tlv = HuaweiTLV()
        XCTAssertThrowsError(try tlv.bytes(0x99))
    }

    func testDefaultValueOnMissingTag() {
        let tlv = HuaweiTLV()
        XCTAssertEqual(tlv.bytes(0x99, default: [0xFF]), [0xFF])
    }

    func testRemoveReturnsLastMatchingElement() {
        let tlv = HuaweiTLV()
        tlv.put(0x01, UInt8(1))
        tlv.put(0x01, UInt8(2))
        let removed = tlv.remove(0x01)
        XCTAssertEqual(removed, [2])
        XCTAssertEqual(try? tlv.byte(0x01), 1)
    }
}
