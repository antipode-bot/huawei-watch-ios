import XCTest
@testable import AntipodeProtocol

final class FramingTests: XCTestCase {

    // MARK: - CRC16

    // Cross-checked against a Python port of CheckSums.getCRC16 run
    // during porting (see RESEARCH.md / commit history) — same
    // verification pattern used for TLV.swift's VarInt vectors.
    func testCRC16KnownVectors() {
        XCTAssertEqual(HuaweiCRC16.compute([], initial: 0x0000), 0x0000)
        XCTAssertEqual(HuaweiCRC16.compute([], initial: 0xFFFF), 0xFFFF)
        XCTAssertEqual(HuaweiCRC16.compute([0x00], initial: 0x0000), 0x0000)
        XCTAssertEqual(HuaweiCRC16.compute([0x00], initial: 0xFFFF), 0xE1F0)
        XCTAssertEqual(HuaweiCRC16.compute([0x5A], initial: 0x0000), 0xFBBF)
        XCTAssertEqual(HuaweiCRC16.compute([0x5A], initial: 0xFFFF), 0x1A4F)
        XCTAssertEqual(
            HuaweiCRC16.compute([0x01, 0x02, 0x03, 0x04, 0x05], initial: 0x0000),
            0x8208
        )
        XCTAssertEqual(
            HuaweiCRC16.compute([0x01, 0x02, 0x03, 0x04, 0x05], initial: 0xFFFF),
            0x9304
        )
        let bytesSequence = Array(UInt8(0)...UInt8(255))
        XCTAssertEqual(HuaweiCRC16.compute(bytesSequence, initial: 0x0000), 0x7E55)
        XCTAssertEqual(HuaweiCRC16.compute(bytesSequence, initial: 0xFFFF), 0x3FBD)
    }

    // MARK: - Reassembler / Serializer round-trips

    func testUnslicedRoundTrip() throws {
        let serviceId: UInt8 = 0x07
        let commandId: UInt8 = 0x02
        let payload: [UInt8] = Array(repeating: [0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC], count: 5).flatMap { $0 }

        let frames = HuaweiPacketSerializer.serialize(serviceId: serviceId, commandId: commandId, payload: payload)
        XCTAssertEqual(frames.count, 1)

        let reassembler = HuaweiPacketReassembler()
        let (packet, leftover) = try reassembler.feed(frames[0])
        XCTAssertEqual(leftover, [])
        XCTAssertEqual(packet, ReassembledHuaweiPacket(serviceId: serviceId, commandId: commandId, payload: payload))
    }

    func testSlicedRoundTrip() throws {
        let serviceId: UInt8 = 0x07
        let commandId: UInt8 = 0x02
        let bigPayload: [UInt8] = (0..<600).map { UInt8($0 % 251) }
        let sliceSize = 50

        let frames = HuaweiPacketSerializer.serialize(
            serviceId: serviceId,
            commandId: commandId,
            payload: bigPayload,
            sliceSize: sliceSize
        )
        XCTAssertGreaterThan(frames.count, 1, "600 bytes at a 50-byte slice size should actually need slicing")

        let reassembler = HuaweiPacketReassembler()
        var result: ReassembledHuaweiPacket? = nil
        for frame in frames {
            let (packet, leftover) = try reassembler.feed(frame)
            XCTAssertEqual(leftover, [], "each slice frame should be consumed in one feed() call")
            if let packet {
                result = packet
            }
        }
        XCTAssertEqual(result, ReassembledHuaweiPacket(serviceId: serviceId, commandId: commandId, payload: bigPayload))
    }

    func testConcatenatedPacketsInOneRead() throws {
        let frame1 = HuaweiPacketSerializer.serialize(serviceId: 0x01, commandId: 0x05, payload: [0xDE, 0xAD])[0]
        let frame2 = HuaweiPacketSerializer.serialize(serviceId: 0x02, commandId: 0x08, payload: [0xBE, 0xEF, 0x01])[0]
        let combined = frame1 + frame2

        let reassembler = HuaweiPacketReassembler()
        let (packet1, leftover1) = try reassembler.feed(combined)
        XCTAssertEqual(packet1, ReassembledHuaweiPacket(serviceId: 0x01, commandId: 0x05, payload: [0xDE, 0xAD]))

        let (packet2, leftover2) = try reassembler.feed(leftover1)
        XCTAssertEqual(packet2, ReassembledHuaweiPacket(serviceId: 0x02, commandId: 0x08, payload: [0xBE, 0xEF, 0x01]))
        XCTAssertEqual(leftover2, [])
    }

    func testByteByByteFragmentedDelivery() throws {
        let serviceId: UInt8 = 0x08
        let commandId: UInt8 = 0x01
        let payload: [UInt8] = [0x11, 0x22, 0x33, 0x44]
        let frame = HuaweiPacketSerializer.serialize(serviceId: serviceId, commandId: commandId, payload: payload)[0]

        let reassembler = HuaweiPacketReassembler()
        var result: ReassembledHuaweiPacket? = nil
        for byte in frame {
            let (packet, leftover) = try reassembler.feed([byte])
            XCTAssertEqual(leftover, [])
            if let packet {
                result = packet
            }
        }
        XCTAssertEqual(result, ReassembledHuaweiPacket(serviceId: serviceId, commandId: commandId, payload: payload))
    }

    func testMagicMismatchThrows() throws {
        let reassembler = HuaweiPacketReassembler()
        XCTAssertThrowsError(try reassembler.feed([0x00, 0x00, 0x01])) { error in
            guard case HuaweiFramingError.magicMismatch(let found) = error else {
                return XCTFail("expected magicMismatch, got \(error)")
            }
            XCTAssertEqual(found, 0x00)
        }
    }

    func testChecksumMismatchThrows() throws {
        let serviceId: UInt8 = 0x01
        let commandId: UInt8 = 0x02
        var frame = HuaweiPacketSerializer.serialize(serviceId: serviceId, commandId: commandId, payload: [0xAA])[0]
        // Corrupt the last byte (part of the CRC) so it no longer matches.
        frame[frame.count - 1] ^= 0xFF

        let reassembler = HuaweiPacketReassembler()
        XCTAssertThrowsError(try reassembler.feed(frame)) { error in
            guard case HuaweiFramingError.checksumMismatch = error else {
                return XCTFail("expected checksumMismatch, got \(error)")
            }
        }
    }
}
