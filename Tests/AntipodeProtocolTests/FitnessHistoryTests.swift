import XCTest
@testable import AntipodeProtocol

final class FitnessHistoryTests: XCTestCase {

    // MARK: - Step bitmap parsing
    // Cross-checked against a Python port of StepResponse.parseData
    // before being typed out as Swift (see Framing/Commands commit
    // history) — same verification pattern used elsewhere in this repo.

    func testStepSampleAllKnownFields() throws {
        // bitmap1 = steps(0x02) | calories(0x04) | distance(0x08)
        //         | heartRate(0x40) | hasBitmap2(0x80)
        // bitmap2 = spo2(0x01)
        let data: [UInt8] = [
            0x02 | 0x04 | 0x08 | 0x40 | 0x80, // bitmap1
            0x01,                              // bitmap2
            0x04, 0xD2,                        // steps = 1234 (2-byte)
            0x00, 0x38,                        // calories = 56 (2-byte)
            0x03, 0x15,                        // distance = 789 (2-byte)
            72,                                // heartRate = 72 (1-byte)
            98,                                // spo2 = 98 (1-byte)
        ]
        let sample = try FitnessStepSample.parse(data: data, baseTimestamp: 1_700_000_000, timestampOffset: 5)
        XCTAssertEqual(sample.steps, 1234)
        XCTAssertEqual(sample.calories, 56)
        XCTAssertEqual(sample.distance, 789)
        XCTAssertEqual(sample.heartRate, 72)
        XCTAssertEqual(sample.spo2, 98)
        XCTAssertEqual(sample.unknownValues, [])
        XCTAssertEqual(sample.timestamp, 1_700_000_000 + 60 * 5)
    }

    func testStepSampleUnknownBitsFallThrough() throws {
        // bitmap1 = 0x01 | 0x10 | 0x20 (none of these are assigned a
        // named field; 0x20 is single-byte, 0x01/0x10 are 2-byte).
        let data: [UInt8] = [
            0x01 | 0x10 | 0x20,
            0x00, 0x7B, // bit 0x01 -> 123 (2-byte)
            0x00, 0x64, // bit 0x10 -> 100 (2-byte)
            55,         // bit 0x20 -> 55 (1-byte)
        ]
        let sample = try FitnessStepSample.parse(data: data, baseTimestamp: 0, timestampOffset: 0)
        XCTAssertNil(sample.steps)
        XCTAssertNil(sample.calories)
        XCTAssertNil(sample.distance)
        XCTAssertNil(sample.heartRate)
        XCTAssertNil(sample.spo2)
        XCTAssertEqual(sample.unknownValues, [
            FitnessUnknownValue(bitmap: 1, tag: 0x01, value: 123),
            FitnessUnknownValue(bitmap: 1, tag: 0x10, value: 100),
            FitnessUnknownValue(bitmap: 1, tag: 0x20, value: 55),
        ])
    }

    func testStepSampleNegativeOffsetBeforeBaseTimestamp() throws {
        let data: [UInt8] = [0x02, 0x00, 0x0A] // steps = 10
        let sample = try FitnessStepSample.parse(data: data, baseTimestamp: 1000, timestampOffset: -2)
        XCTAssertEqual(sample.timestamp, 1000 - 120)
        XCTAssertEqual(sample.steps, 10)
    }

    func testStepSampleEmptyDataThrows() {
        XCTAssertThrowsError(try FitnessStepSample.parse(data: [], baseTimestamp: 0, timestampOffset: 0)) { error in
            XCTAssertEqual(error as? FitnessHistoryParseError, .missingFeatureBitmap)
        }
    }

    func testStepSampleTruncatedValueThrows() {
        // bit 0x02 (steps) is set but only one byte follows (needs two).
        XCTAssertThrowsError(try FitnessStepSample.parse(data: [0x02, 0x00], baseTimestamp: 0, timestampOffset: 0)) { error in
            guard case FitnessHistoryParseError.truncatedValue(let tag) = error else {
                return XCTFail("expected truncatedValue, got \(error)")
            }
            XCTAssertEqual(tag, 0x02)
        }
    }

    // MARK: - Container-level request/response round trips

    func testStepHistoryResponseRoundTrip() throws {
        let subData1: [UInt8] = [0x02, 0x00, 0x05] // steps = 5
        let subData2: [UInt8] = [0x40, 70]          // heartRate = 70

        let sub1 = HuaweiTLV().put(0x05, UInt8(bitPattern: Int8(0))).put(0x06, subData1)
        let sub2 = HuaweiTLV().put(0x05, UInt8(bitPattern: Int8(1))).put(0x06, subData2)

        let container = HuaweiTLV()
            .put(0x02, Int16(2))
            .put(0x03, Int32(1_700_000_000))
            .put(0x84, object: sub1)
            .put(0x84, object: sub2)

        let response = HuaweiTLV().put(0x81, object: container)

        let parsed = try FitnessStepHistoryResponse.parse(response)
        XCTAssertEqual(parsed.number, 2)
        XCTAssertEqual(parsed.samples.count, 2)
        XCTAssertEqual(parsed.samples[0].steps, 5)
        XCTAssertEqual(parsed.samples[0].timestamp, 1_700_000_000)
        XCTAssertEqual(parsed.samples[1].heartRate, 70)
        XCTAssertEqual(parsed.samples[1].timestamp, 1_700_000_000 + 60)
    }

    func testSleepHistoryResponseRoundTrip() throws {
        let sub = HuaweiTLV()
            .put(0x04, UInt8(2)) // type (meaning not confirmed — see doc comment)
            .put(0x05, [0xAA, 0xBB, 0xCC, 0xDD])

        let container = HuaweiTLV()
            .put(0x02, Int16(1))
            .put(0x83, object: sub)

        let response = HuaweiTLV().put(0x81, object: container)

        let parsed = try FitnessSleepHistoryResponse.parse(response)
        XCTAssertEqual(parsed.number, 1)
        XCTAssertEqual(parsed.samples.count, 1)
        XCTAssertEqual(parsed.samples[0].type, 2)
        XCTAssertEqual(parsed.samples[0].rawTimestamp, [0xAA, 0xBB, 0xCC, 0xDD])
    }

    func testCountResponseRoundTrip() throws {
        let container = HuaweiTLV().put(0x02, Int16(42))
        let response = HuaweiTLV().put(0x81, object: container)
        let count = try FitnessHistoryCountResponse.parse(response)
        XCTAssertEqual(count, 42)
    }

    func testCountRequestPayloadRoundTrip() throws {
        let payload = FitnessHistoryRequest.countRequestPayload(start: 1000, end: 2000)
        let parsed = try HuaweiTLV().parse(payload)
        XCTAssertTrue(parsed.contains(0x81))
        XCTAssertEqual(try parsed.int32(0x03), 1000)
        XCTAssertEqual(try parsed.int32(0x04), 2000)
    }

    func testDataRequestPayloadRoundTrip() throws {
        let payload = FitnessHistoryRequest.dataRequestPayload(count: 7)
        let parsed = try HuaweiTLV().parse(payload)
        let inner = try parsed.object(0x81)
        XCTAssertEqual(try inner.int16(0x02), 7)
    }
}
