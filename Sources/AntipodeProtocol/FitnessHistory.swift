// Antipode — an independent iOS client for Huawei wearables
//
// This file is a Swift port of the step/sleep HISTORY SYNC records —
// the data that actually matters for syncing to Apple Health — from:
//
//     Gadgetbridge — devices/huawei/packets/FitnessData.java
//                    (MessageCount / MessageData, and the bitmap-encoded
//                    per-minute step/calorie/distance/heart-rate/SpO2
//                    record format inside StepResponse.parseData)
//     Copyright (C) 2024 Gadgetbridge contributors
//     https://codeberg.org/Freeyourgadget/Gadgetbridge
//
// This Swift port is licensed, like the original, under the GNU Affero
// General Public License v3.0 or later. See /LICENSE at the repository
// root for the full license text.
//
// Scope note: this only covers the *values and request/response shape*
// of fitness history records — it has nothing to do with the crypto
// layer (an active Antipode request) or the transport question (also
// active). A fully assembled, decrypted ReassembledHuaweiPacket (see
// Framing.swift) whose payload has been parsed into a HuaweiTLV (see
// TLV.swift) is what `FitnessStepHistoryResponse.parse`/
// `FitnessSleepHistoryResponse.parse` below expect as input.
//
// The step-record bitmap algorithm was validated against a hand-written
// Python port with constructed test vectors (all five known fields set
// at once, and a second vector covering three *unassigned* bitmap bits
// to confirm they fall through to `unknownValues` rather than being
// silently dropped or misattributed) before being typed out here — see
// FitnessHistoryTests.swift for the Swift-side equivalent.

import Foundation

/// Which Huawei Link Protocol command IDs to use for a given kind of
/// fitness history. Both kinds share the same two-step protocol: ask
/// `FitnessData` how many records are buffered (`MessageCount`), then
/// request that many records (`MessageData`).
public enum FitnessHistoryKind {
    case steps
    case sleep

    /// `FitnessData.MessageCount.{stepId,sleepId}` upstream.
    public var countCommandId: UInt8 {
        switch self {
        case .steps: return 0x0A
        case .sleep: return 0x0C
        }
    }

    /// `FitnessData.MessageData.{stepId,sleepId}` upstream.
    public var dataCommandId: UInt8 {
        switch self {
        case .steps: return 0x0B
        case .sleep: return 0x0D
        }
    }
}

/// A single data point extracted from a step-history sub-container's
/// bitmap-encoded payload, when its tag isn't one of the ones this
/// project currently assigns a name to (see `FitnessStepSample`'s
/// documented fields for the ones that are named).
///
/// Byte width isn't stored explicitly but is implied by `bitmap`/`tag`:
/// for `bitmap == 1`, tags `0x20` and `0x40` were read as a single byte
/// and everything else as two bytes; for `bitmap == 2`, every tag is a
/// single byte (see `FitnessStepSample.parse`).
public struct FitnessUnknownValue: Equatable {
    public let bitmap: Int // 1 or 2 — which feature bitmap this tag came from
    public let tag: UInt8
    public let value: Int
}

public enum FitnessHistoryParseError: Error, Equatable {
    case missingFeatureBitmap
    case missingSecondFeatureBitmap
    case truncatedValue(tag: UInt8)
}

/// One per-minute step-history sample. Named fields match the ones
/// Gadgetbridge's `StepResponse.SubContainer` assigns from the bitmap;
/// everything else lands in `unknownValues` rather than being dropped
/// silently — see `HuaweiFreebudsSupport`-style upstream TODOs for why
/// some bits (`0x01`, `0x10`, `0x20` in the first bitmap) are read but
/// not yet interpreted even by Gadgetbridge itself.
public struct FitnessStepSample: Equatable {
    /// Unix timestamp (seconds), computed as the record's base
    /// timestamp plus `60 * timestampOffset` — i.e. these samples are
    /// always on a one-minute grid.
    public let timestamp: Int
    public let steps: Int?
    public let calories: Int?
    public let distance: Int?
    public let heartRate: Int?
    public let spo2: Int?
    public let unknownValues: [FitnessUnknownValue]

    /// Parses one sub-container's raw bitmap-encoded `data` bytes
    /// (tag `0x06` inside a step sub-container TLV) into a sample.
    /// `baseTimestamp` and `timestampOffset` come from the surrounding
    /// container (tag `0x03`) and this sub-container (tag `0x05`)
    /// respectively — see `FitnessStepHistoryResponse.parse` below,
    /// which handles both and calls this for the bitmap payload only.
    public static func parse(
        data: [UInt8],
        baseTimestamp: Int,
        timestampOffset: Int8
    ) throws -> FitnessStepSample {
        guard !data.isEmpty else {
            throw FitnessHistoryParseError.missingFeatureBitmap
        }
        var i = 0
        let bitmap1 = data[i]
        i += 1

        var bitmap2: UInt8 = 0
        if bitmap1 & 0x80 != 0 {
            guard i < data.count else {
                throw FitnessHistoryParseError.missingSecondFeatureBitmap
            }
            bitmap2 = data[i]
            i += 1
        }

        var steps: Int? = nil
        var calories: Int? = nil
        var distance: Int? = nil
        var heartRate: Int? = nil
        var spo2: Int? = nil
        var unknown: [FitnessUnknownValue] = []

        // First bitmap: bits 0x01...0x40 (0x80 was the "bitmap2 follows"
        // flag, already consumed above — matches Gadgetbridge's
        // signed-byte loop bound, which stops once the sign bit would
        // be checked).
        let singleByteBitsBitmap1: Set<UInt8> = [0x20, 0x40]
        var bit: UInt8 = 1
        while bit < 0x80 {
            if bitmap1 & bit != 0 {
                let value: Int
                if singleByteBitsBitmap1.contains(bit) {
                    guard i < data.count else {
                        throw FitnessHistoryParseError.truncatedValue(tag: bit)
                    }
                    value = Int(data[i])
                    i += 1
                } else {
                    guard i + 1 < data.count else {
                        throw FitnessHistoryParseError.truncatedValue(tag: bit)
                    }
                    value = (Int(data[i]) << 8) | Int(data[i + 1])
                    i += 2
                }
                switch bit {
                case 0x02: steps = value
                case 0x04: calories = value
                case 0x08: distance = value
                case 0x40: heartRate = value
                default: unknown.append(FitnessUnknownValue(bitmap: 1, tag: bit, value: value))
                }
            }
            bit <<= 1
        }

        // Second bitmap: every tag here is single-byte upstream.
        if bitmap2 != 0 {
            var bit2: UInt16 = 1
            while bit2 < 0x100 {
                let b = UInt8(bit2)
                if bitmap2 & b != 0 {
                    guard i < data.count else {
                        throw FitnessHistoryParseError.truncatedValue(tag: b)
                    }
                    let value = Int(data[i])
                    i += 1
                    if b == 0x01 {
                        spo2 = value
                    } else {
                        unknown.append(FitnessUnknownValue(bitmap: 2, tag: b, value: value))
                    }
                }
                bit2 <<= 1
            }
        }

        let timestamp = baseTimestamp + 60 * Int(timestampOffset)
        return FitnessStepSample(
            timestamp: timestamp,
            steps: steps,
            calories: calories,
            distance: distance,
            heartRate: heartRate,
            spo2: spo2,
            unknownValues: unknown
        )
    }
}

/// One sleep-history sub-container. **Deliberately incomplete, matching
/// upstream**: Gadgetbridge's own `SleepResponse.SubContainer` reads
/// `timestamp` as raw, undecoded bytes (`getBytes(0x05)`) rather than
/// computing an actual Unix timestamp the way the step response does —
/// there's no existing reference for what that byte layout means, so
/// this port doesn't invent one either. `type` is presumed to be a
/// sleep-stage classification (awake/light/deep/REM or similar) by
/// analogy with other fitness trackers, but that mapping isn't
/// confirmed anywhere in the source read so far — flagging rather than
/// guessing.
public struct FitnessSleepSample: Equatable {
    public let type: UInt8
    public let rawTimestamp: [UInt8]
}

/// Note: this TLV-based sleep summary is a *different* feature from
/// "TruSleep" (raw accelerometer + PPG sensor file download and
/// analysis, `HuaweiTruSleepParser.java` upstream) — that one is its
/// own file-transfer mechanism, and Gadgetbridge's own sleep-stage
/// analysis for it is an explicit `FIXME`/not-yet-implemented stub
/// upstream, not something this project has a reference to port from
/// either. Both are open areas, not just the Notifications/messaging
/// gap noted in RESEARCH.md open question #4.

/// Builds request payloads for the `FitnessData.MessageCount` /
/// `FitnessData.MessageData` commands. Pair with
/// `HuaweiPacketSerializer.serialize(serviceId: 0x07, commandId:
/// kind.countCommandId / kind.dataCommandId, payload: ...)` from
/// Framing.swift to get a transport-ready frame.
public enum FitnessHistoryRequest {
    /// `FitnessData.MessageCount.Request` upstream: asks how many
    /// history records exist in the half-open Unix-timestamp range
    /// `[start, end)`.
    public static func countRequestPayload(start: Int32, end: Int32) -> [UInt8] {
        HuaweiTLV()
            .put(0x81)
            .put(0x03, start)
            .put(0x04, end)
            .serialize()
    }

    /// `FitnessData.MessageData.Request` upstream: asks for `count`
    /// buffered records (steps or sleep, depending on which command ID
    /// this payload is sent with).
    public static func dataRequestPayload(count: Int16) -> [UInt8] {
        HuaweiTLV()
            .put(0x81, object: HuaweiTLV().put(0x02, count))
            .serialize()
    }
}

/// Parses a `FitnessData.MessageCount.Response`.
public enum FitnessHistoryCountResponse {
    public static func parse(_ tlv: HuaweiTLV) throws -> Int16 {
        try tlv.object(0x81).int16(0x02)
    }
}

/// Parses a `FitnessData.MessageData.StepResponse`: container tag
/// `0x81` holds the record count (`0x02`) and a base timestamp (`0x03`),
/// wrapping a list of per-minute sub-containers (`0x84`, each holding a
/// timestamp offset at `0x05` and the bitmap-encoded payload at `0x06`
/// that `FitnessStepSample.parse` decodes).
public enum FitnessStepHistoryResponse {
    public struct Parsed: Equatable {
        public let number: Int16
        public let samples: [FitnessStepSample]
    }

    public static func parse(_ tlv: HuaweiTLV) throws -> Parsed {
        let container = try tlv.object(0x81)
        let number = try container.int16(0x02)
        let baseTimestamp = try container.int32(0x03)
        let subContainers = container.objects(0x84)

        let samples = try subContainers.map { sub -> FitnessStepSample in
            let offsetByte = try sub.byte(0x05)
            let data = try sub.bytes(0x06)
            return try FitnessStepSample.parse(
                data: data,
                baseTimestamp: Int(baseTimestamp),
                timestampOffset: Int8(bitPattern: offsetByte)
            )
        }
        return Parsed(number: number, samples: samples)
    }
}

/// Parses a `FitnessData.MessageData.SleepResponse`: container tag
/// `0x81` holds the record count (`0x02`), wrapping a list of
/// sub-containers (`0x83`, each holding a `type` byte at `0x04` and the
/// still-undecoded raw timestamp bytes at `0x05` — see
/// `FitnessSleepSample`'s doc comment for why that stays raw here,
/// matching upstream).
public enum FitnessSleepHistoryResponse {
    public struct Parsed: Equatable {
        public let number: Int16
        public let samples: [FitnessSleepSample]
    }

    public static func parse(_ tlv: HuaweiTLV) throws -> Parsed {
        let container = try tlv.object(0x81)
        let number = try container.int16(0x02)
        let subContainers = container.objects(0x83)

        let samples = try subContainers.map { sub -> FitnessSleepSample in
            let type = try sub.byte(0x04)
            let rawTimestamp = try sub.bytes(0x05)
            return FitnessSleepSample(type: type, rawTimestamp: rawTimestamp)
        }
        return Parsed(number: number, samples: samples)
    }
}
