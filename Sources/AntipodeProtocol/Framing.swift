// Antipode — an independent iOS client for Huawei wearables
//
// This file is a Swift port of the Huawei Link Protocol's packet FRAMING
// layer: the magic byte, length field, multi-packet slicing (for payloads
// larger than one transport write), and CRC16 checksum that wrap every
// TLV payload (see TLV.swift) before it goes out over the wire — in
// either direction, and regardless of whether that wire ends up being
// BLE GATT or classic-Bluetooth RFCOMM (see RESEARCH.md open question #1
// for why that's still unresolved; this layer doesn't care either way).
// Ported from:
//
//     Gadgetbridge — HuaweiPacket.java (framing/slicing logic)
//                    util/CheckSums.java (the specific CRC16 variant used)
//     Copyright (C) 2024 Damien Gaignon, Martin.JM and other contributors
//     https://codeberg.org/Freeyourgadget/Gadgetbridge
//
// This Swift port is licensed, like the original, under the GNU Affero
// General Public License v3.0 or later. See /LICENSE at the repository
// root for the full license text.
//
// NOTE: this file deliberately does NOT implement encryption/decryption.
// `HuaweiPacketCrypto` below is a seam: whichever TLV element is tagged
// 0x7C (encrypted-envelope flag) still needs a real AES/HMAC-SHA256
// implementation plugged in, which is the subject of a currently-active
// Antipode request ("Port Huawei Link Protocol crypto layer to Swift +
// CI") — see RESEARCH.md. A `HuaweiPacketCrypto` conformance from that
// work can be passed into the types below once it lands; nothing here
// should be duplicated by that work, and nothing here depends on it
// existing yet (reassembly/serialization work on the *framing* bytes
// regardless of what's inside the TLV payload).
//
// Validated against a hand-written Python simulation before being typed
// out here (unsliced round-trip, multi-slice round-trip with a 600-byte
// payload at a 50-byte slice size, two packets concatenated in a single
// transport read, and a byte-by-byte fragmented delivery) — see the
// CRC16 test vectors and the reassembler tests in FramingTests.swift for
// the Swift-side equivalent checks.

import Foundation

/// The CRC16 variant the Huawei Link Protocol uses to checksum each
/// framed packet (magic byte through payload, *before* the CRC itself).
/// This is **not** a standard named CRC16 (not CCITT, not ANSI/IBM) —
/// it's the specific bit-twiddling variant Gadgetbridge's
/// `CheckSums.getCRC16(byte[], int)` implements, transcribed byte-for-byte.
public enum HuaweiCRC16 {
    /// Computes the checksum over `bytes`, starting from `initial`.
    /// The Huawei Link Protocol always calls this with `initial: 0x0000`
    /// (see `HuaweiPacket.serializeUnsliced`/`serializeSliced` upstream,
    /// which both pass `0x0000` explicitly) — the `0xFFFF` default below
    /// only matches upstream's separate no-arg `getCRC16(byte[])`
    /// overload, which this protocol does not use, but is kept as the
    /// conventional CRC16 default for anyone reusing this type elsewhere.
    public static func compute(_ bytes: [UInt8], initial: UInt16 = 0xFFFF) -> UInt16 {
        var crc: UInt32 = UInt32(initial)
        for b in bytes {
            crc = ((crc >> 8) | (crc << 8)) & 0xffff
            crc ^= UInt32(b)
            crc ^= (crc & 0xff) >> 4
            crc ^= (crc << 12) & 0xffff
            crc ^= ((crc & 0xff) << 5) & 0xffff
            crc &= 0xffff
        }
        return UInt16(crc & 0xffff)
    }
}

/// Framing-level constants.
public enum HuaweiFraming {
    /// Every packet starts with this byte.
    public static let magic: UInt8 = 0x5A

    /// Slice-marker values used in the byte right after the length
    /// field, when a payload doesn't fit in one transport write.
    /// `0x00` (or anything outside 1...3) means "not sliced".
    public static let sliceFirst: UInt8 = 0x01
    public static let sliceMiddle: UInt8 = 0x02
    public static let sliceLast: UInt8 = 0x03
}

/// Thrown by `HuaweiPacketReassembler.feed` when the bytes fed in don't
/// form a valid packet. A caller that gets one of these should treat the
/// connection as desynchronized rather than retrying with more bytes.
public enum HuaweiFramingError: Error, Equatable {
    case bufferTooShort
    case magicMismatch(found: UInt8)
    case negativeLength(Int16)
    case checksumMismatch(expected: UInt16, actual: UInt16)
}

/// A fully reassembled (but not yet decrypted, and not yet TLV-parsed)
/// Huawei Link Protocol packet: the service/command pair plus whatever
/// bytes followed them (a TLV blob in the overwhelming majority of
/// cases; upstream flags a small number of service/command
/// combinations — e.g. 0x0A/0x05, 0x28/0x06, 0x2C/0x05, 0x1C/0x05 — as
/// NOT being TLV, with a `// TODO: this doesn't seem to be TLV` note of
/// its own, so this type doesn't assume TLV either).
public struct ReassembledHuaweiPacket: Equatable {
    public let serviceId: UInt8
    public let commandId: UInt8
    public let payload: [UInt8]

    public init(serviceId: UInt8, commandId: UInt8, payload: [UInt8]) {
        self.serviceId = serviceId
        self.commandId = commandId
        self.payload = payload
    }
}

/// Reassembles raw transport bytes (as they arrive from BLE notify/read
/// or an RFCOMM socket, in whatever chunk sizes the transport hands
/// over — one byte at a time, one packet at a time, or several packets
/// concatenated in a single read) into complete `ReassembledHuaweiPacket`
/// values.
///
/// This type is deliberately transport-agnostic: it only knows about
/// bytes in, packets out. Usage:
///
/// ```swift
/// let reassembler = HuaweiPacketReassembler()
/// var pending: [UInt8] = newlyReceivedBytes
/// while !pending.isEmpty {
///     let (packet, leftover) = try reassembler.feed(pending)
///     if let packet { handle(packet) }
///     pending = leftover
/// }
/// ```
///
/// Not thread-safe; use one instance per connection, from one queue.
public final class HuaweiPacketReassembler {
    /// Bytes carried over from a previous `feed` call that didn't yet
    /// contain a complete packet header (magic + length).
    private var partial: [UInt8]? = nil

    /// Payload accumulated so far across a multi-slice packet (nil when
    /// not currently mid-slice-sequence).
    private var slicedPayload: [UInt8]? = nil

    public init() {}

    /// Feeds `data` in. Returns the packet if one completed, and any
    /// bytes left over after it (which may themselves contain the start
    /// or all of the *next* packet — keep calling `feed` with the
    /// leftover until it's empty).
    ///
    /// Throws `HuaweiFramingError` if the bytes seen so far can't be a
    /// valid packet (bad magic, bad checksum) — this can only happen
    /// once enough bytes have arrived to check, so a short/partial read
    /// never throws by itself.
    public func feed(_ newData: [UInt8]) throws -> (packet: ReassembledHuaweiPacket?, leftover: [UInt8]) {
        var data = newData
        if let carried = partial {
            data = carried + data
            partial = nil
        }

        guard data.count >= 1 else {
            partial = data
            return (nil, [])
        }

        guard data[0] == HuaweiFraming.magic else {
            throw HuaweiFramingError.magicMismatch(found: data[0])
        }

        guard data.count >= 3 else {
            partial = data
            return (nil, [])
        }

        let expectedSizeRaw = Int16(bitPattern: UInt16(data[1]) << 8 | UInt16(data[2]))
        guard expectedSizeRaw >= 0 else {
            throw HuaweiFramingError.negativeLength(expectedSizeRaw)
        }
        let expectedSize = Int(expectedSizeRaw)

        let remainingAfterHeader = data.count - 3
        guard expectedSize + 2 <= remainingAfterHeader else {
            // Not enough bytes yet for this packet's body + CRC.
            partial = data
            return (nil, [])
        }

        var idx = 3
        var addLen = 1
        let sliceMarker = data[idx]
        idx += 1
        let isSliceFragment = (sliceMarker == HuaweiFraming.sliceFirst
            || sliceMarker == HuaweiFraming.sliceMiddle
            || sliceMarker == HuaweiFraming.sliceLast)
        if isSliceFragment {
            idx += 1 // discard the per-fragment flag/counter byte
            addLen += 1
        }

        let bodyLength = expectedSize - addLen
        guard bodyLength >= 0, idx + bodyLength + 2 <= data.count else {
            // Shouldn't happen given the remaining-bytes check above,
            // but guards against a malformed length field.
            partial = data
            return (nil, [])
        }

        var fragmentPayload = Array(data[idx..<(idx + bodyLength)])
        idx += bodyLength

        let expectedChecksum = UInt16(data[idx]) << 8 | UInt16(data[idx + 1])
        idx += 2

        let leftover = Array(data[idx...])

        let dataForChecksum = Array(data[0..<(expectedSize + 3)])
        let actualChecksum = HuaweiCRC16.compute(dataForChecksum, initial: 0x0000)
        guard actualChecksum == expectedChecksum else {
            throw HuaweiFramingError.checksumMismatch(expected: expectedChecksum, actual: actualChecksum)
        }

        if isSliceFragment {
            if let existing = slicedPayload {
                fragmentPayload = existing + fragmentPayload
            }
            if sliceMarker != HuaweiFraming.sliceLast {
                slicedPayload = fragmentPayload
                return (nil, leftover)
            }
            slicedPayload = nil
        }

        guard fragmentPayload.count >= 2 else {
            partial = nil
            return (nil, leftover)
        }

        let packet = ReassembledHuaweiPacket(
            serviceId: fragmentPayload[0],
            commandId: fragmentPayload[1],
            payload: Array(fragmentPayload[2...])
        )
        return (packet, leftover)
    }
}

/// The interface the not-yet-ported crypto layer is expected to satisfy
/// (Antipode request: "Port Huawei Link Protocol crypto layer to Swift +
/// CI" — see `RESEARCH.md`), so that anything built against this framing
/// layer in the meantime doesn't need to change shape once that lands.
/// Based on `HuaweiCrypto.java` upstream: an AES encrypt/decrypt pair,
/// keyed by material derived during the pairing handshake (HMAC-SHA256
/// challenge/response, mixed with the device's Bluetooth MAC address and
/// a static embedded secret).
///
/// This describes *shape* only, not a rigid mandate — it does not decide
/// CryptoKit vs. CommonCrypto, GCM vs. CBC, or exactly how key material
/// is supplied, all of which is the crypto-port request's call to make.
/// Treat this as a starting proposal for the seam between framing and
/// crypto, not a contract that PR is required to match exactly.
public protocol HuaweiPacketCrypto {
    /// Encrypts a plaintext TLV payload for a packet whose outer TLV tag
    /// (`0x7C` upstream) marks it as needing encryption.
    func encrypt(_ plaintext: [UInt8]) throws -> [UInt8]

    /// Decrypts bytes previously produced by `encrypt(_:)` — or received
    /// from the device — back into the plaintext TLV payload.
    func decrypt(_ ciphertext: [UInt8]) throws -> [UInt8]
}

/// Builds outgoing packets: wraps a serviceId/commandId/payload (payload
/// is typically a serialized TLV — see `HuaweiTLV.serialize()` — but,
/// matching `HuaweiPacketReassembler`, this type doesn't assume that)
/// into one or more framed, checksummed, transport-ready byte arrays,
/// slicing into multiple packets when the payload doesn't fit within
/// `sliceSize`.
public enum HuaweiPacketSerializer {
    /// `sliceSize` should match the negotiated MTU/slice size for the
    /// connection (`ParamsProvider.getSliceSize()` upstream; Gadgetbridge
    /// defaults this to `0xF4` = 244 bytes before any negotiation).
    public static func serialize(
        serviceId: UInt8,
        commandId: UInt8,
        payload: [UInt8],
        sliceSize: Int = 0xF4
    ) -> [[UInt8]] {
        let headerLength = 5 // magic + length(2) + slice + flag
        let bodyHeaderLength = 2 // serviceId + commandId
        let footerLength = 2 // CRC16
        let maxBodySize = sliceSize - headerLength - footerLength
        let packetCount = Int(ceil(Double(payload.count + bodyHeaderLength) / Double(maxBodySize)))

        guard packetCount > 1 else {
            return [serializeUnsliced(serviceId: serviceId, commandId: commandId, payload: payload)]
        }

        var frames: [[UInt8]] = []
        var pos = 0
        var sliceMarker = HuaweiFraming.sliceFirst
        var flag: UInt8 = 0x00

        for i in 0..<packetCount {
            let remaining = payload.count - pos
            let packetSize = min(sliceSize, remaining + headerLength + footerLength)
            var contentSize = packetSize - headerLength - footerLength
            let isLast = (i == packetCount - 1)
            let thisSlice: UInt8 = isLast ? HuaweiFraming.sliceLast : sliceMarker

            var frame: [UInt8] = []
            frame.append(HuaweiFraming.magic)
            let lengthField = UInt16(packetSize - headerLength)
            frame.append(UInt8(lengthField >> 8))
            frame.append(UInt8(lengthField & 0xff))
            frame.append(thisSlice)
            frame.append(flag)
            flag &+= 1

            if thisSlice == HuaweiFraming.sliceFirst {
                frame.append(serviceId)
                frame.append(commandId)
                sliceMarker = HuaweiFraming.sliceMiddle
                contentSize -= 2
            }

            let chunk = Array(payload[pos..<(pos + contentSize)])
            pos += contentSize
            frame.append(contentsOf: chunk)

            let crc = HuaweiCRC16.compute(frame, initial: 0x0000)
            frame.append(UInt8(crc >> 8))
            frame.append(UInt8(crc & 0xff))

            frames.append(frame)
        }
        return frames
    }

    private static func serializeUnsliced(serviceId: UInt8, commandId: UInt8, payload: [UInt8]) -> [UInt8] {
        let bodyHeaderLength = 2
        let bodyLength = bodyHeaderLength + payload.count

        var frame: [UInt8] = []
        frame.append(HuaweiFraming.magic)
        let lengthField = UInt16(bodyLength + 1)
        frame.append(UInt8(lengthField >> 8))
        frame.append(UInt8(lengthField & 0xff))
        frame.append(0x00)
        frame.append(serviceId)
        frame.append(commandId)
        frame.append(contentsOf: payload)

        let crc = HuaweiCRC16.compute(frame, initial: 0x0000)
        frame.append(UInt8(crc >> 8))
        frame.append(UInt8(crc & 0xff))
        return frame
    }
}
