// Antipode — an independent iOS client for Huawei wearables
//
// This file is a Swift re-implementation of the Huawei Link Protocol's
// TLV (tag-length-value) packet encoding. The packet format and the
// VarInt length-encoding scheme below were originally reverse-engineered
// and documented by the Gadgetbridge project:
//
//     Gadgetbridge — HuaweiTLV.java
//     Copyright (C) 2024 Damien Gaignon, Martin.JM, Vitalii Tomin
//     https://codeberg.org/Freeyourgadget/Gadgetbridge
//     (TLV parsing/serialisation approach itself credited there to
//      https://github.com/yihleego/tlv)
//
// This Swift port is licensed, like the original, under the GNU Affero
// General Public License v3.0 or later. See /LICENSE at the repository
// root for the full license text.
//
// NOTE: this file only covers the transport-agnostic packet format
// (tag/length/value framing). The encryption/handshake layer
// (HuaweiCrypto.java upstream) has NOT been ported yet — see
// RESEARCH.md, open question #1, for why.

import Foundation

/// Thrown when a requested tag isn't present in a parsed TLV structure.
public struct MissingTagError: Error {
    public let tag: UInt8
    public init(tag: UInt8) { self.tag = tag }
}

/// Thrown when a buffer is malformed (truncated, or an element size
/// larger than the remaining buffer).
public struct TLVParseError: Error {
    public let message: String
    public init(_ message: String) { self.message = message }
}

/// Big-endian, base-128 variable length integer encoding used for TLV
/// element lengths in the Huawei Link Protocol.
///
/// Unlike the more common protobuf-style LEB128 (little-endian, most
/// bytes carry the continuation bit), this format is:
///   - most-significant 7-bit chunk first,
///   - continuation bit (0x80) set on every byte *except the last*,
///   - the final byte (least-significant chunk) has no continuation bit.
enum VarInt {
    /// Number of bytes needed to encode `value`.
    static func size(of value: Int) -> Int {
        var v = UInt32(truncatingIfNeeded: value)
        var result = 0
        repeat {
            result += 1
            v >>= 7
        } while v != 0
        return result
    }

    /// Encode `value` as a VarInt byte sequence.
    static func encode(_ value: Int) -> [UInt8] {
        let count = size(of: value)
        var result = [UInt8](repeating: 0, count: count)
        var v = UInt32(truncatingIfNeeded: value)
        result[count - 1] = UInt8(v & 0x7F)
        var offset = count - 2
        while offset >= 0 {
            v >>= 7
            result[offset] = UInt8((v & 0x7F) | 0x80)
            offset -= 1
        }
        return result
    }

    /// Decode a VarInt starting at `offset` in `bytes`.
    /// Returns the decoded value and the number of bytes consumed.
    static func decode(_ bytes: [UInt8], offset: Int) throws -> (value: Int, size: Int) {
        var result: UInt32 = 0
        var i = offset
        while true {
            guard i < bytes.count else {
                throw TLVParseError("VarInt ran past end of buffer")
            }
            let b = bytes[i]
            result += UInt32(b & 0x7F)
            if (b & 0x80) == 0 { break }
            result <<= 7
            i += 1
        }
        return (Int(result), i - offset + 1)
    }
}

/// A single tag/length/value element.
public struct TLVElement: Equatable {
    public let tag: UInt8
    public let value: [UInt8]

    public init(tag: UInt8, value: [UInt8]) {
        self.tag = tag
        self.value = value
    }

    /// Encoded length: 1 (tag) + VarInt(length) + value bytes.
    public var length: Int {
        1 + VarInt.size(of: value.count) + value.count
    }

    public func serialize() -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(length)
        out.append(tag)
        out.append(contentsOf: VarInt.encode(value.count))
        out.append(contentsOf: value)
        return out
    }
}

/// An ordered collection of TLV elements, mirroring Gadgetbridge's
/// `HuaweiTLV` class. Tags are not required to be unique — `get*(tag:)`
/// returns the *first* match (matching the Java `getBytes` behaviour),
/// while `remove(tag:)` removes the *last* match (matching Java too).
public final class HuaweiTLV {
    private(set) var elements: [TLVElement] = []

    public init() {}

    public var length: Int {
        elements.reduce(0) { $0 + $1.length }
    }

    // MARK: - Parsing

    @discardableResult
    public func parse(_ buffer: [UInt8], offset: Int = 0, length: Int? = nil) throws -> HuaweiTLV {
        let total = length ?? (buffer.count - offset)
        var parsed = 0
        while parsed < total {
            let tag = buffer[offset + parsed]
            parsed += 1
            // A trailing null byte can appear after decryption padding; ignore it.
            if parsed == total && tag == 0 {
                break
            }
            let (size, varIntSize) = try VarInt.decode(buffer, offset: offset + parsed)
            parsed += varIntSize
            guard offset + parsed + size <= buffer.count else {
                throw TLVParseError("Element value overruns buffer (malformed TLV)")
            }
            let value = Array(buffer[(offset + parsed)..<(offset + parsed + size)])
            elements.append(TLVElement(tag: tag, value: value))
            parsed += size
        }
        return self
    }

    // MARK: - Serializing

    public func serialize() -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(length)
        for element in elements {
            out.append(contentsOf: element.serialize())
        }
        return out
    }

    // MARK: - Building (put)

    @discardableResult
    public func put(_ tag: UInt8) -> HuaweiTLV {
        elements.append(TLVElement(tag: tag, value: []))
        return self
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: [UInt8]) -> HuaweiTLV {
        elements.append(TLVElement(tag: tag, value: value))
        return self
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: UInt8) -> HuaweiTLV {
        put(tag, [value])
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: Bool) -> HuaweiTLV {
        put(tag, [value ? 1 : 0])
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: Int32) -> HuaweiTLV {
        var be = value.bigEndian
        return put(tag, withUnsafeBytes(of: &be) { Array($0) })
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: Int16) -> HuaweiTLV {
        var be = value.bigEndian
        return put(tag, withUnsafeBytes(of: &be) { Array($0) })
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: Int64) -> HuaweiTLV {
        var be = value.bigEndian
        return put(tag, withUnsafeBytes(of: &be) { Array($0) })
    }

    @discardableResult
    public func put(_ tag: UInt8, _ value: String) -> HuaweiTLV {
        put(tag, Array(value.utf8))
    }

    @discardableResult
    public func put(_ tag: UInt8, object value: HuaweiTLV) -> HuaweiTLV {
        put(tag, value.serialize())
    }

    // MARK: - Reading (get)

    public func bytes(_ tag: UInt8) throws -> [UInt8] {
        guard let element = elements.first(where: { $0.tag == tag }) else {
            throw MissingTagError(tag: tag)
        }
        return element.value
    }

    public func bytes(_ tag: UInt8, default defaultValue: [UInt8]) -> [UInt8] {
        (try? bytes(tag)) ?? defaultValue
    }

    public func byte(_ tag: UInt8) throws -> UInt8 {
        try bytes(tag)[0]
    }

    public func bool(_ tag: UInt8) throws -> Bool {
        try bytes(tag)[0] == 1
    }

    public func int32(_ tag: UInt8) throws -> Int32 {
        let b = try bytes(tag)
        return b.withUnsafeBytes { $0.load(as: Int32.self) }.bigEndian
    }

    public func int16(_ tag: UInt8) throws -> Int16 {
        let b = try bytes(tag)
        return b.withUnsafeBytes { $0.load(as: Int16.self) }.bigEndian
    }

    public func int64(_ tag: UInt8) throws -> Int64 {
        let b = try bytes(tag)
        return b.withUnsafeBytes { $0.load(as: Int64.self) }.bigEndian
    }

    /// Mirrors Java's `getAsInteger`: interprets 1/2/4-byte fields as an
    /// unsigned value of the appropriate width, widened to Int.
    public func asInteger(_ tag: UInt8) throws -> Int {
        let b = try bytes(tag)
        switch b.count {
        case 1:
            return Int(b[0])
        case 2:
            return Int(try int16(tag)) & 0xFFFF
        default:
            return Int(try int32(tag))
        }
    }

    public func string(_ tag: UInt8) throws -> String {
        String(decoding: try bytes(tag), as: UTF8.self)
    }

    public func object(_ tag: UInt8) throws -> HuaweiTLV {
        try HuaweiTLV().parse(try bytes(tag))
    }

    public func objects(_ tag: UInt8) -> [HuaweiTLV] {
        elements
            .filter { $0.tag == tag }
            .compactMap { try? HuaweiTLV().parse($0.value) }
    }

    public func contains(_ tag: UInt8) -> Bool {
        elements.contains { $0.tag == tag }
    }

    /// Removes the *last* element with the given tag (matches Java
    /// behaviour) and returns its value, if any.
    @discardableResult
    public func remove(_ tag: UInt8) -> [UInt8]? {
        guard let index = elements.lastIndex(where: { $0.tag == tag }) else {
            return nil
        }
        return elements.remove(at: index).value
    }
}

extension HuaweiTLV: CustomStringConvertible {
    public var description: String {
        guard !elements.isEmpty else { return "Empty" }
        return elements
            .map { "{tag: \(String($0.tag, radix: 16)) - Value: \($0.value.map { String(format: "%02x", $0) }.joined())}" }
            .joined(separator: " - ")
    }
}
