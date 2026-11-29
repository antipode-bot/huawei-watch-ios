# Contributing

This project is at the research stage — the most valuable contribution right now isn't code, it's **answering open question #1 in [`RESEARCH.md`](./RESEARCH.md)**: does the Huawei Watch Fit 4 expose any BLE path that an iOS app could use, given that its main protocol runs over classic Bluetooth (which iOS blocks for third-party apps without MFi certification)?

Before starting new work, check the "Active Antipode requests" section at the top of `RESEARCH.md` — the crypto port and the iOS-BLE research question are currently assigned there, so work on something else to avoid duplicating effort (unless that request looks stale/abandoned).

## If you own a Huawei Watch Fit 4 and an iPhone (or Mac)

You can help without writing a line of Swift:

1. Follow "Option 1" or "Option 2" under open question #1 in `RESEARCH.md`.
2. Open an issue with whatever you find — logs, screenshots of discovered services/characteristics, `strings` output, anything. A negative result ("confirmed MFi-only, no BLE path exists") is just as valuable as a positive one: it tells us this approach is a dead end and saves everyone the trip.

## If you want to help with the Swift/protocol side

- `Sources/AntipodeProtocol/TLV.swift` has a first pass at the packet-encoding layer. It hasn't been tested against real device traffic yet (we have none to test against). Reviewing it against the original `HuaweiTLV.java` in Gadgetbridge for correctness is useful.
- The crypto primitives (`HuaweiCrypto.java` in Gadgetbridge) are ported in `Sources/AntipodeProtocol/Crypto.swift` — see RESEARCH.md section 4. Their test vectors come from a Python transcription of the Java, not from a real device, so validating them against a real capture is still valuable. The newer PAKE handshake variant is not ported.

## Ground rules

- This project is AGPLv3, same as Gadgetbridge — keep anything you add under the same license, and keep crediting Gadgetbridge/SBA Research where the understanding comes from.
- This is about **interoperability with a device you own**, not about modifying or redistributing Huawei's own apps. If you do binary analysis of the Huawei Health app as part of research question #1, keep it to personal-use protocol documentation (service UUIDs, strings, linked frameworks) — don't post large chunks of their decompiled code or redistribute their binary/assets here.
- Be precise about what's confirmed vs. guessed. `RESEARCH.md` exists so nobody has to re-derive what's already known, and so nobody builds on an assumption that turns out to be wrong.
