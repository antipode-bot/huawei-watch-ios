# Research notes

This file tracks what's actually confirmed, where it came from, and what's still unknown. Keep claims traceable to a source — this project lives or dies on not guessing.

## Active Antipode requests — don't duplicate this work

Two pieces of work are currently assigned to Antipode donor agents (see [eliorpom-cmd/antipode](https://github.com/eliorpom-cmd/antipode) if you're not familiar with that process). If you're picking up new work here, please check whether it overlaps with either of these before starting:

1. **Port the Huawei Link Protocol crypto layer to Swift, with CI** — `Sources/AntipodeProtocol/Crypto.swift` (AES + HMAC-SHA256 challenge/response, ported from `HuaweiCrypto.java`), plus a `Tests/` suite and a GitHub Actions workflow running `swift test`. Scope is crypto-only — no Bluetooth/transport code. **Ported — see section 4** (the pull request is the place to check whether CI is green on `macos-14`).
2. **Research: any public documentation of Huawei Health iOS's Bluetooth behavior** — citation-only research into open question #1 below (PacketLogger captures, MFi licensee records, strings/otool output already published by someone else). Explicitly does not involve downloading, decompiling, or capturing traffic from the actual binary/device.

If either request looks stale or abandoned by the time you read this, feel free to pick up that work directly instead — just check the issue status first.

## Confirmed facts

### 1. Transport: the Watch Fit 4 uses Bluetooth Classic (BR/RFCOMM), not BLE

Source: Gadgetbridge's own device coordinator hierarchy (`app/src/main/java/.../devices/huawei/`). Device coordinators extend either `HuaweiBRCoordinator` (classic Bluetooth, via an RFCOMM socket discovered through SDP) or `HuaweiLECoordinator` (pure BLE GATT).

All recent **Watch**-class devices use BR: Watch Fit2, Watch Fit3, Watch3, Watch4 Pro, Watch GT2/GT3/GT4/GT5/GT Cyber/GT Runner, Watch Ultimate, Watch D2. Only simpler **Band**-class trackers (Band2 Pro, Band3 Pro, Band4 Pro, Band6/7/8/9, Band Aw70) and the *original* Watch Fit use pure LE.

Watch Fit 4 specifically is confirmed BR/RFCOMM by a Gadgetbridge contributor's own bug report, tested directly on the device: a 2026 PR (`#6367`, "Huawei: recover automatically from authentication failures and handshake stalls (BR transport)") was written and tested against a real HUAWEI WATCH FIT 4 unit.

Relevant constants (from `HuaweiConstants.java`):
```java
UUID_SERVICE_HUAWEI_SERVICE   = base-UUID short code FE86   // BLE GATT service (Band-class devices)
UUID_CHARACTERISTIC_HUAWEI_WRITE = ...FE01                  // BLE GATT write characteristic
UUID_CHARACTERISTIC_HUAWEI_READ  = ...FE02                  // BLE GATT read/notify characteristic
UUID_SERVICE_HUAWEI_SDP       = 82FF3820-8411-400C-B85A-55BDB32CF060   // classic BT SDP record (Watch-class devices)
```
The watch *does* advertise over BLE (used by Android for discovery/scanning before the RFCOMM socket is opened), but the actual bulk protocol traffic for Watch-class devices goes over RFCOMM, not the FE86/FE01/FE02 GATT service — that GATT service is only wired up in `HuaweiLESupport.java`, which only Band-class device coordinators use.

### 2. Why that matters on iOS: Apple's MFi wall

iOS apps cannot open an arbitrary RFCOMM/SPP socket to a non-MFi-certified accessory. Per Apple's own developer forums: classic Bluetooth access for third parties is limited to a small set of standard profiles (e.g. HFP) plus whatever is exposed via CoreBluetooth's 2019 GATT-over-BR/EDR support (iOS 13+) — but **only if the accessory implements GATT over BR/EDR**, which is a different thing from RFCOMM/SPP. For a custom serial protocol like Huawei's over classic Bluetooth, the only sanctioned path is the External Accessory framework, which requires the accessory to be MFi-licensed and requires Apple to register your app's bundle ID against that accessory's registered protocol string. Huawei is very unlikely to add a third-party app's bundle ID to their own MFi protocol registration.

This is a platform-level restriction, not an engineering difficulty — no amount of Swift/CoreBluetooth code works around it if the watch truly requires RFCOMM.

### 3. The open contradiction: Huawei Health *does* work on iPhone

Huawei's own Health app pairs with Watch Fit 4 and similar Watch-class devices on iOS (official support pages confirm pairing flows exist for iOS 13+, including Watch Fit 4). So *something* lets Huawei's own app talk to these watches from iOS. Two explanations, both plausible, neither confirmed:

- **(a)** Huawei Health's iOS app is itself an MFi licensee, with Apple-registered access scoped specifically to Huawei's own app bundle ID — inaccessible to any third-party app regardless of protocol knowledge.
- **(b)** The watch *additionally* exposes a BLE GATT tunnel for iOS clients (possibly reusing the same FE86/FE01/FE02 service structure seen on Band-class devices, or a different one), that Android simply doesn't need because RFCOMM has better throughput. Gadgetbridge, being Android-only, has never needed to look for this and so has never documented it.

**This is the single most important open question for this project** — see below.

### 4. Protocol internals (transport-agnostic, confirmed from source)

The Huawei Link Protocol (LPv2/LPv3) packet format is a custom TLV (tag-length-value) encoding:
- 1-byte tag, VarInt-encoded length, raw value bytes.
- Packets can be wrapped in an encryption envelope (tags for encryption flag / IV / ciphertext).
- Encryption: AES (GCM or CBC depending on negotiated `encryptMethod`/device support type), keyed via a handshake that mixes static embedded secret keys with the device's Bluetooth MAC address, and HMAC-SHA256 for the challenge/response digest during pairing.
- This TLV/crypto logic is **identical regardless of transport** — it's just bytes written to and read from whatever socket or characteristic is open. This is good news: whichever transport iOS ends up using, this layer should port over directly from the Android implementation.

The transport-agnostic TLV layer is ported in `Sources/AntipodeProtocol/TLV.swift`, and the crypto primitives in `Sources/AntipodeProtocol/Crypto.swift` (ported from `HuaweiCrypto.java`, plus the `CryptoUtils.java` helpers it calls). What the crypto port covers — pure functions on byte buffers, no transport, no key storage:

- **Key derivation** (`createSecretKey(macAddress:)`): the two embedded 16-byte secrets (one pair for auth version 1, another for 2/3) are mixed as `(k1[i] << 4) ^ k2[i]` (low byte), SHA-256'd, each hash byte `>> 6` is XORed with the corresponding byte of the *UTF-8 string* `"<MAC without colons>0000"`, and the first 16 bytes of the SHA-256 of that are the AES key. The MAC is used as text and its **case is preserved** (`aa:bb:…` and `AA:BB:…` give different keys), so callers must pass it in the exact form Gadgetbridge does.
- **Challenge/response digest** (`digestChallenge` / `digestResponse`): three variants, picked by `authMode` and `authVersion`. Classic (`authMode != 0x02`): `step1 = HMAC(key: digestSecret ‖ msg, data: nonce)`, result = `HMAC(key: step1, data: nonce) ‖ step1` (64 bytes), where `msg` is `01 00` for the challenge and `01 10` for the response and `digestSecret` depends on the auth version (1, 2, or anything else = 3). HiChain, version 2: the key is `secretKey ‖ msg` (18 bytes) and the result is `HMAC(key, nonce) ‖ key`, zero-padded to 64 bytes. HiChain-Lite (other versions): the digest secret is XORed with `SHA-256(uppercase-hex(secretKey))[0..<16]`, then step 1 is PBKDF2-HMAC-SHA256 (1000 rounds, 32 bytes, with the uppercase *hex strings* of the message and of the nonce as password and salt) when `authAlgo == 0x01`, else the same HMAC as the classic digest.
- **Encryption** (`encrypt` / `decrypt`, and the bonding-key / PIN-code wrappers): AES-GCM with a 128-bit tag appended to the ciphertext and **no AAD**, when the negotiated `encryptMethod == 0x01`; otherwise AES-CBC with PKCS#7 padding. The IV is 16 bytes: 12 random bytes followed by a big-endian 32-bit packet counter (`initializationVector`). The PIN code is decrypted with the digest secret as the AES key.

Things found while porting that refine what was documented before:

- Upstream's `ENCRYPTION_COUNTER_MAX = 0xFFFFFFFF` is declared as a Java `long` from an `int` literal, which sign-extends to `-1`, so the intended wrap-around (counter `0xFFFFFFFF` → `1`) never triggers; upstream would instead produce `0`. The Swift port implements the evident intent (wrap to 1). The two differ only after 2³² − 1 packets in one session.
- Upstream's own test (`TestHuaweiCrypto.java`) only checks `generateNonce()`. There are **no upstream test vectors** for any of the above. `Tests/AntipodeProtocolTests/CryptoTests.swift` therefore pins the port to known answers generated by an independent Python transcription of the Java code (CBC also cross-checked with `openssl enc`). This proves the Swift matches the Java as read; it does **not** prove the Java matches a real watch. Validating against captured traffic is still outstanding.
- Java's `ByteBuffer.allocate(n)` semantics matter: the 18-byte HiChain buffers and the 64-byte result are zero-padded when the contents are shorter and throw when longer. The port reproduces that (`HuaweiCryptoError.bufferOverflow`) rather than silently truncating.
- CryptoKit has no unauthenticated/PKCS#7 AES-CBC and no PBKDF2, so those two use CommonCrypto; GCM, HMAC and SHA-256 use CryptoKit. The port requires an IV of at least 12 bytes for GCM (JCE accepts any length); the protocol uses 16, so this is not a practical limit. That CryptoKit's `AES.GCM.Nonce` accepts a 16-byte nonce and matches JCE's result for it is covered by `testAESGCMKnownAnswers`, which has **not been run yet** — it needs the macOS CI.
- CryptoKit and CommonCrypto exist only on Apple platforms, so `Crypto.swift` and its tests are compiled out elsewhere (e.g. Linux) and CI runs on `macos-14`. `Package.swift` gained a `.macOS(.v12)` platform so `swift test` can build with CryptoKit on a macOS host.

**Not ported: the PAKE handshake variant.** Current Gadgetbridge master has a second pairing path that is *not* in `HuaweiCrypto.java`: `GetHiChainPakeRequest.java` and `HiChainPakeUtils.java` (service/devices/huawei, copyright 2026). It is a materially different code path: an X25519 key exchange whose shared secret yields a 6-character pairing PIN, then a PSK-SPEKE/PAKE exchange carried as JSON passthrough inside TLV tag `0x02` (with Elligator2 `hash2Point` on Curve25519), session-key derivation, Ed25519 identity keys signing the exchanged auth info, AES-GCM *with* AAD, and a separate STS reconnect flow. None of that overlaps the static-secret primitives above, and AES-GCM-with-AAD would need an AAD parameter that `encrypt`/`decrypt` don't have today. It is the follow-up for devices that negotiate that mode; which mode the Watch Fit 4 negotiates is still unknown (open question #3).

### 5. Service and command ID map (transport-agnostic, confirmed from source)

Every Huawei Link Protocol packet is `[service ID byte][command ID byte][TLV payload]`, itself wrapped in the framing described in confirmed fact #6 below (magic byte, length, optional slicing, CRC16). Gadgetbridge defines one `packets/*.java` file per service, each with a `public static final byte id` for the service and one more per command within it.

The full set of service IDs, transcribed directly from `devices/huawei/packets/*.java` (stale GitHub mirror, same caveat as open question #3):

| Service | ID | File |
|---|---|---|
| DeviceConfig | `0x01` | pairing, bonding, time sync, battery, product/phone info, security negotiation |
| Notifications | `0x02` | phone→watch notification mirroring; watch→phone notification actions (incl. quick-reply) |
| Contacts | `0x03` | |
| Calls | `0x04` | |
| FitnessData | `0x07` | steps, sleep, heart rate, SpO2, skin temperature, activity goals/totals |
| Alarms | `0x08` | |
| DisconnectNotification / FindPhone | `0x0B` | both declare this same service byte upstream — unconfirmed how they're told apart, see `Commands.swift` |
| LocaleConfig | `0x0C` | |
| Weather | `0x0F` | |
| Workout | `0x17` | |
| GpsAndTime | `0x18` | |
| AccountRelated | `0x1A` | |
| FileUpload | `0x28` | |
| MusicControl | `0x25` | |
| WorkMode | `0x26` | |
| Watchface | `0x27` | |
| App | `0x2A` | |
| Earphones | `0x2B` | |
| Menstrual | `0x32` | |
| P2P | `0x34` | |

These, plus the command IDs within DeviceConfig, Notifications, Contacts, Calls, FitnessData, Alarms, Weather, GpsAndTime, Workout and MusicControl, are transcribed as plain Swift enums (no packet-building logic yet) in `Sources/AntipodeProtocol/Commands.swift`, with inline notes on which values are unconfirmed or ambiguous upstream.

Two IDs stand out for this project's actual goals (health-data sync + watch-originated messaging):
- `FitnessData` (`0x07`) is the service to read for Apple Health sync — most of its commands are confirmed above.
- **Correction to an earlier guess in this file**: `Notifications.wearMessagePush` (`0x02`/`0x08`) is *not* a messaging command — checked directly against `SetWearMessagePushRequest.java` upstream, it's a Do-Not-Disturb-while-not-worn on/off toggle. Every command in the Notifications service, including `notificationAction`, is phone → watch (pushing a notification to display); see open question #4 below for what this means for "send a message from the watch".

### 6. Packet framing: magic byte, length, slicing, CRC16 (transport-agnostic, confirmed from source, now ported)

Below the TLV payload, every packet is wrapped in a thin framing layer, read from `HuaweiPacket.java`'s `parseData`/`serializeUnsliced`/`serializeSliced`:

```
[0x5A magic][uint16 BE length][slice marker][payload: serviceId + commandId + TLV bytes][uint16 BE CRC16]
```

- **Length** covers everything between itself and the CRC (slice marker byte(s) + serviceId + commandId + TLV bytes), not the whole packet.
- **Slicing**: when a payload doesn't fit in one transport write (governed by a negotiated slice size — Gadgetbridge defaults to `0xF4` = 244 bytes before negotiation), it's split across several packets. The slice-marker byte is `0x01` (first fragment, carries serviceId+commandId), `0x02` (middle fragment), or `0x03` (last fragment) — anything else means "not sliced". Each sliced fragment also carries a second byte, an incrementing per-fragment counter, right after the marker.
- **Checksum**: a CRC16 variant — *not* a standard named one (not CCITT, not ANSI/IBM) — computed over every byte from the magic through the payload, with an explicit initial value of `0x0000` (confirmed from the exact call site: `CheckSums.getCRC16(dataNoCRC, 0x0000)`).
- A handful of service/command combinations (`0x0A`/`0x05`, `0x28`/`0x06`, `0x2C`/`0x05`, `0x1C`/`0x05`) carry a non-TLV payload — flagged upstream with its own `// TODO: this doesn't seem to be TLV` comment, not something this project has resolved either.

This whole layer is independent of encryption and independent of transport — it's the same whether the TLV payload inside is encrypted or not, and whether it travels over BLE or RFCOMM. It's been ported to Swift in `Sources/AntipodeProtocol/Framing.swift` (`HuaweiCRC16`, `HuaweiPacketReassembler`, `HuaweiPacketSerializer`), validated the same way the TLV VarInt port was: a hand-written Python simulation of the exact algorithm, checked against known byte sequences, *before* writing the Swift version, then re-expressed as Swift test vectors in `Tests/AntipodeProtocolTests/FramingTests.swift` (CRC16 known vectors, unsliced + multi-slice round-trips, concatenated-packets-in-one-read, and byte-by-byte fragmented delivery).

This deliberately stops short of decryption: a TLV element tagged `0x7C` signals an encrypted envelope, and actually decrypting/encrypting it is the active Antipode crypto-port request's job, not duplicated here.

### 7. The pairing / initial-configuration sequence (transport-agnostic, confirmed from source)

Separately from the crypto math itself (the subject of the active Antipode crypto-port request), the overall *order of operations* Gadgetbridge follows to pair and configure a Huawei device is documented in `HuaweiSupportProvider.java`'s `initializeDevice*` methods, and is useful groundwork for whoever eventually builds the real connection/pairing state machine on iOS:

1. `GetLinkParamsRequest` (`DeviceConfig.LinkParams`, `0x01`/`0x01`) — initial handshake, negotiates protocol version/capabilities.
2. `GetDeviceStatusRequest` (`DeviceConfig.DeviceStatus`, `0x01`/`0x16`) — checks whether the device considers itself already bonded.
3. Branches on an `authMode` value from there: either a HiChain / HiChain-Lite negotiation (`DeviceConfig.SecurityNegotiation` → `DeviceConfig.HiChain`, a 4-step exchange, optionally followed by a PIN-code confirmation step shown on the watch) or, for devices/modes that don't use HiChain, a simpler `DeviceConfig.Auth` (`0x13`) → `DeviceConfig.BondParams` (`0x0F`) → `DeviceConfig.Bond` (`0x0E`) sequence.
4. Once paired, a long queue of configuration requests fires: battery level, product info, set time, then `DeviceConfig.SupportedServices` (**must be last in this sub-group** — it indirectly kicks off requesting per-service capabilities), followed by expand-capability, accept-agreements, activity type, connect status, do-not-disturb settings, wear status, menstrual/heart-rate-notify capability flags, fitness user info/goal/run-pace/thresholds, notification capabilities/constraints, activate-on-lift, wear location, navigate-on-rotate, the (phone → watch) notification settings, and the (now-corrected) wear-message-push DND toggle.

None of this sequence depends on knowing *how* HiChain's crypto math works internally — that's deliberately left to the active crypto-port request — only on the order these requests are expected to fire in, which this project will need regardless of who finishes the crypto layer or how the BLE-vs-RFCOMM question above resolves.

### 8. Fitness history sync: step and sleep records (transport-agnostic, confirmed from source, now ported)

This is the part that actually matters for "sync to Apple Health" — `FitnessData.MessageCount`/`MessageData` (service `0x07`, commands `0x0A`–`0x0D`) is a two-step history-sync protocol: ask how many buffered records exist in a time range (`MessageCount`), then request that many (`MessageData`).

- **Step records** are bitmap-encoded, one per minute: a container holds a record count, a base Unix timestamp, and a list of per-minute sub-containers, each carrying a small offset (in minutes, added to the base timestamp) and a variable-length payload. That payload starts with a feature bitmap byte (plus an optional second bitmap byte, flagged by the first bitmap's high bit) whose *set* bits say which values follow, in bit order: steps, calories and distance are 2-byte values; heart rate (first bitmap) and SpO2 (second bitmap) are single-byte values. A couple of bits in the first bitmap (`0x01`, `0x10`, `0x20`) are read by Gadgetbridge but never assigned a meaning — ported here as "unknown values" rather than guessed at.
- **Sleep records** are much thinner, and **incomplete even upstream**: each sub-container is just a `type` byte and a timestamp — except Gadgetbridge reads that timestamp as raw, undecoded bytes rather than computing an actual Unix time the way the step response does. There's no existing reference for that byte layout or for what `type`'s values mean (presumably a sleep-stage classification, by analogy with other trackers, but unconfirmed). This is a separate, much heavier feature from "TruSleep" (`HuaweiTruSleepParser.java`): a raw accelerometer+PPG sensor *file* download whose own sleep-stage analysis is an explicit, not-yet-implemented `FIXME` upstream. Both sleep-related paths are open territory, not just the Notifications/messaging gap in open question #4 below.

Ported to Swift in `Sources/AntipodeProtocol/FitnessHistory.swift` (`FitnessStepSample`, `FitnessSleepSample`, `FitnessStepHistoryResponse`, `FitnessSleepHistoryResponse`, plus request-payload builders), with the step bitmap algorithm validated the same way as the CRC16/framing port: a hand-written Python simulation checked against constructed test vectors before being typed out as Swift — see `Tests/AntipodeProtocolTests/FitnessHistoryTests.swift`.

## Open questions

### #1 — Does the Watch Fit 4 expose a BLE path usable from iOS, and if so what does it look like?

This blocks everything else. Two ways to find out, neither of which can be done from a cloud sandbox — both need the actual hardware (a Huawei Watch Fit 4 + an iPhone):

**Option 1: Capture real Bluetooth traffic during iOS pairing.**
Use Apple's `PacketLogger` (part of "Additional Tools for Xcode", downloadable with any free Apple Developer account) on a Mac with the iPhone connected, or an external BLE sniffer (e.g. an nRF52840 dongle running Nordic's `nRF Sniffer for Bluetooth LE` + Wireshark), while performing a fresh pairing of the Watch Fit 4 with the Huawei Health iOS app. Look for:
- Whether the capture shows classic Bluetooth SDP/RFCOMM at all (if PacketLogger can even see it — HCI logs should show connection type), or
- A BLE GATT connection, and if so which service/characteristic UUIDs are used (compare against the known FE86/FE01/FE02 triplet).

**Option 2: Static/dynamic analysis of the Huawei Health iOS binary.**
Same spirit as Christian Kudera's 2019 analysis of the Android app, applied to the iOS one: extract the `.ipa` (via your own Apple ID, e.g. with a tool like `ipatool` or Apple Configurator — this repo will not host or link to any tool for extracting other people's app purchases), then look at the binary for:
- Does it link `CoreBluetooth` at all, or only `ExternalAccessory`? (`otool -L` / `nm` on the binary, or just `strings` for `"ExternalAccessory"` / `"EAAccessory"` / `"CBCentralManager"` / `"CBPeripheral"`.)
- Any embedded service/characteristic UUID strings matching or differing from FE86/FE01/FE02.
- MFi protocol-string constants (if using ExternalAccessory, these are usually short reverse-DNS-style strings like `"com.huawei.xxx"`).

If you have both the hardware and are willing to do either of these, open an issue with what you find — even a "no BLE traffic at all, it's definitely MFi/EA" is a useful, project-ending-for-this-approach answer.

### #2 — If it is BLE-only, does it cover everything we want (notifications out, quick-reply in), or just data sync?

Even if a BLE path exists, it might be a stripped-down "metrics only" mode rather than full feature parity with Android's RFCOMM path. Needs to be checked once #1 is answered.

### #3 — Exact Watch Fit 4 coordinator specifics (feature flags, protocol version)

The GitHub mirror of Gadgetbridge used for this research is a stale, pre-2025 snapshot (Watch Fit 4 support landed later, upstream now lives on [Codeberg](https://codeberg.org/Freeyourgadget/Gadgetbridge)). The core protocol classes (`HuaweiTLV`, `HuaweiCrypto`, `HuaweiBRCoordinator`/`HuaweiLECoordinator`) are stable enough to be useful, but the exact `HuaweiWatchFit4Coordinator` (feature flags, name-matching regex, protocol version used) hasn't been reviewed yet. Worth re-checking against the live Codeberg source.

### #4 — "Send a message from the watch" has no known reference implementation to port from

Checked directly: `AsynchronousResponse.java` (Gadgetbridge's dispatcher for packets the watch sends unprompted — i.e. not a reply to something the phone asked for) has handlers for `FindPhone`, `MusicControl`, `Calls.AnswerCallResponse`, `DeviceConfig.PhoneInfo`, `Menstrual.ModifyTime`, `FileUpload`, `Watchface`, `App`, `P2P`, `Weather`, `GpsAndTime`, `Ephemeris`, `CameraRemote`, and battery-level change — but **nothing for the `Notifications` service**. Combined with the `wearMessagePush` correction above, this means Gadgetbridge has not reverse-engineered (or does not support) any watch → phone notification-reply or free-text-message path for Huawei devices, at least as of this stale snapshot.

This doesn't mean the Watch Fit 4 can't do it — only that there's no existing community reverse-engineering to port, unlike everything else in this project so far. Two sub-questions worth checking, ideally together with open question #1 once hardware access is available:
- Does the Watch Fit 4's own firmware/UI even expose a "reply to a notification" feature in the stock Huawei Health experience? (Some fitness-band-class Huawei devices only support dismiss/view, not reply — this may be a watch-tier feature, or may not exist on this model at all.)
- If it does, a fresh BLE/RFCOMM capture during an actual reply-from-watch interaction (same tooling as open question #1) would be needed to find the real command — `Calls.AnswerCallResponse`'s existing request/response shape (service `0x04`, command `0x01`, watch-initiated) is the closest existing template for what a watch-initiated "action taken" packet looks like, even though it's for call-answering, not messaging.
