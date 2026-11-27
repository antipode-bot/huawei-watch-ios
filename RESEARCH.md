# Research notes

This file tracks what's actually confirmed, where it came from, and what's still unknown. Keep claims traceable to a source — this project lives or dies on not guessing.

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

A first pass of the transport-agnostic TLV layer has been ported to Swift in `Sources/AntipodeProtocol/TLV.swift`. The crypto/handshake layer has **not** been ported yet — it's higher-risk to get subtly wrong, and better validated against real captured traffic once we know which transport iOS actually uses (see open questions).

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
