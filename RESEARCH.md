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

#### Desk research findings (2026-11-28)

Only material already published by others was used; no device, Apple Developer account or Huawei binary was involved. Each claim below is tagged **[stated]** (the source says it) or **[inference]** (our reading of it, not confirmed by anyone).

**What Huawei's own documentation says about iPhone connections**

- **[stated]** Huawei's support FAQ says that when a watch/band is paired with an iPhone, *two* Bluetooth channels are set up: one for calls and music, one for syncing data with the Huawei Health app, and that the iPhone's Bluetooth list therefore shows two identical watch names. We could not load the official page body (`en-us00734025`; the site returned only its navigation shell), so this wording comes from a search-engine excerpt of that page: <https://consumer.huawei.com/en/support/content/en-us00734025/>
- **[stated]** A third-party Huawei news site (not official; Watch GT 3, dated 2022-06-25) says Android phones connect over the single Bluetooth Basic Rate (BR) channel, while "iPhones, on the other hand, connect to the watch via the BR and Bluetooth Low Energy (BLE) channels", with "BR … dedicated to voice calls, and BLE … dedicated to data transmission": <https://www.huaweiupdate.com/pairing-fails-when-connecting-huawei-watch-gt-3-to-my-iphone/>
- **[stated]** Huawei's iOS pairing guide splits models in two. For "Huawei Watch 4, Huawei Watch GT4, Huawei FIT 4 and latest wearable devices", pairing starts in the Health app (QR code or Bluetooth-name search) and ends with tapping "Pair" on the iPhone. For "Watch 3, GT3 and previous", the user first selects the watch in iOS Settings > Bluetooth, then connects in the Health app. The page does not say BLE or classic and does not name the Fit 3: <https://consumer.huawei.com/ca/support/content/en-us16070600/>
- **[stated]** Huawei documents a failure mode where the watch is connected in the iOS system Bluetooth list but the Health app still asks the user to pair; it is triggered by renaming the watch in iOS Settings, and is scoped to wearables that support calling: <https://consumer.huawei.com/en/support/content/en-us15868276>
- **[stated]** On iOS, Bluetooth calls and music control are supported; SMS quick reply and offline music are not (Watch GT Cyber compatibility matrix, iOS column): <https://consumer.huawei.com/en/support/content/en-us15938273/>

**What Apple says third-party apps can reach**

- **[stated]** Apple DTS: "For third-party developers classic Bluetooth is only available via: a limited number of standard protocols, like HFP; an Apple-specific protocol that is available to MFi developers", the latter through ExternalAccessory: <https://developer.apple.com/forums/thread/89698> (Apple DTS, Oct 2017; old, predates iOS 13).
- **[stated]** Apple DTS, asked whether there is any other way to use classic Bluetooth: "Not really"; External Accessory is for MFi devices only: <https://developer.apple.com/forums/thread/91997> (Nov 2017).
- **[stated]** Apple's MFi FAQ: accessories using only BLE, Core Bluetooth or standard Bluetooth profiles supported by iOS do not need MFi, and "it is up to the accessory developer or manufacturer to determine whether they wish to authorize specific third-party apps" to use their MFi accessory through External Accessory: <https://mfi.apple.com/faqs>
- **[stated]** Apple's MFi licensee list is only viewable after signing an NDA and manufacturers opt in, so whether Huawei is a licensee cannot be checked from public sources (same FAQ).

**What is known about the BLE protocol, and the iOS gap**

- **[stated]** A reverse-engineering write-up of the Huawei Link Protocol (LPv2/LPv3, from the Android app) documents a BLE GATT path with write characteristic `0000fe01` and read characteristic `0000fe02` (plus `fe03` notify, `fe04` unknown), and a four-step handshake. Its author writes "I do not own any iOS phone but it should be equivalent to Android in term of keys", i.e. an untested assumption. A commenter reports completing the handshake against a Band 2 from macOS via `bleak` (CoreBluetooth backend); the comment thread was only available to us as a tool-generated summary, so that detail is second-hand: <https://gist.github.com/psolyca/68fdfee0960737c1234f8d7f7a6c143a>
- **[stated]** The original Android analysis is the 2019 Easterhegg talk: <https://media.ccc.de/v/eh19-186-all-your-fitness-data-belongs-to-you-reverse-engineering-the-huawei-health-android-app>. The talk analyses the Android app (we did not read it in full, only its description and search results); the Gadgetbridge Huawei/Honor docs (<https://gadgetbridge.org/basics/topics/huawei-honor/>, <https://gadgetbridge.org/internals/topics/huawei-honor-specifics>) do not mention iOS.

**How this bears on the two hypotheses in section 3 (all [inference])**

- Huawei's description (a BR channel for calls/music plus a separate BLE channel for Health-app data) fits hypothesis **(b)** better than **(a)**: a BR channel used only for calls and music would be consistent with a standard profile such as HFP, which Apple allows, and Huawei describes the Health-app data going over BLE rather than over External Accessory.
- This is not confirmation. Nothing found says which GATT service the Watch Fit 4 uses on iOS, whether it is the `FE86`/`fe01`/`fe02` structure seen on Band-class devices, or whether the BLE channel carries the full protocol or only a subset. The "BR for calls, BLE for data" statements are from Huawei support text that is not model-specific for the Fit 4 (the third-party article is for the GT 3). The Gadgetbridge evidence in section 1 that Watch-class devices use RFCOMM on Android is not contradicted: Android and iOS may simply use different transports.
- Open and unresolved: whether Huawei Health iOS is an MFi licensee (unknowable from public sources), and the actual BLE service/characteristic UUIDs the Fit 4 exposes to an iPhone. Both still need hardware (Option 1 below) or are out of scope for this research (Option 2).

**Searches tried with no relevant result** (so nobody repeats them)

- Any public write-up, teardown, `strings`/class-dump output, PacketLogger or Wireshark capture of Huawei Health on iOS: none found (searched for Huawei Health iOS + CoreBluetooth/ExternalAccessory/MFi; Huawei watch iPhone BLE GATT reverse engineering; Huawei `com.huawei` External Accessory protocol string).
- An existing open-source iOS client for Huawei/Honor wearables: none found. Related iOS work covers other vendors only (e.g. Xiaomi Mi Band 2: <https://github.com/dotintent/inFullBand>).
- Gadgetbridge issue/discussion threads about iOS or MFi for Huawei: none found in search results; the Codeberg Watch Fit 3 thread (<https://codeberg.org/Freeyourgadget/Gadgetbridge/issues/6271>) does not mention iOS.
- Huawei or Honor on a public MFi licensee list: not checkable (list is NDA-gated, see above).
- Not read: Apple's current Accessory Design Guidelines and the iOS 13 CoreBluetooth BR/EDR GATT notes; the Apple developer documentation pages are JavaScript-rendered and returned no text to us.


### #2 — If it is BLE-only, does it cover everything we want (notifications out, quick-reply in), or just data sync?

Even if a BLE path exists, it might be a stripped-down "metrics only" mode rather than full feature parity with Android's RFCOMM path. Needs to be checked once #1 is answered.

### #3 — Exact Watch Fit 4 coordinator specifics (feature flags, protocol version)

The GitHub mirror of Gadgetbridge used for this research is a stale, pre-2025 snapshot (Watch Fit 4 support landed later, upstream now lives on [Codeberg](https://codeberg.org/Freeyourgadget/Gadgetbridge)). The core protocol classes (`HuaweiTLV`, `HuaweiCrypto`, `HuaweiBRCoordinator`/`HuaweiLECoordinator`) are stable enough to be useful, but the exact `HuaweiWatchFit4Coordinator` (feature flags, name-matching regex, protocol version used) hasn't been reviewed yet. Worth re-checking against the live Codeberg source.
