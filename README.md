# Antipode

An independent, open-source iOS client for Huawei fitness wearables (starting with the **Huawei Watch Fit 4**) — in the spirit of [Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge), which does the same job on Android.

Goal: talk to the watch directly from your own iPhone app — read health data in real time, write it straight into Apple HealthKit, and (where the transport allows it) handle on-watch actions like quick-reply messages — without depending on the official Huawei Health app.

## Status: pre-alpha / research phase

There is no working app yet. We are at the "figure out whether this is even possible, and how" stage. See [`RESEARCH.md`](./RESEARCH.md) for what is confirmed so far and open questions.

**The current blocker:** the Watch Fit 4 talks to Android over classic Bluetooth (BR/RFCOMM), which iOS apps cannot use without Apple's MFi accessory certification — see RESEARCH.md for details and the workaround we're investigating (`#1` in [open questions](./RESEARCH.md#open-questions)).

## Why this project exists

- Huawei Health on iOS has known sync gaps (missing active-energy/workout data, manual-sync requirements, sleep-stage data staying app-side).
- There is no official API that lets a third-party app control the watch directly (send a notification, read a quick-reply, etc.) — HUAWEI Health Kit is a read-only, after-the-fact data API.
- The Android ecosystem solved the "talk to the watch without the vendor app" problem years ago via Gadgetbridge. Nobody has published the iOS equivalent.

## Legal / licensing

This project is licensed under the **GNU Affero General Public License v3.0** (see [`LICENSE`](./LICENSE)), the same license Gadgetbridge uses. That's not incidental: our understanding of the Huawei Link Protocol is built directly on Gadgetbridge's own reverse-engineering work (and on Christian Kudera / SBA Research's 2019 talk, *"All Your Fitness Data Belongs to You"*), so this project is derivative of AGPLv3-licensed work and must stay copyleft and credited.

This is an **interoperability** project: reading and acting on data from a device you own, using a client you (or the community) wrote. It does not modify, decompile-and-redistribute, or impersonate Huawei's own apps. If you contribute analysis of the official Huawei Health app's binary (static or dynamic), keep the same spirit: personal-use analysis to document a protocol, not redistribution of Huawei's code or assets.

## Project layout

- `RESEARCH.md` — protocol findings, confirmed facts (with sources), and the open questions blocking progress.
- `Sources/AntipodeProtocol/` — transport-agnostic Swift port of the Huawei Link Protocol packet format (TLV encoding), ported from Gadgetbridge's Java implementation. No Bluetooth code yet — see RESEARCH.md for why.
- `CONTRIBUTING.md` — how to help, especially with the open research questions.

## Credits

- [Freeyourgadget/Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) (AGPLv3) — the Huawei/Honor protocol implementation this project's understanding is built on.
- Christian Kudera, SBA Research — original public disclosure of the Huawei Link Protocol v2 handshake and crypto.
- `psolyca` and contributors — community reverse-engineering notes on LPv3.
