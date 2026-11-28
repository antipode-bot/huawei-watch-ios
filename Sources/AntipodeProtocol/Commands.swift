// Antipode — an independent iOS client for Huawei wearables
//
// This file documents the Huawei Link Protocol's service and command ID
// space as reverse-engineered and maintained by the Gadgetbridge project:
//
//     Gadgetbridge — devices/huawei/packets/*.java
//     Copyright (C) 2024 Gadgetbridge contributors
//     https://codeberg.org/Freeyourgadget/Gadgetbridge
//
// Every Huawei Link Protocol packet starts with a one-byte "service ID"
// (which top-level feature the packet belongs to) followed by a one-byte
// "command ID" (which operation within that service). Both are wrapped,
// together with a TLV payload (see TLV.swift), inside the framing that
// HuaweiPacket.java implements upstream (not yet ported here — see
// RESEARCH.md open question #1: packet *framing* over BLE/RFCOMM still
// depends on the transport question that open question is tracking).
//
// This Swift port is licensed, like the original, under the GNU Affero
// General Public License v3.0 or later. See /LICENSE at the repository
// root for the full license text.
//
// NOTE: this file is reference/documentation groundwork only — it defines
// the ID constants as plain Swift enums, with no packet-building or
// -parsing logic attached yet (that depends on the crypto/handshake layer
// ported separately; see Antipode request "Port Huawei Link Protocol
// crypto layer to Swift + CI"). IDs below were transcribed directly from
// the upstream source; where a nested command's numeric value could not
// be found (e.g. some Workout/MusicControl sub-packets reuse a single
// request/response pair without a distinct id field), it is left out
// rather than guessed.

import Foundation

/// Top-level Huawei Link Protocol services. Each corresponds to one
/// `packets/*.java` file upstream.
public enum HuaweiService: UInt8 {
    case deviceConfig = 0x01
    case notifications = 0x02
    case contacts = 0x03
    case calls = 0x04
    case fitnessData = 0x07
    case alarms = 0x08
    /// DisconnectNotification and FindPhone share this same service byte
    /// (0x0B) upstream — both `DisconnectNotification.java` and
    /// `FindPhone.java` declare `id = 0x0b`. They are presumably told
    /// apart by their command id rather than the service id; this is
    /// transcribed as-is from upstream rather than guessed at, and
    /// needs confirming before relying on it.
    case disconnectNotificationOrFindPhone = 0x0B
    case localeConfig = 0x0C
    case weather = 0x0F
    case gpsAndTime = 0x18
    case workout = 0x17
    case accountRelated = 0x1A
    case fileUpload = 0x28
    case musicControl = 0x25
    case workMode = 0x26
    case watchface = 0x27
    case app = 0x2A
    case earphones = 0x2B
    case menstrual = 0x32
    case p2p = 0x34
}

/// Commands within the DeviceConfig service (0x01) — pairing, bonding,
/// time sync, battery, device/product info, security negotiation (HiChain).
/// This is the service most relevant to initial device setup/pairing.
public enum DeviceConfigCommand: UInt8 {
    case linkParams = 0x01
    case supportedServices = 0x02
    case supportedCommands = 0x03
    case dateFormat = 0x04
    case timeRequest = 0x05
    case productInfo = 0x07
    case batteryLevel = 0x08
    case activateOnLift = 0x09
    case factoryReset = 0x0D
    case bond = 0x0E
    case bondParams = 0x0F
    case phoneInfo = 0x10
    case auth = 0x13
    case deviceStatus = 0x16
    case wearLocation = 0x1A
    case navigateOnRotate = 0x1B
    case timeZoneId = 0x32
    // HiChain (secure pairing handshake) and SecurityNegotiation don't
    // carry a single top-level `id` constant upstream — they're
    // multi-step exchanges; see DeviceConfig.java's HiChain/
    // SecurityNegotiation inner classes when porting the handshake.
}

/// Commands within the Notifications service (0x02) — phone -> watch
/// notification mirroring. **Correction** (checked directly against
/// `Notifications.java` and `SetWearMessagePushRequest.java` upstream,
/// after an earlier, wrong guess here): every command below is phone ->
/// watch. `notificationAction` is how the *phone* pushes a notification's
/// title/sender/body to the watch to display — not a watch -> phone
/// action. `wearMessagePush` is a Do-Not-Disturb-while-not-worn on/off
/// toggle (`SetWearMessagePushRequest` reads a boolean DND preference
/// and sends it) — nothing to do with messaging at all, despite the
/// name. See RESEARCH.md open question #4: Gadgetbridge does not appear
/// to implement any watch -> phone message/reply path for Huawei
/// devices at all, so "send a message from the watch" has no known
/// reference implementation to port from yet.
public enum NotificationsCommand: UInt8 {
    /// Phone -> watch: push a notification (title/sender/body, optional
    /// vibrate) for the watch to display.
    case notificationAction = 0x01
    case notificationConstraints = 0x02
    case notificationState = 0x04
    case notificationCapabilities = 0x05
    /// Phone -> watch: Do-Not-Disturb-while-not-worn on/off. Not a
    /// messaging command — see the correction note above.
    case wearMessagePush = 0x08
}

/// Commands within the Contacts service (0x03).
public enum ContactsCommand: UInt8 {
    case contactsSet = 0x01
    case contactsCount = 0x02
}

/// Commands within the Calls service (0x04).
public enum CallsCommand: UInt8 {
    case answerCallResponse = 0x01
}

/// Commands within the FitnessData service (0x07) — the core of
/// Apple-Health-style sync: steps, sleep, heart rate, SpO2, skin
/// temperature, activity goals/totals.
public enum FitnessDataCommand: UInt8 {
    case motionGoal = 0x01
    case userInfo = 0x02
    case fitnessTotals = 0x03
    case activityReminder = 0x07
    case deviceReportThreshold = 0x0E
    case truSleep = 0x16
    case enableAutomaticHeartRate = 0x17
    case notifyRestHeartRate = 0x23
    case enableAutomaticSpo2 = 0x24
    case runPaceConfig = 0x28
    case mediumToStrengthThreshold = 0x29
    case skinTemperatureMeasurement = 0x2A
    // MessageCount / MessageData (step + sleep history) use two
    // *different* ids depending on data type rather than one id per
    // class — see below.
}

/// `FitnessData.MessageCount` / `FitnessData.MessageData` use distinct
/// ids per data type (step vs. sleep) rather than one id for the whole
/// request, because a single history-sync command fetches either kind.
public enum FitnessHistoryDataType: UInt8 {
    case stepCount = 0x0A
    case stepData = 0x0B
    case sleepCount = 0x0C
    case sleepData = 0x0D
}

/// Commands within the Alarms service (0x08).
public enum AlarmsCommand: UInt8 {
    case eventAlarmsRequest = 0x01
    // EventAlarmsList / SmartAlarmList request-response pairs don't
    // carry their own distinct id constants upstream (beyond the
    // service id); see Alarms.java directly when implementing.
}

/// Commands within the Weather service (0x0F).
public enum WeatherCommand: UInt8 {
    case currentWeatherRequest = 0x01
    case weatherSupport = 0x02
    case weatherDeviceRequest = 0x04
    case weatherUnitRequest = 0x05
    case weatherExtendedSupport = 0x06
    case weatherErrorSimple = 0x07
    case weatherForecastData = 0x08
    case weatherStart = 0x09
    case weatherSunMoonSupport = 0x0A
    case weatherErrorExtended = 0x0C
}

/// Commands within the GpsAndTime service (0x18).
public enum GpsAndTimeCommand: UInt8 {
    case gpsParameters = 0x01
    case gpsStatus = 0x02
    case gpsData = 0x03
    case currentGpsRequest = 0x07
}

/// Commands within the Workout service (0x17).
public enum WorkoutCommand: UInt8 {
    case workoutCount = 0x07
    case workoutTotals = 0x08
    // WorkoutData / WorkoutPace / WorkoutSwimSegments / NotifyHeartRate
    // don't carry their own distinct id constants upstream beyond the
    // service id — see Workout.java directly when implementing.
}

/// Commands within the MusicControl service (0x25).
public enum MusicControlCommand: UInt8 {
    case musicStatusResponse = 0x01
    case musicInfo = 0x02
    case control = 0x03
    case musicInfoParams = 0x04
    case musicList = 0x05
    case musicPlaylists = 0x06
    case musicPlaylistMusics = 0x07
    case musicOperation = 0x08
    case extendedMusicInfoParams = 0x0D
}
