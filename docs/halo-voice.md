# Halo Push-To-Talk

Mapped 2026-10-26 from the native drivers installed on a CORE 5:
`appleTV.c4z` v55, `AppleBridge.c4z`, and
`control4_agent_voicecoordinator.c4z`. Confirmed working with this driver's voice
build (v99) the same day.

## Who does what

- **Halo voice audio** goes Halo → Voice Coordinator → `voiced` → `appled` → Apple TV.
  `appled` presents the controller to the Apple TV as a HomeKit Siri remote and
  carries the audio over HAP. The Apple TV driver never touches audio.
- **AppleBridge** owns `appled` on `127.0.0.1:9200`. It sends NUL-terminated JSON:
  one control connection on binding 6001, plus one connection per Apple TV driver on
  6100+n. Methods:
  - `status`
  - `remote {id}` → `{active, available[], voice}`, where `voice` is the PTT URL
  - `activate {identifier}`, retried every 10 s until it is acknowledged
  - `button {button, id, state, duration, timestamp}`
  - asyncs: `status`, `voice_start`, `voice_stop`, `setprop`

  On every `remote`/`status` reply it sends `ACTIVE`/`NOT_ACTIVE` to the driver and
  `APPLETV_STATUS {STATUS, DEVICE_ID}` to Voice Coordinator.
- **Voice Coordinator** builds voice targets from the project. On PTT the room's
  `CurrentSelectedDevice` has to equal a target's proxy (the device bound to that
  driver's binding 5001). The target also needs a non-empty
  `GET_VOICE_TARGET_CONFIG`. Otherwise Halo reports that the room isn't
  voice-capable.

## The gate is the C4iName

Both native agents key Apple voice on the literal filename `appleTV.c4z`:

- AppleBridge discovers devices with `APPLE_DISCOVERY_DEVICES = {"appleTV.c4z"}`. It
  creates one HAP remote for each such device (a voice remote when the device has
  `<push-to-talk>True</push-to-talk>`), and `appled` hands out a voice URL only for
  those remotes.
- Voice Coordinator maps only `appleTV.c4z` to the Apple target type, which streams to
  `appled`.
- Any *other* Watch source with `push-to-talk=True` becomes a "transcoder" target,
  hard-coded to service `comcast`. voiced then pushes raw Opus/PCM audio to the
  host:port in its target config, which an Apple TV can't use. So the standard build
  must never declare `push-to-talk`.

Opening our own connection to `appled` gains nothing either: it has no remote for a
device AppleBridge didn't discover.

## The driver's side of the contract

The native driver is a thin shell over AppleBridge, and the voice build implements the
same contract:

- `<capabilities><push-to-talk>True</push-to-talk>`
- `Apple TV Selector` sends `ACTIVATE {REMOTE = "Name [id]", ID = device id}` to
  AppleBridge with `C4:SendToDevice`. The selection is kept in `PersistData.CurAppleTV`,
  the same key the native driver uses, so it carries over when the voice build replaces
  the native driver.
- AppleBridge answers with `AVAILABLE_CHANGED {id = name, ...}`, `ACTIVE {URL, ID}` and
  `NOT_ACTIVE`.
- On `ACTIVE`: `SendToProxy(5001, "SET_PTT_URL", {URL = url, Protocol = "Control4"})`.
  The URL is `c4vc://<appled remote id>@<controller>:<port>/`.
- `UIRequest` answers:
  - `GET_PTT_URL` → `<PTT><URL>url</URL><Protocol>Control4</Protocol></PTT>`
  - `GET_VOICE_TARGET_CONFIG` → `<TargetConfig>url</TargetConfig>`
  - `GET_VOICE_TARGET_TYPE` → `<TargetType>appletv</TargetType>`

The driver turns all of this on only when `C4:GetCapability("push-to-talk")` is true,
which is the same check the native driver makes. Buttons keep going over Companion.

## Installing the voice build

- Installing `appleTV.c4z` replaces Control4's driver file on the controller, so every
  native Apple TV device in the project runs this driver, keeping its device id, rooms,
  bindings and programming. The voice build keeps the native driver's IR (1) and Room
  Selection (7001) connections for that reason.
- Composer asks for a Director restart, which adds the App Switcher proxy and
  connections the native driver didn't have.
- The native driver auto-updates. Turn that off for `appleTV.c4z` in Manage Drivers.
- To go back, update the devices to Control4's `appleTV.c4z` again.
- The voice build and the native driver can't be installed together. The standard
  build (`control4_apple_tv.c4z`) can, and reaches voice by handing room focus to the
  native driver after a Mini App launch.

## Diagnosing

`/var/log/debug/voice_apple.log` on the controller localizes a failure:

- no `[c4vc] Check if service can accept data stream`: the PTT died upstream of voiced
  (room not voice-capable, or no target URL)
- `transfer was aborted by peer`: `appled` aborted; the real error is in `appled.log`
- `Got finish packet: success`: the audio reached the Apple TV
