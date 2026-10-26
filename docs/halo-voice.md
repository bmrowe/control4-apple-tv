# Halo Push-To-Talk: Why It Needs the Native Driver

Mapped 2026-10-26 from the native drivers installed on a CORE 5:
`appleTV.c4z` v55, `AppleBridge.c4z`, and
`control4_agent_voicecoordinator.c4z`.

## Who does what

- **`appleTV.c4z`** is a thin shell. It never opens a socket to `appled`.
  It sends `ACTIVATE {REMOTE, ID}` and `SEND_KEY` to AppleBridge with
  `C4:SendToDevice`. AppleBridge answers with `ACTIVE {URL, ID}`,
  `NOT_ACTIVE` and `AVAILABLE_CHANGED`.
- Its whole voice contract is:
  - `<capabilities><push-to-talk>True</push-to-talk>`
  - on `ACTIVE`: `SendToProxy(5001, "SET_PTT_URL", {URL = url, Protocol = "Control4"})`
  - `UIRequest` answers:
    - `GET_PTT_URL` -> `<PTT><URL>url</URL><Protocol>Control4</Protocol></PTT>`
    - `GET_VOICE_TARGET_CONFIG` -> `<TargetConfig>url</TargetConfig>`
    - `GET_VOICE_TARGET_TYPE` -> `<TargetType>appletv</TargetType>`

  The URL is `c4vc://<appled remote id>@<controller>:<port>/`.
- **AppleBridge** owns `appled` on `127.0.0.1:9200`. It sends
  NUL-terminated JSON: one control connection on binding 6001, plus one
  connection per Apple TV driver on 6100+n. Methods:
  - `status`
  - `remote {id}` -> `{active, available[], voice}`, where `voice` is the
    PTT URL
  - `activate {identifier}`, retried every 10 s until it is acknowledged
  - `button {button, id, state, duration, timestamp}`
  - asyncs: `status`, `voice_start`, `voice_stop`, `setprop`

  On every `remote`/`status` reply it sends `ACTIVE`/`NOT_ACTIVE` to the
  driver and `APPLETV_STATUS {STATUS, DEVICE_ID}` to Voice Coordinator.
- **Voice Coordinator** builds voice targets from the project. On PTT
  the room's `CurrentSelectedDevice` has to equal a target's
  `_ProxyDeviceID`, which is the proxy bound to that driver's binding 5001.
  The target also needs a non-empty `GET_VOICE_TARGET_CONFIG`.
  Otherwise Halo reports that the room isn't voice-capable.

## The gate is the C4iName

Both native agents key Apple voice on the literal filename `appleTV.c4z`:

- AppleBridge discovers devices with
  `APPLE_DISCOVERY_DEVICES = {"appleTV.c4z"}`. It creates one HAP virtual
  remote for each such device (a `voiceremote` when the device has
  `push-to-talk`), with model `Control4:<device id>`. `appled` hands out a
  voice URL only for those remotes.
- Voice Coordinator maps `VC_C4I_DeviceMap["appleTV.c4z"]` to the Apple
  target type, which streams to `appled`.
- Any *other* Watch source with `push-to-talk=True` becomes a
  `TranscoderTv` target, hard-coded to service `comcast`. voiced then
  pushes raw Opus/PCM audio to the host:port in its target config. Apple
  TV has nowhere to take that audio, because Siri audio only enters
  through the HAP remote that `appled` presents.

## Consequences for this driver

- Opening our own `:9200` connection gains nothing. `appled` has no
  remote for our device, and Voice Coordinator would still not treat us
  as an Apple target.
- Declaring `push-to-talk` on our driver would make us a `comcast`
  target. Halo would accept PTT and send the audio to an endpoint that
  can't forward it to Siri. Don't do this.
- Shipping our driver as `appleTV.c4z` would pass both gates. But it
  would replace Control4's own driver file, which auto-updates, and we
  would have to re-implement AppleBridge's
  `ACTIVATE`/`ACTIVE`/`AVAILABLE_CHANGED` handshake. That's not shippable.
- So Halo voice needs the native driver's proxy to be the room selection.
  The post-launch handoff to the native driver is the supported shape.
