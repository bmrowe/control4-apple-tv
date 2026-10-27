# Hardware Validation Checklist

Run these in Composer Pro after loading `control4_apple_tv.c4z` or the voice build
`appleTV.c4z`. The goal of
the first pass is not broad Apple TV compatibility; it is to find the first real
runtime mismatch with enough detail to fix it.

## 1. Load And Inspect

- Confirm the driver loads without Lua syntax/runtime errors.
- Confirm `Connection State` is either `Disconnected` or `Credentials Loaded`.
- Turn `Debug Mode` on before running diagnostic actions when detailed logs are needed.

## 2. Native Pairing

Set `Apple TV Address`, then run the `Pair Apple TV` action. When the Apple TV
shows a PIN, enter it in the `Pairing PIN` property.

Expected result:

- `Connection State`: `PAIR_SETUP_COMPLETE`

## 3. AirPlay Pairing

`Pair Apple TV` automatically verifies the resulting credentials with AirPlay after
Companion pairing completes. Confirm the connection state reaches
`Shared AirPlay Credentials Accepted`.

AirPlay pairing powers the metadata monitor for Current App and Now Playing.

## 4. Pair-Verify And Session

Run `Connect Apple TV`.

Expected progression:

- `CONNECTED`
- `PAIR_VERIFY_STARTED`
- `READY`
- `SESSION_STARTING`
- `SESSION_ACTIVE`

Any failure here is now after the local source-backed frame, OPACK, and crypto
shape tests. Capture the driver logs so the failing frame or primitive can be
isolated.

With `Debug Mode` on, the session start logs `Companion FetchAttentionState: state=N`,
or `FetchAttentionState refused` on tvOS versions that don't answer it.

## 5. Power, Display And Play State

- Sleep the Apple TV: `Display State` reads `Asleep`, `Powered Off` fires.
- Wake it: `Awake`, `Powered On` fires.
- Go to the Home screen: `Home Screen`, `Home Screen Shown` fires.
- Let the screensaver start: `Screensaver`, `Screensaver Started` fires.
- Play something: `PLAY_STATE`, `TITLE` and `CURRENT_APP` fill in.
- Long-press Right during playback: it scrubs until released.

## 6. App Launch

Run the `Launch App` command with a known bundle id, for example:

```text
com.netflix.Netflix
```

Then bind one Universal Minidriver to one of the `RF_MINI_APP` inputs and select
it from Navigator. The driver should route the selected minidriver service id to
Companion `_launchApp`.

## 7. Mini Apps

- Run `Refresh App List`.
- Bind Universal Minidrivers to the MiniApp inputs on the App Switcher proxy.
- Select a MiniApp from Watch/Navigator/Programming.
- Confirm the corresponding Apple TV app launches.

If an app does not launch, run `Print App List` and compare the MiniApp name with
the Apple TV app list. Exact bundle IDs are the most reliable targets.

## 8. Halo Push-To-Talk (Voice Build)

- Load `appleTV.c4z` in Composer. Composer asks for a Director restart, which adds the
  App Switcher proxy and connections to the existing native devices.
- Turn off auto-update for `appleTV.c4z` in Manage Drivers.
- Pair the device as above, then choose the Apple TV in `Apple TV Selector`.
- Confirm `Voice Status` reads `Active`.
- Select the device in the room and press PTT on a Halo.

`/var/log/debug/voice_apple.log` on the controller should show
`[c4vc] Check if service can accept data stream` followed by
`[c4vc] Got finish packet: success`.

## 9. Push-To-Talk Handoff (Standard Build)

Use this only after the native Apple TV driver already works with Halo voice.

- Run `Refresh Native Apple TV Drivers`.
- Set `After Mini App Launch` to `Select Native Apple TV Driver`.
- Set `Native Apple TV Driver` to the native `appleTV.c4z` driver for this room/Apple TV.
- Leave the native Apple TV source in the room's Watch menu.
- Select a MiniApp.

Expected logs:

```text
native Apple TV driver proxy resolved: driver=<native-driver-id> proxy=<native-proxy-id>
mini app native handoff selecting device <native-driver-id> in room <room-id> nativeProxy=<native-proxy-id>
mini app native handoff verified: room=<room-id> selected=<native-driver-id>
```

After the verified handoff, Halo push-to-talk should use the native Apple TV
driver's voice path. If Halo says to switch to a voice-capable room, verify that
the native Apple TV source is in the room Watch menu and that PTT works when the
native source is selected manually.
