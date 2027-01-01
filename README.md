# Control4 Apple TV Driver

A self-contained Control4 driver for Apple TV (tvOS) that talks to the Apple TV
directly over Apple's Companion and AirPlay protocols. No bridge, server or
cloud service needed.

- Remote control with real press-and-hold
- Launch apps by name, bundle id or deep link, and Control4 Mini Apps
- Power, screensaver, Home screen, play state and now playing as properties,
  variables, events and conditionals
- Optional Halo push-to-talk voice, and now playing with artwork on Navigators

## Two Builds

Both are built from the same Lua code and differ only in `driver.xml`.

| File | Use it when |
|---|---|
| `control4_apple_tv.c4z` | You want to keep Control4's own Apple TV driver. Installs alongside it. |
| `appleTV.c4z` | You want Halo push-to-talk, and now playing on Halo and iOS. Replaces Control4's `appleTV.c4z`. |

Halo voice only works for a driver installed as `appleTV.c4z`. Installing the voice build updates every
Apple TV device in the project that uses `appleTV.c4z`, and may ask for a Director restart.

**Back up the project first.** From version 111 this build is a media service, so Control4
recreates the Apple TV device when it updates from Control4's own driver or from version
110 or earlier. Settings, pairing and Mini App connections made in an earlier voice build
stay, but for each Apple TV you need to:

1. Before updating, note where its AV Outs go and disconnect them.
2. After updating, connect the switcher proxy's `HDMI Out` (and `Audio Out`, if you used it)
   to the same inputs.
3. Check the room's Watch list and any programming that used the Apple TV, and refresh
   Navigators.

## Setup

1. Add the driver (or update the native Apple TV devices to the voice build) and set
   `Apple TV Address`.
2. Run `Pair Apple TV` and enter the PIN shown on the TV in `Pairing PIN`. AirPlay,
   which carries now playing, is paired with the same credentials automatically.
3. Run `Refresh App List`.

For the voice build also:

4. Keep AppleBridge in the project and its HomeKit setup working, as for the native
   driver.
5. Choose the Apple TV in `Apple TV Selector`; `Voice Status` should read `Active`.
6. Turn off auto-update for `appleTV.c4z` in Composer's Manage Drivers, so a
   Control4 update can't replace it. To go back, restore the project backup.

With the standard build, Halo voice can still go through the native driver:
set `After Mini App Launch = Select Native Apple TV Driver` and pick the native
device in `Native Apple TV Driver` (run `Refresh Native Apple TV Drivers` first).
Keep the native source in the room's Watch menu.

## Watch menu (voice build)

The standard build already lets you select Apple TV directly from Watch
without choosing an app. The voice build now offers the same option
alongside its app picker. The standard build is unchanged.

In Composer, set `Watch Menu Options` on the Apple TV driver and refresh
Navigators. The setting applies in each room where both Apple TV sources are
available through the video path, including rooms served by a rack switch.
Changing the setting reapplies visibility. Restarts preserve later changes
you make in each room's Navigator tab.

| Setting | Watch entries |
|---|---|
| Apps Only (default) | The app picker |
| Direct Selection Only | A shortcut to wake and control Apple TV |
| Both | The picker and the shortcut |

The voice build has three proxies. Leave all HDMI and Mini App connections on
`Apple TV App Switcher` (5002), which stays hidden. `Apple TV` (5001) opens
the picker. `Apple TV Direct` (5003) is the shortcut. Existing projects may
retain the earlier shortcut name. You can rename it in Composer.
The separate Apple TV Mini App opens Apple's TV app.

Back up before updating. When upgrading from a two-proxy voice build, complete
the Director restart before checking the new source. On a CORE 5 the driver
reported the new version before the restart created proxy 5003. Until that
proxy exists, the driver keeps the picker visible. Verify the HDMI and Mini App
connections and refresh Navigators after the restart.

Selecting the shortcut routes the room to the main Apple TV source and sends
Wake. It leaves the current app alone, so you may see your last screen.
No additional driver, pairing or Mini App binding is required.

## Mini Apps

Bind Universal Minidrivers to the `MiniApp` inputs on the child switcher proxy. Selecting
one launches the matching Apple TV app, matched against the app list by name, bundle
id and common aliases (Netflix, YouTube, DirecTV, Hulu, Disney+, Max, Peacock, Prime
Video and others).

## Remote

Navigator long presses and keypad press/release hold the button down on the Apple TV
until it's released, so scrubbing and context menus work. If a release never arrives,
the button is released after `Max Hold Time` and `Hold Timed Out` fires. The MENU,
GUIDE, INFO, CANCEL, PREV, RECORD, DVR, colour and Halo custom buttons can be remapped in
properties. PREV is Back by default; RECORD, DVR, colour and custom buttons do nothing until
you pick something. Custom buttons can also open Control Center or the App Switcher,
or change track.

Play and pause are separate: play never pauses. Stop pauses, as tvOS has no stop. Skip,
rewind and fast forward use the app's own controls when it has them, and press left and right
when it doesn't. `Skip Time` sets the seconds to skip (15 by default; 0 always presses left
and right). Hold rewind or fast forward to keep going; a quick press skips.

## Pairing again from the remote

If the Apple TV forgets the pairing (after a reset, or if Control4 is removed from its
Remotes settings), `Connection State` reads `Pairing Lost`. Press any button on the remote
and the TV shows a code. With the voice build, the Halo or app screen shows the code as you
enter it: up and down change the digit, select enters it, left goes back. You can also pick
the digits in the Apple TV's app list. On remotes with number buttons, type them. With the
standard build and a remote without number buttons, enter the code in `Pairing PIN` in
Composer.

## Programming

- **Events:** Playback Started / Paused / Stopped, Now Playing Changed, Powered On /
  Off, Screensaver Started, Home Screen Shown, App Changed, Apple TV Connected /
  Disconnected, Hold Timed Out
- **Conditionals:** playing, paused, asleep, screensaver, connected, current app
- **Variables:** `POWERED_ON`, `DISPLAY_STATE`, `PLAY_STATE`, `CURRENT_APP`,
  `CURRENT_APP_ID`, `TITLE`, `ARTIST`, `ALBUM`, `SERIES`, `CONNECTED`
- **Commands:** Home, Menu, Guide, Select, Play/Pause, Next/Previous Track, Channel and Page Up/Down,
  Volume Up/Down, Control Center, App Switcher, Sleep, Wake, Launch App, Launch App
  By ID

Now playing needs the AirPlay pairing. With the voice build, Navigators show the title and
artwork, and the app picker lists installed apps. Navigators don't draw media info
for the standard build's kind of device, so use the variables and events there.

While playing, the remote shows the program title and artwork, or the app
name and icon when the service omits the title. A confirmed pause keeps the
program visible. A Control4 app launch can also show the app before playback
starts. Back or Home clears that launch indication.

When playback ends and the app is uncertain, the remote shows Apple TV.
A paused media client can belong to an app you used earlier. On connection,
the driver can show a paused title for the selected player unless Apple TV
reports volume-only controls. Later client switches alone cannot restore old
titles. A Companion disconnect leaves AirPlay playback intact. If playback controls disappear
or the player pauses within 2.5 seconds of a Control4 Back press, the
driver clears the program. Back presses sent directly to Apple TV bypass
the driver, so the result depends on the playback updates the app sends.

## Development

```sh
luajit tests/test_driver.lua
python3 tools/package_driver.py
```

The tests also run under plain `lua`, but skip more of the crypto. The second command builds both `control4_apple_tv.c4z` and `appleTV.c4z`.

- `driver.lua`: Control4 entry points: commands, properties, events and lifecycle
- `apple_tv/`: the driver's modules, including the Companion, AirPlay/MRP and crypto code.
  List a new one in `driver.c4zproj` or it won't be packaged
- `driver.xml`: the standard build's package definition; the voice build's
  media service proxy, connections, push-to-talk and voice properties are added at packaging
- `tests/`: local tests with a mocked Control4 runtime
