#!/usr/bin/env python3
"""Build the driver packages from driver.c4zproj, and copy them to the test VM.

- control4_apple_tv.c4z: the standard build, the project's files as they are.
- appleTV.c4z: the voice build, which replaces Control4's native driver. Same
  files, with driver.xml rewritten by voice_driver_xml(): Halo push-to-talk, and
  media_service as the primary proxy, so Halo and iOS draw now playing.

Run from anywhere: python3 tools/package_driver.py
"""

from __future__ import annotations

import argparse
import re
import subprocess
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


def archive_name(item_name: str, c4z_dir: str) -> str:
    name = Path(item_name).as_posix()
    if c4z_dir:
        name = Path(item_name).name
        return f"{c4z_dir.rstrip('/')}/{name}"
    return name


VOICE_CAPABILITY = "\n        <push-to-talk>True</push-to-talk>"

VOICE_PROPERTIES = """
            <property>
                <name>Watch Menu Options</name>
                <type>LIST</type>
                <items>
                    <item>Apps Only</item>
                    <item>Direct Selection Only</item>
                    <item>Both</item>
                </items>
                <default>Apps Only</default>
                <readonly>false</readonly>
                <tooltip>Choose the picker, Apple TV Direct, or both in rooms with both video sources. Changing this mode reapplies visibility. Direct selection wakes the Apple TV without launching an app. Refresh Navigators after changing.</tooltip>
            </property>
            <property>
                <name>Apple TV Selector</name>
                <type>DYNAMIC_LIST</type>
                <readonly>false</readonly>
                <tooltip>The Apple TV that AppleBridge's HomeKit remote, and so Halo push-to-talk, controls.</tooltip>
            </property>
            <property>
                <name>Voice Status</name>
                <default />
                <type>STRING</type>
                <readonly>true</readonly>
            </property>"""

def replace_once(text: str, pattern: str, replacement: str, what: str) -> str:
    new_text, count = re.subn(pattern, lambda _: replacement, text, flags=re.S)
    if count != 1:
        raise SystemExit(f"voice build: expected one {what}, found {count}")
    return new_text


MSP_PROXIES = """<proxies qty="3">
        <proxy proxybindingid="5001" name="Apple TV" primary="True" image_source="c4z" large_image="icons/device_lg.png" small_image="icons/device_sm.png">media_service</proxy>
        <proxy proxybindingid="5002" name="Apple TV App Switcher" image_source="c4z" large_image="icons/apps_lg.png" small_image="icons/apps_sm.png">avswitch</proxy>
        <proxy proxybindingid="5003" name="Apple TV Direct" image_source="c4z" large_image="icons/device_lg.png" small_image="icons/device_sm.png">media_player</proxy>
    </proxies>"""

MSP_ICON_SIZES = (20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 300, 512, 1024)


def msp_command(name: str) -> str:
    params = "".join(
        f"""
              <Param>
                <Name>{param}</Name>
                <Type>{kind}</Type>
                <Value>{param}</Value>
              </Param>"""
        for param, kind in (("screenId", "SYSTEM"), ("tabId", "SYSTEM"), ("id", "FIRST_SELECTED")))
    return f"""<Name>{name}</Name>
            <Type>PROTOCOL</Type>
            <Params>{params}
            </Params>"""


def msp_transport(button_id: str, button: str) -> str:
    return f"""
        <Transport>
          <Id>{button_id}</Id>
          <ButtonType>{button}</ButtonType>
          <ReleaseCommand>
            <Name>{button}</Name>
            <Type>PROTOCOL</Type>
          </ReleaseCommand>
        </Transport>"""


def msp_capabilities(asset_prefix: str, display_option: str) -> str:
    icons = "".join(
        f'\n            <Icon width="{n}" height="{n}">{asset_prefix}icons/device/experience_{n}.png</Icon>'
        for n in MSP_ICON_SIZES)
    transports = "".join(msp_transport(*t) for t in (
        ("SkipRev", "SKIP_REV"), ("Play", "PLAY"), ("Pause", "PAUSE"), ("SkipFwd", "SKIP_FWD")))
    return f"""<capabilities>
        <apple_tv_media_service>True</apple_tv_media_service>
        {display_option}
        <hide_in_list_nav proxybindingid="5002">False</hide_in_list_nav>
        <hide_in_media proxybindingid="5002">True</hide_in_media>
        <has_discrete_input_select proxybindingid="5002">True</has_discrete_input_select>
        <has_feedback proxybindingid="5002">True</has_feedback>
        <media_type proxybindingid="5002">2</media_type>
        <can_select proxybindingid="5002">True</can_select>
        <ui_selects_device proxybindingid="5002">False</ui_selects_device>
        <media_type proxybindingid="5003">2</media_type>
        <can_select proxybindingid="5003">True</can_select>
        <ui_selects_device proxybindingid="5003">False</ui_selects_device>
        <has_menu proxybindingid="5003">True</has_menu>
        <has_play proxybindingid="5003">True</has_play>
        <has_pause proxybindingid="5003">True</has_pause>
        <digital_audio_support>False</digital_audio_support>
        <has_discrete_volume_control>False</has_discrete_volume_control>
        <has_up_down_volume_control>False</has_up_down_volume_control>
        <has_discrete_mute_control>False</has_discrete_mute_control>
        <can_scan_media>False</can_scan_media>
        <ui_selects_device>True</ui_selects_device>
        <hide_in_media>False</hide_in_media>
        <list_no_autoselect>False</list_no_autoselect>
        <media_type>2</media_type>
        <UI xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" proxybindingid="5001">
      <DeviceIcon>device</DeviceIcon>
      <BrandingIcon>device</BrandingIcon>
      <Icons>
        <IconGroup id="device">{icons}
        </IconGroup>
      </Icons>
      <Tabs>
        <Tab>
          <Id>Apps</Id>
          <Name>Apps</Name>
          <IconId>device</IconId>
          <ScreenId>AppsScreen</ScreenId>
        </Tab>
      </Tabs>
      <Screens>
        <Screen xsi:type="ListScreenType">
          <Id>AppsScreen</Id>
          <DataCommand>
            {msp_command("Browse")}
          </DataCommand>
          <RequiresRefresh>true</RequiresRefresh>
          <PaginationStyle>NONE</PaginationStyle>
          <List>
            <ItemDefaultActionProperty>default_action</ItemDefaultActionProperty>
            <ItemActionIdsProperty>actions_list</ItemActionIdsProperty>
            <TitleProperty>title</TitleProperty>
            <SubTitleProperty>subtitle</SubTitleProperty>
            <ImageProperty>image_list</ImageProperty>
            <IsHeader>
              <Property>isHeader</Property>
              <ValidValues>
                <Value>true</Value>
              </ValidValues>
            </IsHeader>
          </List>
        </Screen>
      </Screens>
      <Actions>
        <Action>
          <Id>OpenApp</Id>
          <Name>Open</Name>
          <Command>
            {msp_command("OpenApp")}
          </Command>
        </Action>
      </Actions>
      <NowPlaying>
        <ActionIds/>
        <List>
          <TitleProperty>title</TitleProperty>
          <SubTitleProperty>subtitle</SubTitleProperty>
          <ImageProperty>image_list</ImageProperty>
          <LengthProperty>duration</LengthProperty>
          <IsHeader>
            <Property>isHeader</Property>
            <ValidValues>
              <Value>true</Value>
            </ValidValues>
          </IsHeader>
        </List>
      </NowPlaying>
      <Dashboard>{transports}
      </Dashboard>
    </UI>
    </capabilities>"""


def msp_connection(cid: int, name: str, ctype: int, consumer: bool, classes: tuple[str, ...],
                   proxy: int | None = None, autobind: int | None = None, video: bool = False,
                   audio: bool = False) -> str:
    attr = f' proxybindingid="{proxy}"' if proxy else ""
    hidden = f"\n            <hidden>True</hidden>\n            <idautobind>{autobind}</idautobind>" if autobind else ""
    auto = "\n                    <autobind>True</autobind>" if autobind else ""
    class_xml = "".join(
        f"\n                <class>\n                    <classname>{c}</classname>{auto}\n                </class>"
        for c in classes)
    return f"""
        <connection{attr}>
            <id>{cid}</id>
            <facing>6</facing>
            <connectionname>{name}</connectionname>
            <type>{ctype}</type>
            <consumer>{consumer}</consumer>
            <audiosource>{audio}</audiosource>
            <videosource>{video}</videosource>
            <linelevel>{ctype != 2 or cid == 5002}</linelevel>{hidden}
            <classes>{class_xml}
            </classes>
        </connection>"""


AUDIO_IN = ("HDMI", "DIGITAL_OPTICAL", "STEREO")
AUDIO_OUT = ("HDMI", "DIGITAL_OPTICAL", "DIGITAL_COAX", "STEREO")


def msp_connections(mini_apps: str) -> str:
    return "<connections>" + "".join((
        msp_connection(5001, "Apple TV", 2, False, ("MediaService",)),
        msp_connection(5002, "AVSWITCH", 2, False, ("AVSWITCH",)),
        msp_connection(5003, "MEDIA_PLAYER", 2, False, ("MEDIA_PLAYER",)),
        msp_connection(2003, "Direct Video to App Switcher", 5, False, ("HDMI",), 5003, 57003, video=True),
        msp_connection(1003, "App Switcher Direct Video", 5, True, ("HDMI",), 5002, 57003),
        msp_connection(4003, "Direct Audio to App Switcher", 6, False, AUDIO_IN, 5003, 57005, audio=True),
        msp_connection(3003, "App Switcher Direct Audio", 6, True, AUDIO_IN, 5002, 57005),
        msp_connection(2002, "Apple TV Video to App Switcher", 5, False, ("HDMI",), 5001, 57002, video=True),
        msp_connection(1002, "App Switcher Video from Apple TV", 5, True, ("HDMI",), 5002, 57002),
        msp_connection(4002, "Apple TV Audio to App Switcher", 6, False, AUDIO_IN, 5001, 57004, audio=True),
        msp_connection(3002, "App Switcher Audio from Apple TV", 6, True, AUDIO_IN, 5002, 57004),
        msp_connection(2000, "HDMI Out", 5, False, ("HDMI",), 5002, video=True),
        msp_connection(4000, "Audio Out", 6, False, AUDIO_OUT, 5002, audio=True),
    )) + mini_apps + "\n    </connections>"


def voice_driver_xml(xml: str) -> str:
    """driver.xml for the build that installs as appleTV.c4z."""
    prefix = "controller://driver/appleTV/"
    xml = xml.replace("controller://driver/control4_apple_tv/", prefix)
    xml = replace_once(xml, r"<name>Display State</name>.*?</property>",
                       "<name>Display State</name>\n                <default />\n"
                       "                <type>STRING</type>\n                <readonly>true</readonly>\n"
                       "            </property>" + VOICE_PROPERTIES, "Display State property")
    xml = replace_once(xml, r"\s*<!-- Mini App handoff -->.*?<name>Native Apple TV Driver</name>.*?</property>",
                       "", "handoff properties")
    xml = replace_once(xml, r"\s*<action>\s*<name>Refresh Native Apple TV Drivers</name>.*?</action>",
                       "", "handoff action")
    xml = replace_once(xml, r"<proxies.*?</proxies>", MSP_PROXIES, "proxies")
    display = re.search(r"<navigator_display_option.*?</navigator_display_option>", xml, re.S)
    if not display:
        raise SystemExit("voice build: no navigator_display_option")
    capabilities = msp_capabilities(prefix, display.group(0))
    xml = replace_once(xml, r"<capabilities>.*?</capabilities>",
                       capabilities.replace("<capabilities>", "<capabilities>" + VOICE_CAPABILITY, 1), "capabilities")
    mini_apps = re.findall(r'\s*<connection proxybindingid="5002">\s*<id>31\d\d</id>.*?</connection>', xml, re.S)
    if len(mini_apps) != 25:
        raise SystemExit(f"voice build: expected 25 Mini App connections, found {len(mini_apps)}")
    xml = replace_once(xml, r"<connections>.*?</connections>", msp_connections("".join(mini_apps)), "connections")
    ET.fromstring(xml)
    return xml


def package(project_path: Path, output_path: Path, rewrite=None) -> None:
    project = ET.parse(project_path).getroot()
    if project.tag != "Driver" or project.attrib.get("type") != "c4z":
        raise SystemExit("driver.c4zproj must have <Driver type=\"c4z\"> as root")

    items = project.find("Items")
    if items is None:
        raise SystemExit("driver.c4zproj must contain <Items>")

    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in items.findall("Item"):
            if item.attrib.get("type") != "file":
                raise SystemExit("package_driver.py currently supports file items only")

            source = (project_path.parent / item.attrib["name"]).resolve()
            if not source.exists():
                raise SystemExit(f"project item does not exist: {source}")

            name = archive_name(item.attrib["name"], item.attrib.get("c4zDir", ""))
            if rewrite and name == "driver.xml":
                zf.writestr(name, rewrite(source.read_text(encoding="utf-8")))
            else:
                zf.write(source, name)


# "<ssh host>:<folder>" for the test VM. Local only; without it nothing is copied.
DEPLOY_TARGET = ROOT / "tools" / "deploy_target.txt"


def deploy_vm(builds: list[tuple[Path, str]]) -> None:
    """Copy each build to its folder on the test VM. Never fails the build."""
    if not DEPLOY_TARGET.exists():
        return
    host, _, directory = DEPLOY_TARGET.read_text(encoding="utf-8").strip().partition(":")

    def run(*cmd: str) -> bool:
        try:
            return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    if not run("ssh", "-o", "ConnectTimeout=3", "-o", "BatchMode=yes", host, "exit"):
        print(f"warning: {host} unreachable, drivers not copied to the VM")
        return
    for path, folder in builds:
        target = f"{directory}/{folder}".rstrip("/")
        if folder:
            run("ssh", host, f"New-Item -ItemType Directory -Force -Path '{target}' | Out-Null")
        if run("scp", "-q", str(path), f"{host}:{target}/"):
            print(f"copied {path.name} to {host}:{target}/")
        else:
            print(f"warning: could not copy {path.name} to {host}:{target}/")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", default="driver.c4zproj")
    parser.add_argument("--output", default="control4_apple_tv.c4z")
    parser.add_argument("--voice-output", default="appleTV.c4z",
                        help="Halo push-to-talk build that replaces the native driver")
    parser.add_argument("--no-deploy", action="store_true", help="don't copy the builds to the test VM")
    args = parser.parse_args()

    project_path = (ROOT / args.project).resolve()
    builds = []
    for output, rewrite, folder in (
            (args.output, None, ""),
            (args.voice_output, voice_driver_xml, "")):
        output_path = (ROOT / output).resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        package(project_path, output_path, rewrite)
        print(f"created {output_path}")
        builds.append((output_path, folder))
    if not args.no_deploy:
        deploy_vm(builds)


if __name__ == "__main__":
    main()
