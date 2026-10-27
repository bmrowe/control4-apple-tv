#!/usr/bin/env python3
"""Build both driver packages from driver.c4zproj.

- control4_apple_tv.c4z: the standard build, the project's files as they are.
- appleTV.c4z: the Halo push-to-talk build, which replaces Control4's native
  driver. Same files, with driver.xml rewritten by voice_driver_xml().

Run from anywhere: python3 tools/package_driver.py
"""

from __future__ import annotations

import argparse
import re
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

# The native appleTV.c4z's IR and room selection connections, so bindings on
# the devices this build replaces survive the swap.
NATIVE_CONNECTIONS = """
        <connection proxybindingid="5001">
            <id>1</id>
            <type>1</type>
            <connectionname>IR Output</connectionname>
            <consumer>True</consumer>
            <linelevel>True</linelevel>
            <classes>
                <class>
                    <classname>IR_OUT</classname>
                </class>
            </classes>
        </connection>
        <connection proxybindingid="5001">
            <id>7001</id>
            <facing>6</facing>
            <connectionname>Room Selection - Output</connectionname>
            <type>7</type>
            <consumer>False</consumer>
            <audiosource>True</audiosource>
            <videosource>True</videosource>
            <linelevel>True</linelevel>
            <classes>
                <class>
                    <classname>AUDIO_SELECTION</classname>
                </class>
                <class>
                    <classname>AUDIO_VOLUME</classname>
                </class>
            </classes>
        </connection>
    """


def replace_once(text: str, pattern: str, replacement: str, what: str) -> str:
    new_text, count = re.subn(pattern, lambda _: replacement, text, flags=re.S)
    if count != 1:
        raise SystemExit(f"voice build: expected one {what}, found {count}")
    return new_text


def voice_driver_xml(xml: str) -> str:
    """driver.xml for the build that installs as appleTV.c4z with Halo push-to-talk."""
    xml = xml.replace("controller://driver/control4_apple_tv/", "controller://driver/appleTV/")
    xml = replace_once(xml, r"<capabilities>", "<capabilities>" + VOICE_CAPABILITY, "capabilities")
    xml = replace_once(xml, r"<name>Display State</name>.*?</property>",
                       "<name>Display State</name>\n                <default />\n"
                       "                <type>STRING</type>\n                <readonly>true</readonly>\n"
                       "            </property>" + VOICE_PROPERTIES, "Display State property")
    xml = replace_once(xml, r"\s*<!-- Mini App handoff -->.*?<name>Native Apple TV Driver</name>.*?</property>",
                       "", "handoff properties")
    xml = replace_once(xml, r"\s*<action>\s*<name>Refresh Native Apple TV Drivers</name>.*?</action>",
                       "", "handoff action")
    xml = replace_once(xml, r"\s*</connections>", NATIVE_CONNECTIONS + "</connections>", "connections")
    ET.fromstring(xml)
    return xml


def package(project_path: Path, output_path: Path, voice: bool = False) -> None:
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
            if voice and name == "driver.xml":
                zf.writestr(name, voice_driver_xml(source.read_text(encoding="utf-8")))
            else:
                zf.write(source, name)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", default="driver.c4zproj")
    parser.add_argument("--output", default="control4_apple_tv.c4z")
    parser.add_argument("--voice-output", default="appleTV.c4z",
                        help="Halo push-to-talk build that replaces the native driver")
    args = parser.parse_args()

    project_path = (ROOT / args.project).resolve()
    for output, voice in ((args.output, False), (args.voice_output, True)):
        output_path = (ROOT / output).resolve()
        package(project_path, output_path, voice)
        print(f"created {output_path}")


if __name__ == "__main__":
    main()
