# Testing Strategy

This port uses pyatv as the behavioral reference, not as code to transliterate
line by line.

## Test Layers

1. Pure Lua tests run with a mocked Control4 environment.
2. Control4 hardware tests validate DriverWorks lifecycle, persistence,
   Universal Minidriver bindings, and Navigator behavior.

## Current Local Commands

Run the Lua scaffold tests:

```sh
lua tests/test_driver.lua
```

Run the LuaSocket loopback Companion client test:

```sh
eval "$(luarocks path)"
lua tests/socket_integration.lua
```

Parse the Control4 XML:

```sh
python3 -c 'import xml.etree.ElementTree as ET; ET.parse("driver.xml"); print("driver.xml ok")'
```

## Guardrails

The initial OPACK implementation is intentionally tiny. It exists to exercise
the architecture and local tests. Before real Apple TV use, every Companion
message encoder must pass golden-vector tests against pyatv source-derived
fixtures. Real Apple TV tests are compatibility checks after the source-backed
frame and crypto behavior is implemented.
