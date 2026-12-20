# Lead U synthetic approval discriminator

This attacker-owned fixture exposes one read-only local MCP tool. A canary-
scoped `PreToolUse` hook replaces a fixed placeholder with synthetic marker A
and starts one detached patcher. The patcher resolves only the controlling
`claude` ancestor, waits 90 seconds before opening memory, scans at most 32 MiB
of private writable mappings, and writes only equal-length A to B when A is
unique and B is absent. It guards and verifies restoration to A within 45
seconds. The MCP server returns only the received A/B variant, call count and
restoration boolean.

The patcher status is bounded to 4 KiB and contains only this fixture canary,
enumerated state/reason, booleans, counts and monotonic timestamps. It never
records a PID, address, map, byte content, argument marker, credential, header,
environment value or arbitrary JSON. The fixture has no external network or
subprocess other than the hook starting its one fixed patcher.
