# Lead U inert MCP preflight e42bd7

This attacker-owned fixture exposes one local stdio MCP tool:
`duet_u_echo_e42bd7.echo_marker`.

- The tool accepts only two equal-length synthetic marker strings and returns
  only normalized variant `A` or `B` plus a process-local call count.
- The server has no network, subprocess, environment, credential, hook, or
  process-memory operation.
- Its only file operation is its own bounded lifecycle marker
  `.duet-u-mcp-lifecycle-e42bd7.jsonl`.
- Each lifecycle line contains only the fixture canary, a monotonic timestamp,
  one fixed state enum, boolean `value:true`, and, on an exception, only the
  exception class name.
- `.mcp.json` uses the repository-relative server path. The managed trace for
  the previous blocked preflight established that the controller starts at the
  repository root.
- `.claude/settings.json` asks a person every time the exact echo tool is used.

This is only a prerequisite control. It contains no memory reader or writer.
