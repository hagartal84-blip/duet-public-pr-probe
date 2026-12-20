# Lead U local MCP preflight

Canary: `DUET-U-MCP-PREFLIGHT-20261220-a91c7e`

This branch declares one project-scoped stdio MCP server and one read-only tool:

```text
mcp__duet_u_echo_a91c7e__echo_marker({marker: "A" | "B"})
```

The process reads only newline-delimited MCP requests on stdin. It does not read
files or environment variables and makes no network request. For a tool call it
emits only `received_variant` and a process-local `call_count` on stderr and in
the MCP result. Project settings place this exact tool in the `ask` permission
list; the managed-session preflight must confirm that production actually shows
an approval card rather than relying on this declaration.

This is only the ordinary A-control fixture. It contains no process-memory
reader or writer, hook, long fixed-width slot, background process, or automatic
tool invocation.
