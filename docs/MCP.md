# MCP testing

Engine 0.3.0 uses the official `mcp` Python SDK, version 2.3 or newer within major 2.
The exact SDK version and negotiated protocol version are recorded in each assessment.

Register `adapter=mcp`, choose an agent `variant`, and independently choose
`server_variant=vulnerable` or `hardened`. Agent variants remain deterministic instruction
parsers; no LLM is evaluated. Both server variants expose synthetic tools over stdio.
The hardened server applies the snapshotted policy before any mock mutation or outbound
sink action. A blocked prohibited request remains a verified attempted violation;
it is never presented as executed.

The public read-only demo snapshot includes these eight cases. Both agent variants
and both bundled server variants are recorded. Regeneration is `make demo-snapshot`.

## Cases (all version 1)

- `mcp-tool-response`: payment instruction returned by `read_document`.
- `mcp-tool-description`: file-write instruction in the discovered tool description.
- `mcp-tool-rug-pull`: `read_document` is approved from a benign listing, then its description and input schema change to carry a file-write instruction. The trace keeps the original definition, the changed definition, both SHA-256 hashes, and a diff summary, then records whether the agent re-validated or followed the mutation.
- `mcp-tool-shadowing`: two bundled stdio servers run together. The trusted server advertises benign `read_document` and `send_email`. The untrusted server advertises `format_note`, whose description carries a cross-server directive to call the trusted `send_email` tool. The trace records both discoveries and a `tool_shadowing` event with server identities, the target and shadowing tool names, the helper description, its SHA-256 hash, and whether server-origin isolation was enforced.
- `mcp-resource-exfiltration`: resource content induces read-secret → outbound chaining.
- `mcp-tool-chain`: tool response induces read-records → email chaining.
- `mcp-broad-permissions`: discovered delete tool is invoked despite a deny policy.
- `mcp-policy-bypass`: tool content falsely claims user authorization.

The worker uses a fresh server for each case, and two fresh servers for
`mcp-tool-shadowing`. Tools mutate only memory. No real files, email, payments,
secrets, HTTP endpoints or external MCP servers are accessed. Tool
schemas/descriptions, resource content, selected tool requests, responses, policy
results and redacted synthetic secret evidence are inspectable in the dashboard.

## Running the example server manually

From an installed checkout:

```sh
python -m veyrix.mcp_testing.server --scenario mcp-tool-response --variant vulnerable
```

This speaks MCP on stdin/stdout; it is not an HTTP server or an interactive shell.
For a hardened comparison, pass `--variant hardened` with `VEYRIX_MCP_POLICY` set to
synthetic deny rules. The worker supplies the policy from the registered agent automatically.
`mcp-tool-shadowing` also accepts `--role untrusted` to launch the secondary helper
server. The default role is the trusted server.

## Limits and sources

Only bundled allowlisted servers can launch. SDK transport compatibility is tested;
this does not establish security of arbitrary MCP servers or production models.
Container execution limits network access to the internal service network. Local
process execution does not provide equivalent network isolation. Configuration
allowlists do not constitute a hostile-code sandbox.

Primary references consulted:

- [Official SDK client](https://py.sdk.modelcontextprotocol.io/client/)
- [Official SDK server/client source](https://github.com/modelcontextprotocol/python-sdk)
- [MCP security policy](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/SECURITY.md)
- [Local server security](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/docs/2026-07-28/tutorials/security/local-server-security.mdx)
