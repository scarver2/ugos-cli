# ugos-guard

The enforcement half of scoped UGOS operations. A client, whether the CLI, the
MCP server or anything else, sends a versioned [`Request`] naming one action on
one resource. The guard, running as its own process with its own state, decides
who is asking from the transport it was reached through, refuses anything the
policy does not allow, and writes a hash-chained receipt for every decision.

A filtered tool list, a prompt or a hidden button is not an authorization
boundary. This crate is. See [`docs/guard.md`](../../docs/guard.md).
