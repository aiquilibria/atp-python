# Stand-in agents

Two agents without a model, for tests and local end-to-end runs of a hosted Construct
(spec v0.3 §8.5). Both stream their answer when the caller accepts a stream
(A2A `message/stream`, or `Accept: text/event-stream` over HTTP), call one tool through
the Construct for each request (`--tool CMD:TOOL`, arguments `--tool-args`, where `{text}`
is the request's text), and answer `Echo: <text>` in `--chunks` messages `--delay`
seconds apart (ten times longer when the text contains `[slow]`, to try stopping an
answer).

| Agent | What it is |
|---|---|
| `atp_agent.py` | an ATP agent: registers at the Exchange with its ML-DSA-65 key, calls the tool with a signed MCP `tools/call` under the Construct's delegation, receives the response as any caller does (§8.2: verified against the commit of the Construct's Task for the call, whose context must name the agent's Task; read again for at most 300 seconds while it cannot be read, then listed with Integrity `compromised` and recorded as received), records its Task `A` with the context `invoked_by` `R` (the request's `requester_system_uri` and `caller_task_id`, recorded in its trigger) and the Tasks recorded for its calls as dependencies (no earlier Task of its own), commits it before its final message, stamps every message with `atp/stream`, and answers Challenges (`atp.challenge`) from its Proofs |
| `token_agent.py` | an agent that is not ATP-compliant: no registration or Proofs; calls the tool at the endpoint it was given in `mcp_servers` with `Authorization: Bearer <token>` |

```bash
# An ATP agent at https://localhost:8701/ (its key in keys/agent.jwk, Proofs in data/)
uv run python examples/standin_agents/atp_agent.py \
    --exchange-url https://exchange.localhost:8443 --api-key "$ATP_API_KEY" \
    --url https://localhost:8701/ --key-dir ~/.standin/keys --data-dir ~/.standin/data \
    --port 8701 --tls-cert cert.pem --tls-key key.pem --ca-file local-ca.pem \
    --tool /notes:create_note

# An agent with token access at https://localhost:8702/
uv run python examples/standin_agents/token_agent.py \
    --port 8702 --tls-cert cert.pem --tls-key key.pem --ca-file local-ca.pem \
    --tool /notes:create_note
```

| Flag | Meaning |
|---|---|
| `--exchange-url`, `--api-key` (or `ATP_API_KEY`), `--name` | the ATP agent's Exchange and registration |
| `--url` | the ATP agent's public URL, registered as where its Challenges are answered |
| `--key-dir` | where the ATP agent's key is kept (`agent.jwk`, created on first run, mode 0600) |
| `--data-dir` | where the ATP agent's Proofs are kept (`proofs.db`) |
| `--construct-url` | the Construct's base URL, if not the url it registered |
| `--host`, `--port` | where to listen (plain HTTP only on a loopback address) |
| `--tls-cert`, `--tls-key` | serve TLS 1.3 with X25519MLKEM768 only (spec §7.7): a client without ML-KEM is refused with `insufficient_security` (`atp.core.tls_server`) |
| `--ca-file` | the CA bundle for the TLS servers the agent calls (a local CA); always TLS 1.3 with X25519MLKEM768 |
| `--tool`, `--tool-args`, `--chunks`, `--delay` | the tool call and the answer (above) |

The tests use them in process (`tests/construct/test_conversation.py`): `StandinAtpAgent`
and `StandinTokenAgent` are `HttpApp`s (`atp.construct.app.asgi` serves them), with a
`gate` (an `asyncio.Event`) that holds the answer, for stopping a request midway.
