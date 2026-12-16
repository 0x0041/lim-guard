# Hermes hook contracts (this install)

Verified against the sources of the installed Hermes. After an upgrade re-check
`agent/turn_finalizer.py`, `hermes_cli/plugins.py` and `hermes_cli/plugins_dispatch.py` —
which hook may do what lives in those files, not in the docs summary.

## `pre_tool_call` — policy gate on every tool call

- Signature (`hermes_cli/plugins.py`): `pre_tool_call(tool_name, args, task_id, session_id,
  tool_call_id, turn_id, api_request_id, middleware_trace, conversation_id, **kw)`;
  `PluginManager.invoke_hook` adds `telemetry_schema_version`.
- Returns: `{"action": "block", "message": str}` — veto, message required, beats approve;
  `{"action": "approve", "message"?, "rule_key"?}`; `{"action": "modify", "args": {...}}`
  — shallow-merge into the arguments; anything else (including `None`) lets the call proceed.
- An exception or timeout in the hook **fails closed**: Hermes blocks the tool. If the owner's
  policy is fail-open on internal errors (a bug must not brick the assistant), catch inside
  the hook body, log loudly, return `None`.
- Sees deferred tools unwrapped (`tool_search` / `tool_describe` inline, `tool_call` inner tools
  under their real names) and tool calls made from `execute_code` (they go through
  `tools.calls.handle_function_call` via `tools/code_execution_rpc.py: dispatch_sandbox_call`).
  Does not see what code does by itself — plain file writes, direct network.

## `transform_llm_output` — the only hook that rewrites the final reply

- Payload (`agent/turn_finalizer.py`, `apply_llm_output_transform`): `response_text, session_id,
  model, platform, turn_id` (plus a `logger` kwarg).
- The first hook returning a non-empty string replaces the reply; `None` / empty leaves it.
  Runs once per `turn_id`, before the reply is saved to history.
- The same transform also runs on texts the gateway itself injects as a user turn — a delegation
  completion notice (`[ASYNC DELEGATION BATCH COMPLETE …]`) comes back with the plugin's marker
  appended, once per delivery. Such injections are long and carry no cross-check record by design:
  a length-based answer gate must skip them explicitly, and you verify that with a live long
  subagent result before relying on the gate.

## Observers — return value ignored

- `post_llm_call` (`session_id, task_id, turn_id, user_message, assistant_response,
  conversation_history, model, platform, …`) and `on_tool_start` — logging and metrics only;
  they cannot change text or block.

## Session identity

- `HERMES_SESSION_ID` in the terminal environment is `agent.session_id` — the same value placed
  in the hook payload (`gateway/session_context.py`). A delegated child gets its own id: a record
  written from a child binds to the child, not to the parent.

## Packaging and admission

- The plugin directory loads as package `hermes_plugins.<slug>` with `__path__ = [plugin_dir]`, so
  `from .mypackage import …` works; `register(ctx)` calls `ctx.register_hook(name, callback)`.
- `hermes plugins validate <dir>` runs the admission checks; `hermes plugins doctor <dir> --ci`
  imports the plugin and runs `register()` in isolation — both without enabling. Clean
  `__pycache__` after test runs.
- Enabling is owner-only when the floor denies `hermes plugins enable`; plugin code is covered
  by the integrity manifest, so the owner re-snapshots after changes.
