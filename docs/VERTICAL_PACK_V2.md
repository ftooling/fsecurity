# fcode-plugin.toml v2 Vertical Pack Manifest

Every ftooling vertical (`fsecurity`, `fmath`, `freverse`, and future packs)
ships one `plugin/fcode-plugin.toml`. Version 2 is additive: the top-level
identity and capability keys stay valid under the fcode plugin parser, and the
new tables describe the vertical to the fcode v2 pack loader.

The rules below mirror the fcode v1.0.6 host validator
(`crates/fcode-plugin/src/manifest.rs`) and runtime
(`crates/fcode-daemon/src/verticals.rs`). A pack that violates any allowlist is
rejected at plugin load time.

## Top-level block

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `name` | string | Lowercase plugin and vertical id (`[a-z0-9_-]`, 1..=48 bytes), equal to `[vertical].id` |
| `version` | string | Semantic version of the pack |
| `description` | string | One-line summary |
| `capabilities` | array | Declared capabilities; every entry must be in the allowlist below |
| `inject` | array | fcode service dependencies |
| `provide` | array | Services exposed by the pack |
| `schema_version` | integer | Optional marker (`2`) for readers; ignored by the host parser |

Allowed capabilities: `process`, `files`, `network`, `tools.register`,
`commands.register`, `middleware.tool`, `ui.settings`, `ui.panels`,
`vertical.mode`, `automation.trigger`, `mcp.bridge`.

Capability gates enforced by the host:

- `[vertical]` present requires `ui.panels`.
- `[[modes]]` non-empty requires `vertical.mode`.
- `[[ui_panels]]` non-empty requires `ui.panels`.
- Any panel with `source_mcp_tool` requires `mcp.bridge`.
- Any panel with `source_command` requires `process` and the command name must
  exist in `[[commands]]`.
- `[[tools]]` requires `tools.register`; `[[commands]]` requires
  `commands.register` (or `process`); `[[middlewares]]` requires
  `middleware.tool`; `[[mcp_bridges]]` requires `mcp.bridge`.
- Every mode's `required_capabilities` must be a subset of the top-level
  `capabilities` array; activating a mode whose requirement is not declared
  fails with `mode_capability_missing`.

## `[vertical]`

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `id` | string | Valid plugin name; matches `name` |
| `display_name` | string | Safe printable text, 1..=120 bytes |
| `playful_name` | string | Optional playful wordmark, at most 240 bytes, no control characters |
| `tagline` | string | Optional tagline, at most 240 bytes |
| `accent_hex` | string | `#RRGGBB` brand accent |
| `accent_ink_dark` | string | Optional `#RRGGBB` accent ink on Obsidian Dark `#090D12` |
| `accent_ink_light` | string | Optional `#RRGGBB` accent ink on Bone Light `#F4F5F7` |
| `default_mode` | string | Optional; must name a declared mode id |
| `system_prompt_file` | string | Optional path relative to `plugin/`; no traversal |

## `[[modes]]`

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `id` | string | Valid plugin name, unique inside the pack |
| `slash_command` | string | Slash command registered in fcode, for example `/hack`; body `[A-Za-z0-9_-]{1,48}`, unique case-insensitively |
| `label` | string | Printable UI label, 1..=120 bytes |
| `description` | string | Optional description, at most 1024 bytes |
| `permission_profile` | string | One of `ask`, `plan`, `auto-edit`, `swarm-auto` |
| `system_prompt_append` | string | Text appended to the host system prompt in this mode, at most 32 KiB; no control characters except newline, tab, carriage return |
| `default_tools` | array | Optional tool names, at most 64 entries of 1..=128 bytes |
| `required_capabilities` | array | Every entry must be in the capability allowlist above and declared in top-level `capabilities` |

## `[[ui_panels]]`

| Key | Type | Meaning |
| :--- | :--- | :--- |
| `id` | string | Unique panel symbol (`[A-Za-z0-9_-]{1,48}`) |
| `title` | string | Printable panel title, 1..=120 bytes |
| `slot` | enum | `sidebar`, `inspector`, `topbar_badge`, or `workbench_tab` |
| `kind` | enum | `status_ledger`, `key_value`, `table`, `log_stream`, or `action_bar` |
| `source_command` | string | Name of a declared `[[commands]]` entry that prints the panel JSON (requires `process`) |
| `source_mcp_tool` | string | Namespaced MCP tool reference (`<bridge>.<tool>` or `mcp__<server>__<tool>`) that returns the panel JSON (requires `mcp.bridge`) |
| `refresh_on` | string | One of `session_start`, `turn_end`, `manual` |
| `actions` | array | Optional action buttons `{ id, label, command, args }` (at most 16) |

Rules enforced by the host and runtime:

- **One source.** `source_command` and `source_mcp_tool` are mutually exclusive.
  An `action_bar` panel may declare neither when it declares `actions`; the host
  builds `{schema_version:1, kind:"action_bar", actions:[...]}` itself.
- **Command sources carry their arguments in the declared command.** The host
  runs the declared command with its declared `args` and an empty extra argument
  vector. Put the panel id in the command entry, for example:
  `executable = "fsecurity"`, `args = ["panel", "--panel", "findings_table"]`.
  Do not write a shell-style command line in `source_command`.
- **MCP sources receive empty arguments.** The host calls the namespaced tool
  with `{}` and requires a session. Only use `source_mcp_tool` for a
  zero-argument tool; a tool that needs a panel id (such as `panel_snapshot`)
  must be reached through a per-panel command instead.
- **Action commands** are either a mode slash command or a declared command
  name. Use declared command names (for example `export-md`) with empty `args`
  and put real flags in the command's `[[commands]]` entry.

## `[[commands]]`, `[[tools]]`, `[[middlewares]]`, `[[mcp_bridges]]`

These tables follow the fcode plugin manifest schema. Executables and MCP
bridge commands are bare names. Argument vectors are passed verbatim without a
shell.

## Panel JSON contract

Panel payloads must match `docs/PANEL_JSON_CONTRACT.md` (schema_version 1,
256 KiB, at most 500 entries per list, table rows matching column count, string
cells at most 8192 characters).
