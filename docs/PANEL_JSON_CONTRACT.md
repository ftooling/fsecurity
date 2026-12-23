# Shared Panel JSON Wire Contract (v1, `fcode` / `fmath` / vertical packs)

`panel_snapshot` emits exactly one of five JSON objects. Every object carries
`schema_version: 1` and a `kind` discriminator. The encoded object must never
exceed 262,144 bytes (256 KiB).

## `status_ledger`

```json
{
  "schema_version": 1,
  "kind": "status_ledger",
  "badge": { "label": "Scope: local lab", "tone": "ok" },
  "items": [
    { "label": "Mode", "value": "active", "tone": "accent" }
  ]
}
```

- `badge.label` is non-empty.
- `tone` is one of `neutral`, `accent`, `ok`, `warn`, `danger`.
- `items[].label` is non-empty.

## `key_value`

```json
{
  "schema_version": 1,
  "kind": "key_value",
  "entries": [
    { "key": "engagement", "value": "acme-q1" }
  ]
}
```

- `entries[].key` is non-empty.

## `table`

```json
{
  "schema_version": 1,
  "kind": "table",
  "columns": ["Severity", "Title", "Asset"],
  "rows": [["high", "Missing CSP", "http://127.0.0.1:8080/"]],
  "empty_text": "No findings recorded yet"
}
```

- `columns` is non-empty.
- Every row has exactly `columns.len()` cells.
- `empty_text` is shown when `rows` is empty.

## `log_stream`

```json
{
  "schema_version": 1,
  "kind": "log_stream",
  "lines": [
    { "ts": "2026-12-23T01:05:00Z", "level": "info", "text": "scope loaded" }
  ]
}
```

- `ts` is an RFC 3339 timestamp.
- `level` is one of `info`, `warn`, `error`.
- `lines[].text` is non-empty.

## `action_bar`

```json
{
  "schema_version": 1,
  "kind": "action_bar",
  "actions": [
    {
      "id": "export_md",
      "label": "Export Markdown",
      "command": "export-md",
      "args": []
    }
  ]
}
```

- `actions[].id` and `actions[].label` are non-empty.
- `command` is a declared plugin command name, mode slash command, or bare executable name: no `/`, `\`, or `..`.
- `args` are passed verbatim without shell interpretation.

## Enforcement

The Rust types in the vertical core panel module implement these rules.
`panel_snapshot` calls `validate()` and `to_json_string_bounded()` before
returning any payload, so a host can reject unknown kinds, mismatched
`schema_version`, malformed table rows, unsafe action commands, and oversized
payloads at the boundary. Payloads are also compatible with fcode's
`validate_panel_payload`: at most 262,144 bytes, at most 500 entries per list,
at most 16 table columns, and each string cell at most 8192 characters.
