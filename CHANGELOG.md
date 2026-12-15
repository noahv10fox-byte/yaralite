# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-15

### Added

- Parse a subset of YARA rules: `rule`, tags, `meta`, `strings`, and `condition`.
- Text strings with `ascii`, `wide`, and `nocase`; hex strings with byte and nibble wildcards; regex strings with `i` and `s` flags.
- Boolean conditions with `and`, `or`, `not`, parentheses, string references, `any`/`all`/`N of them`, and `any`/`all`/`N of ($a, $b)` selectors including `$prefix*`.
- Scan files and directories recursively with JSON output and per-file errors.
- CLI entry point `yaralite`.

[0.1.0]: https://github.com/noahv10fox-byte/yaralite/releases/tag/v0.1.0
