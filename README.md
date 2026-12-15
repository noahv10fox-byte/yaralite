# yaralite

`yaralite` is an offline command-line engine for a subset of YARA rules. It loads a rule file, scans local files or directories, and prints JSON with every matching rule and matched string.

Version: **0.1.0**

## Supported subset

### Rule structure

- `rule NAME { ... }` or `rule NAME : tag1 tag2 { ... }`; the opening `{` can be on the same line or the next line.
- `private` and `global` prefixes are accepted and ignored.
- `meta:` with string, integer, or boolean values (`author = "Noah"`, `score = 5`, `active = true`).
- `strings:` with named strings only: `$a`, `$word`, `$id2`. Anonymous `$` is not supported.
- `condition:` with boolean expressions on multiple lines or on the same line as `condition:`.
- Full-line `//` comments. Inline comments are not supported.
- Closing `}` must be on its own line.

### Strings

- Text: `$a = "text"` with optional `ascii`, `wide`, and `nocase` modifiers. Default is `ascii`. `wide` alone means UTF-16LE only; `ascii wide` matches both. Text is encoded as UTF-8 (or UTF-16LE for wide).
- Hex: `$a = { 4D 5A ?? 00 ?A }` with byte wildcards `??` and nibble wildcards such as `4?` or `?A`. No jumps or alternatives.
- Regex: `$a = /pattern/i` with flags `i` (ignore case) and `s` (dot matches newline). Regex is applied to a Latin-1 view of the file bytes.

### Conditions

- `true`, `false`, `$a`, `not`, `and`, `or`, and parentheses.
- `any of them`, `all of them`, `N of them`.
- `any of ($a, $b)`, `all of ($a, $b)`, `N of ($a, $b)`, and prefix selectors such as `$a*` or `$a*` inside `of (...)`.
- A rule with `condition: true` and no strings is valid.

## Install

Requires Python 3.10 or newer. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
yaralite scan RULES TARGET [TARGET ...]
```

`TARGET` can be a file or a directory. Directories are scanned recursively. Output is always JSON.

### Example

`rules.yar`:

```text
rule suspicious_powershell : powershell
{
    meta:
        author = "Noah"
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc = "-encodedcommand" nocase
        $iex = "Invoke-Expression" nocase
    condition:
        $ps and ($enc or $iex)
}
```

`sample.txt`:

```text
powershell.exe -EncodedCommand SQBFAFgA
```

Run:

```bash
yaralite scan rules.yar sample.txt
```

Real output:

```json
{
  "tool": "yaralite",
  "version": "0.1.0",
  "rules_loaded": 1,
  "scanned_files": 1,
  "matches": [
    {
      "file": "sample.txt",
      "rule": "suspicious_powershell",
      "tags": [
        "powershell"
      ],
      "meta": {
        "author": "Noah",
        "severity": "high"
      },
      "strings": [
        {
          "id": "$ps",
          "offset": 0,
          "length": 10,
          "preview": "powershell"
        },
        {
          "id": "$enc",
          "offset": 15,
          "length": 15,
          "preview": "-EncodedCommand"
        }
      ]
    }
  ],
  "errors": []
}
```

Each match has `file`, `rule`, `tags`, `meta`, and `strings`. Each string hit has `id`, byte `offset`, byte `length`, and a printable `preview` (non-printable bytes as `\xNN`). Only strings that matched are listed.

Exit codes: `0` on a completed scan, `2` when the rule file cannot be read or parsed, or when no target file could be read. Missing targets and unreadable files are listed in `errors` and printed as warnings on stderr.

## Limits

- This is a subset of YARA, not a drop-in replacement. It does not support `import`, modules, external variables, `include`, rule references, `filesize`, `entrypoint`, `at`, `in`, `#a`/`@a`/`!a` offsets, percentages, loops, or anonymous strings.
- Hex strings support byte and nibble wildcards only. Jumps, alternatives, and hex modifiers are not supported.
- Regex flags are limited to `i` and `s`. Regex modifiers such as `wide` or `nocase` are not supported after a regex literal.
- Text strings use UTF-8 bytes; `\xNN` escapes become code points, not raw bytes for values above 0x7F. Regex matching uses a Latin-1 decode of file bytes and is best suited to ASCII patterns.
- Matching is literal and non-overlapping for text and hex strings. Hex matching checks every offset and can be slow on large files and long patterns.
- Files are read fully into memory. There are no scan-size limits, streaming, archive expansion, or decompression.
- All rules are evaluated for every file unless the condition fails. Loaded rules are not cached or compiled to an intermediate format.
- The engine does not identify file types, normalize encodings, decode Base64, or emulate malware. Rule syntax errors stop the scan with exit code `2`; there is no partial rule loading.
- Directory scanning follows `Path.rglob("*")` for regular files. Symlink and permission behavior follows the operating system.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=yaralite --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. Pushing a `v*` tag runs the release workflow, checks the tag against `pyproject.toml`, builds the wheel and source distribution, and uploads them to a GitHub release.

## License

MIT. See [LICENSE](LICENSE).
