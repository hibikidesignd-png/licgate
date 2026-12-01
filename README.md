# licgate — third-party licence gate for Godot CI (free core)

One question your pipeline can answer mechanically:

**does every third-party unit in this project ship licence evidence, and is that
evidence a recognisable licence?**

Free core: **one file, MIT, no dependencies, Python 3.10+**, nothing to install, no
Godot required, runs on Linux / macOS / Windows runners.

```
python licgate.py /path/to/your-godot-project --out reports --github
```

| exit | meaning |
| --- | --- |
| `0` | every unit has licence evidence whose text is a recognised licence |
| `1` | some unit has no licence file, unrecognised text, a non-commercial licence, a provenance claim that contradicts the shipped text, or attribution with no named holder |
| `2` | the project path is not a directory |

`--out reports` writes three deterministic artefacts (`THIRD_PARTY_NOTICES.txt`,
`CREDITS.md`, `licgate-report.json`, schema `licgate-report/1`) with no timestamps, so
they diff cleanly between builds. `--github` prints `::error file=...` annotations so a
failure lands on the changed line in the pull request instead of in a log nobody opens.
`--fail-on-warnings` turns the strict mode on.

## What it checks

For every directory directly under `addons/ assets/ fonts/ audio/ models/ shaders/
third_party/ vendor/`:

| code | severity | meaning |
| --- | --- | --- |
| `E_NO_LICENSE_FILE` | error | no `LICENSE`/`LICENCE`/`COPYING`/`NOTICE`/`OFL` file anywhere inside the unit |
| `E_UNKNOWN_LICENSE` | error | a licence file exists but matches no known licence — a modified text is worse than none, because you will assume it says what you remember |
| `E_NONCOMMERCIAL` | error | a non-commercial licence inside a product you sell |
| `E_MISSING_COPYRIGHT_HOLDER` | error | attribution-required licence with no holder recorded in `provenance.json` |
| `E_PROVENANCE_LICENSE_MISMATCH` | error | `provenance.json` declares one licence, the shipped text says another |
| `E_PROVENANCE_UNVERIFIED` | error | `provenance.json` claims a licence that no text in the unit supports |
| `E_PROVENANCE_UNREADABLE` | error | `provenance.json` is not valid JSON |
| `W_COPYLEFT` | warning | copyleft licence — legal, but it has obligations you should look at |
| `W_NO_PROVENANCE_ENTRY` | warning | the unit is not declared in `provenance.json` |
| `W_NO_COPYRIGHT_YEAR` | warning | no copyright year in the text (the Godot Asset Store asks for one) |
| `W_OFL_RESERVED_FONT_NAME` | warning | OFL reserved-font-name clause: the rename rule applies if you subset or modify the font |
| `W_UNLICENSED_SUBTREE` | warning | a `vendor/` or `third_party/` drop *inside* a unit ships files with no licence of its own |

That is twelve checks. `--selftest` runs one fixture per code and fails if any of
them stops firing, so the count is verified rather than claimed.

Recognised: MIT, Apache-2.0, BSD-2/3-Clause, GPL-2.0/3.0, LGPL-2.1/3.0, MPL-2.0,
OFL-1.1, CC0-1.0, CC-BY-4.0, CC-BY-SA-4.0, CC-BY-NC-4.0, CC-BY-NC-SA-4.0, Unlicense.
Unknown text is always an error, never a silent pass.

## provenance.json

Optional, but it is what turns "a licence file exists" into "I know where this came from":

```json
[{ "path": "addons/pixel_font", "license": "OFL-1.1",
   "holder": "Type Barn", "year": "2021",
   "source": "https://example.test/pixel-font" }]
```

`path` may be the unit itself or a parent directory. An entry that contradicts the
shipped licence text fails the build.

## One field this tool refuses to invent

itch.io delists for a **false** AI-usage disclosure, and no static analyser can know
whether generative AI was used in your assets. So `CREDITS.md` contains the sentence:

```
AI DISCLOSURE - FILL THIS IN YOURSELF (licgate cannot know this)
```

That is a deliberate hole. A tool that confidently writes "No generative AI was used"
on your behalf is not helping you — it is manufacturing a delisting risk and signing
your name to it.

## Scope and limits (read before you trust it)

This is a mechanical disclosure check, **not legal advice**. It cannot prove that a
rights claim is accurate — it proves that evidence is absent, or that two pieces of
evidence contradict each other. It does not parse `LICENSE` files for every possible
licence, it does not read the *contents* of binary assets, and it does not know whether
your use of a copyleft library is compliant — it tells you the obligation exists.

## Paid pack ($12, one-time)

Same report schema, plus the parts a gate needs to survive its second week: the `jq`
policy contract (allow / deny / promote-to-error), the itch.io and Godot Asset Store
formatters, and the build-over-build diff that tells a *new* violation from one you
already accepted.

https://polar.sh/products/e50771ce-7b38-45a7-b38a-030209189b01

Honest framing: if you have one addon and one font, this file is enough and you should
not buy anything.

MIT — see `LICENSE`.
