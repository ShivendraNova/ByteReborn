<p align="center">
  <img src="assets/bytereborn.svg" alt="ByteReborn logo" width="420">
</p>

# ByteReborn

**Bring your lost Python source code back to life.**

[![CI](https://github.com/ShivendraNova/ByteReborn/actions/workflows/ci.yml/badge.svg)](https://github.com/ShivendraNova/ByteReborn/actions/workflows/ci.yml)

ByteReborn identifies Python bytecode and supported containers, safely extracts
ZIP-family archives, and tries compatible optional decompiler engines. It
reports what it actually found and keeps syntax validation distinct from
behavioral equivalence. It does not execute input programs or recovered source.

## Install

Requires Python 3.10 or newer. Install the CLI:

```shell
python -m pip install .
```

For development: `python -m pip install -e ".[dev]"`. Optional bytecode
inspection and decompilers: `python -m pip install -e ".[decompile]"`.
PySide6 is an optional dependency reserved for the planned graphical client;
no GUI is included in this release. The optional libraries are independently
licensed (xdis/decompyle3/uncompyle6: GPL-family licenses); review each
upstream license before enabling those adapters.

## Quick start

```shell
bytereborn analyze application.exe
bytereborn recover module.pyc --output recovered
bytereborn recover ./compiled_modules --recursive --output recovered
bytereborn extract app.whl --output extracted
bytereborn inspect module.pyc
bytereborn disassemble module.pyc
bytereborn engines
bytereborn doctor
```

Use `--json` on `analyze` or `recover` for machine-readable output. Recovery
writes `report.json` and a standalone `report.html` alongside recovered source.
`--overwrite` permits a non-empty output directory; without it ByteReborn
refuses to write into one. `--keep-bytecode` is enabled by default.

## Architecture

```text
CLI (Typer/Rich)
    ├── evidence-based detectors ── bytecode header inspector
    ├── bounded ZIP extractor ──── security limits
    ├── recovery pipeline ───────── optional decompiler adapters
    └── JSON / standalone HTML reports
```

## Supported formats

| Input | Current behavior |
|---|---|
| `.pyc`, `.pyo` | Detect header/version; attempt installed compatible decompilers; current-interpreter disassembly fallback |
| `.whl`, ZIP, ZIP-based `.pyz` | Bounded safe extraction and recovery of contained `.pyc`/`.pyo` files |
| Directories | Scan bytecode files; recursive only with `--recursive` |
| PyInstaller executable | Signature detection; extraction not yet implemented |
| py2exe / PE, ELF, Mach-O | Executable/architecture detection heuristics; no native source reconstruction |
| Raw marshal | Heuristic identification only; parsing is intentionally not attempted |
| Nuitka/Cython native binaries | May be identified heuristically; exact Python source is generally unavailable |

PyInstaller PYZ/CArchive extraction, py2exe extraction, raw marshal recovery,
`.py` module extraction from ordinary archives, parallel processing, and the
desktop GUI are not implemented. Detection results distinguish high-confidence
signatures from packaging heuristics.

## Bytecode compatibility

The bytecode inspector reports versions only when the magic is known to the
installed `xdis` database or matches the running interpreter. No version is
guessed. `uncompyle6` is configured for upstream-declared Python 2.7 and
3.0–3.8 support; `decompyle3` for 3.7–3.8; and `pycdc` is treated as an
external best-effort engine whose actual support depends on its build. A
version is attempted only when the engine is installed and declares compatible
support. Since pycdc does not expose a machine-readable compatibility matrix,
it is attempted only when explicitly selected with `--engine pycdc`; any
syntax-valid output is marked partial rather than fully recovered. This matrix
is conservative and does not guarantee successful reconstruction.

| Engine | Role | Compatibility |
|---|---|---|
| uncompyle6 | Optional source decompiler | Python 2.7 and 3.0–3.8; release-dependent |
| decompyle3 | Optional source decompiler | Python 3.7–3.8; release-dependent |
| pycdc | Optional external source decompiler | Version/build-dependent |
| xdis | Optional cross-version inspection dependency | Inspection; not a source decompiler |
| stdlib `dis` | Isolated fallback | Current interpreter only |

## Safety and limitations

ByteReborn never runs executables, imports recovered modules, or evaluates
source. ZIP extraction rejects traversal and symlink entries and enforces
entry and expanded-size limits. Bytecode disassembly uses a subprocess timeout
and Unix CPU/file-size limits where available. Parsing is not fully sandboxed:
archive and bytecode parsing still share the host process for some operations,
and Windows does not currently have equivalent subprocess resource limits.
Use operating-system isolation for hostile inputs. It does not upload files.

Decompiled output can be incomplete or incorrect. A syntax-valid result is
not evidence of semantic or behavioral equivalence. The release does not repair
headers because it cannot establish sufficient evidence safely.

## Troubleshooting

- `No compatible decompiler engine is installed`: install the optional
  `decompile` extra or install `pycdc` separately.
- `stdlib disassembly requires current Python`: install a compatible optional
  engine; the standard-library fallback does not decode foreign-version code.
- `output directory is not empty`: choose a new `--output` or explicitly pass
  `--overwrite`.
- Native-compiled apps may contain no recoverable Python bytecode.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed
under MIT; optional upstream decompiler packages retain their own licenses.
