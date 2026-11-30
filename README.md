<p align="center">
  <img src="assets/banner.svg" alt="binatlas animated banner" width="100%">
</p>

# binatlas

Read-only structural inspector for ELF, PE and WebAssembly binaries; reports headers and sections without executing files.

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white) ![Dependencies](https://img.shields.io/badge/dependencies-standard%20library-2ea44f) ![License](https://img.shields.io/badge/license-MIT-blue)

## What it does

- Detects ELF, PE and WebAssembly by file signature.
- Reports architecture, entry points, section tables and WebAssembly imports/exports.
- Never loads or executes the inspected file.
- JSON output and a built-in self-test; standard library only.

## Requirements

- Python 3.9 or newer
- No third-party packages

## Run

```bash
python3 main.py --help
```

Example:

```bash
python3 main.py ./program --json
```

## Self-test

```bash
python3 main.py --self-test
```

## Project layout

```text
binatlas/
├── assets/banner.svg
├── main.py
├── README.md
└── LICENSE
```

## Scope and limitations

This project focuses on structural inspection and reporting. It does not execute, repair or silently rewrite the input data. Format-specific limitations are printed by the tool or documented in its command help.

## Contributing

Bug reports and focused pull requests are welcome. Include a small synthetic fixture, the command you ran, and the expected versus actual output. Do not commit private datasets or files containing personal information.

## License

MIT. See [LICENSE](LICENSE).
