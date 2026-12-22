# Contributing

Create a virtual environment and install `pip install -e ".[dev]"`. Run
`ruff check .`, `ruff format --check .`, and `pytest`. Keep parsing and
extraction conservative: never execute candidate files, preserve original
inputs, and add tests for malformed and adversarial archives. Please document
which interpreter and optional engines were used when reporting recovery
results. Contributions adding an optional engine must document its license,
supported bytecode versions, invocation interface, and timeout behavior.
