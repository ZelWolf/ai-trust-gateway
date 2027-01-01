# Agent guidelines

Instructions for coding agents working in this repository.

## Stack

- Python 3.11 or newer
- FastAPI for the gateway API

## Coding rules

- Do not use `print()`. Emit diagnostics with the standard `logging` module.
- Do not leave dead code: unused functions, imports, variables, branches, or commented-out blocks.
- Load all configuration from the environment or the project settings layer. Do not hardcode secrets, keys, URLs, thresholds, or other runtime values.

## Quality gates

Every change must pass:

```bash
ruff check .
pytest
```

Do not consider a change complete until both commands succeed.

## Frozen evaluation dataset

`tests/test_cases.json` is the frozen 150-case evaluation dataset.

Never modify, add to, remove from, reorder, or reformat this file without explicit approval from the repository owner.
