# Contributing

Thank you for helping. The most valuable reports are about wrong results: a log that is read badly, an attack that is
missed, or a false alarm.

**Never put real logs, names, addresses or keys in an issue or pull request.** Replace them first.

## Setup

```bash
git clone https://github.com/ByteBreakerGhost-69/soc-agent-toolkit.git
cd soc-agent-toolkit
python -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q && ruff check . && mypy
```

## Changes

- Add a test that fails without your change.
- A new rule in `soc_agent_toolkit/rules/` needs a matching event and, ideally, a harmless one that must not match, in
  `tests/test_builtin_rules.py`. Write rules yourself; do not copy rules whose license you cannot pass on under MIT.
- If detection or scoring changes, run `soc-agent evaluate benchmarks/synthetic.json` and report the numbers.
- Anything that opens a network connection must call `network.check()` and appear in `tests/test_offline.py`.
- The toolkit stays read-only: no blocking, isolation or changes to the systems it analyzes.
