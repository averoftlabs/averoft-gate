# Contributing to Averoft Gate

Thank you for helping build open, trustworthy runtime controls for AI agents!

## Ways to Contribute
- **New Policy Presets** (`policies/*.yaml`): healthcare, retail, banking, logistics, or Kubernetes guardrails.
- **SDKs & Middleware**: LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Gemini, or TypeScript/Node wrappers.
- **Storage & Alert Integrations**: Postgres backend, Slack/Teams interactive approval callbacks, OpenTelemetry exporters.
- **Bug reports & docs**: Even small README improvements help.

## Local Setup
```bash
git clone https://github.com/averoftlabs/averoft-gate.git
cd averoft-gate
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -v
```

## Pull Request Checklist
1. Keep changes focused and well-typed.
2. Add or update unit/integration tests in `tests/`.
3. Never commit secrets, `.env` files, or SQLite `.db` databases.
4. Ensure `pytest` passes locally.

## Licensing
By contributing, you agree that your contributions will be licensed under the [Apache 2.0 License](LICENSE).
