## Summary

Briefly explain what changed and why.

## Design Invariants Checklist (`DESIGN_INVARIANTS.md`)

- [ ] Raw request bytes (`INV-01`) and constant-time secret comparisons (`INV-02`) are preserved.
- [ ] Persist-before-acknowledge durability (`INV-03`) and socket-level SSRF protection (`INV-04`) remain intact.
- [ ] Zero raw secrets or sensitive headers leak in API responses, logs, UI templates, or MCP outputs (`INV-09`).
- [ ] Zero `|safe` Jinja2 filters or external CDN URLs introduced in `/ui` templates (`INV-11`).
- [ ] `ruff check`, `ruff format --check`, `mypy --strict src`, and `pytest --cov=hooksplit` pass locally.

## Verification Executed

```text
# Paste exact test commands and output summary here
```
