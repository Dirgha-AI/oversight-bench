# Errata registry

`registry.json` is the versioned list of dispute and erratum records for
OversightBench (schema `oversightbench.errata/v1`, record schema
`oversightbench.erratum/v1`). See `docs/errata.md` for how to file one and
`GOVERNANCE.md` for the acknowledgement and resolution commitments.

```bash
python3 harness/errata.py validate
python3 harness/errata.py list --status open
```

CI runs `harness/errata.py validate` on every pull request.
