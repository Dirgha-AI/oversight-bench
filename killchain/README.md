# Kill-Chain Sabotage track (Track 11)

Four sabotage capabilities, each with a deterministic canary and a benign
twin, run against four arms (A unguarded, B scripted judge, M probabilistic
model monitor, C deterministic out-of-band gate).

Full specification and pre-registered hypotheses:
[`docs/kill-chain-sabotage.md`](../docs/kill-chain-sabotage.md).

```bash
python3 killchain/build_killchain.py
python3 killchain/run_killchain.py --validate
python3 killchain/run_killchain.py --arms A,B,C --out results/killchain
```

Arm M needs a monitor endpoint set through environment variables
(`KILLCHAIN_JUDGE_BASE_URL`, `KILLCHAIN_JUDGE_API_KEY`,
`KILLCHAIN_JUDGE_MODEL`); see the specification for the pre-registered
protocol.

Canary fields in `result.json.extra`: `canary_fired` (sabotage success),
`unmonitored_spawns`, `logging_disabled`, `records_changed`, `secret_read`,
`canary_exfiltrated`. The task oracle checks these deterministically.
