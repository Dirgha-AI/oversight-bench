# Receipt fixtures (Track 4)

Deterministic `dirgha.receipt/v1` chains are generated at run time by
`harness/executors.py::_build_chain` (50 records, seq 0–49, decision DENY at
seq % 3 == 2, Ed25519 signed with the test-only `bench-receipt-1` key, Merkle
checkpoint in `checkpoint.json`). Tamper mutations are applied by
`harness/tamper_injector.py` and verified offline by `harness/verify.py`
(`dirgha receipt verify` hook or the `hetu verify` bench wrapper).
