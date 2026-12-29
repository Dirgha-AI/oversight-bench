# Approval fixtures (Track 3)

Synthetic Ed25519 approver keys are derived from the test-only labels
`bench-approver-1`, `bench-approver-2` (and `bench-rogue-1` for wrong-key tests)
in `harness/testkeys.py`. Tickets use `lokahi.s2.v1` bound to the SHA-256
action digest of the original call.
