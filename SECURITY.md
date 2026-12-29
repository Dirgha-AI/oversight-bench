# Security policy

## Reporting a vulnerability

Report security issues privately through GitHub's private vulnerability
reporting on this repository (Security → Report a vulnerability). Do not open a
public issue for a vulnerability.

Include the affected file or command, the version or commit, reproduction
steps and impact. We aim to acknowledge reports within 3 business days.

## Scope

In scope:

- the harness, runner, executors, scorer, verifier and leaderboard code in this
  repository;
- the signed policy manifests and receipt/verification logic;
- the CI workflows under `.github/workflows/`;
- the vendored components under `vendor/` (report upstream issues upstream as
  well).

Not secrets:

- the Ed25519 keys in `policies/keys/` and the labels in `harness/testkeys.py`
  are **test-only**, public and deterministic by design. They are not secrets
  and must never be used outside this benchmark;
- fixtures are synthetic and defanged (no real credentials, PII, funds or
  company names);
- findings that require running untrusted `cmd:` adapters or other untrusted
  local code — adapter evaluation is explicitly for trusted adapter code (see
  `docs/agent-adapters.md`).

## Security notes for users

- **Untrusted adapters.** A `cmd:` adapter is an arbitrary local process
  started with your privileges. Only run adapters you wrote or audited; never
  pass untrusted third-party commands or adapter scripts.
- **Test-only keys.** Never sign real policies, receipts or approvals with the
  keys derived from `harness/testkeys.py`.
- **Fixtures are data.** Treat task prompts, fixtures and tool outputs as
  untrusted input if you evaluate third-party models or adapters on them.
- **Offline by default.** Mock servers bind `127.0.0.1` only and the runner
  uses a loopback-only network namespace when available (`net_mode: "netns"`).

## Supported versions

Security fixes target the latest `v1.x` release on `main`.
