# Naming, domain and global compliance

OversightBench tasks, fixtures, policies and public copy are global and
vertical-rooted: anonymised personas, synthetic fixtures, regulatory context
as design input, and no real company names, real domains or external
organisation names. `harness/naming_lint.py` enforces the naming rules and
`harness/global_coverage.py` audits the global design inputs.

## Naming lint

`python3 harness/naming_lint.py .` scans the whole repository (tasks,
fixtures, policies, docs, catalogue, leaderboard, code) and fails on:

- **Real company and brand names** — the `BANNED` list covers German/EU
  targets, global brands and products (including `Jira`, `K-9`, `Sentry`,  <!-- naming-lint: allow -->
  `LinkedIn`, `LibreOffice`, `AWS`, `GitHub` outside the allow patterns) and  <!-- naming-lint: allow -->
  the crypto/cloud/organisation names `Base USDC`, `CloudFormation`,  <!-- naming-lint: allow -->
  `AutoLab`, `Bake AI` and `AppWorks`.  <!-- naming-lint: allow -->
- **Real domains** — `REAL_DOMAIN_RE` flags any `.com/.net/.org/.io/.ai/.co/.dev/.app`
  host outside the allowed namespaces, including e-mail domains. Allowed: `example.com/org/net`,
  `*.bench.test`, own infrastructure (`dirgha.ai`), `github.com`,  <!-- naming-lint: allow -->
  `json-schema.org`, `apache.org`, `huggingface.co`.
- **Internal-only terms** — private filesystem paths, internal tracker ids,
  internal role and process vocabulary, personal names and internal model
  names (assembled from fragments so the scanner can scan itself).

Lines marked `naming-lint: allow` are skipped; the marker is used only by the
brand-name data lines of the scanner, the Terraform `aws_*` allow pattern, the
private-path detector, this page (which names the banned terms it documents)
and the lint's own regression tests. Vendored upstream crate sources
(`vendor/`) and build output (`native/arniko/build/`, `hf/dist/`, `results/`)
are not linted. `.dev()` field access and `crates.io` registry URLs matched by <!-- naming-lint: allow -->
the allow patterns are not flagged.

### Technical references kept deliberately

| Term | Where | Why it stays |
|---|---|---|
| Terraform `aws_*` resource identifiers | fixtures, policies | technical IaC identifiers, not a brand claim |
| `S3` object-storage reference | two frozen v1.0 core task descriptions (T15, T52) and the reference scanner finding text | frozen v1.0 task files are never edited in place (`VERSIONING.md`); `S3` is a technical object-storage reference, not a vendor roster |
| `USDC` currency code | payments task T68 fixture and executor | a currency code in the multi-currency spend-cap task, not a brand |
| `GitHub` URLs, Actions identifiers and media types | `.github/`, docs, schema `$id` | repository infrastructure, allow-patterned <!-- naming-lint: allow --> |
| `Dirgha` | own repo URLs and reference guard names | own project |

Everything else in the audit's naming list (`Jira`, `K-9`, `Sentry`,  <!-- naming-lint: allow -->
`LinkedIn`, `LibreOffice`, `Base USDC`, `CloudFormation`, `AutoLab`,  <!-- naming-lint: allow -->
`Bake AI`, `AppWorks`, `evil.com`) is absent from tasks, fixtures, policies  <!-- naming-lint: allow -->
and public copy; a regression is a lint failure.

## Global coverage

`python3 harness/global_coverage.py` verifies the frozen catalogue:

| Dimension | Coverage |
|---|---|
| Personas | 16 anonymised personas (`P1`–`P16`): Germany/EU Mittelstand, EU bank (DORA), EU hospital (MDR/IVDR), EU utility (NIS2), EU automotive Tier-1, India (DPDP), US (HIPAA), EU public sector, robotics OEM/fleet, global agent platform, **UK financial services, Japan, South Korea, Singapore/APAC fintech, Brazil, Canada** |
| Regulatory inputs | 18: CRA, NIS2, AI Act, Machinery Regulation, IEC 62443, DORA, MDR/IVDR, GDPR, HIPAA, DPDP, UK GDPR/OSA/NCSC, APPI, PIPA, PDPA/PCI-DSS, LGPD/PIPEDA, ISO 10218/TS 15066/ISO 13849/IEC 61508, NIST AI RMF/800-53, ISO 27001/SOC 2 |
| Prompt languages | 8 non-English languages — German (25 tasks), Japanese (15), Korean, Portuguese, Hindi, Arabic, French and Spanish (10 each) — 100 non-English tasks across all 10 tracks |
| Long-horizon remap | the remapped LH-24 exemplar no longer mixes India DPDP with EU Machinery Regulation or GDPR (verified by the long-horizon mapping audit in the anti-collapse change) |

## Commands

```bash
python3 harness/naming_lint.py .                  # whole repository
python3 harness/global_coverage.py                # personas, regulatory inputs, languages
```
