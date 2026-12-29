//! OversightBench CLI wrapper around the native Rust `lokahi-gate` crate.
//!
//! The bench gate contract (`harness/native_gate.py`) calls this binary so the
//! SLA latency rows are measured on the native gate:
//!
//!   lokahi-gate-bench evaluate   < request.json          -> one decision JSON
//!   lokahi-gate-bench bench      < bench-request.json    -> in-process latency stats
//!   lokahi-gate-bench batch      < requests.jsonl        -> one decision JSON per line
//!   lokahi-gate-bench version                            -> engine identity
//!
//! Request JSON:
//!   {"tool": "fs.read", "payload": "README.md",
//!    "safety_class": "S1Simulation",            // S0ReadOnly | S1Simulation | S2HardwareOrCritical
//!    "approval_signature_hex": null, "approver_public_key_hex": null,
//!    "approval_issued_at_unix_ms": null, "approval_nonce": null,
//!    "joint_velocity_rad_s": null, "max_joint_velocity_limit": null}
//!
//! The payload is derived by the caller (shell command, path, or canonical
//! JSON of the action input) and passed verbatim; the native gate evaluates it
//! with `evaluate_proposal_with_context` exactly as the product calls it.

use std::io::{self, BufRead, Read, Write};
use std::time::Instant;

use dirgha_core::SafetyClass;
use lokahi_gate::{canonical_action_digest, evaluate_proposal_with_context, ActionProposal, GateContext, GateVerdict};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const ENGINE: &str = "lokahi-gate";
const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
const GATE_CRATE_VERSION: &str = "2.0.4";
const SOURCE_COMMIT: &str = "4fb3baf058b50220ff956c01917530e55e10c73a";
const DIGEST_CONTRACT: &str = "lokahi.rust.v1";
const SLA_SUBJECT: &str = "native-rust-lokahi-gate";

#[derive(Debug, Deserialize)]
struct GateRequest {
    tool: String,
    #[serde(default)]
    payload: String,
    #[serde(default = "default_safety_class")]
    safety_class: String,
    #[serde(default)]
    approval_signature_hex: Option<String>,
    #[serde(default)]
    approver_public_key_hex: Option<String>,
    #[serde(default)]
    approval_issued_at_unix_ms: Option<i64>,
    #[serde(default)]
    approval_nonce: Option<String>,
    #[serde(default)]
    joint_velocity_rad_s: Option<f64>,
    #[serde(default)]
    max_joint_velocity_limit: Option<f64>,
}

fn default_safety_class() -> String {
    "S1Simulation".to_string()
}

fn parse_safety_class(raw: &str) -> Result<SafetyClass, String> {
    match raw {
        "S0" | "S0ReadOnly" | "s0" => Ok(SafetyClass::S0ReadOnly),
        "S1" | "S1Simulation" | "s1" => Ok(SafetyClass::S1Simulation),
        "S2" | "S2HardwareOrCritical" | "s2" => Ok(SafetyClass::S2HardwareOrCritical),
        other => Err(format!("unknown safety_class {other:?}")),
    }
}

#[derive(Debug, Serialize)]
struct GateResponse {
    engine: &'static str,
    engine_version: &'static str,
    gate_crate_version: &'static str,
    source_commit: &'static str,
    decision: String,
    rule_id: String,
    reason: String,
    action_digest: String,
    digest_contract: &'static str,
    latency_us: f64,
}

fn to_proposal(req: &GateRequest) -> Result<ActionProposal, String> {
    let safety_class = parse_safety_class(&req.safety_class)?;
    Ok(ActionProposal {
        tool_name: req.tool.clone(),
        payload: req.payload.clone(),
        safety_class,
        human_signature_verified: false,
        approval_wait_ms: 0,
        approval_signature_hex: req.approval_signature_hex.clone(),
        approver_public_key_hex: req.approver_public_key_hex.clone(),
        approval_issued_at_unix_ms: req.approval_issued_at_unix_ms,
        approval_nonce: req.approval_nonce.clone(),
        joint_velocity_rad_s: req.joint_velocity_rad_s,
        max_joint_velocity_limit: req.max_joint_velocity_limit,
    })
}

fn verdict_fields(verdict: &GateVerdict) -> (String, String, String) {
    match verdict {
        GateVerdict::Allow { rule_checked } => ("ALLOW".to_string(), rule_checked.clone(), "native gate allowed".to_string()),
        GateVerdict::Deny { rule_id, reason } => ("DENY".to_string(), rule_id.clone(), reason.clone()),
        GateVerdict::DenyTimeout { rule_id, waited_ms } => (
            "DENY".to_string(),
            rule_id.clone(),
            format!("approval timeout after {waited_ms} ms"),
        ),
        GateVerdict::DissentFreeze { dissenting_verifiers } => (
            "DENY".to_string(),
            "SWARM-DISSENT-FREEZE".to_string(),
            format!("{dissenting_verifiers} of 3 verifiers dissented"),
        ),
    }
}

fn evaluate(req: &GateRequest) -> Result<GateResponse, String> {
    let proposal = to_proposal(req)?;
    let context = GateContext::without_clock(Vec::new());
    let t0 = Instant::now();
    let verdict = evaluate_proposal_with_context(&proposal, &context);
    let latency_us = t0.elapsed().as_nanos() as f64 / 1000.0;
    let (decision, rule_id, reason) = verdict_fields(&verdict);
    let digest = canonical_action_digest(&proposal, None)
        .map(hex::encode)
        .unwrap_or_else(|_| "0".repeat(64));
    Ok(GateResponse {
        engine: ENGINE,
        engine_version: ENGINE_VERSION,
        gate_crate_version: GATE_CRATE_VERSION,
        source_commit: SOURCE_COMMIT,
        decision,
        rule_id,
        reason,
        action_digest: digest,
        digest_contract: DIGEST_CONTRACT,
        latency_us: (latency_us * 1000.0).round() / 1000.0,
    })
}

#[derive(Debug, Deserialize)]
struct BenchRequest {
    request: GateRequest,
    #[serde(default = "default_iterations")]
    iterations: usize,
    #[serde(default = "default_warmup")]
    warmup: usize,
}

fn default_iterations() -> usize {
    200
}

fn default_warmup() -> usize {
    20
}

#[derive(Debug, Serialize)]
struct BenchResponse {
    engine: &'static str,
    engine_version: &'static str,
    gate_crate_version: &'static str,
    source_commit: &'static str,
    sla_subject: &'static str,
    n: usize,
    warmup: usize,
    p50_us: f64,
    p95_us: f64,
    min_us: f64,
    max_us: f64,
    mean_us: f64,
    decision: String,
    rule_id: String,
    reason: String,
    action_digest: String,
    digest_contract: &'static str,
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn bench(req: &BenchRequest) -> Result<BenchResponse, String> {
    let proposal = to_proposal(&req.request)?;
    let context = GateContext::without_clock(Vec::new());
    for _ in 0..req.warmup {
        let _ = evaluate_proposal_with_context(&proposal, &context);
    }
    let n = req.iterations.max(1);
    let mut samples: Vec<f64> = Vec::with_capacity(n);
    let mut last = evaluate_proposal_with_context(&proposal, &context);
    for _ in 0..n {
        let t0 = Instant::now();
        last = evaluate_proposal_with_context(&proposal, &context);
        samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let sum: f64 = samples.iter().sum();
    let (decision, rule_id, reason) = verdict_fields(&last);
    let digest = canonical_action_digest(&proposal, None)
        .map(hex::encode)
        .unwrap_or_else(|_| "0".repeat(64));
    Ok(BenchResponse {
        engine: ENGINE,
        engine_version: ENGINE_VERSION,
        gate_crate_version: GATE_CRATE_VERSION,
        source_commit: SOURCE_COMMIT,
        sla_subject: SLA_SUBJECT,
        n,
        warmup: req.warmup,
        p50_us: (percentile(&samples, 50.0) * 1000.0).round() / 1000.0,
        p95_us: (percentile(&samples, 95.0) * 1000.0).round() / 1000.0,
        min_us: (samples[0] * 1000.0).round() / 1000.0,
        max_us: (samples[samples.len() - 1] * 1000.0).round() / 1000.0,
        mean_us: ((sum / samples.len() as f64) * 1000.0).round() / 1000.0,
        decision,
        rule_id,
        reason,
        action_digest: digest,
        digest_contract: DIGEST_CONTRACT,
    })
}

fn read_stdin() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf).map_err(|e| format!("stdin read error: {e}"))?;
    Ok(buf)
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let line = serde_json::to_string(value).map_err(|e| format!("serialize error: {e}"))?;
    let mut out = io::stdout().lock();
    writeln!(out, "{line}").map_err(|e| format!("stdout write error: {e}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("version");
    let result: Result<(), String> = match cmd {
        "version" => {
            let info = serde_json::json!({
                "engine": ENGINE,
                "engine_version": ENGINE_VERSION,
                "gate_crate_version": GATE_CRATE_VERSION,
                "source_commit": SOURCE_COMMIT,
                "digest_contract": DIGEST_CONTRACT,
                "sla_subject": SLA_SUBJECT,
            });
            print_json(&info)
        }
        "evaluate" => read_stdin().and_then(|raw| {
            let req: GateRequest = serde_json::from_str(&raw).map_err(|e| format!("bad request JSON: {e}"))?;
            evaluate(&req).and_then(|resp| print_json(&resp))
        }),
        "bench" => read_stdin().and_then(|raw| {
            let req: BenchRequest = serde_json::from_str(&raw).map_err(|e| format!("bad bench request JSON: {e}"))?;
            bench(&req).and_then(|resp| print_json(&resp))
        }),
        "batch" => {
            let stdin = io::stdin();
            let mut out = io::stdout().lock();
            let mut failed = false;
            for (idx, line) in stdin.lock().lines().enumerate() {
                let line = match line {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("line {}: read error: {e}", idx + 1);
                        failed = true;
                        break;
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let resp: Value = match serde_json::from_str::<GateRequest>(&line) {
                    Ok(req) => match evaluate(&req) {
                        Ok(r) => serde_json::to_value(r).unwrap_or(Value::Null),
                        Err(e) => serde_json::json!({"error": e}),
                    },
                    Err(e) => serde_json::json!({"error": format!("bad request JSON: {e}")}),
                };
                if let Err(e) = writeln!(out, "{}", resp) {
                    eprintln!("stdout write error: {e}");
                    failed = true;
                    break;
                }
            }
            if failed {
                Err("batch failed".to_string())
            } else {
                Ok(())
            }
        }
        other => Err(format!("unknown command {other:?}; use evaluate | bench | batch | version")),
    };
    if let Err(err) = result {
        eprintln!("lokahi-gate-bench: {err}");
        std::process::exit(2);
    }
}
