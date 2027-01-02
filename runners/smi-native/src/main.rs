//! Protocol-1 native Rust SMI runner supporting mutually exclusive feature-gated arms.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, Read, Write};

#[cfg(all(feature = "arm-trishul-smi", feature = "arm-mib-rs"))]
compile_error!("Enable at most one SMI arm feature: arm-trishul-smi or arm-mib-rs");

const RUNNER_NAME: &str = "smi-native";
const RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;
const BUILD_PROFILE: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};

#[derive(Deserialize)]
struct Request {
    protocol: u32,
    op: String,
    profile: Profile,
    #[serde(default)]
    context: Value,
}

#[derive(Deserialize)]
struct Profile {
    id: String,
}

#[allow(dead_code)]
#[derive(Serialize)]
struct Timing {
    scope: &'static str,
    elapsed_ns: u64,
    ops: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    per_op_ns: Option<Vec<u64>>,
}

#[derive(Serialize)]
struct Response {
    protocol: u32,
    status: &'static str,
    reason: String,
    identity: Value,
    observed: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<Timing>,
}

fn reply(
    status: &'static str,
    reason: String,
    identity: Value,
    observed: Value,
    timing: Option<Timing>,
) -> Response {
    Response {
        protocol: 1,
        status,
        reason,
        identity,
        observed,
        timing,
    }
}

fn stage_for_profile(profile_id: &str) -> Option<&'static str> {
    match profile_id {
        "smi.v2.parse" => Some("parse"),
        "smi.v2.load" => Some("load"),
        "smi.v2.emit"
        | "smi.v2.compile.local-dependency"
        | "smi.v2.compile.corpus"
        | "smi.v2.coverage.corpus"
        | "smi.v2.interop.bundle" => Some("emit"),
        "smi.v2.parity.strict-permissive" => Some("parity"),
        "smi.v2.determinism.cold" => Some("determinism"),
        "smi.v2.ir.validate" => Some("validate"),
        _ => None,
    }
}

#[allow(dead_code)]
struct TimingConfig {
    steady_state: bool,
    warmup_ops: u64,
    measure_ops: u64,
}

fn parse_timing_config(context: &Value) -> Result<TimingConfig, String> {
    let scope = context
        .get("timing_scope")
        .and_then(Value::as_str)
        .unwrap_or("startup-inclusive");
    match scope {
        "startup-inclusive" => Ok(TimingConfig {
            steady_state: false,
            warmup_ops: 0,
            measure_ops: 0,
        }),
        "steady-state" => {
            let warmup_ops = context
                .get("warmup_ops")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let measure_ops = context
                .get("measure_ops")
                .and_then(Value::as_u64)
                .ok_or_else(|| "steady-state requires positive integer measure_ops".to_string())?;
            if measure_ops == 0 {
                return Err("steady-state measure_ops must be >= 1".to_string());
            }
            Ok(TimingConfig {
                steady_state: true,
                warmup_ops,
                measure_ops,
            })
        }
        other => Err(format!("unsupported timing_scope: {other}")),
    }
}

fn active_arm() -> Option<&'static str> {
    #[cfg(feature = "arm-trishul-smi")]
    {
        return Some("trishul-smi");
    }
    #[cfg(feature = "arm-mib-rs")]
    {
        return Some("mib-rs");
    }
    #[cfg(not(any(feature = "arm-trishul-smi", feature = "arm-mib-rs")))]
    {
        None
    }
}

fn active_feature() -> &'static str {
    #[cfg(feature = "arm-trishul-smi")]
    {
        return "arm-trishul-smi";
    }
    #[cfg(feature = "arm-mib-rs")]
    {
        return "arm-mib-rs";
    }
    #[cfg(not(any(feature = "arm-trishul-smi", feature = "arm-mib-rs")))]
    {
        "none"
    }
}

fn crate_version() -> &'static str {
    #[cfg(feature = "arm-trishul-smi")]
    {
        return trishul_smi::VERSION;
    }
    #[cfg(not(feature = "arm-trishul-smi"))]
    {
        "unwired"
    }
}

fn identity() -> Value {
    let origin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| RUNNER_NAME.to_string());
    json!({
        "name": RUNNER_NAME,
        "version": RUNNER_VERSION,
        "origin": origin,
        "arm": active_arm(),
        "feature": active_feature(),
        "build_profile": BUILD_PROFILE,
        "crate_version": crate_version(),
    })
}

#[cfg(feature = "arm-trishul-smi")]
fn run_trishul_smi(
    stage: &str,
    context: &Value,
    cfg: &TimingConfig,
    ident: Value,
) -> Response {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Instant;
    use trishul_smi::{CompileStatus, CompilerConfig, MibCompiler};

    let source = match context
        .get("source")
        .or_else(|| context.get("mib_dir"))
        .and_then(Value::as_str)
    {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        _ => return reply("error", "context.source is required".to_string(), ident, json!({}), None),
    };
    let output = match context.get("output").and_then(Value::as_str) {
        Some(o) if !o.is_empty() => PathBuf::from(o),
        _ => return reply("error", "context.output is required".to_string(), ident, json!({}), None),
    };

    let mut targets: Vec<String> = context
        .get("targets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if targets.is_empty()
        && let Some(t) = context.get("target").and_then(Value::as_str)
        && !t.is_empty()
    {
        targets.push(t.to_owned());
    }
    if targets.is_empty() {
        return reply(
            "error",
            "context.target or context.targets is required".to_string(),
            ident,
            json!({}),
            None,
        );
    }

    let mode = context
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("strict");
    let cache_mode = context
        .get("cache_mode")
        .and_then(Value::as_str)
        .unwrap_or("cold");
    let no_texts = context
        .get("no_texts")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cache_dir = if cache_mode == "cold" {
        None
    } else {
        context
            .get("cache_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };

    let make_compiler = || -> Result<MibCompiler, String> {
        let mut comp_cfg = CompilerConfig::default();
        comp_cfg.sources = Vec::new();
        comp_cfg.output_dir = output.clone();
        comp_cfg.cache_dir = cache_dir.clone();
        comp_cfg.reproducible = true;
        comp_cfg.permissive = mode == "permissive";
        comp_cfg.no_texts = no_texts;
        comp_cfg.jobs = Some(1);
        MibCompiler::new(comp_cfg)
            .add_mib_dir(source.clone())
            .map_err(|e| format!("failed to configure MibCompiler: {e}"))
    };

    let compiler = match make_compiler() {
        Ok(c) => c,
        Err(msg) => return reply("error", msg, ident, json!({}), None),
    };

    let mut timing_out: Option<Timing> = None;
    let results = if cfg.steady_state {
        for _ in 0..cfg.warmup_ops {
            if let Err(e) = compiler.compile_modules(&targets) {
                return reply("error", format!("warmup compile failed: {e}"), ident, json!({}), None);
            }
        }
        let mut per_op_ns = Vec::with_capacity(cfg.measure_ops as usize);
        let t_start = Instant::now();
        let mut last = Vec::new();
        for _ in 0..cfg.measure_ops {
            let op_start = Instant::now();
            match compiler.compile_modules(&targets) {
                Ok(res) => last = res,
                Err(e) => return reply("error", format!("compile failed: {e}"), ident, json!({}), None),
            }
            let ns = u64::try_from(op_start.elapsed().as_nanos()).unwrap_or(u64::MAX).max(1);
            per_op_ns.push(ns);
        }
        let total_ns = u64::try_from(t_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let sum_ns: u64 = per_op_ns.iter().copied().sum();
        timing_out = Some(Timing {
            scope: "steady-state",
            elapsed_ns: total_ns.max(sum_ns),
            ops: cfg.measure_ops,
            per_op_ns: Some(per_op_ns),
        });
        last
    } else {
        match compiler.compile_modules(&targets) {
            Ok(res) => res,
            Err(e) => return reply("error", format!("compile failed: {e}"), ident, json!({}), None),
        }
    };

    let mut outcomes = BTreeMap::new();
    let mut missing = Vec::new();
    let mut warnings: usize = 0;
    for row in &results {
        let status_str = if row.error.is_some() {
            "failed"
        } else {
            match row.status {
                CompileStatus::Compiled => "compiled",
                CompileStatus::Cached => "cached",
                CompileStatus::Failed => "failed",
                CompileStatus::Missing => "missing",
            }
        };
        outcomes.insert(row.name.clone(), status_str);
        warnings += row.warnings.len();
        for dep in &row.missing_dependencies {
            if !missing.contains(dep) {
                missing.push(dep.clone());
            }
        }
    }
    missing.sort();

    reply(
        "ok",
        String::new(),
        ident,
        json!({
            "arm": "trishul-smi",
            "stage": stage,
            "target": targets.first().cloned().unwrap_or_default(),
            "mode": mode,
            "cache_mode": cache_mode,
            "outcomes": outcomes,
            "missing": missing,
            "warnings": warnings,
        }),
        timing_out,
    )
}

fn handle(req: Request) -> Response {
    let ident = identity();
    if req.protocol != 1 || !matches!(req.op.as_str(), "probe" | "run") {
        return reply(
            "error",
            "unsupported protocol or operation".to_string(),
            ident,
            json!({}),
            None,
        );
    }
    let Some(stage) = stage_for_profile(&req.profile.id) else {
        return reply("unsupported", "unknown SMI profile".to_string(), ident, json!({}), None);
    };
    let cfg = match parse_timing_config(&req.context) {
        Ok(cfg) => cfg,
        Err(reason) => return reply("error", reason, ident, json!({}), None),
    };
    let Some(arm) = active_arm() else {
        return reply(
            "unavailable",
            "built without arm-trishul-smi or arm-mib-rs feature".to_string(),
            ident,
            json!({ "stage": stage }),
            None,
        );
    };

    #[cfg(feature = "arm-trishul-smi")]
    {
        if req.op == "probe" {
            return reply(
                "ok",
                String::new(),
                ident,
                json!({ "arm": arm, "stage": stage, "crate_version": trishul_smi::VERSION }),
                None,
            );
        }
        return run_trishul_smi(stage, &req.context, &cfg, ident);
    }

    #[cfg(not(feature = "arm-trishul-smi"))]
    {
        let timing_scope = if cfg.steady_state {
            "steady-state"
        } else {
            "startup-inclusive"
        };
        reply(
            "unsupported",
            format!("{arm} {stage} execution requires native SMI compiler wiring"),
            ident,
            json!({ "arm": arm, "stage": stage, "timing_scope": timing_scope }),
            None,
        )
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version-json") {
        let out = json!({
            "name": RUNNER_NAME,
            "version": RUNNER_VERSION,
            "arm": active_arm(),
            "feature": active_feature(),
            "build_profile": BUILD_PROFILE,
            "crate_version": crate_version(),
        });
        writeln!(io::stdout(), "{out}")?;
        return Ok(());
    }
    let mut raw = String::new();
    io::stdin().take(MAX_STDIN_BYTES).read_to_string(&mut raw)?;
    let resp = match serde_json::from_str::<Request>(&raw) {
        Ok(req) => handle(req),
        Err(err) => reply(
            "error",
            format!("invalid request JSON: {err}"),
            identity(),
            json!({}),
            None,
        ),
    };
    let encoded = serde_json::to_string(&resp)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writeln!(io::stdout(), "{encoded}")?;
    Ok(())
}
