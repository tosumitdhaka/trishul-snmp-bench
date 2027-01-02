//! Protocol-1 native Rust SMI runner supporting mutually exclusive feature-gated arms.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, Read, Write};

#[cfg(feature = "arm-trishul-smi")]
mod trishul;

#[cfg(all(feature = "arm-trishul-smi", feature = "arm-mib-rs"))]
compile_error!("Enable at most one SMI arm feature: arm-trishul-smi or arm-mib-rs");

const RUNNER_NAME: &str = "smi-native";
#[cfg(not(feature = "arm-trishul-smi"))]
const RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");
fn subject_version() -> &'static str {
    #[cfg(feature = "arm-trishul-smi")]
    {
        return trishul_smi::VERSION;
    }
    #[cfg(not(feature = "arm-trishul-smi"))]
    {
        RUNNER_VERSION
    }
}

const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;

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
        "smi.v2.emit" | "smi.v2.compile.local-dependency" | "smi.v2.compile.corpus" => Some("emit"),
        "smi.v2.parity.strict-permissive" => Some("parity"),
        "smi.v2.determinism.cold" => Some("determinism"),
        "smi.v2.ir.validate" => Some("validate"),
        "smi.compile.coverage.v1" => Some("coverage"),
        "smi.compile.local-cache.v1" => Some("cache-control"),
        "smi.compile.ordered-batch.v1" => Some("ordered-batch"),
        _ => None,
    }
}

fn validate_timing_scope(context: &Value) -> Result<&'static str, String> {
    let scope = context
        .get("timing_scope")
        .and_then(Value::as_str)
        .unwrap_or("startup-inclusive");
    match scope {
        "startup-inclusive" => Ok("startup-inclusive"),
        "steady-state" => {
            let measure_ops = context
                .get("measure_ops")
                .and_then(Value::as_u64)
                .ok_or_else(|| "steady-state requires positive integer measure_ops".to_string())?;
            if measure_ops == 0 {
                return Err("steady-state measure_ops must be >= 1".to_string());
            }
            Ok("steady-state")
        }
        other => Err(format!("unsupported timing_scope: {other}")),
    }
}

fn identity() -> Value {
    let origin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| RUNNER_NAME.to_string());
    json!({
        "name": RUNNER_NAME,
        "version": subject_version(),
        "origin": origin,
    })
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
        return reply(
            "unsupported",
            "unknown SMI profile".to_string(),
            ident,
            json!({}),
            None,
        );
    };
    let timing_scope = match validate_timing_scope(&req.context) {
        Ok(scope) => scope,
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
    if matches!(
        req.profile.id.as_str(),
        "smi.v2.compile.local-dependency"
            | "smi.compile.coverage.v1"
            | "smi.compile.local-cache.v1"
            | "smi.compile.ordered-batch.v1"
    ) {
        if timing_scope != "startup-inclusive" {
            return reply(
                "unsupported",
                "native repeated operations need an equal-work timing profile".into(),
                ident,
                json!({}),
                None,
            );
        }
        if req.op == "probe" {
            return reply("ok", String::new(), ident, json!({}), None);
        }
        let run = if stage == "coverage" {
            trishul::coverage(&req.context)
        } else if stage == "cache-control" {
            trishul::cache_control(&req.context)
        } else if stage == "ordered-batch" {
            trishul::ordered_batch(&req.context)
        } else {
            trishul::local(&req.context)
        };
        return match run {
            Ok(observed) => reply("ok", String::new(), ident, observed, None),
            Err(err) => reply("error", err, ident, json!({}), None),
        };
    }
    reply(
        "unsupported",
        format!("{arm} {stage} execution requires native SMI compiler wiring"),
        ident,
        json!({ "arm": arm, "stage": stage, "timing_scope": timing_scope }),
        None,
    )
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version-json") {
        let out = json!({ "name": RUNNER_NAME, "version": subject_version() });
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
