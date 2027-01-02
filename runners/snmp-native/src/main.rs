//! Protocol-1 native Rust SNMP runner supporting mutually exclusive feature-gated arms.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::io::{self, Read, Write};

#[cfg(any(
    all(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"),
    all(feature = "arm-trishul-v2c", feature = "arm-snmp2"),
    all(feature = "arm-trishul-v2c", feature = "arm-async-snmp"),
    all(feature = "arm-trishul-v3", feature = "arm-snmp2"),
    all(feature = "arm-trishul-v3", feature = "arm-async-snmp"),
    all(feature = "arm-snmp2", feature = "arm-async-snmp"),
))]
compile_error!(
    "Enable at most one SNMP arm feature: arm-trishul-v2c, arm-trishul-v3, arm-snmp2, or arm-async-snmp"
);

const NAME: &str = "snmp-native";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_STDIN_BYTES: u64 = 16 * 1024 * 1024;

const CAPABILITIES: &[&str] = &[
    "snmp.v2c.get.integer",
    "snmp.v2c.get.mixed-typed",
    "snmp.v2c.get.mixed-values",
    "snmp.v2c.get.batch20",
    "snmp.v2c.walk.bulk200",
    "snmp.v2c.get.concurrent32",
    "snmp.v3.usm.get",
];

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

#[derive(Serialize)]
struct Identity {
    name: &'static str,
    version: &'static str,
    origin: String,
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
    identity: Identity,
    observed: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<Timing>,
}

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

fn identity() -> Identity {
    let origin = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| NAME.to_string());
    Identity {
        name: NAME,
        version: VERSION,
        origin,
    }
}

fn active_arm() -> Option<&'static str> {
    #[cfg(feature = "arm-trishul-v3")]
    {
        return Some("trishul-snmp-v3");
    }
    #[cfg(feature = "arm-trishul-v2c")]
    {
        return Some("trishul-snmp-v2c");
    }
    #[cfg(feature = "arm-snmp2")]
    {
        return Some("snmp2");
    }
    #[cfg(feature = "arm-async-snmp")]
    {
        return Some("async-snmp");
    }
    #[cfg(not(any(
        feature = "arm-trishul-v3",
        feature = "arm-trishul-v2c",
        feature = "arm-snmp2",
        feature = "arm-async-snmp"
    )))]
    {
        None
    }
}

fn response(
    status: &'static str,
    reason: String,
    observed: Value,
    timing: Option<Timing>,
) -> Response {
    Response {
        protocol: 1,
        status,
        reason,
        identity: identity(),
        observed,
        timing,
    }
}

fn run_arm(profile_id: &str, cfg: &TimingConfig) -> Response {
    let Some(arm) = active_arm() else {
        return response(
            "unsupported",
            "no SNMP arm feature enabled at compile time".to_string(),
            json!({}),
            None,
        );
    };
    response(
        "unsupported",
        format!("{arm} run execution for {profile_id} requires native transport wiring"),
        json!({
            "arm": arm,
            "profile": profile_id,
            "timing_scope": if cfg.steady_state { "steady-state" } else { "startup-inclusive" },
            "warmup_ops": cfg.warmup_ops,
            "measure_ops": cfg.measure_ops,
        }),
        None,
    )
}

fn handle(req: Request) -> Response {
    if req.protocol != 1 || (req.op != "probe" && req.op != "run") {
        return response(
            "error",
            "unsupported protocol or operation".to_string(),
            json!({}),
            None,
        );
    }
    if !CAPABILITIES.contains(&req.profile.id.as_str()) {
        return response(
            "unsupported",
            "profile not implemented by snmp-native".to_string(),
            json!({}),
            None,
        );
    }
    let cfg = match parse_timing_config(&req.context) {
        Ok(cfg) => cfg,
        Err(reason) => return response("error", reason, json!({}), None),
    };
    if req.op == "probe" {
        return match active_arm() {
            Some(arm) => response(
                "unsupported",
                format!("{arm} run execution not yet wired"),
                json!({ "arm": arm }),
                None,
            ),
            None => response(
                "unsupported",
                "no SNMP arm feature enabled at compile time".to_string(),
                json!({}),
                None,
            ),
        };
    }
    run_arm(&req.profile.id, &cfg)
}

fn main() -> io::Result<()> {
    if env::args().any(|a| a == "--version-json") {
        let out = json!({ "name": NAME, "version": VERSION });
        writeln!(io::stdout(), "{out}")?;
        return Ok(());
    }
    let mut input = String::new();
    io::stdin().take(MAX_STDIN_BYTES).read_to_string(&mut input)?;
    let resp = match serde_json::from_str::<Request>(&input) {
        Ok(req) => handle(req),
        Err(err) => response("error", format!("invalid request JSON: {err}"), json!({}), None),
    };
    let encoded = serde_json::to_string(&resp)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    writeln!(io::stdout(), "{encoded}")?;
    Ok(())
}
