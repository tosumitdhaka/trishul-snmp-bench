use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, Read, Write};

const RUNNER_NAME: &str = "smi-native";
const RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");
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

#[derive(Serialize)]
struct Response {
    protocol: u32,
    status: String,
    reason: String,
    identity: Value,
    observed: Value,
}

fn reply(status: &str, reason: &str, identity: Value, observed: Value) -> Response {
    Response {
        protocol: 1,
        status: status.to_string(),
        reason: reason.to_string(),
        identity,
        observed,
    }
}

fn stage_for_profile(profile_id: &str) -> Option<&'static str> {
    match profile_id {
        "smi.v2.parse" => Some("parse"),
        "smi.v2.load" => Some("load"),
        "smi.v2.emit" | "smi.v2.compile.local-dependency" => Some("emit"),
        _ => None,
    }
}

fn identity() -> Value {
    let origin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    json!({
        "name": RUNNER_NAME,
        "version": RUNNER_VERSION,
        "origin": origin,
    })
}

fn active_arm() -> Option<&'static str> {
    #[cfg(feature = "arm-trishul-smi")]
    {
        return Some("trishul-smi");
    }
    #[cfg(all(not(feature = "arm-trishul-smi"), feature = "arm-mib-rs"))]
    {
        return Some("mib-rs");
    }
    #[cfg(all(not(feature = "arm-trishul-smi"), not(feature = "arm-mib-rs")))]
    {
        None
    }
}

fn handle(req: Request) -> Response {
    let ident = identity();
    if req.protocol != 1 || !matches!(req.op.as_str(), "probe" | "run") {
        return reply("error", "unsupported protocol or operation", ident, json!({}));
    }
    let Some(stage) = stage_for_profile(&req.profile.id) else {
        return reply("unsupported", "unknown SMI profile", ident, json!({}));
    };
    let Some(arm) = active_arm() else {
        return reply("unavailable", "built without arm-trishul-smi or arm-mib-rs feature", ident, json!({ "stage": stage }));
    };
    let _ = &req.context;
    reply(
        "unsupported",
        &format!("{arm} {stage} execution requires native SMI compiler wiring"),
        ident,
        json!({ "arm": arm, "stage": stage }),
    )
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version-json") {
        let out = json!({ "name": RUNNER_NAME, "version": RUNNER_VERSION });
        writeln!(io::stdout(), "{out}")?;
        return Ok(());
    }
    let mut raw = String::new();
    io::stdin().take(MAX_STDIN_BYTES).read_to_string(&mut raw)?;
    let resp = match serde_json::from_str::<Request>(&raw) {
        Ok(req) => handle(req),
        Err(err) => reply("error", &format!("invalid request JSON: {err}"), identity(), json!({})),
    };
    writeln!(io::stdout(), "{}", serde_json::to_string(&resp).unwrap())?;
    Ok(())
}
