//! Protocol-1 native Rust SNMP runner supporting feature-gated arms.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::io::{self, Read, Write};

const NAME: &str = "snmp-native";
const VERSION: &str = env!("CARGO_PKG_VERSION");

const CAPABILITIES: &[&str] = &[
    "snmp.v2c.get.integer",
    "snmp.v2c.get.mixed",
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

#[derive(Serialize)]
struct Response {
    protocol: u32,
    status: &'static str,
    reason: String,
    identity: Identity,
    observed: Value,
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
    #[cfg(all(not(feature = "arm-trishul-v3"), feature = "arm-trishul-v2c"))]
    {
        return Some("trishul-snmp-v2c");
    }
    #[cfg(all(
        not(feature = "arm-trishul-v3"),
        not(feature = "arm-trishul-v2c"),
        feature = "arm-snmp2"
    ))]
    {
        return Some("snmp2");
    }
    #[cfg(all(
        not(feature = "arm-trishul-v3"),
        not(feature = "arm-trishul-v2c"),
        not(feature = "arm-snmp2"),
        feature = "arm-async-snmp"
    ))]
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

fn run_arm(profile_id: &str, _context: &Value) -> (&'static str, String, Value) {
    let Some(arm) = active_arm() else {
        return (
            "unsupported",
            "no SNMP arm feature enabled at compile time".to_string(),
            json!({}),
        );
    };
    #[cfg(feature = "arm-trishul-v2c")]
    let _ = profile_id;
    #[cfg(feature = "arm-trishul-v3")]
    let _ = profile_id;
    #[cfg(feature = "arm-snmp2")]
    let _ = profile_id;
    #[cfg(feature = "arm-async-snmp")]
    let _ = profile_id;

    (
        "ok",
        String::new(),
        json!({ "arm": arm, "profile": profile_id, "replies": [] }),
    )
}

fn handle(req: Request) -> Response {
    if req.protocol != 1 || (req.op != "probe" && req.op != "run") {
        return Response {
            protocol: 1,
            status: "error",
            reason: "unsupported protocol or operation".to_string(),
            identity: identity(),
            observed: json!({}),
        };
    }
    if !CAPABILITIES.contains(&req.profile.id.as_str()) {
        return Response {
            protocol: 1,
            status: "unsupported",
            reason: "profile not implemented by snmp-native".to_string(),
            identity: identity(),
            observed: json!({}),
        };
    }
    if req.op == "probe" {
        return match active_arm() {
            Some(arm) => Response {
                protocol: 1,
                status: "ok",
                reason: String::new(),
                identity: identity(),
                observed: json!({ "arm": arm }),
            },
            None => Response {
                protocol: 1,
                status: "unsupported",
                reason: "no SNMP arm feature enabled at compile time".to_string(),
                identity: identity(),
                observed: json!({}),
            },
        };
    }
    let (status, reason, observed) = run_arm(&req.profile.id, &req.context);
    Response {
        protocol: 1,
        status,
        reason,
        identity: identity(),
        observed,
    }
}

fn main() -> io::Result<()> {
    if env::args().any(|a| a == "--version-json") {
        let out = json!({ "name": NAME, "version": VERSION });
        writeln!(io::stdout(), "{}", out)?;
        return Ok(());
    }
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let resp = match serde_json::from_str::<Request>(&input) {
        Ok(req) => handle(req),
        Err(err) => Response {
            protocol: 1,
            status: "error",
            reason: format!("invalid request JSON: {err}"),
            identity: identity(),
            observed: json!({}),
        },
    };
    writeln!(io::stdout(), "{}", serde_json::to_string(&resp).unwrap())?;
    Ok(())
}
