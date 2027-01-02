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
const BUILD_PROFILE: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};

const CAPABILITIES: &[&str] = &[
    "snmp.v2c.get.integer",
    "snmp.v2c.get.mixed-typed",
    "snmp.v2c.get.mixed-values",
    "snmp.v2c.get.serial500",
    "snmp.v2c.get.batch10",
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
    arm: Option<&'static str>,
    feature: &'static str,
    build_profile: &'static str,
    crate_version: &'static str,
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

fn active_feature() -> &'static str {
    #[cfg(feature = "arm-trishul-v3")]
    {
        return "arm-trishul-v3";
    }
    #[cfg(feature = "arm-trishul-v2c")]
    {
        return "arm-trishul-v2c";
    }
    #[cfg(feature = "arm-snmp2")]
    {
        return "arm-snmp2";
    }
    #[cfg(feature = "arm-async-snmp")]
    {
        return "arm-async-snmp";
    }
    #[cfg(not(any(
        feature = "arm-trishul-v3",
        feature = "arm-trishul-v2c",
        feature = "arm-snmp2",
        feature = "arm-async-snmp"
    )))]
    {
        "none"
    }
}

fn crate_version() -> &'static str {
    #[cfg(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"))]
    {
        return trishul_snmp::VERSION;
    }
    #[cfg(not(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3")))]
    {
        "unwired"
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
        arm: active_arm(),
        feature: active_feature(),
        build_profile: BUILD_PROFILE,
        crate_version: crate_version(),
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

#[cfg(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"))]
fn format_varbind(vb: &trishul_snmp::VarBind) -> Value {
    use trishul_snmp::SnmpValue;
    let oid = vb.oid.to_string();
    match &vb.value {
        SnmpValue::Integer(n) => json!([oid, "INTEGER", n]),
        SnmpValue::OctetString(b) => {
            let s = String::from_utf8_lossy(b).into_owned();
            json!([oid, "OCTET STRING", s])
        }
        SnmpValue::Null => json!([oid, "NULL", null]),
        SnmpValue::ObjectIdentifier(o) => json!([oid, "OBJECT IDENTIFIER", o.to_string()]),
        SnmpValue::IpAddress(ip) => json!([oid, "IpAddress", ip.to_string()]),
        SnmpValue::Counter32(n) => json!([oid, "Counter32", n]),
        SnmpValue::Gauge32(n) => json!([oid, "Gauge32", n]),
        SnmpValue::TimeTicks(n) => json!([oid, "TimeTicks", n]),
        SnmpValue::Opaque(b) => json!([oid, "Opaque", format!("{b:02x?}")]),
        SnmpValue::Counter64(n) => json!([oid, "Counter64", n]),
        SnmpValue::NoSuchObject => json!([oid, "noSuchObject", null]),
        SnmpValue::NoSuchInstance => json!([oid, "noSuchInstance", null]),
        SnmpValue::EndOfMibView => json!([oid, "endOfMibView", null]),
    }
}

#[cfg(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"))]
fn run_trishul_snmp(profile_id: &str, context: &Value, cfg: &TimingConfig) -> Response {
    use std::time::{Duration, Instant};
    use trishul_snmp::{Manager, Oid, WalkOptions};

    let host = context
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("127.0.0.1")
        .to_string();
    let port = context
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(161);

    let oids_raw: Vec<String> = context
        .get("oids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let parsed_oids: Result<Vec<Oid>, _> = oids_raw.iter().map(|s| Oid::parse(s)).collect();
    let oids = match parsed_oids {
        Ok(v) => v,
        Err(e) => return response("error", format!("invalid OID in context: {e}"), json!({}), None),
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return response("error", format!("tokio runtime init failed: {e}"), json!({}), None),
    };

    let outcome: Result<(Vec<Value>, Option<Timing>), String> = rt.block_on(async move {
        #[cfg(feature = "arm-trishul-v2c")]
        let mgr = {
            let community = context
                .get("community")
                .and_then(Value::as_str)
                .unwrap_or("public");
            let v2 = trishul_snmp::V2cConfig::new(host, community)
                .with_port(port)
                .with_timeout(Duration::from_secs(2));
            Manager::connect_v2c(v2)
                .await
                .map_err(|e| format!("connect_v2c failed: {e}"))?
        };
        #[cfg(feature = "arm-trishul-v3")]
        let mgr = {
            let user_name = context
                .get("username")
                .or_else(|| context.get("user"))
                .and_then(Value::as_str)
                .unwrap_or("benchuser");
            let auth_pass = context
                .get("auth_password")
                .or_else(|| context.get("auth_key"))
                .and_then(Value::as_str)
                .unwrap_or("bench-auth-pass-123");
            let priv_pass = context
                .get("priv_password")
                .or_else(|| context.get("priv_key"))
                .and_then(Value::as_str)
                .unwrap_or("bench-priv-pass-123");
            let user = trishul_snmp::UsmUser::auth_priv(
                user_name,
                trishul_snmp::AuthProtocol::Sha256,
                trishul_snmp::AuthKey::passphrase(auth_pass.as_bytes()),
                trishul_snmp::PrivProtocol::Aes128,
                trishul_snmp::PrivKey::passphrase(priv_pass.as_bytes()),
            )
            .map_err(|e| format!("invalid USM user: {e}"))?;
            let v3 = trishul_snmp::V3Config::new(host, user)
                .with_port(port)
                .with_timeout(Duration::from_secs(2));
            Manager::connect_v3(v3)
                .await
                .map_err(|e| format!("connect_v3 failed: {e}"))?
        };

        let is_walk = profile_id.contains(".walk.");
        let root_oid = if is_walk {
            let root_str = context
                .get("root_oid")
                .and_then(Value::as_str)
                .or_else(|| oids_raw.first().map(String::as_str))
                .ok_or_else(|| "walk profile requires root_oid or oids[0]".to_string())?;
            Some(Oid::parse(root_str).map_err(|e| format!("invalid root_oid: {e}"))?)
        } else {
            None
        };

        async fn exec_once(
            mgr: &Manager,
            oids: &[Oid],
            root_oid: Option<&Oid>,
        ) -> Result<Value, String> {
            if let Some(root) = root_oid {
                let rows = mgr
                    .bulkwalk(root.clone(), WalkOptions::default())
                    .await
                    .map_err(|e| format!("bulkwalk failed: {e}"))?;
                Ok(Value::Array(rows.iter().map(format_varbind).collect()))
            } else if oids.len() == 1 {
                let vb = mgr
                    .get_one(oids[0].clone())
                    .await
                    .map_err(|e| format!("get_one failed: {e}"))?;
                Ok(Value::Array(vec![format_varbind(&vb)]))
            } else {
                let resp = mgr
                    .get(oids)
                    .await
                    .map_err(|e| format!("get failed: {e}"))?;
                Ok(Value::Array(resp.varbinds.iter().map(format_varbind).collect()))
            }
        }

        if cfg.steady_state {
            for _ in 0..cfg.warmup_ops {
                let _ = exec_once(&mgr, &oids, root_oid.as_ref()).await?;
            }
            let mut replies = Vec::with_capacity(cfg.measure_ops as usize);
            let mut per_op_ns = Vec::with_capacity(cfg.measure_ops as usize);
            let t_start = Instant::now();
            for _ in 0..cfg.measure_ops {
                let op_start = Instant::now();
                let reply_row = exec_once(&mgr, &oids, root_oid.as_ref()).await?;
                let ns = u64::try_from(op_start.elapsed().as_nanos())
                    .unwrap_or(u64::MAX)
                    .max(1);
                per_op_ns.push(ns);
                replies.push(reply_row);
            }
            let total_ns = u64::try_from(t_start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let sum_ns: u64 = per_op_ns.iter().copied().sum();
            Ok((
                replies,
                Some(Timing {
                    scope: "steady-state",
                    elapsed_ns: total_ns.max(sum_ns),
                    ops: cfg.measure_ops,
                    per_op_ns: Some(per_op_ns),
                }),
            ))
        } else {
            let reply_row = exec_once(&mgr, &oids, root_oid.as_ref()).await?;
            Ok((vec![reply_row], None))
        }
    });

    match outcome {
        Ok((replies, timing)) => response("ok", String::new(), json!({ "replies": replies }), timing),
        Err(reason) => response("error", reason, json!({}), None),
    }
}

fn run_arm(profile_id: &str, context: &Value, cfg: &TimingConfig) -> Response {
    let Some(arm) = active_arm() else {
        return response(
            "unsupported",
            "no SNMP arm feature enabled at compile time".to_string(),
            json!({}),
            None,
        );
    };

    #[cfg(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"))]
    {
        let _ = arm;
        return run_trishul_snmp(profile_id, context, cfg);
    }

    #[cfg(not(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3")))]
    {
        let _ = context;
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
            Some(arm) => {
                #[cfg(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3"))]
                {
                    return response(
                        "ok",
                        String::new(),
                        json!({ "arm": arm, "crate_version": trishul_snmp::VERSION }),
                        None,
                    );
                }
                #[cfg(not(any(feature = "arm-trishul-v2c", feature = "arm-trishul-v3")))]
                response(
                    "unsupported",
                    format!("{arm} run execution not yet wired"),
                    json!({ "arm": arm }),
                    None,
                )
            }
            None => response(
                "unsupported",
                "no SNMP arm feature enabled at compile time".to_string(),
                json!({}),
                None,
            ),
        };
    }
    run_arm(&req.profile.id, &req.context, &cfg)
}

fn main() -> io::Result<()> {
    if env::args().any(|a| a == "--version-json") {
        let out = json!({
            "name": NAME,
            "version": VERSION,
            "arm": active_arm(),
            "feature": active_feature(),
            "build_profile": BUILD_PROFILE,
            "crate_version": crate_version(),
        });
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
