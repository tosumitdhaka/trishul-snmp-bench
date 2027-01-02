//! Real trishul-smi library execution using explicitly supplied local readers.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use trishul_smi::{CompileMode, CompileResult, CompileStatus, CompilerConfig, MibCompiler};

const MAX_FILE: u64 = 32 * 1024 * 1024;

fn status_label(status: CompileStatus) -> &'static str {
    match status {
        CompileStatus::Compiled => "compiled",
        CompileStatus::Cached => "cached",
        CompileStatus::Failed => "failed",
        CompileStatus::Missing => "missing",
    }
}

fn string<'a>(ctx: &'a Value, key: &str) -> Result<&'a str, String> {
    ctx.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {key}"))
}

fn safe_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-' | b'.'))
}

fn local_dir(path: &str) -> Result<PathBuf, String> {
    let p = Path::new(path);
    let meta = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
    if !p.is_absolute() || !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("require absolute regular local directory".into());
    }
    p.canonicalize().map_err(|e| e.to_string())
}

fn ensure_empty(path: &Path) -> Result<(), String> {
    if fs::read_dir(path)
        .map_err(|e| e.to_string())?
        .next()
        .is_some()
    {
        return Err("require initially empty output directory".into());
    }
    Ok(())
}

fn source_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 10 * 1024 * 1024 {
        return Err("invalid or oversized source file".into());
    }
    fs::read(path).map_err(|e| e.to_string())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn compile(
    source: &Path,
    out: &Path,
    target: &str,
    permissive: bool,
    cache: Option<PathBuf>,
    sidecars: bool,
) -> Result<Vec<CompileResult>, String> {
    trishul_smi::validate_mib_name(target).map_err(|e| e.to_string())?;
    let config = CompilerConfig {
        output_dir: out.to_path_buf(),
        reproducible: true,
        permissive,
        cache_dir: cache,
        emit_manifest: sidecars,
        emit_oid_index: sidecars,
        jobs: Some(1),
        ..CompilerConfig::default()
    };
    MibCompiler::new(config)
        .add_mib_dir(source)
        .map_err(|e| e.to_string())?
        .compile_modules(&[target.to_string()])
        .map_err(|e| e.to_string())
}

fn artifacts(
    root: &Path,
    out: &Path,
) -> Result<(serde_json::Map<String, Value>, Vec<Value>), String> {
    let mut hashes = serde_json::Map::new();
    let mut rows = Vec::new();
    let mut files = fs::read_dir(out)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    files.sort_by_key(|f| f.file_name());
    for file in files {
        let path = file.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > MAX_FILE
            || path.extension().and_then(|s| s.to_str()) != Some("json")
        {
            return Err("unexpected output artifact".into());
        }
        let data = fs::read(&path).map_err(|e| e.to_string())?;
        let hash = digest(&data);
        let filename = file
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 output name")?;
        hashes.insert(filename, json!(&hash));
        let doc: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        let rel = path
            .strip_prefix(root)
            .map_err(|_| "foreign artifact path")?
            .to_str()
            .ok_or("non-UTF8 artifact path")?;
        rows.push(
            json!({"relative_path": rel, "sha256": hash, "declared_module": doc.get("module")}),
        );
    }
    Ok((hashes, rows))
}

fn source_witness(source: &Path, path: &str) -> Option<Value> {
    let path = Path::new(path);
    let canonical = path.canonicalize().ok()?;
    if canonical != path {
        return None;
    }
    let rel = canonical.strip_prefix(source).ok()?.to_str()?;
    let bytes = source_bytes(path).ok()?;
    Some(json!({"relative_path": rel, "sha256": digest(&bytes)}))
}

fn safe_results(rows: &[CompileResult], source: &Path) -> Vec<Value> {
    rows.iter()
        .map(|r| {
            json!({"name": &r.name, "status": status_label(r.status),
        "is_dependency": r.is_dependency, "error": &r.error, "warnings": &r.warnings,
        "missing_dependencies": &r.missing_dependencies,
        "source": r.source_path.as_deref().and_then(|p| source_witness(source, p))})
        })
        .collect()
}

pub fn local(ctx: &Value) -> Result<Value, String> {
    let out = local_dir(string(ctx, "output")?)?;
    let source = local_dir(string(ctx, "source")?)?;
    let target = string(ctx, "target")?;
    ensure_empty(&out)?;
    let rows = compile(&source, &out, target, false, None, false)?;
    let mut outcomes = serde_json::Map::new();
    let mut missing = std::collections::BTreeSet::new();
    for r in &rows {
        if outcomes
            .insert(r.name.clone(), json!(status_label(r.status)))
            .is_some()
        {
            return Err("duplicate result row".into());
        }
        missing.extend(r.missing_dependencies.iter().cloned());
        if r.status == CompileStatus::Missing {
            missing.insert(r.name.clone());
        }
    }
    let (hashes, _) = artifacts(&out, &out)?;
    Ok(
        json!({"target": target, "outcomes": outcomes, "missing": missing,
        "warnings": rows.iter().map(|r| r.warnings.len()).sum::<usize>(), "artifact_hashes": hashes}),
    )
}

pub fn coverage(ctx: &Value) -> Result<Value, String> {
    if ctx.get("coverage_version").and_then(Value::as_u64) != Some(1)
        || string(ctx, "cache_mode")? != "cold-per-target"
    {
        return Err("require cold-per-target coverage v1".into());
    }
    let out = local_dir(string(ctx, "output")?)?;
    let source = local_dir(string(ctx, "source")?)?;
    ensure_empty(&out)?;
    let mode = string(ctx, "mode")?;
    let permissive = match mode {
        "strict" => false,
        "permissive" => true,
        _ => return Err("unknown compile mode".into()),
    };
    let manifest = string(ctx, "manifest_sha256")?;
    if manifest.len() != 64
        || !manifest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid manifest hash".into());
    }
    let targets = ctx
        .get("targets")
        .and_then(Value::as_array)
        .ok_or("missing targets")?;
    if targets.is_empty() || targets.len() > 16 {
        return Err("invalid target count".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut observed = Vec::new();
    for entry in targets {
        let tid = string(entry, "target_id")?;
        if !safe_component(tid) || !ids.insert(tid) {
            return Err("invalid or duplicate target id".into());
        }
        let target = string(entry, "requested_name")?;
        trishul_smi::validate_mib_name(target).map_err(|e| e.to_string())?;
        let rel = Path::new(string(entry, "relative_path")?);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err("unsafe source path".into());
        }
        let raw = source.join(rel);
        let path = raw.canonicalize().map_err(|e| e.to_string())?;
        if raw != path || !path.starts_with(&source) {
            return Err("redirected source path".into());
        }
        let bytes = source_bytes(&path)?;
        let expected = string(entry, "source_sha256")?;
        if digest(&bytes) != expected {
            return Err("staged source hash mismatch".into());
        }
        let parse = match std::str::from_utf8(&bytes) {
            Ok(text) => match trishul_smi::parse_mib(
                text,
                if permissive {
                    CompileMode::Permissive
                } else {
                    CompileMode::Strict
                },
            ) {
                Ok(m) => json!({"status": "parsed", "name": m.name, "warnings": m.parser_warnings}),
                Err(e) => json!({"status": "rejected", "reason": e.to_string()}),
            },
            Err(_) => {
                json!({"status": "unavailable", "reason": "UTF-8 source-only parse unavailable"})
            }
        };
        let target_out = out.join(tid);
        fs::create_dir(&target_out).map_err(|e| e.to_string())?;
        let results = compile(&source, &target_out, target, permissive, None, true)?;
        let root_rows: Vec<_> = results
            .iter()
            .filter(|r| r.name == target && !r.is_dependency)
            .collect();
        let root = if root_rows.len() == 1 {
            Some(root_rows[0])
        } else {
            None
        };
        let status = root.map_or("identity_hold", |r| match r.status {
            CompileStatus::Failed => "rejected",
            other => status_label(other),
        });
        let source_identity = root.and_then(|r| r.source_path.as_ref()).map(|p| {
            Path::new(p) == path && source_bytes(&path).is_ok_and(|b| digest(&b) == expected)
        });
        let dep_status = if results.iter().any(|r| {
            !r.missing_dependencies.is_empty()
                || matches!(r.status, CompileStatus::Failed | CompileStatus::Missing)
        }) {
            "partial"
        } else {
            "unknown"
        };
        let (_, files) = artifacts(&out, &target_out)?;
        observed.push(json!({"target_id": tid, "requested_name": target, "source_sha256": expected,
            "declared_module": root.map(|r| &r.name), "status": status, "is_dependency": root.map(|r| r.is_dependency),
            "error": root.and_then(|r| r.error.as_ref()), "warnings": root.map(|r| &r.warnings),
            "source_identity_verified": source_identity, "artifact_identity_verified": Value::Null,
            "dependency_status": dep_status, "references_status": "unknown", "parse": parse,
            "results": safe_results(&results, &source), "artifacts": files}));
    }
    Ok(
        json!({"coverage": {"version": 1, "manifest_sha256": manifest, "mode": mode,
        "cache_mode": "cold-per-target", "targets": observed}}),
    )
}

/// Direct correctness control used for qualification, not an advertised timing profile.
/// The caller supplies an isolated empty scratch directory, and can verify native
/// cache entries after return. Each state must use its own scratch directory.
pub fn cache_control(ctx: &Value) -> Result<Value, String> {
    let output = local_dir(string(ctx, "output")?)?;
    let source = local_dir(string(ctx, "source")?)?;
    let work = local_dir(string(ctx, "cache_work")?)?;
    if work == output || work == source || work.starts_with(&source) || work.starts_with(&output) {
        return Err("require independent isolated cache scratch".into());
    }
    ensure_empty(&work)?;
    ensure_empty(&output)?;
    let target = string(ctx, "target")?;
    let permissive = match string(ctx, "mode")? {
        "strict" => false,
        "permissive" => true,
        _ => return Err("unknown mode".into()),
    };
    let state = string(ctx, "state")?;
    let cache = work.join("native-cache");
    fs::create_dir(&cache).map_err(|e| e.to_string())?;
    let mut active_source = source.clone();
    let compile_mode = if permissive {
        CompileMode::Permissive
    } else {
        CompileMode::Strict
    };
    let mut prime_artifacts = None;
    let mut prime_cache = None;
    let expected = match state {
        "cold" => CompileStatus::Compiled,
        "warm" | "offline" => {
            let prime_out = work.join("prime-output");
            fs::create_dir(&prime_out).map_err(|e| e.to_string())?;
            let prime = compile(
                &source,
                &prime_out,
                target,
                permissive,
                Some(cache.clone()),
                true,
            )?;
            if !prime.iter().any(|r| {
                r.name == target && !r.is_dependency && r.status == CompileStatus::Compiled
            }) || prime
                .iter()
                .any(|r| r.status != CompileStatus::Compiled || !r.missing_dependencies.is_empty())
                || fs::read_dir(&cache)
                    .map_err(|e| e.to_string())?
                    .next()
                    .is_none()
            {
                return Err("cache priming incomplete".into());
            }
            prime_artifacts = Some(cache_control_artifacts(&prime_out, &prime)?);
            prime_cache = Some(ordered_cache_inventory(&cache, compile_mode)?);
            if state == "offline" {
                active_source = work.join("empty-offline-source");
                fs::create_dir(&active_source).map_err(|e| e.to_string())?;
            }
            CompileStatus::Cached
        }
        _ => return Err("unknown cache state".into()),
    };
    let rows = compile(
        &active_source,
        &output,
        target,
        permissive,
        Some(cache.clone()),
        true,
    )?;
    if !rows
        .iter()
        .any(|r| r.name == target && !r.is_dependency && r.status == expected)
        || rows
            .iter()
            .any(|r| r.status != expected || !r.missing_dependencies.is_empty())
    {
        return Err("native cache state not witnessed".into());
    }
    let (hashes, _) = artifacts(&output, &output)?;
    let comparable = cache_control_artifacts(&output, &rows)?;
    let inventory = ordered_cache_inventory(&cache, compile_mode)?;
    if inventory.len() != rows.len()
        || prime_artifacts.is_some_and(|previous| previous != comparable)
        || prime_cache.is_some_and(|previous| previous != inventory)
    {
        return Err("cache closure or module/index/cache artifact changed".into());
    }
    Ok(
        json!({"state": state, "results": safe_results(&rows, &active_source), "artifact_hashes": hashes}),
    )
}

fn cache_control_artifacts(
    output: &Path,
    rows: &[CompileResult],
) -> Result<serde_json::Map<String, Value>, String> {
    let (mut hashes, _) = artifacts(output, output)?;
    let expected: std::collections::BTreeSet<String> = rows
        .iter()
        .map(|r| format!("{}.json", r.name))
        .chain(["manifest.json".into(), "oid_index.json".into()])
        .collect();
    if expected != hashes.keys().cloned().collect() {
        return Err("cache control output/sidecar mismatch".into());
    }
    hashes.remove("manifest.json");
    Ok(hashes)
}

fn safe_relative_path(value: &str) -> Result<&Path, String> {
    let path = Path::new(value);
    if path.is_absolute()
        || value.is_empty()
        || path
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err("unsafe staged relative path".into());
    }
    Ok(path)
}

fn batch_source_witness(source: &Path, path: &str) -> Option<Value> {
    let path = Path::new(path);
    let canonical = path.canonicalize().ok()?;
    if canonical != path {
        return None;
    }
    let relative = canonical.strip_prefix(source).ok()?.to_str()?;
    let bytes = source_bytes(path).ok()?;
    let decoded = trishul_smi::parser::lexer::decode_bytes_lossy(&bytes);
    Some(
        json!({"relative_path":relative,"sha256":digest(&bytes),"text_sha256":digest(decoded.as_bytes())}),
    )
}

/// Validate an isolated released-v0.1.2 cache root before reading any native entry.
/// No mutation/deletion of unknown or foreign producer data; return only receipts.
fn ordered_cache_inventory(root: &Path, mode: CompileMode) -> Result<Vec<Value>, String> {
    let mut top = fs::read_dir(root)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if top.is_empty() {
        return Ok(Vec::new());
    }
    if top.len() != 1
        || top[0].file_name() != "compiled"
        || !top[0].file_type().map_err(|e| e.to_string())?.is_dir()
    {
        return Err("unexpected/foreign native cache root content".into());
    }
    let dir = top.pop().ok_or("missing cache directory")?.path();
    let mut files = fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if files.len() > 10_000 {
        return Err("native cache entry count limit".into());
    }
    files.sort_by_key(|f| f.file_name());
    let mut rows = Vec::with_capacity(files.len());
    for file in files {
        let path = file.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > MAX_FILE
            || path.extension().and_then(|s| s.to_str()) != Some("json")
        {
            return Err("unexpected/oversized native cache entry".into());
        }
        let key = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("non-UTF8 cache key")?;
        trishul_smi::validate_mib_name(key).map_err(|e| e.to_string())?;
        let bytes = fs::read(&path).map_err(|e| e.to_string())?;
        let entry: trishul_smi::CacheEntry =
            serde_json::from_slice(&bytes).map_err(|_| "invalid cache entry")?;
        if entry.cache_schema_version != trishul_smi::CACHE_SCHEMA_VERSION
            || entry.compile_mode != mode
            || !entry.include_texts
            || entry.module.name != key
            || entry.source_fingerprint.len() != 64
            || !entry
                .source_fingerprint
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("native cache identity/mode/schema mismatch".into());
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|_| "foreign cache path")?
            .to_str()
            .ok_or("non-UTF8 cache path")?;
        rows.push(json!({"relative_path":relative,"sha256":digest(&bytes),"bytes":bytes.len(),
            "declared_module":entry.module.name,"source_fingerprint":entry.source_fingerprint,
            "schema":entry.cache_schema_version,"mode":entry.compile_mode.as_str(),"include_texts":entry.include_texts}));
    }
    Ok(rows)
}

/// One explicit ordered-name invocation, using the caller-owned isolated per-arm
/// native cache and reader order. This is an untimed extraction boundary, NOT
/// proof of complete/usable compilation. External independent ledger verification
/// binds the exact full-corpus schedule, targets, closures, and cache evolution.
pub fn ordered_batch(ctx: &Value) -> Result<Value, String> {
    if ctx.get("version").and_then(Value::as_u64) != Some(1)
        || string(ctx, "cache_mode")? != "ordered-warm-batches"
    {
        return Err("require ordered-batch v1".into());
    }
    let batch = ctx
        .get("batch")
        .and_then(Value::as_u64)
        .ok_or("missing batch index")?;
    if batch > 9 {
        return Err("batch index out of range".into());
    }
    let manifest = string(ctx, "manifest_sha256")?;
    if manifest.len() != 64
        || !manifest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid manifest digest".into());
    }
    let mode = match string(ctx, "mode")? {
        "strict" => CompileMode::Strict,
        "permissive" => CompileMode::Permissive,
        _ => return Err("unknown mode".into()),
    };
    let source = local_dir(string(ctx, "source")?)?;
    let output = local_dir(string(ctx, "output")?)?;
    let cache = local_dir(string(ctx, "cache_root")?)?;
    for (a, b) in [(&source, &output), (&source, &cache), (&output, &cache)] {
        if a.starts_with(b) || b.starts_with(a) {
            return Err("source, output and cache roots must be disjoint".into());
        }
    }
    ensure_empty(&output)?;
    if batch == 0 {
        ensure_empty(&cache)?;
    }
    // Validate all previously retained native state before invoking the engine.
    // The trusted controller checks the receipts against the preceding batch.
    let cache_before = ordered_cache_inventory(&cache, mode)?;
    let dirs = ctx
        .get("ordered_reader_dirs")
        .and_then(Value::as_array)
        .ok_or("missing reader directory order")?;
    if dirs.is_empty() || dirs.len() > 5000 {
        return Err("reader directory count limit".into());
    }
    let mut readers = Vec::new();
    let mut seen_dirs = std::collections::BTreeSet::new();
    for item in dirs {
        let rel = item.as_str().ok_or("invalid reader directory")?;
        let path = if rel == "." {
            source.clone()
        } else {
            source.join(safe_relative_path(rel)?)
        };
        let canon = path.canonicalize().map_err(|e| e.to_string())?;
        if canon != path
            || !canon.starts_with(&source)
            || !canon.is_dir()
            || !seen_dirs.insert(canon.clone())
        {
            return Err("redirected, repeated, or foreign reader directory".into());
        }
        readers.push(canon);
    }
    let targets = ctx
        .get("targets")
        .and_then(Value::as_array)
        .ok_or("missing targets")?;
    if targets.is_empty() || targets.len() > 500 {
        return Err("batch root count must be 1..500".into());
    }
    let mut ids = Vec::new();
    let mut names = Vec::new();
    let mut expected = std::collections::BTreeMap::new();
    let mut seen_ids = std::collections::BTreeSet::new();
    for item in targets {
        let id = string(item, "target_id")?;
        let requested = string(item, "requested_name")?;
        if !safe_component(id) || !seen_ids.insert(id) || expected.contains_key(requested) {
            return Err("duplicate or unsafe requested target identity".into());
        }
        trishul_smi::validate_mib_name(requested).map_err(|e| e.to_string())?;
        let rel = string(item, "relative_path")?;
        let path = source.join(safe_relative_path(rel)?);
        let witness = batch_source_witness(&source, path.to_str().ok_or("non-UTF8 target path")?)
            .ok_or("no staged source witness")?;
        if witness["sha256"].as_str() != Some(string(item, "source_sha256")?)
            || witness["text_sha256"].as_str() != Some(string(item, "text_sha256")?)
            || witness["relative_path"].as_str() != Some(rel)
            || !readers.iter().any(|r| path.starts_with(r))
        {
            return Err("staged raw/decoded source mismatch or outside readers".into());
        }
        ids.push(id);
        names.push(requested.to_owned());
        expected.insert(requested, witness);
    }
    let config = CompilerConfig {
        output_dir: output.clone(),
        reproducible: true,
        permissive: mode == CompileMode::Permissive,
        cache_dir: Some(cache.clone()),
        emit_manifest: true,
        emit_oid_index: true,
        jobs: Some(1),
        ..CompilerConfig::default()
    };
    let mut compiler = MibCompiler::new(config);
    for reader in readers {
        compiler = compiler.add_mib_dir(reader).map_err(|e| e.to_string())?;
    }
    // One actual native call with the exact requested names; native resolver
    // internally sorts frontiers. Do not claim identical internal traversal.
    let results = compiler
        .compile_modules(&names)
        .map_err(|e| e.to_string())?;
    let mut observed_rows = Vec::new();
    for row in results {
        let witness = row
            .source_path
            .as_deref()
            .and_then(|p| batch_source_witness(&source, p));
        let requested = if !row.is_dependency
            && expected
                .get(row.name.as_str())
                .is_some_and(|e| witness.as_ref() == Some(e))
        {
            Some(row.name.as_str())
        } else {
            None
        };
        let mut outputs = Vec::new();
        for path in &row.output_paths {
            let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            let canonical = path.canonicalize().map_err(|e| e.to_string())?;
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || canonical != *path
                || !canonical.starts_with(&output)
            {
                return Err("unverified native output path".into());
            }
            outputs.push(
                canonical
                    .strip_prefix(&output)
                    .map_err(|_| "foreign output")?
                    .to_str()
                    .ok_or("non-UTF8 output")?
                    .to_owned(),
            );
        }
        let diagnostics_truncated = row.warnings.len() > 100
            || row.warnings.iter().any(|w| w.chars().count() > 4096)
            || row.error.as_ref().is_some_and(|e| e.chars().count() > 4096);
        observed_rows.push(json!({"name":&row.name,"requested_name":requested,"status":status_label(row.status),"is_dependency":row.is_dependency,
            "source":witness,"error":row.error.as_ref().map(|e|e.chars().take(4096).collect::<String>()),
            "warnings":row.warnings.iter().take(100).map(|w|w.chars().take(4096).collect::<String>()).collect::<Vec<_>>(),
            "diagnostics_truncated":diagnostics_truncated,"missing_dependencies":row.missing_dependencies,"outputs":outputs}));
    }
    let (_, files) = artifacts(&output, &output)?;
    let native_cache = ordered_cache_inventory(&cache, mode)?;
    // Compact predecessor link: the independent controller retains the full
    // preceding cache inventory and checks this digest from the ordered receipts.
    let before_digest = digest(&serde_json::to_vec(&cache_before).map_err(|e| e.to_string())?);
    Ok(
        json!({"batch":{"version":1,"mode":mode.as_str(),"batch":batch,"manifest_sha256":manifest,
        "cache_mode":"ordered-warm-batches","requested":ids,"results":observed_rows,"cache":native_cache,
        "cache_before_sha256":before_digest,"artifacts":files}}),
    )
}
