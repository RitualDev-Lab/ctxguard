use ctxguard_core::audit::{verify_chain, AuditEntry};
use ctxguard_core::policy::{
    evaluate_command_policy, evaluate_path_policy, evaluate_sql_policy, load_policy_toml,
    CtxGuardPolicy,
};
use ctxguard_core::ContextEngine;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum RpcRequest {
    ReadFile {
        id: serde_json::Value,
        session_id: String,
        path: String,
        content: String,
        start_line: Option<usize>,
        end_line: Option<usize>,
        max_tokens: Option<usize>,
        #[serde(default)]
        full: bool,
        #[serde(default)]
        turn: Option<usize>,
        #[serde(default)]
        adaptive_budget: bool,
    },
    CompactLog {
        id: serde_json::Value,
        raw: String,
        max_tokens: Option<usize>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        turn: Option<usize>,
        #[serde(default)]
        adaptive_budget: bool,
    },
    FoldJson {
        id: serde_json::Value,
        raw: String,
        max_tokens: Option<usize>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        turn: Option<usize>,
        #[serde(default)]
        adaptive_budget: bool,
    },
    CheckPolicy {
        id: serde_json::Value,
        kind: String,
        target: String,
        #[serde(default)]
        workspace: Option<String>,
        #[serde(default)]
        policy_toml: Option<String>,
    },
    VerifyAudit {
        id: serde_json::Value,
        entries: Vec<AuditEntry>,
        #[serde(default)]
        secret: Option<String>,
    },
    Health {
        id: serde_json::Value,
    },
}

#[derive(Debug, Serialize)]
struct RpcResponse<T: Serialize> {
    id: serde_json::Value,
    ok: bool,
    result: T,
}

#[derive(Debug, Serialize)]
struct RpcError {
    id: serde_json::Value,
    ok: bool,
    error: String,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("ctxguard-core {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    // Default worker loop reading newline-delimited JSON RPC calls over stdin.
    let engine = ContextEngine::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match serde_json::from_str::<RpcRequest>(trimmed) {
            Ok(RpcRequest::Health { id }) => {
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: serde_json::json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }),
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
            Ok(RpcRequest::ReadFile {
                id,
                session_id,
                path,
                content,
                start_line,
                end_line,
                max_tokens,
                full,
                turn,
                adaptive_budget,
            }) => {
                let res = engine.optimize_file_read_with_turn(
                    &session_id,
                    &path,
                    &content,
                    start_line,
                    end_line,
                    max_tokens,
                    full,
                    turn,
                    adaptive_budget,
                );
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: res,
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
            Ok(RpcRequest::CompactLog {
                id,
                raw,
                max_tokens,
                session_id,
                turn,
                adaptive_budget,
            }) => {
                let res = engine.optimize_log_with_turn(
                    session_id.as_deref().unwrap_or("default"),
                    &raw,
                    max_tokens,
                    turn,
                    adaptive_budget,
                );
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: res,
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
            Ok(RpcRequest::FoldJson {
                id,
                raw,
                max_tokens,
                session_id,
                turn,
                adaptive_budget,
            }) => {
                let res = engine.optimize_json_with_turn(
                    session_id.as_deref().unwrap_or("default"),
                    &raw,
                    max_tokens,
                    turn,
                    adaptive_budget,
                );
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: res,
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
            Ok(RpcRequest::CheckPolicy {
                id,
                kind,
                target,
                workspace,
                policy_toml,
            }) => {
                let ws_root = workspace.as_deref().unwrap_or(".");
                let policy = if let Some(raw_toml) = policy_toml {
                    load_policy_toml(&raw_toml)
                } else {
                    let candidates = [
                        Path::new(ws_root).join("ctxguard.toml"),
                        Path::new(ws_root).join(".ctxguard/policy.toml"),
                    ];
                    candidates
                        .iter()
                        .find_map(|p| std::fs::read_to_string(p).ok())
                        .map(|s| load_policy_toml(&s))
                        .unwrap_or_else(CtxGuardPolicy::default)
                };
                let decision = match kind.as_str() {
                    "command" => evaluate_command_policy(&target, &policy),
                    "sql" => evaluate_sql_policy(&target, &policy),
                    _ => evaluate_path_policy(Path::new(ws_root), &target, &policy),
                };
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: decision,
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
            Ok(RpcRequest::VerifyAudit { id, entries, secret }) => {
                let resolved_secret = secret
                    .or_else(|| std::env::var("CTXGUARD_AUDIT_SECRET").ok())
                    .or_else(|| {
                        std::fs::read_to_string(Path::new(".ctxguard/.secret"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        let home = std::env::var("CTXGUARD_HOME")
                            .ok()
                            .or_else(|| {
                                std::env::var("HOME")
                                    .ok()
                                    .or_else(|| std::env::var("USERPROFILE").ok())
                                    .map(|h| format!("{h}/.ctxguard"))
                            })?;
                        std::fs::read_to_string(Path::new(&home).join(".secret"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    });
                match resolved_secret {
                    Some(sec) => {
                        let res = verify_chain(sec.as_bytes(), &entries);
                        let resp = RpcResponse {
                            id,
                            ok: true,
                            result: res,
                        };
                        let _ = serde_json::to_writer(&mut out, &resp);
                    }
                    None => {
                        let resp = RpcError {
                            id,
                            ok: false,
                            error: "Missing audit HMAC secret (provide secret, set CTXGUARD_AUDIT_SECRET, or initialize .ctxguard/.secret)".to_string(),
                        };
                        let _ = serde_json::to_writer(&mut out, &resp);
                    }
                }
                let _ = writeln!(out);
            }
            Err(err) => {
                let resp = RpcError {
                    id: serde_json::Value::Null,
                    ok: false,
                    error: format!("invalid rpc payload: {err}"),
                };
                let _ = serde_json::to_writer(&mut out, &resp);
                let _ = writeln!(out);
            }
        }
        let _ = out.flush();
    }
}
