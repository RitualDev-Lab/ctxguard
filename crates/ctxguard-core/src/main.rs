use ctxguard_core::ContextEngine;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};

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
    },
    CompactLog {
        id: serde_json::Value,
        raw: String,
        max_tokens: Option<usize>,
    },
    FoldJson {
        id: serde_json::Value,
        raw: String,
        max_tokens: Option<usize>,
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
            }) => {
                let res = engine.optimize_file_read(
                    &session_id,
                    &path,
                    &content,
                    start_line,
                    end_line,
                    max_tokens,
                    full,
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
            }) => {
                let res = engine.optimize_log(&raw, max_tokens);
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
            }) => {
                let res = engine.optimize_json(&raw, max_tokens);
                let resp = RpcResponse {
                    id,
                    ok: true,
                    result: res,
                };
                let _ = serde_json::to_writer(&mut out, &resp);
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
