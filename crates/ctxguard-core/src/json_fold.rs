use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonFoldOptions {
    pub max_depth: usize,
    pub max_array_items: usize,
    pub max_string_chars: usize,
}

impl Default for JsonFoldOptions {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_array_items: 4,
            max_string_chars: 240,
        }
    }
}

/// Fold large JSON/OpenAPI/GraphQL/DB payloads structurally while preserving schemas, stats & sample rows.
pub fn fold_json_str(raw: &str, options: &JsonFoldOptions) -> Result<String, String> {
    let parsed: Value = serde_json::from_str(raw).map_err(|e| format!("invalid json: {e}"))?;
    let folded = if let Some(special) = try_fold_protocol_or_tabular(&parsed) {
        special
    } else {
        fold_value(&parsed, 0, options)
    };
    serde_json::to_string_pretty(&folded).map_err(|e| format!("json serialize error: {e}"))
}

fn try_fold_protocol_or_tabular(val: &Value) -> Option<Value> {
    match val {
        Value::Array(arr) => fold_tabular_array(arr),
        Value::Object(obj) => {
            if let Some(oa) = try_fold_openapi(obj) {
                return Some(oa);
            }
            if let Some(gql) = try_fold_graphql(obj) {
                return Some(gql);
            }
            for key in ["rows", "data", "items", "records", "results"] {
                if let Some(Value::Array(arr)) = obj.get(key) {
                    if let Some(folded_arr) = fold_tabular_array(arr) {
                        let mut out = Map::new();
                        for (k, v) in obj {
                            if k == key {
                                out.insert(k.clone(), folded_arr.clone());
                            } else {
                                out.insert(k.clone(), fold_value(v, 1, &JsonFoldOptions::default()));
                            }
                        }
                        return Some(Value::Object(out));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn try_fold_openapi(obj: &Map<String, Value>) -> Option<Value> {
    let has_spec_ver = obj.contains_key("openapi") || obj.contains_key("swagger");
    let paths = obj.get("paths")?.as_object()?;
    if !has_spec_ver {
        return None;
    }

    let info = obj.get("info").and_then(|v| v.as_object());
    let title = info
        .and_then(|i| i.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("OpenAPI Spec");

    let mut endpoints: Vec<Value> = Vec::new();
    let methods = ["get", "post", "put", "patch", "delete", "options", "head"];
    for (route, item) in paths {
        let Some(path_obj) = item.as_object() else { continue };
        for m in methods {
            if let Some(op) = path_obj.get(m) {
                let op_obj = op.as_object();
                let summary = op_obj
                    .and_then(|o| o.get("operationId").or_else(|| o.get("summary")))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let line = if summary.is_empty() {
                    format!("{} {route}", m.to_uppercase())
                } else {
                    format!("{} {route} — {summary}", m.to_uppercase())
                };
                endpoints.push(Value::String(line));
            }
        }
    }

    let total_endpoints = endpoints.len();
    endpoints.truncate(40);

    Some(serde_json::json!({
        "_ctxguard_fold": "openapi_spec",
        "title": title,
        "total_endpoints": total_endpoints,
        "endpoints": endpoints,
        "endpoints_omitted": total_endpoints.saturating_sub(40)
    }))
}

fn try_fold_graphql(obj: &Map<String, Value>) -> Option<Value> {
    let schema = obj
        .get("__schema")
        .or_else(|| obj.get("data").and_then(|d| d.get("__schema")))?
        .as_object()?;
    let types = schema.get("types")?.as_array()?;

    let mut custom = Map::new();
    let mut builtins = 0usize;
    for t in types {
        let Some(tobj) = t.as_object() else { continue };
        let name = tobj.get("name").and_then(|v| v.as_str()).unwrap_or("");
        if name.is_empty() || name.starts_with("__") {
            builtins += 1;
            continue;
        }
        let kind = tobj.get("kind").and_then(|v| v.as_str()).unwrap_or("OBJECT");
        if let Some(fields) = tobj.get("fields").and_then(|v| v.as_array()) {
            let names: Vec<Value> = fields
                .iter()
                .take(16)
                .filter_map(|f| f.get("name").and_then(|n| n.as_str()).map(|s| Value::String(s.to_string())))
                .collect();
            custom.insert(format!("{name} ({kind})"), Value::Array(names));
        }
    }

    Some(serde_json::json!({
        "_ctxguard_fold": "graphql_introspection",
        "omitted_builtin_types": builtins,
        "custom_types_count": custom.len(),
        "types": Value::Object(custom)
    }))
}

fn fold_tabular_array(arr: &[Value]) -> Option<Value> {
    if arr.len() < 6 {
        return None;
    }
    let first = arr.first()?.as_object()?;
    if first.is_empty() {
        return None;
    }
    let scalar_fields = first
        .values()
        .filter(|v| !matches!(v, Value::Object(_) | Value::Array(_)))
        .count();
    if scalar_fields * 2 <= first.len() {
        return None;
    }
    let obj_count = arr.iter().filter(|v| v.is_object()).count();
    if obj_count * 10 < arr.len() * 8 {
        return None;
    }

    struct ColAcc {
        types: BTreeSet<&'static str>,
        non_null: usize,
        null_count: usize,
        min: Option<f64>,
        max: Option<f64>,
        enums: BTreeSet<String>,
        too_many_enums: bool,
    }

    let mut cols: BTreeMap<String, ColAcc> = BTreeMap::new();
    for item in arr {
        let Some(row) = item.as_object() else { continue };
        for (k, v) in row {
            let acc = cols.entry(k.clone()).or_insert_with(|| ColAcc {
                types: BTreeSet::new(),
                non_null: 0,
                null_count: 0,
                min: None,
                max: None,
                enums: BTreeSet::new(),
                too_many_enums: false,
            });
            let t = match v {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            acc.types.insert(t);
            if v.is_null() {
                acc.null_count += 1;
            } else {
                acc.non_null += 1;
                if let Some(n) = v.as_f64() {
                    acc.min = Some(acc.min.map_or(n, |cur| cur.min(n)));
                    acc.max = Some(acc.max.map_or(n, |cur| cur.max(n)));
                } else if let Some(s) = v.as_str() {
                    if !acc.too_many_enums && s.len() <= 64 {
                        acc.enums.insert(s.to_string());
                        if acc.enums.len() > 6 {
                            acc.too_many_enums = true;
                            acc.enums.clear();
                        }
                    }
                } else if let Some(b) = v.as_bool() {
                    if !acc.too_many_enums {
                        acc.enums.insert(b.to_string());
                    }
                }
            }
        }
    }

    let mut schema_stats = Map::new();
    for (name, acc) in cols {
        let mut entry = Map::new();
        entry.insert(
            "types".to_string(),
            Value::Array(acc.types.into_iter().map(|s| Value::String(s.to_string())).collect()),
        );
        entry.insert("non_null".to_string(), Value::from(acc.non_null));
        entry.insert("null_count".to_string(), Value::from(acc.null_count));
        if let Some(min) = acc.min {
            entry.insert("min".to_string(), Value::from(min));
        }
        if let Some(max) = acc.max {
            entry.insert("max".to_string(), Value::from(max));
        }
        if !acc.too_many_enums && !acc.enums.is_empty() {
            entry.insert(
                "enum_values".to_string(),
                Value::Array(acc.enums.into_iter().map(Value::String).collect()),
            );
        }
        schema_stats.insert(name, Value::Object(entry));
    }

    let sample_rows: Vec<Value> = arr.iter().take(3).cloned().collect();
    Some(serde_json::json!({
        "_ctxguard_fold": "tabular_db_rows",
        "total_rows": arr.len(),
        "sample_rows_kept": sample_rows.len(),
        "omitted_rows": arr.len().saturating_sub(sample_rows.len()),
        "schema_stats": Value::Object(schema_stats),
        "sample_rows": sample_rows
    }))
}

fn fold_value(val: &Value, depth: usize, options: &JsonFoldOptions) -> Value {
    match val {
        Value::String(s) => {
            if s.chars().count() > options.max_string_chars {
                let head: String = s.chars().take(options.max_string_chars).collect();
                Value::String(format!(
                    "{head}... [truncated {} chars]",
                    s.chars().count() - options.max_string_chars
                ))
            } else {
                Value::String(s.clone())
            }
        }
        Value::Array(arr) => {
            if depth >= options.max_depth {
                return Value::String(format!("[Array({} items)]", arr.len()));
            }
            if arr.len() <= options.max_array_items {
                Value::Array(arr.iter().map(|item| fold_value(item, depth + 1, options)).collect())
            } else {
                let mut folded_items: Vec<Value> = arr
                    .iter()
                    .take(options.max_array_items)
                    .map(|item| fold_value(item, depth + 1, options))
                    .collect();
                let omitted = arr.len() - options.max_array_items;
                folded_items.push(Value::String(format!("... [{omitted} more items folded]")));
                Value::Array(folded_items)
            }
        }
        Value::Object(obj) => {
            if depth >= options.max_depth {
                let keys: Vec<&str> = obj.keys().take(6).map(|k| k.as_str()).collect();
                return Value::String(format!(
                    "{{Object({} keys): {}{}}}",
                    obj.len(),
                    keys.join(", "),
                    if obj.len() > 6 { ", ..." } else { "" }
                ));
            }
            let mut out = Map::new();
            for (k, v) in obj {
                out.insert(k.clone(), fold_value(v, depth + 1, options));
            }
            Value::Object(out)
        }
        _ => val.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_large_arrays_and_deep_objects() {
        let items: Vec<Value> = (0..50)
            .map(|i| serde_json::json!({ "id": i, "nested": { "deep": { "leaf": { "val": i } } } }))
            .collect();
        let raw = serde_json::json!({ "status": "ok", "items": items }).to_string();
        let folded = fold_json_str(&raw, &JsonFoldOptions::default()).expect("fold json");
        assert!(folded.contains("status"));
        assert!(folded.contains("46 more items folded"));
        assert!(folded.len() < raw.len() / 3);
    }

    #[test]
    fn folds_db_dump_with_schema_stats_and_three_samples() {
        let rows: Vec<Value> = (0..100)
            .map(|i| {
                serde_json::json!({
                    "id": i,
                    "role": if i % 2 == 0 { "admin" } else { "member" },
                    "score": if i % 10 == 0 { Value::Null } else { Value::from(i * 2) }
                })
            })
            .collect();
        let raw = serde_json::json!({ "rows": rows }).to_string();
        let folded = fold_json_str(&raw, &JsonFoldOptions::default()).expect("fold db");
        assert!(folded.contains("tabular_db_rows"));
        assert!(folded.contains("\"total_rows\": 100"));
        assert!(folded.contains("\"sample_rows_kept\": 3"));
        assert!(folded.contains("\"null_count\": 10"));
        assert!(folded.contains("admin"));
    }

    #[test]
    fn folds_openapi_and_graphql_specs() {
        let openapi = serde_json::json!({
            "openapi": "3.1.0",
            "info": { "title": "Orders API", "version": "1.0" },
            "paths": {
                "/v1/orders": { "get": { "operationId": "listOrders" }, "post": { "operationId": "createOrder" } }
            }
        })
        .to_string();
        let out_oa = fold_json_str(&openapi, &JsonFoldOptions::default()).expect("openapi");
        assert!(out_oa.contains("openapi_spec"));
        assert!(out_oa.contains("GET /v1/orders — listOrders"));

        let gql = serde_json::json!({
            "data": {
                "__schema": {
                    "types": [
                        { "name": "__Schema", "kind": "OBJECT", "fields": [] },
                        { "name": "Query", "kind": "OBJECT", "fields": [{ "name": "viewer" }, { "name": "orders" }] }
                    ]
                }
            }
        })
        .to_string();
        let out_gql = fold_json_str(&gql, &JsonFoldOptions::default()).expect("gql");
        assert!(out_gql.contains("graphql_introspection"));
        assert!(out_gql.contains("Query (OBJECT)"));
    }
}
