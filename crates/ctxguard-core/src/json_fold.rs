use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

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

/// Fold large JSON payloads structurally while preserving schema keys and error fields.
pub fn fold_json_str(raw: &str, options: &JsonFoldOptions) -> Result<String, String> {
    let parsed: Value = serde_json::from_str(raw).map_err(|e| format!("invalid json: {e}"))?;
    let folded = fold_value(&parsed, 0, options);
    serde_json::to_string_pretty(&folded).map_err(|e| format!("json serialize error: {e}"))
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
}
