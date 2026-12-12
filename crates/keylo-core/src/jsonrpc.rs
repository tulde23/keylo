//! The MCP server's wire format: JSON-RPC 2.0, one message per line on stdin. Parsing is kept here,
//! apart from the server (keylo-cli's mcp.rs), so it can be tested and fuzzed on its own.

use serde_json::Value;

/// The requests in one line: an object, or a batch (an array; anything in it but objects is
/// dropped). None when the line isn't JSON (answered with a parse error); an empty list for other
/// JSON (a number, a string), which gets no answer.
pub fn requests(line: &str) -> Option<Vec<Value>> {
    let message: Value = serde_json::from_str(line).ok()?;
    Some(match message {
        Value::Array(batch) => batch.into_iter().filter(Value::is_object).collect(),
        Value::Object(_) => vec![message],
        _ => vec![],
    })
}

/// A request's id (None: a notification, which gets no answer), method ("" when missing or not a
/// string) and params (`null` when missing).
pub fn parts(request: &Value) -> (Option<Value>, &str, Value) {
    let id = request.get("id").cloned();
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    (id, method, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_become_requests() {
        assert!(requests("{").is_none());
        assert!(requests("").is_none());
        assert_eq!(requests("3").unwrap().len(), 0);
        assert_eq!(requests(r#"[{"id":1},2,"x",{"id":2}]"#).unwrap().len(), 2);
        let r = requests(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#).unwrap();
        let (id, method, params) = parts(&r[0]);
        assert_eq!((id, method, params), (Some(Value::from(7)), "tools/list", Value::Null));
        let odd = serde_json::json!({ "method": 5 });
        let (id, method, _) = parts(&odd);
        assert_eq!((id, method), (None, ""));
    }
}
