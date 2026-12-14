// theme-lint: 0
//! JSON-RPC 2.0 messages and the MCP stdio framing.
//!
//! The MCP stdio transport (and zword-mcp, which uses rmcp) frames every
//! message as one line of UTF-8 JSON terminated by `\n`. Messages never
//! contain a raw newline: JSON escapes newlines inside strings. This module
//! encodes outgoing requests and notifications and classifies incoming lines;
//! it does no I/O, so it is unit-tested directly.

use serde_json::{Value, json};

/// The protocol revision the client asks for. The server answers with the
/// revision it agrees to, which the client records but does not depend on.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Encode a request as one framed line (including the trailing newline).
pub fn encode_request(id: u64, method: &str, params: Value) -> String {
    let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    frame(&message)
}

/// Encode a notification (no id, no reply) as one framed line.
pub fn encode_notification(method: &str, params: Option<Value>) -> String {
    let mut message = json!({"jsonrpc": "2.0", "method": method});
    if let Some(params) = params {
        message["params"] = params;
    }
    frame(&message)
}

fn frame(message: &Value) -> String {
    // serde_json never emits a raw newline for compact output.
    let mut line = message.to_string();
    line.push('\n');
    line
}

/// An error object from a JSON-RPC error response.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JSON-RPC error {}: {}", self.code, self.message)
    }
}

/// One decoded incoming line.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    /// A reply to one of our requests.
    Response {
        id: u64,
        result: Result<Value, RpcError>,
    },
    /// A server-initiated notification (logging, progress, list changes).
    Notification { method: String, params: Value },
    /// A server-initiated request (for example `ping`). The client must
    /// answer it; see [`encode_response`].
    Request {
        id: Value,
        method: String,
        params: Value,
    },
}

/// Decode one framed line. Blank lines yield `Ok(None)`.
pub fn decode_line(line: &str) -> Result<Option<Incoming>, String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    let value: Value =
        serde_json::from_str(line).map_err(|e| format!("invalid JSON from server: {e}"))?;
    let Some(object) = value.as_object() else {
        return Err("server message is not a JSON object".into());
    };
    let method = object.get("method").and_then(Value::as_str);
    let id = object.get("id");
    match (method, id) {
        (Some(method), Some(id)) if !id.is_null() => Ok(Some(Incoming::Request {
            id: id.clone(),
            method: method.to_string(),
            params: object.get("params").cloned().unwrap_or(Value::Null),
        })),
        (Some(method), _) => Ok(Some(Incoming::Notification {
            method: method.to_string(),
            params: object.get("params").cloned().unwrap_or(Value::Null),
        })),
        (None, Some(id)) => {
            let id = id
                .as_u64()
                .or_else(|| id.as_str().and_then(|s| s.parse().ok()))
                .ok_or_else(|| format!("response id is not a client id: {id}"))?;
            let result = if let Some(error) = object.get("error") {
                Err(RpcError {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                        .to_string(),
                    data: error.get("data").cloned(),
                })
            } else {
                Ok(object.get("result").cloned().unwrap_or(Value::Null))
            };
            Ok(Some(Incoming::Response { id, result }))
        }
        (None, None) => Err("server message has neither method nor id".into()),
    }
}

/// Encode a successful reply to a server-initiated request.
pub fn encode_response(id: &Value, result: Value) -> String {
    frame(&json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// Encode an error reply to a server-initiated request we do not support.
pub fn encode_error_response(id: &Value, code: i64, message: &str) -> String {
    frame(&json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}))
}

/// The `initialize` request parameters this client sends.
/// The session views beyond the original eleven that this GUI can show.
/// Declared so a server sends them in `show_in_gui`; an older server
/// ignores the declaration.
pub const EXTRA_SESSION_VIEWS: [&str; 3] = ["overview", "search", "bookmarks"];

pub fn initialize_params(client_version: &str) -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {
            "experimental": {"zword/session": {"views": EXTRA_SESSION_VIEWS}},
        },
        "clientInfo": {"name": "zword-gui", "version": client_version},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_declares_the_binary_wide_views() {
        let params = initialize_params("1.2.3");
        assert_eq!(
            params["capabilities"]["experimental"]["zword/session"]["views"],
            json!(["overview", "search", "bookmarks"])
        );
        assert_eq!(params["clientInfo"]["version"], "1.2.3");
    }

    #[test]
    fn request_is_one_line_with_newline() {
        let line = encode_request(
            7,
            "tools/call",
            json!({"name": "x", "arguments": {"a": "b\nc"}}),
        );
        assert!(line.ends_with('\n'));
        assert_eq!(
            line.matches('\n').count(),
            1,
            "embedded newline must be escaped"
        );
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 7);
        assert_eq!(value["method"], "tools/call");
        assert_eq!(value["params"]["arguments"]["a"], "b\nc");
    }

    #[test]
    fn notification_has_no_id() {
        let line = encode_notification("notifications/initialized", None);
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert!(value.get("id").is_none());
        assert!(value.get("params").is_none());
        let line = encode_notification("notifications/cancelled", Some(json!({"requestId": 3})));
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["params"]["requestId"], 3);
    }

    #[test]
    fn decodes_success_and_error_responses() {
        let ok = decode_line(r#"{"jsonrpc":"2.0","id":4,"result":{"x":1}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            ok,
            Incoming::Response {
                id: 4,
                result: Ok(json!({"x": 1}))
            }
        );
        let err = decode_line(
            r#"{"jsonrpc":"2.0","id":"5","error":{"code":-32602,"message":"bad params"}}"#,
        )
        .unwrap()
        .unwrap();
        match err {
            Incoming::Response { id, result } => {
                assert_eq!(id, 5);
                let e = result.unwrap_err();
                assert_eq!(e.code, -32602);
                assert_eq!(e.message, "bad params");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn decodes_server_notifications_and_requests() {
        let n = decode_line(
            r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info"}}"#,
        )
        .unwrap()
        .unwrap();
        assert!(
            matches!(n, Incoming::Notification { ref method, .. } if method == "notifications/message")
        );
        let r = decode_line(r#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#)
            .unwrap()
            .unwrap();
        assert!(matches!(r, Incoming::Request { ref method, .. } if method == "ping"));
    }

    #[test]
    fn blank_and_bad_lines() {
        assert_eq!(decode_line("   \r").unwrap(), None);
        assert!(decode_line("not json").is_err());
        assert!(decode_line("[1,2]").is_err());
        assert!(decode_line(r#"{"jsonrpc":"2.0"}"#).is_err());
    }

    #[test]
    fn response_to_server_request_echoes_id() {
        let line = encode_response(&json!("abc"), json!({}));
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["id"], "abc");
        let line = encode_error_response(&json!(9), -32601, "method not found");
        let value: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["error"]["code"], -32601);
    }
}
