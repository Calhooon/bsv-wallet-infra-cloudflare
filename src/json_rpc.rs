//! JSON-RPC 2.0 request/response types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC 2.0 request.
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    pub id: Value,
}

/// JSON-RPC 2.0 error response.
#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub jsonrpc: &'static str,
    pub error: JsonRpcErrorBody,
    pub id: Value,
}

/// The error object: the JSON-RPC members every caller reads (`code`,
/// `message`, `data`), and beside them the members the reference's client
/// decodes as its `WalletError` (`isError`, `name`, and `parameter` where the
/// refusal names one: `WalletErrorFromJson.ts` at ts-stack 57c5f13).
#[derive(Debug, Serialize)]
pub struct JsonRpcErrorBody {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(rename = "isError", skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

// Standard JSON-RPC error codes
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

/// The reference's `WalletError` name for an error answered under `code`:
/// a request that is not JSON-RPC is `WERR_BAD_REQUEST`, an unknown method
/// `WERR_NOT_IMPLEMENTED`, a refused argument (and a thing it names that is
/// not here, -32001) `WERR_INVALID_PARAMETER`, a collapsed fault
/// `WERR_INTERNAL`, another user's identity (-32003) `WERR_UNAUTHORIZED`.
/// Any other code (a full store's -32004; the response bound's -32005,
/// answered 413 as the reference answers it, with no name) carries none.
pub fn wallet_error_name(code: i32) -> Option<&'static str> {
    match code {
        PARSE_ERROR | INVALID_REQUEST => Some("WERR_BAD_REQUEST"),
        METHOD_NOT_FOUND => Some("WERR_NOT_IMPLEMENTED"),
        INVALID_PARAMS | -32001 => Some("WERR_INVALID_PARAMETER"),
        INTERNAL_ERROR => Some("WERR_INTERNAL"),
        -32003 => Some("WERR_UNAUTHORIZED"),
        _ => None,
    }
}

/// The success response's text, `{"id":…,"jsonrpc":"2.0","result":…}`:
/// the members in key order, as every answer has written them, `result`
/// written from its own type straight into the text
/// (`crate::json_text`). Every method answers through it.
pub fn success_text<T: Serialize + ?Sized>(
    id: &Value,
    result: &T,
) -> Result<String, serde_json::Error> {
    let mut out = Vec::new();
    out.extend_from_slice(b"{\"id\":");
    crate::json_text::write(&mut out, id)?;
    out.extend_from_slice(b",\"jsonrpc\":\"2.0\",\"result\":");
    crate::json_text::write(&mut out, result)?;
    out.push(b'}');
    Ok(crate::json_text::utf8(out))
}

/// A response's text as the JSON the signing layer writes, borrowed, not
/// copied (it writes it as it stands).
pub fn raw(text: &str) -> Result<&serde_json::value::RawValue, serde_json::Error> {
    serde_json::from_str(text)
}

impl JsonRpcError {
    pub fn new(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            error: JsonRpcErrorBody {
                code,
                message: message.into(),
                data: None,
                is_error: wallet_error_name(code).map(|_| true),
                name: wallet_error_name(code),
                parameter: None,
            },
            id,
        }
    }

    pub fn method_not_found(id: Value, method: &str) -> Self {
        Self::new(
            id,
            METHOD_NOT_FOUND,
            format!("Method not found: {}", method),
        )
    }

    pub fn invalid_params(id: Value, msg: impl Into<String>) -> Self {
        Self::new(id, INVALID_PARAMS, msg)
    }

    pub fn internal_error(id: Value, msg: impl Into<String>) -> Self {
        Self::new(id, INTERNAL_ERROR, msg)
    }

    pub fn parse_error() -> Self {
        Self::new(Value::Null, PARSE_ERROR, "Parse error")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // =========================================================================
    // JsonRpcRequest deserialization
    // =========================================================================

    #[test]
    fn deserialize_request_with_object_params() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "listOutputs",
            "params": {"basket": "default"},
            "id": 1
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.jsonrpc, "2.0");
        assert_eq!(req.method, "listOutputs");
        assert_eq!(req.params, json!({"basket": "default"}));
        assert_eq!(req.id, json!(1));
    }

    #[test]
    fn deserialize_request_with_array_params() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "findOrInsertUser",
            "params": ["identity_key_abc"],
            "id": "req-1"
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.method, "findOrInsertUser");
        assert_eq!(req.params, json!(["identity_key_abc"]));
        assert_eq!(req.id, json!("req-1"));
    }

    #[test]
    fn deserialize_request_without_params_defaults_to_null() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "makeAvailable",
            "id": 42
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.params, Value::Null);
    }

    #[test]
    fn deserialize_request_with_null_params() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "makeAvailable",
            "params": null,
            "id": 1
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.params, Value::Null);
    }

    #[test]
    fn deserialize_request_with_null_id() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "test",
            "id": null
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.id, Value::Null);
    }

    #[test]
    fn deserialize_request_with_string_id() {
        let raw = json!({
            "jsonrpc": "2.0",
            "method": "test",
            "id": "uuid-abc-123"
        });
        let req: JsonRpcRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(req.id, json!("uuid-abc-123"));
    }

    // =========================================================================
    // The success response's text
    // =========================================================================

    fn success(id: Value, result: Value) -> Value {
        serde_json::from_str(&success_text(&id, &result).unwrap()).unwrap()
    }

    #[test]
    fn serialize_success_response() {
        let val = success(json!(1), json!({"status": "ok"}));
        assert_eq!(val["jsonrpc"], "2.0");
        assert_eq!(val["result"]["status"], "ok");
        assert_eq!(val["id"], 1);
        // Success responses must not have an "error" field.
        assert!(val.get("error").is_none());
    }

    #[test]
    fn serialize_success_response_with_null_result() {
        let val = success(json!(2), Value::Null);
        assert_eq!(val["result"], Value::Null);
        assert_eq!(val["id"], 2);
    }

    #[test]
    fn serialize_success_response_with_string_id() {
        let val = success(json!("req-99"), json!(true));
        assert_eq!(val["id"], "req-99");
    }

    /// The envelope's text is the one written before 0.8.1, when the
    /// response was a JSON value first: its members in key order, with
    /// those of the id and the result.
    #[test]
    fn the_success_text_is_the_one_written_before() {
        for (id, result) in [
            (
                json!(1),
                json!({"status": "ok", "b": [1, {"z": 0, "a": null}]}),
            ),
            (json!("x"), Value::Null),
            (json!({"k": 2, "j": 1}), json!([255, 0, 9])),
        ] {
            let before = serde_json::to_string(
                &json!({"jsonrpc": "2.0", "result": result.clone(), "id": id.clone()}),
            )
            .unwrap();
            assert_eq!(success_text(&id, &result).unwrap(), before);
            assert_eq!(raw(&before).unwrap().get(), before);
        }
    }

    /// Each of the five texts below, read as raw JSON, is written by
    /// `serde_json`'s writer (the signing layer's) as the same bytes: its
    /// member order, spacing, escapes and numbers as they stand.
    #[test]
    fn these_texts_read_as_raw_json_are_written_as_the_same_bytes() {
        let answer = success_text(
            &json!("x"),
            &json!({"b": [255, 0, 0.1, 1e300], "a": "quote \" tab \t é 𝄞 </script>", "n": null}),
        )
        .unwrap();
        let spaced = r#"{"z" : 1.50, "a":[ 1E2,-0, "\u00e9\/" ],"z":{ } }"#;
        for text in [answer.as_str(), spaced, "[]", "\"s\"", "null"] {
            let held = raw(text).unwrap();
            assert_eq!(held.get(), text);
            assert_eq!(serde_json::to_vec(&held).unwrap(), text.as_bytes());
        }
    }

    // =========================================================================
    // JsonRpcError serialization
    // =========================================================================

    #[test]
    fn serialize_error_response() {
        let err = JsonRpcError::new(json!(5), -32602, "Invalid params");
        let val = serde_json::to_value(&err).unwrap();
        assert_eq!(val["jsonrpc"], "2.0");
        assert_eq!(val["error"]["code"], -32602);
        assert_eq!(val["error"]["message"], "Invalid params");
        assert_eq!(val["id"], 5);
        // data should be absent when None.
        assert!(val["error"].get("data").is_none());
    }

    #[test]
    fn method_not_found_error() {
        let err = JsonRpcError::method_not_found(json!(10), "unknownMethod");
        let val = serde_json::to_value(&err).unwrap();
        assert_eq!(val["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(val["error"]["message"], "Method not found: unknownMethod");
        assert_eq!(val["id"], 10);
    }

    #[test]
    fn invalid_params_error() {
        let err = JsonRpcError::invalid_params(json!(11), "missing basket field");
        let val = serde_json::to_value(&err).unwrap();
        assert_eq!(val["error"]["code"], INVALID_PARAMS);
        assert_eq!(val["error"]["message"], "missing basket field");
    }

    #[test]
    fn internal_error_construction() {
        let err = JsonRpcError::internal_error(json!(12), "database timeout");
        let val = serde_json::to_value(&err).unwrap();
        assert_eq!(val["error"]["code"], INTERNAL_ERROR);
        assert_eq!(val["error"]["message"], "database timeout");
    }

    #[test]
    fn parse_error_has_null_id() {
        let err = JsonRpcError::parse_error();
        let val = serde_json::to_value(&err).unwrap();
        assert_eq!(val["error"]["code"], PARSE_ERROR);
        assert_eq!(val["error"]["message"], "Parse error");
        assert_eq!(val["id"], Value::Null);
    }

    // =========================================================================
    // Error code constants
    // =========================================================================

    #[test]
    fn error_code_constants() {
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(INVALID_REQUEST, -32600);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(INTERNAL_ERROR, -32603);
    }

    // =========================================================================
    // JsonRpcErrorBody data field skipped when None
    // =========================================================================

    #[test]
    fn error_body_data_skipped_when_none() {
        let body = JsonRpcErrorBody {
            code: -32602,
            message: "test".to_string(),
            data: None,
            is_error: None,
            name: None,
            parameter: None,
        };
        let val = serde_json::to_value(&body).unwrap();
        assert!(val.get("data").is_none());
    }

    #[test]
    fn error_body_data_present_when_some() {
        let body = JsonRpcErrorBody {
            code: -32603,
            message: "test".to_string(),
            data: Some(json!({"detail": "extra info"})),
            is_error: None,
            name: None,
            parameter: None,
        };
        let val = serde_json::to_value(&body).unwrap();
        assert_eq!(val["data"]["detail"], "extra info");
    }
}
