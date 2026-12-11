//! The error answer as the reference's client decodes it, added to the
//! JSON-RPC error object: `isError`, `name` (and `parameter` where the
//! refusal names one), read by `WalletErrorFromJson`
//! (`wallet-toolbox/src/sdk/WalletErrorFromJson.ts` at ts-stack 57c5f13).
//! The members every caller reads today (`code`, `message`, `data`) are
//! pinned byte for byte, each as it serializes on the wire.

use rust_wallet_infra::door::errors::rpc_error;
use rust_wallet_infra::door::policy::check_request;
use rust_wallet_infra::error::Error;
use rust_wallet_infra::json_rpc::JsonRpcError;
use serde_json::{json, Value};

/// The members of `answer.error`, each as its wire bytes.
fn members(answer: &Value) -> Vec<(String, String)> {
    answer["error"]
        .as_object()
        .expect("an error object")
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::to_string(v).unwrap()))
        .collect()
}

fn member(answer: &Value, key: &str) -> Option<String> {
    members(answer)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// The existing members unchanged, and the added ones as named.
fn pinned(answer: &Value, code: &str, message: &str, data: Option<&str>, name: &str) {
    assert_eq!(member(answer, "code").as_deref(), Some(code));
    assert_eq!(member(answer, "message").as_deref(), Some(message));
    assert_eq!(member(answer, "data").as_deref(), data);
    assert_eq!(member(answer, "isError").as_deref(), Some("true"));
    assert_eq!(
        member(answer, "name").as_deref(),
        Some(format!("\"{name}\"").as_str())
    );
    let known = ["code", "message", "data", "isError", "name", "parameter"];
    for (k, _) in members(answer) {
        assert!(known.contains(&k.as_str()), "an unexpected member {k}");
    }
}

const TXID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

#[test]
fn input_unavailable_keeps_its_members_for_each_reason() {
    let texts = [
        "outpoint not tracked by storage for this user",
        "already spent or locked by another action",
        "not spendable (spendable=0 — spent externally, relinquished, or never confirmed spendable)",
        "source transaction status 'failed' is not spendable (need completed/unproven/nosend/sending)",
    ];
    for reason in [
        "unknown",
        "heldByAction",
        "spent",
        "sourceFailed",
        "sourcePending",
    ] {
        for text in texts {
            let message = format!("createAction: explicit input {TXID}.0 is unavailable ({text})");
            let data = json!({"code": "ERR_INPUT_UNAVAILABLE", "outpoint": format!("{TXID}.0"), "reason": reason});
            let answer = rpc_error(
                json!(4),
                &Error::Refused {
                    message: message.clone(),
                    data,
                },
            );
            pinned(
                &answer,
                "-32602",
                &serde_json::to_string(&message).unwrap(),
                Some(&format!(
                    r#"{{"code":"ERR_INPUT_UNAVAILABLE","outpoint":"{TXID}.0","reason":"{reason}"}}"#
                )),
                "WERR_INVALID_PARAMETER",
            );
            assert_eq!(member(&answer, "parameter"), Some(format!("\"{TXID}.0\"")));
            assert_eq!(answer["id"], 4);
            assert_eq!(answer["jsonrpc"], "2.0");
        }
    }
}

#[test]
fn tx_refused_keeps_its_members_for_each_refusal() {
    for (refusal, message) in [
        ("doubleSpend", "rejected by network (double-spend)"),
        ("invalidTx", "rejected by network (invalid tx)"),
        ("aborted", "the transaction was aborted"),
        ("unrecorded", "Broadcast failed"),
    ] {
        let answer = rpc_error(
            json!("r-7"),
            &Error::Refused {
                message: message.to_string(),
                data: json!({"code": "ERR_TX_REFUSED", "txid": TXID, "refusal": refusal}),
            },
        );
        pinned(
            &answer,
            "-32602",
            &format!("\"{message}\""),
            Some(&format!(
                r#"{{"code":"ERR_TX_REFUSED","refusal":"{refusal}","txid":"{TXID}"}}"#
            )),
            "WERR_INVALID_PARAMETER",
        );
        assert_eq!(member(&answer, "parameter").as_deref(), Some("\"tx\""));
        assert_eq!(answer["id"], "r-7");
    }
}

#[test]
fn each_error_kind_carries_the_references_name() {
    let cases: [(Error, &str, &str); 5] = [
        (
            Error::ValidationError("missing identityKey".into()),
            "-32602",
            "WERR_INVALID_PARAMETER",
        ),
        (
            Error::NotFound("Transaction not found".into()),
            "-32001",
            "WERR_INVALID_PARAMETER",
        ),
        (
            Error::DatabaseError("D1_ERROR".into()),
            "-32603",
            "WERR_INTERNAL",
        ),
        (Error::InternalError("R2".into()), "-32603", "WERR_INTERNAL"),
        (
            Error::PaymentSize {
                size: Some(614_401),
                budget: 614_400,
            },
            "-32602",
            "WERR_INVALID_PARAMETER",
        ),
    ];
    for (e, code, name) in cases {
        let answer = rpc_error(json!(1), &e);
        assert_eq!(member(&answer, "code").as_deref(), Some(code));
        assert_eq!(answer["error"]["isError"], true);
        assert_eq!(answer["error"]["name"], name);
    }
    // A collapsed fault keeps the reference's stable text.
    let answer = rpc_error(json!(1), &Error::DatabaseError("D1_ERROR: secret".into()));
    assert_eq!(
        answer["error"]["message"],
        "An internal error has occurred."
    );
    assert!(!answer.to_string().contains("secret"));
    // The payment figure's data is unchanged and the refusal names the tx.
    let answer = rpc_error(
        json!(1),
        &Error::PaymentSize {
            size: Some(614_401),
            budget: 614_400,
        },
    );
    assert_eq!(
        member(&answer, "data").as_deref(),
        Some(r#"{"budget":614400,"code":"ERR_PAYMENT_SIZE","size":614401}"#)
    );
    assert_eq!(answer["error"]["parameter"], "tx");
}

#[test]
fn the_dispatch_and_door_errors_carry_a_name() {
    let v = |e: JsonRpcError| serde_json::to_value(e).unwrap();
    let nf = v(JsonRpcError::method_not_found(json!(2), "nope"));
    assert_eq!(nf["error"]["code"], -32601);
    assert_eq!(nf["error"]["message"], "Method not found: nope");
    assert_eq!(nf["error"]["name"], "WERR_NOT_IMPLEMENTED");
    assert_eq!(nf["error"]["isError"], true);
    let pe = v(JsonRpcError::parse_error());
    assert_eq!(pe["error"]["code"], -32700);
    assert_eq!(pe["error"]["message"], "Parse error");
    assert_eq!(pe["error"]["name"], "WERR_BAD_REQUEST");
    // A budget refused at the door.
    let r = check_request(
        "listOutputs",
        &json!([{}, {"limit": 1001}]),
        "02aa",
        &json!(3),
    )
    .unwrap_err();
    assert_eq!(r.status, 200);
    assert_eq!(r.body["error"]["code"], -32602);
    assert_eq!(r.body["error"]["name"], "WERR_INVALID_PARAMETER");
    assert_eq!(r.body["error"]["isError"], true);
}

/// The one call that takes an identity from its arguments, `findOrInsertUser`,
/// with another key: refused as the reference refuses it, HTTP 200 and
/// `WERR_UNAUTHORIZED` "function may only access authenticated user."
/// (`StorageServer.ts:1335-1338`, sent by `sendRpcError` with status 200,
/// `:964-975`). Its existing `code`, `message` and `data` stay.
#[test]
fn find_or_insert_user_with_another_key_is_refused_as_the_reference() {
    for params in [json!(["02bb"]), json!({"identityKey": "02bb"})] {
        let r = check_request("findOrInsertUser", &params, "02aa", &json!(3)).unwrap_err();
        assert_eq!(r.status, 200);
        pinned(
            &r.body,
            "-32003",
            "\"function may only access authenticated user.\"",
            Some(r#"{"name":"WERR_UNAUTHORIZED"}"#),
            "WERR_UNAUTHORIZED",
        );
        assert_eq!(r.body["id"], 3);
    }
    assert!(check_request("findOrInsertUser", &json!(["02aa"]), "02aa", &json!(3)).is_ok());
}
