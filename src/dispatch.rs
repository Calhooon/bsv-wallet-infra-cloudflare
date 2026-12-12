//! JSON-RPC method dispatch.
//!
//! Routes incoming JSON-RPC method calls to the appropriate StorageD1 method.
//! Phase 1: makeAvailable, migrate, findOrInsertUser, internalizeAction.
//! Phase 2: listOutputs, listActions.
//! Phase 3: abortAction, createAction, processAction, updateTransactionStatusAfterBroadcast.
//! Phase 4: reviewStatus (monitor sync).
//!
//! Params format: The toolbox StorageClient sends positional params (JSON arrays)
//! while the x402 skill sends named params (JSON objects). Handlers accept both.

use serde_json::Value;

use crate::error::Error;
use crate::json_rpc::{JsonRpcError, JsonRpcResponse};
use crate::storage::certificates::{InsertCertificateArgs, RelinquishCertificateArgs};
use crate::storage::readers::{
    GetAnalyticsSummaryArgs, GetBalanceArgs, ListActionsArgs, ListOutputsArgs,
};
use crate::storage::relinquish_output::RelinquishOutputArgs;
use crate::storage::reserve_outputs::{ReserveOutputsArgs, UnreserveOutputsArgs};
use crate::storage::StorageD1;
use crate::types::{AuthId, FindCertificatesArgs};

use bsv_sdk::wallet::{AbortActionArgs, CreateActionArgs};

use crate::beef_at_rest::InternalizeParams;

use crate::types::StorageProcessActionArgs;

/// Extract the actual args from params, handling both positional and named formats.
///
/// - Toolbox StorageClient sends: `[auth, args]` for auth'd methods, `[arg]` for others
/// - x402 skill / direct callers send: `{field: value}` (object)
///
/// For auth'd methods (listOutputs, listActions, internalizeAction):
///   - If array with 2+ elements: return index 1 (index 0 is auth, ignored — we use BRC-31)
///   - If array with 1 element: return index 0
///   - If object: return as-is
///
/// For non-auth'd methods (findOrInsertUser, migrate):
///   - If array with 1+ elements: return index 0
///   - If object: return as-is
pub(crate) fn extract_args(params: &Value, auth_method: bool) -> Value {
    match params {
        Value::Array(arr) => {
            if auth_method && arr.len() >= 2 {
                arr[1].clone()
            } else if !arr.is_empty() {
                arr[0].clone()
            } else {
                Value::Null
            }
        }
        _ => params.clone(),
    }
}

/// Dispatch a JSON-RPC method call.
///
/// The `auth` parameter is the authenticated identity from BRC-31.
/// Some methods require auth (most do), some don't (makeAvailable, migrate).
pub async fn dispatch<B: crate::services::BroadcastService + crate::services::ProofService>(
    storage: &mut StorageD1<'_, B>,
    method: &str,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Value {
    let result = match method {
        // Phase 1: Core methods
        "makeAvailable" | "getSettings" => handle_make_available(storage, id.clone()).await,
        "migrate" => handle_migrate(storage, id.clone()).await,
        "getCapabilities" => {
            Ok(serde_json::to_value(JsonRpcResponse::success(id.clone(), capabilities())).unwrap())
        }
        // Answered null, destroying nothing, as the reference ignores it
        // (`StorageServer.ts:1329-1331` at ts-stack 57c5f13).
        "destroy" => {
            Ok(serde_json::to_value(JsonRpcResponse::success(id.clone(), Value::Null)).unwrap())
        }
        "findOrInsertUser" => handle_find_or_insert_user(storage, params, id.clone()).await,
        "internalizeAction" => handle_internalize_action(storage, params, id.clone(), auth).await,

        // Phase 2: Reader methods
        "listOutputs" => handle_list_outputs(storage, params, id.clone(), auth).await,
        "listActions" => handle_list_actions(storage, params, id.clone(), auth).await,
        "findProvenTxReqs" => handle_find_proven_tx_reqs(storage, params, id.clone(), auth).await,
        "getBalance" => handle_get_balance(storage, params, id.clone(), auth).await,
        "getAnalyticsSummary" => {
            handle_get_analytics_summary(storage, params, id.clone(), auth).await
        }
        // btc-relay #2 (additive): raw tx + BRC-74 proof as stored — lets
        // consumers anchor internalize BEEFs without an overlay dependency.
        "getBeefForTxid" => handle_get_beef_for_txid(storage, params, id.clone(), auth).await,

        // Phase 3: Heavy writers
        "abortAction" => handle_abort_action(storage, params, id.clone(), auth).await,
        "createAction" => handle_create_action(storage, params, id.clone(), auth).await,
        "processAction" => handle_process_action(storage, params, id.clone(), auth).await,
        "updateTransactionStatusAfterBroadcast" => {
            handle_update_tx_status(storage, params, id.clone(), auth).await
        }

        // Certificate CRUD
        "listCertificates" => handle_list_certificates(storage, params, id.clone(), auth).await,
        "insertCertificate" => handle_insert_certificate(storage, params, id.clone(), auth).await,
        "insertCertificateAuth" => {
            handle_insert_certificate_auth(storage, params, id.clone(), auth).await
        }
        "relinquishCertificate" => {
            handle_relinquish_certificate(storage, params, id.clone(), auth).await
        }

        // Output management
        "relinquishOutput" => handle_relinquish_output(storage, params, id.clone(), auth).await,
        "reserveOutputs" => handle_reserve_outputs(storage, params, id.clone(), auth).await,
        "unreserveOutputs" => handle_unreserve_outputs(storage, params, id.clone(), auth).await,

        // Phase 4: Monitor
        "reviewStatus" => handle_review_status(storage, id.clone(), auth).await,

        // Transaction token stubs (D1 doesn't use real transactions)
        "beginStorageTransaction" => Ok(serde_json::to_value(JsonRpcResponse::success(
            id.clone(),
            serde_json::json!({ "token": 0 }),
        ))
        .unwrap()),
        "commitStorageTransaction" => {
            Ok(serde_json::to_value(JsonRpcResponse::success(id.clone(), Value::Null)).unwrap())
        }
        "rollbackStorageTransaction" => {
            Ok(serde_json::to_value(JsonRpcResponse::success(id.clone(), Value::Null)).unwrap())
        }

        // Not yet implemented
        _ => {
            return serde_json::to_value(JsonRpcError::method_not_found(id, method)).unwrap();
        }
    };

    // A fault's own text goes to the log, never to the wire (#22, door::errors).
    match result {
        Ok(val) => val,
        Err(e) => {
            if let Error::PaymentSize { size, budget } = &e {
                let identity_key = auth.map_or("none", |a| a.identity_key.as_str());
                crate::door::payment::log(*size, *budget, identity_key);
            }
            crate::door::errors::rpc_error(id, &e)
        }
    }
}

// =============================================================================
// Handlers
// =============================================================================

async fn handle_find_proven_tx_reqs<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth
        .ok_or_else(|| Error::ValidationError("findProvenTxReqs requires authentication".into()))?;
    let (user_id, _) = storage.resolve_auth(auth).await?;
    let args = serde_json::from_value(extract_args(&params, true))?;
    let rows = storage.find_proven_tx_reqs(user_id, args).await?;
    Ok(serde_json::to_value(JsonRpcResponse::success(
        id,
        serde_json::to_value(rows)?,
    ))?)
}

/// The chain a stored `chain` is answered as: a stored `mainnet` is the
/// reference's `main`; every other value is answered as stored.
pub fn answered_chain(chain: &str) -> &str {
    match chain {
        "mainnet" => "main",
        other => other,
    }
}

/// The settings row as `makeAvailable`, `getSettings` and `migrate` answer
/// it, with no write: the owner's ruling of 2026-12-09, no migration. The
/// reference's client refuses a `chain` outside `main`, `test`, `stn`, `ttn`,
/// `tstn`, `regtest` and a `dbtype` outside `SQLite`, `MySQL`, `Postgres`,
/// `IndexedDB` (`StorageClientBase.ts:355-369` at ts-stack 57c5f13), so a
/// stored `mainnet` is answered `main` and a stored `D1` (SQLite) `SQLite`;
/// every other stored value is answered as stored. The dates stay
/// `createdAt` and `updatedAt`, which this estate's toolbox requires; the
/// reference's `created_at` and `updated_at` are not added beside them: that
/// toolbox reads `createdAt` under the alias `created_at`, and the two
/// together are a duplicate field it refuses, while the reference's client
/// checks them only when present (`StorageClientBase.ts:375-383`).
pub fn settings_answer(settings: &crate::entities::TableSettings) -> Result<Value, Error> {
    let mut answer = serde_json::to_value(settings)?;
    answer["chain"] = Value::from(answered_chain(&settings.chain));
    if settings.dbtype.as_deref() == Some("D1") {
        answer["dbtype"] = Value::from("SQLite");
    }
    Ok(answer)
}

/// A user as `findOrInsertUser` answers it. The reference writes a new
/// user's `activeStorage` as the store's own identity key
/// (`storage/StorageReaderWriter.ts:198` at ts-stack 57c5f13), and its
/// `WalletStorageManager` takes a store as active only when the two are
/// equal (`WalletStorageManager.ts:303-311`). A user is inserted with this
/// store's key since 0.8.0; one stored before with none (an empty text) is
/// answered with it, the row not rewritten. A user that names a store is
/// answered as stored.
pub fn user_answer(
    mut user: crate::entities::TableUser,
    store_identity_key: &str,
) -> Result<Value, Error> {
    if user
        .active_storage
        .as_deref()
        .unwrap_or_default()
        .is_empty()
    {
        user.active_storage = Some(store_identity_key.to_string());
    }
    Ok(serde_json::to_value(user)?)
}

/// `relinquishOutput`'s and `relinquishCertificate`'s answer: the number of
/// rows relinquished, 1 or 0, as the reference's storage answers them
/// (`StorageClientBase.ts:1584-1598` at ts-stack 57c5f13); the reference's
/// wallet takes anything but 1 as a failure (`walletResultGuards.ts:14-18`,
/// `Wallet.ts:938-939`), and this estate's toolbox reads the answer as an
/// integer. Before 0.8.0 it was `{"relinquished": bool}`.
pub fn relinquish_answer(relinquished: bool) -> Value {
    Value::from(u8::from(relinquished))
}

/// `createAction`'s answer with each input's script type also under `type`,
/// the reference's name for it (`StorageCreateTransactionSdkInput.type`; the
/// reference's signer refuses a storage input whose `type` is not `P2PKH`,
/// `buildSignableTransaction.ts:145-150` at ts-stack 57c5f13). `inputType`,
/// the name this estate's toolbox reads, stays.
pub fn with_input_type(mut answer: Value) -> Value {
    if let Some(inputs) = answer.get_mut("inputs").and_then(Value::as_array_mut) {
        for input in inputs {
            if let Some(kind) = input.get("inputType").cloned() {
                input["type"] = kind;
            }
        }
    }
    answer
}

/// Whether a `createAction` request asks for each input's source
/// transaction: `isSignAction` and `includeAllSourceTransactions` both
/// `true`, as the reference's storage reads them
/// (`storage/methods/createAction.ts:526-528` at ts-stack 57c5f13). Any other
/// value of either, or its absence, asks for nothing, and the answer is as
/// before 0.8.0. The members are read from the named arguments; a positional
/// request has no place for them.
pub fn wants_source_transactions(args: &Value) -> bool {
    let yes = |member: &str| args.get(member) == Some(&Value::Bool(true));
    yes("isSignAction") && yes("includeAllSourceTransactions")
}

/// The largest response a filled `createAction` answer may make, 2 MiB, under
/// the response bound (`MAX_RESPONSE_BYTES`): every byte of a filled answer is
/// held as a JSON value until the response is written, and at this figure the
/// whole answer path stays under the request ceiling of the memory model
/// (`tests/beef_measure.rs`, `the_sign_later_answer_stays_under_the_ceiling`).
pub const MAX_FILLED_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

/// `createAction`'s answer with every input's `sourceTransaction` filled,
/// the raw transaction it spends, as the reference's storage fills it for a
/// wallet that signs later (`storage/methods/createAction.ts:526-537`); the
/// reference's signer needs it on every input
/// (`signer/methods/createAction.ts:270-277`). The bytes are taken from the
/// answer's own `inputBeef` and written as every byte member of this
/// server's answers is, an array of numbers.
///
/// All or none: when an input's transaction is not held whole in the input
/// BEEF, or when the filled answer, as the response `id` carries it, would
/// pass `MAX_FILLED_RESPONSE_BYTES`, the answer is returned unchanged, every
/// `sourceTransaction` `null`. The call is never refused for it.
///
/// The filled response's length is decided first, by arithmetic on the
/// answer's own length and each transaction's bytes; only then is anything
/// written, into the answer itself.
pub fn with_source_transactions(mut answer: Value, id: &Value) -> Value {
    use crate::door::bounds::json_len;
    let envelope = json_len(&crate::json_rpc::success_value(id.clone(), Value::Null)) - 4;
    let unfilled = envelope + json_len(&answer);
    if unfilled > MAX_FILLED_RESPONSE_BYTES {
        return answer;
    }
    let Some(beef) = input_beef(&answer) else {
        return answer;
    };
    let Some(raws) = source_transactions(&answer, &beef, unfilled) else {
        return answer;
    };
    if let Some(inputs) = answer.get_mut("inputs").and_then(Value::as_array_mut) {
        for (input, raw) in inputs.iter_mut().zip(raws) {
            input["sourceTransaction"] = Value::from(raw);
        }
    }
    answer
}

/// The answer's `inputBeef`, parsed when the measure admits it
/// (`crate::door::beef_measure`).
fn input_beef(answer: &Value) -> Option<bsv_sdk::transaction::Beef> {
    let bytes = answer
        .get("inputBeef")?
        .as_array()?
        .iter()
        .map(|n| n.as_u64().and_then(|n| u8::try_from(n).ok()))
        .collect::<Option<Vec<u8>>>()?;
    crate::door::beef_measure::admit_beef(&bytes).ok()?;
    bsv_sdk::transaction::Beef::from_binary(&bytes).ok()
}

/// Each input's source transaction, in the order of the inputs, when every
/// one is held whole in `beef` and the response filled with them (its length
/// unfilled `unfilled`) is within `MAX_FILLED_RESPONSE_BYTES`.
fn source_transactions<'b>(
    answer: &Value,
    beef: &'b bsv_sdk::transaction::Beef,
    unfilled: u64,
) -> Option<Vec<&'b [u8]>> {
    use crate::door::bounds::json_len;
    // `"sourceTransaction":`, and its comma, where an input has no such member.
    const MEMBER: u64 = 21;
    let inputs = answer.get("inputs")?.as_array()?;
    let mut filled = unfilled;
    let mut raws = Vec::with_capacity(inputs.len());
    for input in inputs {
        let txid = bsv_sdk::transaction::Txid::from_hex(input.get("sourceTxid")?.as_str()?).ok()?;
        let raw = beef.find_txid(txid)?.raw_tx()?;
        filled = match input.get("sourceTransaction") {
            Some(member) => filled.saturating_sub(json_len(member)),
            None => filled + MEMBER,
        }
        .saturating_add(bytes_json_len(raw));
        raws.push(raw);
    }
    (filled <= MAX_FILLED_RESPONSE_BYTES).then_some(raws)
}

/// The length of `bytes` written as a JSON array of numbers.
pub fn bytes_json_len(bytes: &[u8]) -> u64 {
    let digits: u64 = bytes
        .iter()
        .map(|b| match b {
            0..=9 => 1,
            10..=99 => 2,
            _ => 3,
        })
        .sum();
    2 + digits + (bytes.len() as u64).saturating_sub(1)
}

/// `createAction`'s response: the storage's result as JSON (each input's
/// script type also under `type`), its source transactions filled when the
/// request asks for them, in the success envelope. The result is moved
/// into the envelope, not copied.
pub fn create_action_answer(
    result: crate::types::StorageCreateActionResult,
    source_transactions: bool,
    id: Value,
) -> Result<Value, Error> {
    let mut answer = with_input_type(serde_json::to_value(&result)?);
    drop(result);
    if source_transactions {
        answer = with_source_transactions(answer, &id);
    }
    Ok(crate::json_rpc::success_value(id, answer))
}

/// `getCapabilities` per the reference's `StorageCapabilities` at ts-stack
/// 57c5f13 (`sdk/ActionBatch.interfaces.ts:13-55`): every member is optional
/// and its absence says the store does not offer it. This server offers none
/// of them (scheduled concurrent access, BRC-177 no-send expiry, action
/// batches), so the answer is empty.
pub fn capabilities() -> Value {
    serde_json::json!({})
}

async fn handle_make_available<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &mut StorageD1<'_, B>,
    id: Value,
) -> Result<Value, Error> {
    let settings = storage.make_available().await?;
    let result = settings_answer(&settings)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

/// `migrate` is answered without a write, as the reference ignores it
/// (`StorageServer.ts:1329-1331` at ts-stack 57c5f13): the chain as
/// `makeAvailable` answers it, or the refusal of a store the operator has not
/// initialized (README, "Bindings and settings").
async fn handle_migrate<B: crate::services::BroadcastService + crate::services::ProofService>(
    storage: &mut StorageD1<'_, B>,
    id: Value,
) -> Result<Value, Error> {
    let settings = storage.make_available().await?;
    Ok(serde_json::to_value(JsonRpcResponse::success(
        id,
        serde_json::json!(answered_chain(&settings.chain)),
    ))?)
}

async fn handle_find_or_insert_user<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
) -> Result<Value, Error> {
    let args = extract_args(&params, false);

    // Positional: ["identity_key"] → just a string
    // Named: {"identityKey": "..."}
    let identity_key = if let Some(s) = args.as_str() {
        s.to_string()
    } else {
        args.get("identityKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::ValidationError("missing identityKey".to_string()))?
            .to_string()
    };

    let (user, inserted) = storage.find_or_insert_user(&identity_key).await?;
    let user = match user.active_storage.as_deref() {
        Some(stored) if !stored.is_empty() => serde_json::to_value(&user)?,
        _ => user_answer(user, &storage.store_identity_key().await?)?,
    };
    let result = serde_json::json!({
        "user": user,
        "isNew": inserted,
    });
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

async fn handle_internalize_action<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("internalizeAction requires authentication".to_string())
    })?;

    // The BEEF inline (`tx`) or at rest (`beefAtRest`, NL-7): see
    // `crate::beef_at_rest::parse_internalize_params`. The arguments are read
    // first, and a reference that names more bytes than the payment figure is
    // refused here, before the caller's user is looked up or anything is
    // written (`crate::door::payment`); the storage function holds it again.
    let params = crate::beef_at_rest::parse_internalize_params(&params)?;
    if let InternalizeParams::AtRest { reference, .. } = &params {
        crate::door::payment::admit(reference.size, storage.payment_budget())?;
    }
    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let result = match params {
        InternalizeParams::Inline(args) => storage.internalize_action(user_id, args).await?,
        InternalizeParams::AtRest { reference, args } => {
            storage
                .internalize_action_at_rest(user_id, &auth.identity_key, args, reference)
                .await?
        }
    };
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_list_outputs<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth
        .ok_or_else(|| Error::ValidationError("listOutputs requires authentication".to_string()))?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: ListOutputsArgs = serde_json::from_value(args_val)?;
    let result = storage.list_outputs(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_list_actions<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth
        .ok_or_else(|| Error::ValidationError("listActions requires authentication".to_string()))?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: ListActionsArgs = serde_json::from_value(args_val)?;
    let result = storage.list_actions(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_get_balance<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth
        .ok_or_else(|| Error::ValidationError("getBalance requires authentication".to_string()))?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: GetBalanceArgs = serde_json::from_value(args_val)?;
    let result = storage.get_balance(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_get_analytics_summary<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("getAnalyticsSummary requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: GetAnalyticsSummaryArgs = serde_json::from_value(args_val)?;
    let result = storage.get_analytics_summary(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_get_beef_for_txid<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    // Auth gates the RPC; the lookup itself is not user-scoped (proofs are
    // public chain data — same posture as the monitor's proof plane).
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("getBeefForTxid requires authentication".to_string())
    })?;
    let _ = storage.resolve_auth(auth).await?;

    let args_val = extract_args(&params, true);
    let txid = args_val
        .get("txid")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| args_val.as_str().map(str::to_string))
        .ok_or_else(|| Error::ValidationError("getBeefForTxid: missing txid".to_string()))?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::ValidationError(
            "getBeefForTxid: txid must be 64 hex chars".to_string(),
        ));
    }

    let result = storage.get_beef_for_txid(&txid).await?;
    // Absence is an honest null, never an error — the caller decides what a
    // wallet-unknown txid means for it.
    let result_val = result.unwrap_or(Value::Null);
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

// =============================================================================
// Phase 3: Heavy writer handlers
// =============================================================================

async fn handle_abort_action<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth
        .ok_or_else(|| Error::ValidationError("abortAction requires authentication".to_string()))?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: AbortActionArgs = serde_json::from_value(args_val)?;
    let aborted = storage.abort_action(user_id, &args.reference).await?;
    let result = serde_json::json!({ "aborted": aborted });
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

async fn handle_create_action<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("createAction requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    // `options.namedInputsOnly`, read from the request itself.
    let named_inputs_only = named_inputs_only(&args_val)?;
    let source_transactions = wants_source_transactions(&args_val);
    let args = create_action_args(args_val)?;
    let result = storage
        .create_action(user_id, args, named_inputs_only)
        .await?;
    create_action_answer(result, source_transactions, id)
}

/// The typed arguments of a `createAction` request, its members whose wire
/// form differs between callers read in both forms.
///
/// `options.knownTxids` and `options.sendWith` name transactions as the
/// reference writes them (64 hex digits each) or as callers on bsv-rs 0.8
/// write them (an array of 32 byte numbers each, display order): an array is
/// rewritten to its hex text, and the library's type reads the text. This
/// server reads neither member's value; a malformed one is still refused.
///
/// `inputBEEF` is left out of the typed read: this server builds the input
/// BEEF itself and has never read the member under that name, so its value,
/// in any form, changes no answer.
///
/// The arguments are read named or positional (an array in the type's field
/// order: `inputBEEF` second, `options` eighth; within positional options,
/// `knownTxids` fourth and `sendWith` eighth).
pub fn create_action_args(mut args_val: Value) -> Result<CreateActionArgs, Error> {
    use crate::beef_at_rest::{member_mut, wire_bytes};
    // Named, the member is taken out; positional (the second place), its
    // place is left empty.
    match &mut args_val {
        Value::Object(args) => {
            args.remove("inputBEEF");
        }
        Value::Array(places) => {
            if let Some(place) = places.get_mut(1) {
                *place = Value::Null;
            }
        }
        _ => {}
    }
    if let Some(options) = member_mut(&mut args_val, "options", 7) {
        for (at_member, member) in [(3, "knownTxids"), (7, "sendWith")] {
            let ids = member_mut(options, member, at_member).and_then(Value::as_array_mut);
            for (at, id) in ids.into_iter().flatten().enumerate() {
                if id.is_array() {
                    let bytes = wire_bytes(&format!("options.{member}[{at}]"), id)?;
                    *id = Value::String(hex::encode(bytes));
                }
            }
        }
    }
    Ok(serde_json::from_value(args_val)?)
}

/// `options.namedInputsOnly` of a `createAction` request: absent or `null`
/// is `false`; any value but a boolean is refused.
pub(crate) fn named_inputs_only(args: &Value) -> Result<bool, Error> {
    match args.get("options").and_then(|o| o.get("namedInputsOnly")) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(Error::ValidationError(
            "createAction: options.namedInputsOnly must be a boolean".to_string(),
        )),
    }
}

async fn handle_process_action<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("processAction requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: StorageProcessActionArgs = serde_json::from_value(args_val)?;
    let result = storage.process_action(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_update_tx_status<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError(
            "updateTransactionStatusAfterBroadcast requires authentication".to_string(),
        )
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;

    // This method doesn't wrap params in [auth, args] like other methods.
    // Toolbox sends: params = [txid_string, success_bool] (bare array, no auth element)
    // Named: {"txid": "...", "success": true/false}
    let (txid, success) = if let Some(arr) = params.as_array() {
        let txid = arr
            .first()
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::ValidationError("missing txid".to_string()))?
            .to_string();
        let success = arr.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
        (txid, success)
    } else {
        let txid = params
            .get("txid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::ValidationError("missing txid".to_string()))?
            .to_string();
        let success = params
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        (txid, success)
    };

    // Additive write-path extension: [txid, bool, {notes: [...]}] or
    // {txid, success, notes: [...]}. The pinned toolbox's bool still works.
    let payload = params.as_array().and_then(|a| a.get(2)).unwrap_or(&params);
    let notes: Vec<Value> = match payload.get("notes") {
        Some(value) => serde_json::from_value(value.clone())?,
        None => Vec::new(),
    };
    storage
        .update_transaction_status_after_broadcast(user_id, &txid, success, &notes)
        .await?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, Value::Null)).unwrap())
}

// =============================================================================
// Phase 4: Monitor handlers
// =============================================================================

async fn handle_review_status<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let _auth = auth.ok_or_else(|| {
        Error::ValidationError("reviewStatus requires authentication".to_string())
    })?;

    // reviewStatus runs the same logic as the cron monitor's review_status task
    let count = crate::monitor::review_status(storage.db())
        .await
        .map_err(|e| Error::InternalError(e.to_string()))?;

    let result = serde_json::json!({ "status_synced": count });
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

// =============================================================================
// Certificate CRUD handlers
// =============================================================================

async fn handle_list_certificates<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("listCertificates requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: FindCertificatesArgs = serde_json::from_value(args_val)?;
    let result = storage.list_certificates(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

async fn handle_insert_certificate<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("insertCertificate requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: InsertCertificateArgs = serde_json::from_value(args_val)?;
    let result = storage.insert_certificate(user_id, args).await?;
    let result_val = serde_json::to_value(&result)?;
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result_val)).unwrap())
}

/// `insertCertificateAuth(auth, certificate)`, the reference's name for
/// `insertCertificate` (`StorageClientBase.ts:1451-1452` at ts-stack
/// 57c5f13): the same insert for the session's user, answered with the new
/// certificate's id, the number the reference's method returns.
async fn handle_insert_certificate_auth<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("insertCertificateAuth requires authentication".to_string())
    })?;
    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args: InsertCertificateArgs = serde_json::from_value(extract_args(&params, true))?;
    let result = storage.insert_certificate(user_id, args).await?;
    Ok(serde_json::to_value(JsonRpcResponse::success(
        id,
        serde_json::json!(result.certificate.certificate_id),
    ))?)
}

async fn handle_relinquish_certificate<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("relinquishCertificate requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: RelinquishCertificateArgs = serde_json::from_value(args_val)?;
    let relinquished = storage.relinquish_certificate(user_id, args).await?;
    let result = relinquish_answer(relinquished);
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

// =============================================================================
// Output management handlers
// =============================================================================

async fn handle_relinquish_output<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("relinquishOutput requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: RelinquishOutputArgs = serde_json::from_value(args_val)?;
    let relinquished = storage.relinquish_output(user_id, args).await?;
    let result = relinquish_answer(relinquished);
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

/// G1 — atomic UTXO reservation. Params: `[auth, {basket, outputs, ttlSeconds?}]`.
/// Result: `{"reserved": ["txid.vout", ...]}` — the sublist that transitioned
/// free → reserved. Already-reserved/spent/absent outpoints are skipped, not
/// an error. See `storage/reserve_outputs.rs` for the full semantics.
async fn handle_reserve_outputs<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("reserveOutputs requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: ReserveOutputsArgs = serde_json::from_value(args_val)?;
    let reserved = storage.reserve_outputs(user_id, args).await?;
    let result = serde_json::json!({ "reserved": reserved });
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

/// G1 — release reservations. Params: `[auth, {basket, outputs}]`.
/// Result: `{"unreserved": ["txid.vout", ...]}`. Idempotent.
async fn handle_unreserve_outputs<
    B: crate::services::BroadcastService + crate::services::ProofService,
>(
    storage: &StorageD1<'_, B>,
    params: Value,
    id: Value,
    auth: Option<&AuthId>,
) -> Result<Value, Error> {
    let auth = auth.ok_or_else(|| {
        Error::ValidationError("unreserveOutputs requires authentication".to_string())
    })?;

    let (user_id, _auth) = storage.resolve_auth(auth).await?;
    let args_val = extract_args(&params, true);
    let args: UnreserveOutputsArgs = serde_json::from_value(args_val)?;
    let unreserved = storage.unreserve_outputs(user_id, args).await?;
    let result = serde_json::json!({ "unreserved": unreserved });
    Ok(serde_json::to_value(JsonRpcResponse::success(id, result)).unwrap())
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use crate::entities::TableSettings;
    use serde_json::json;

    fn stored(chain: &str, dbtype: Option<&str>) -> TableSettings {
        serde_json::from_value(json!({
            "settingsId": 1, "storageIdentityKey": "02aa", "storageName": "wallet-infra",
            "chain": chain, "maxOutputScript": 10000, "dbtype": dbtype,
            "createdAt": "2026-01-02T03:04:05Z", "updatedAt": "2026-01-02T03:04:06Z"
        }))
        .unwrap()
    }

    #[test]
    fn a_stored_mainnet_and_d1_are_answered_main_and_sqlite() {
        let answer = settings_answer(&stored("mainnet", Some("D1"))).unwrap();
        assert_eq!(answer["chain"], "main");
        assert_eq!(answer["dbtype"], "SQLite");
        assert_eq!(answer["storageIdentityKey"], "02aa");
        assert_eq!(answer["storageName"], "wallet-infra");
        assert_eq!(answer["maxOutputScript"], 10000);
        assert_eq!(answer["settingsId"], 1);
        assert_eq!(answer["createdAt"], "2026-01-02T03:04:05Z");
        assert_eq!(answer["updatedAt"], "2026-01-02T03:04:06Z");
        assert_eq!(answered_chain("mainnet"), "main");
    }

    #[test]
    fn every_other_stored_value_is_answered_as_stored() {
        for chain in ["main", "test", "testnet", "regtest", "other"] {
            assert_eq!(
                settings_answer(&stored(chain, None)).unwrap()["chain"],
                chain
            );
            assert_eq!(answered_chain(chain), chain);
        }
        for dbtype in ["SQLite", "MySQL", "d1", "Postgres"] {
            let answer = settings_answer(&stored("mainnet", Some(dbtype))).unwrap();
            assert_eq!(answer["dbtype"], dbtype);
        }
        let answer = settings_answer(&stored("mainnet", Some("D1"))).unwrap();
        assert!(answer.get("created_at").is_none() && answer.get("updated_at").is_none());
        assert!(settings_answer(&stored("mainnet", None))
            .unwrap()
            .get("dbtype")
            .is_none());
    }

    /// This estate's toolbox reads the answer into a `TableSettings` whose
    /// dates are `createdAt` with the alias `created_at`
    /// (bsv-wallet-toolbox-rs `src/storage/entities/mod.rs`, the same derive
    /// as this crate's own type): the answer must read there.
    #[test]
    fn the_answer_reads_as_this_estates_toolbox_reads_it() {
        let answer = settings_answer(&stored("mainnet", Some("D1"))).unwrap();
        let read: TableSettings = serde_json::from_value(answer).expect("the toolbox reads it");
        assert_eq!(read.chain, "main");
        assert_eq!(read.dbtype.as_deref(), Some("SQLite"));
    }

    #[test]
    fn create_action_inputs_carry_type_beside_input_type() {
        let answer = with_input_type(json!({"reference": "r", "inputs": [
            {"vin": 0, "inputType": "P2PKH"}, {"vin": 1, "inputType": ""}
        ]}));
        assert_eq!(answer["inputs"][0]["type"], "P2PKH");
        assert_eq!(answer["inputs"][0]["inputType"], "P2PKH");
        assert_eq!(answer["inputs"][1]["type"], "");
        assert_eq!(
            with_input_type(json!({"inputs": []})),
            json!({"inputs": []})
        );
    }

    fn user(active_storage: Option<&str>) -> crate::entities::TableUser {
        serde_json::from_value(json!({
            "userId": 7, "identityKey": "03bb", "activeStorage": active_storage,
            "createdAt": "2026-01-02T03:04:05Z", "updatedAt": "2026-01-02T03:04:06Z"
        }))
        .unwrap()
    }

    /// A user stored before 0.8.0 holds an empty `activeStorage`; the
    /// reference's manager takes a store as active only when the user names
    /// it, so the user is answered with the store's key (the row is not
    /// rewritten). A user that names a store is answered as stored.
    #[test]
    fn a_user_with_no_active_store_is_answered_with_this_stores_key() {
        for stored in [Some(""), None] {
            let answer = user_answer(user(stored), "02aa").unwrap();
            assert_eq!(answer["activeStorage"], "02aa");
            assert_eq!(answer["userId"], 7);
            assert_eq!(answer["identityKey"], "03bb");
            assert_eq!(answer["createdAt"], "2026-01-02T03:04:05Z");
        }
        let answer = user_answer(user(Some("02cc")), "02aa").unwrap();
        assert_eq!(answer["activeStorage"], "02cc");
    }

    /// This estate's toolbox reads the user into a `TableUser` of the same
    /// derive as this crate's own (bsv-wallet-toolbox-rs
    /// `src/storage/entities/mod.rs`): the answer must read there.
    #[test]
    fn the_user_answer_reads_as_this_estates_toolbox_reads_it() {
        let answer = user_answer(user(Some("")), "02aa").unwrap();
        let read: crate::entities::TableUser =
            serde_json::from_value(answer).expect("the toolbox reads it");
        assert_eq!(read.active_storage.as_deref(), Some("02aa"));
    }

    #[test]
    fn relinquish_answers_the_count_as_the_reference_does() {
        assert_eq!(relinquish_answer(true), json!(1));
        assert_eq!(relinquish_answer(false), json!(0));
        // This estate's toolbox reads the answer as an i64.
        let read: i64 = serde_json::from_value(relinquish_answer(true)).unwrap();
        assert_eq!(read, 1);
    }

    #[test]
    fn capabilities_offer_nothing_the_server_does_not_do() {
        assert_eq!(capabilities(), json!({}));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    // Re-import the function under test. It's private, so we test via super.
    use super::extract_args;

    // =========================================================================
    // createAction's typed arguments, in both wire forms
    // =========================================================================

    const TXID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";

    fn txid_as_numbers() -> Value {
        let mut bytes = vec![0xaau8; 32];
        bytes[31] = 0xab;
        json!(bytes)
    }

    /// `options.knownTxids` and `options.sendWith` are read as hex texts (the
    /// reference's form) and as arrays of 32 byte numbers (bsv-rs 0.8's).
    #[test]
    fn create_action_reads_txid_lists_in_both_wire_forms() {
        for id in [json!(TXID), txid_as_numbers()] {
            let args = super::create_action_args(json!({
                "description": "an action",
                "options": { "knownTxids": [id.clone()], "sendWith": [id.clone()] },
            }))
            .unwrap_or_else(|e| panic!("{id}: {e}"));
            let options = args.options.expect("options");
            for ids in [options.known_txids, options.send_with] {
                let ids: Vec<String> = ids.expect("ids").iter().map(|t| t.to_string()).collect();
                assert_eq!(ids, [TXID], "{id}");
            }
        }
    }

    /// `options.returnTXIDOnly` that is not a boolean is refused (the
    /// library's typed read; docs/DIVERGENCES.md row 20); a boolean or none
    /// is read.
    #[test]
    fn return_txid_only_that_is_not_a_boolean_is_refused() {
        for bad in [json!("yes"), json!(1), json!({})] {
            let e = super::create_action_args(json!({
                "description": "an action", "options": { "returnTXIDOnly": bad.clone() },
            }))
            .err()
            .unwrap_or_else(|| panic!("{bad}: taken"));
            assert!(e.to_string().contains("expected a boolean"), "{bad}: {e}");
        }
        for good in [json!(true), json!(false), json!(null)] {
            assert!(
                super::create_action_args(json!({
                    "description": "an action", "options": { "returnTXIDOnly": good.clone() },
                }))
                .is_ok(),
                "{good}"
            );
        }
    }

    /// A txid that is neither form, or an array holding a number that is no
    /// byte, is refused.
    #[test]
    fn create_action_refuses_a_txid_of_neither_form() {
        for (id, words) in [
            (json!("aa"), "expected 32 bytes for txid, got 1"),
            (json!([1, 2]), "expected 32 bytes for txid, got 2"),
            (
                json!([256]),
                "options.sendWith[0]: element 0 is not a byte (an integer from 0 to 255)",
            ),
            (json!(7), "invalid type: integer `7`, expected a string"),
        ] {
            let err = super::create_action_args(json!({
                "description": "an action",
                "options": { "sendWith": [id.clone()] },
            }))
            .err()
            .unwrap_or_else(|| panic!("{id}: accepted"));
            assert!(err.to_string().contains(words), "{id}: {err}");
        }
    }

    /// `inputBEEF` is not read: an array, a hex text and bytes that are none
    /// change nothing of the arguments. The other members are read as before.
    #[test]
    fn create_action_leaves_input_beef_unread() {
        for beef in [
            json!([1, 0, 190, 239]),
            json!("0100beef"),
            json!([256]),
            json!(null),
        ] {
            let args = super::create_action_args(json!({
                "description": "an action",
                "inputBEEF": beef.clone(),
                "outputs": [{ "lockingScript": "76a914", "satoshis": 1000,
                              "outputDescription": "an output" }],
            }))
            .unwrap_or_else(|e| panic!("{beef}: {e}"));
            assert!(args.input_beef.is_none(), "{beef}");
            assert_eq!(
                args.outputs.expect("outputs")[0].locking_script,
                [0x76, 0xa9, 0x14]
            );
        }
    }

    /// Positional arguments (an array in the type's field order) are read
    /// the same way: `inputBEEF`, the second, unread in any form, and the
    /// txid lists of named options in both forms.
    #[test]
    fn create_action_reads_positional_arguments_the_same_way() {
        for beef in [json!([1, 0, 190, 239]), json!("0100beef"), json!(null)] {
            for id in [json!(TXID), txid_as_numbers()] {
                let args = super::create_action_args(json!([
                    "an action",
                    beef.clone(),
                    null,
                    [{ "lockingScript": "76a914", "satoshis": 1000,
                       "outputDescription": "an output" }],
                    null,
                    null,
                    null,
                    { "knownTxids": [id.clone()], "sendWith": [id.clone()] },
                ]))
                .unwrap_or_else(|e| panic!("{beef} {id}: {e}"));
                assert!(args.input_beef.is_none(), "{beef}");
                assert_eq!(args.outputs.expect("outputs").len(), 1);
                let options = args.options.expect("options");
                for ids in [options.known_txids, options.send_with] {
                    let ids: Vec<String> =
                        ids.expect("ids").iter().map(|t| t.to_string()).collect();
                    assert_eq!(ids, [TXID], "{id}");
                }
            }
        }
    }

    // =========================================================================
    // Auth method = true (listOutputs, listActions, internalizeAction, etc.)
    // =========================================================================

    #[test]
    fn auth_positional_array_two_elements_returns_second() {
        // Toolbox sends [auth_obj, args_obj] for authenticated methods.
        let params = json!([{"identityKey": "abc"}, {"basket": "default", "limit": 10}]);
        let result = extract_args(&params, true);
        assert_eq!(result, json!({"basket": "default", "limit": 10}));
    }

    #[test]
    fn auth_positional_array_three_elements_returns_second() {
        // Extra elements beyond index 1 are ignored.
        let params = json!(["auth", {"args": true}, "extra"]);
        let result = extract_args(&params, true);
        assert_eq!(result, json!({"args": true}));
    }

    #[test]
    fn auth_positional_array_one_element_returns_first() {
        // Array with only 1 element: no auth prefix, so return index 0.
        let params = json!([{"basket": "default"}]);
        let result = extract_args(&params, true);
        assert_eq!(result, json!({"basket": "default"}));
    }

    #[test]
    fn auth_empty_array_returns_null() {
        let params = json!([]);
        let result = extract_args(&params, true);
        assert_eq!(result, Value::Null);
    }

    #[test]
    fn auth_object_params_returned_as_is() {
        // Direct callers / x402 skill send named objects.
        let params = json!({"basket": "default", "limit": 5});
        let result = extract_args(&params, true);
        assert_eq!(result, json!({"basket": "default", "limit": 5}));
    }

    // =========================================================================
    // Auth method = false (findOrInsertUser, migrate)
    // =========================================================================

    #[test]
    fn non_auth_positional_array_two_elements_returns_first() {
        // Non-auth methods always take index 0, even with 2 elements.
        let params = json!(["identity_key_123", "ignored"]);
        let result = extract_args(&params, false);
        assert_eq!(result, json!("identity_key_123"));
    }

    #[test]
    fn non_auth_positional_array_one_element_returns_first() {
        let params = json!(["identity_key_123"]);
        let result = extract_args(&params, false);
        assert_eq!(result, json!("identity_key_123"));
    }

    #[test]
    fn non_auth_empty_array_returns_null() {
        let params = json!([]);
        let result = extract_args(&params, false);
        assert_eq!(result, Value::Null);
    }

    #[test]
    fn non_auth_object_params_returned_as_is() {
        let params = json!({"identityKey": "abc123"});
        let result = extract_args(&params, false);
        assert_eq!(result, json!({"identityKey": "abc123"}));
    }

    // =========================================================================
    // Edge cases: non-array, non-object param types
    // =========================================================================

    #[test]
    fn null_params_returned_as_is() {
        let params = Value::Null;
        let result = extract_args(&params, true);
        assert_eq!(result, Value::Null);

        let result = extract_args(&params, false);
        assert_eq!(result, Value::Null);
    }

    #[test]
    fn string_params_returned_as_is() {
        // A raw string is not an array, so the match falls through to the default.
        let params = json!("just_a_string");
        let result = extract_args(&params, true);
        assert_eq!(result, json!("just_a_string"));
    }

    #[test]
    fn number_params_returned_as_is() {
        let params = json!(42);
        let result = extract_args(&params, false);
        assert_eq!(result, json!(42));
    }

    #[test]
    fn bool_params_returned_as_is() {
        let params = json!(true);
        let result = extract_args(&params, true);
        assert_eq!(result, json!(true));
    }

    // =========================================================================
    // Verify auth flag makes a difference with 2-element arrays
    // =========================================================================

    #[test]
    fn auth_flag_selects_different_index_for_two_element_array() {
        let params = json!(["first", "second"]);

        // auth=true -> index 1
        let auth_result = extract_args(&params, true);
        assert_eq!(auth_result, json!("second"));

        // auth=false -> index 0
        let non_auth_result = extract_args(&params, false);
        assert_eq!(non_auth_result, json!("first"));
    }

    #[test]
    fn nested_objects_in_array_preserved() {
        let params = json!([
            {"identityKey": "auth_key"},
            {"basket": "default", "tags": ["tag1", "tag2"], "nested": {"deep": true}}
        ]);
        let result = extract_args(&params, true);
        assert_eq!(
            result,
            json!({"basket": "default", "tags": ["tag1", "tag2"], "nested": {"deep": true}})
        );
    }
}

#[cfg(test)]
mod source_transaction_tests {
    use super::{
        bytes_json_len, wants_source_transactions, with_source_transactions,
        MAX_FILLED_RESPONSE_BYTES,
    };
    use crate::door::bounds::{json_len, MAX_RESPONSE_BYTES};
    use crate::json_rpc::JsonRpcResponse;
    use bsv_sdk::transaction::Beef;
    use serde_json::{json, Value};

    /// A raw transaction: one input spending `prev`, one output whose
    /// locking script is `script_len` bytes of `fill`.
    fn raw_tx(prev: u8, script_len: usize, fill: u8) -> Vec<u8> {
        let mut tx = vec![1, 0, 0, 0, 1];
        tx.extend([prev; 32]);
        tx.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        tx.extend(1000u64.to_le_bytes());
        match script_len {
            n if n < 0xfd => tx.push(n as u8),
            n if n <= 0xffff => {
                tx.push(0xfd);
                tx.extend((n as u16).to_le_bytes());
            }
            n => {
                tx.push(0xfe);
                tx.extend((n as u32).to_le_bytes());
            }
        }
        tx.extend(std::iter::repeat_n(fill, script_len));
        tx.extend([0, 0, 0, 0]);
        tx
    }

    fn txid_of(raw: &[u8]) -> String {
        bsv_sdk::transaction::BeefTx::from_raw_tx(raw.to_vec(), None)
            .unwrap()
            .id()
    }

    /// An answer as `createAction` gives it: one input per transaction in
    /// `spent`, each `sourceTransaction` null, the input BEEF holding
    /// `held`.
    fn answer(spent: &[&[u8]], held: &[&[u8]]) -> Value {
        let mut beef = Beef::new();
        for raw in held {
            beef.merge_raw_tx(raw.to_vec(), None).unwrap();
        }
        let inputs: Vec<Value> = spent
            .iter()
            .enumerate()
            .map(|(vin, raw)| {
                json!({ "vin": vin, "sourceTxid": txid_of(raw), "sourceVout": 0,
                    "sourceSatoshis": 1000, "sourceLockingScript": "51",
                    "sourceTransaction": null, "unlockingScriptLength": 106,
                    "providedBy": "storage", "inputType": "P2PKH", "type": "P2PKH" })
            })
            .collect();
        json!({ "inputBeef": beef.to_binary().unwrap(), "inputs": inputs,
            "outputs": [], "derivationPrefix": "cHJlZml4", "version": 1,
            "lockTime": 0, "reference": "cmVmZXJlbmNl" })
    }

    fn response_len(answer: &Value, id: &Value) -> u64 {
        json_len(
            &serde_json::to_value(JsonRpcResponse::success(id.clone(), answer.clone())).unwrap(),
        )
    }

    #[test]
    fn only_both_flags_true_ask_for_the_source_transactions() {
        assert!(wants_source_transactions(
            &json!({"isSignAction": true, "includeAllSourceTransactions": true})
        ));
        for args in [
            json!({}),
            json!({"isSignAction": true}),
            json!({"includeAllSourceTransactions": true}),
            json!({"isSignAction": false, "includeAllSourceTransactions": true}),
            json!({"isSignAction": true, "includeAllSourceTransactions": false}),
            json!({"isSignAction": "true", "includeAllSourceTransactions": 1}),
            json!({"isSignAction": true, "includeAllSourceTransactions": null}),
            json!([{"identityKey": ""}, {"isSignAction": true}]),
        ] {
            assert!(!wants_source_transactions(&args), "{args}");
        }
    }

    /// Every input carries the raw transaction it spends, as an array of
    /// numbers like `inputBeef`; nothing else in the answer moves.
    #[test]
    fn every_input_carries_its_source_transaction() {
        let (a, b) = (raw_tx(1, 30, 0x51), raw_tx(2, 40, 0x52));
        let before = answer(&[&a, &b], &[&a, &b]);
        let after = with_source_transactions(before.clone(), &json!(7));
        assert_eq!(
            after["inputs"][0]["sourceTransaction"],
            Value::from(a.clone())
        );
        assert_eq!(
            after["inputs"][1]["sourceTransaction"],
            Value::from(b.clone())
        );
        let mut back = after.clone();
        for input in back["inputs"].as_array_mut().unwrap() {
            input["sourceTransaction"] = Value::Null;
        }
        assert_eq!(back, before, "only sourceTransaction moves");
        // This estate's toolbox reads the member as an optional byte array.
        let read: crate::types::StorageCreateActionResult = serde_json::from_value(after).unwrap();
        assert_eq!(read.inputs[0].source_transaction.as_deref(), Some(&a[..]));
    }

    /// All or none: an input whose transaction the BEEF does not hold whole
    /// leaves every input's member null.
    #[test]
    fn an_input_not_held_leaves_every_member_null() {
        let (a, b) = (raw_tx(1, 30, 0x51), raw_tx(2, 40, 0x52));
        let before = answer(&[&a, &b], &[&a]);
        assert_eq!(with_source_transactions(before.clone(), &json!(7)), before);
        let no_beef = json!({ "inputBeef": null, "inputs": before["inputs"].clone() });
        assert_eq!(
            with_source_transactions(no_beef.clone(), &json!(7)),
            no_beef
        );
    }

    /// A byte array's JSON length, as written.
    #[test]
    fn the_length_of_bytes_written_as_json() {
        for bytes in [
            vec![],
            vec![0],
            vec![9, 10, 99, 100, 255],
            (0..=255).collect(),
        ] {
            assert_eq!(
                bytes_json_len(&bytes),
                json_len(&Value::from(bytes.clone()))
            );
        }
    }

    /// The fill's bound is within the response bound.
    #[test]
    fn the_fills_bound_is_within_the_response_bound() {
        const { assert!(MAX_FILLED_RESPONSE_BYTES <= MAX_RESPONSE_BYTES) };
    }

    /// The bound's two sides: a filled answer exactly at the fill's bound
    /// is answered filled; one byte past it, every member stays null and the
    /// answer is the one given before (the call is not refused).
    #[test]
    fn filled_up_to_the_fills_bound_and_none_past_it() {
        // About 200 KB written as "255," per byte: some 800 KB in
        // `inputBeef` and as much again once filled, near the 2 MiB bound.
        let a = raw_tx(1, 200_000, 0xff);
        let id = json!(7);
        let pad = |mut v: Value, n: usize| {
            v["derivationPrefix"] = Value::from("x".repeat(n));
            v
        };
        let base = answer(&[&a], &[&a]);
        let first = with_source_transactions(pad(base.clone(), 0), &id);
        assert!(first["inputs"][0]["sourceTransaction"].is_array(), "filled");
        let filled_len = response_len(&first, &id);
        assert!(
            filled_len < MAX_FILLED_RESPONSE_BYTES,
            "the transaction alone fits"
        );
        let at = (MAX_FILLED_RESPONSE_BYTES - filled_len) as usize;

        // (Compared with `assert!`: a failure would print megabytes.)
        let fits = with_source_transactions(pad(base.clone(), at), &id);
        assert_eq!(response_len(&fits, &id), MAX_FILLED_RESPONSE_BYTES);
        let got: Vec<u8> =
            serde_json::from_value(fits["inputs"][0]["sourceTransaction"].clone()).unwrap();
        assert_eq!(
            (got.len(), got == a),
            (a.len(), true),
            "filled at the bound"
        );

        let over = pad(base.clone(), at + 1);
        assert!(
            with_source_transactions(over.clone(), &id) == over,
            "unchanged past the bound"
        );
        assert!(over["inputs"][0]["sourceTransaction"].is_null());
    }
}
