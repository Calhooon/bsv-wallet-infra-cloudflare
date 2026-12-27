//! The text a call stores, bounded before anything is written: a label, an
//! output tag and a basket name each, and all the text of one call together,
//! with a fixed weight for each name and each certificate field.
//! [`TEXT`] is the one list of what is counted and what is not; the check
//! ([`check_text`]) and its tests read it, and every method the server answers
//! stands in it or in [`STORES_NO_TEXT`].

use std::collections::HashSet;

use serde_json::Value;

/// The most bytes of one label, one output tag or one basket name. The bound
/// is the wallet interface's own, not this server's: its types
/// `LabelStringUnder300Bytes`, `OutputTagStringUnder300Bytes` and
/// `BasketStringUnder300Bytes` (`Wallet.interfaces.ts`), held by its
/// validator as `validateLabel`, `validateTag` and `validateBasket`, 300 UTF-8
/// bytes (`validationHelpers.ts`), at `@bsv/sdk` 3.2.0.
pub const MAX_NAME_BYTES: u64 = 300;

/// The most bytes of all the text one call stores, together, the weights
/// ([`NAME_BYTES`], [`ROW_BYTES`]) among them: 64 KiB. This server's own bound.
pub const MAX_CALL_TEXT_BYTES: u64 = 65_536;

/// What a label or an output tag counts beside its bytes at each mention, for
/// the row that maps it, and as much again once for each different name of the
/// call, for the name's own row. Labels and tags are told apart.
pub const NAME_BYTES: u64 = 128;

/// What a basket name counts beside its bytes, once a call however many outputs
/// name it, and what each field of a certificate counts beside its own. An
/// output counts its text and no weight.
pub const ROW_BYTES: u64 = 256;

/// How one argument of a method is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// A name under the wallet interface's type `of`: at most
    /// [`MAX_NAME_BYTES`], and counted in the call's text with `mention` bytes
    /// each time it is given and `once` for each different name of the call.
    Name {
        of: &'static str,
        mention: u64,
        once: u64,
    },
    /// Counted in the call's text; no bound of its own.
    Counted,
    /// JSON kept as it is given: its whole text is counted.
    Json,
    /// A certificate's field: its weight, [`ROW_BYTES`]. Its texts are counted
    /// in their own lines.
    Row,
    /// Not counted, and why.
    Not(&'static str),
}

/// One argument of one method. `field` is the path from the method's
/// arguments: members joined by `.`, `[]` for each item of a list, `|` between
/// the spellings a member is read under, and `@n` the member's place where the
/// arguments, or that part of them, are written as an array.
#[derive(Debug, Clone, Copy)]
pub struct Text {
    pub method: &'static str,
    pub field: &'static str,
    pub held: Held,
}

const fn text(method: &'static str, field: &'static str, held: Held) -> Text {
    Text {
        method,
        field,
        held,
    }
}

const LABEL: Held = Held::Name {
    of: "LabelStringUnder300Bytes",
    mention: NAME_BYTES,
    once: NAME_BYTES,
};
const TAG: Held = Held::Name {
    of: "OutputTagStringUnder300Bytes",
    mention: NAME_BYTES,
    once: NAME_BYTES,
};
const BASKET: Held = Held::Name {
    of: "BasketStringUnder300Bytes",
    mention: 0,
    once: ROW_BYTES,
};
const PAYMENT: Held = Held::Not("a payment's bytes, held by door::payment");
const SCRIPT: Held = Held::Not("a script");
const LOOKED_UP: Held = Held::Not("names what is stored already");
const UNREAD: Held = Held::Not("not read");

/// Every text argument of every method that stores text.
#[rustfmt::skip]
pub const TEXT: &[Text] = &[
    text("findOrInsertUser", "identityKey", Held::Not("the session's own key, or refused")),

    text("createAction", "description@0", Held::Counted),
    text("createAction", "inputBEEF@1", UNREAD),
    text("createAction", "inputs@2[].outpoint@0", LOOKED_UP),
    text("createAction", "inputs@2[].inputDescription@1", Held::Counted),
    text("createAction", "inputs@2[].unlockingScript@2", SCRIPT),
    text("createAction", "outputs@3[].lockingScript@0", SCRIPT),
    text("createAction", "outputs@3[].outputDescription@2", Held::Counted),
    text("createAction", "outputs@3[].basket@3", BASKET),
    text("createAction", "outputs@3[].customInstructions@4", Held::Counted),
    text("createAction", "outputs@3[].tags@5[]", TAG),
    text("createAction", "labels@6[]", LABEL),
    text("createAction", "options@7", UNREAD),

    text("processAction", "reference@4", LOOKED_UP),
    text("processAction", "txid@5", Held::Not("the transaction's own id, or refused")),
    text("processAction", "rawTx@6", PAYMENT),
    text("processAction", "sendWith@7[]", LOOKED_UP),

    text("internalizeAction", "tx@0", PAYMENT),
    text("internalizeAction", "beefAtRest", PAYMENT),
    text("internalizeAction", "outputs@1[].protocol@1", Held::Not("one of two words, or refused")),
    text("internalizeAction", "outputs@1[].paymentRemittance@2.derivationPrefix@0", Held::Counted),
    text("internalizeAction", "outputs@1[].paymentRemittance@2.derivationSuffix@1", Held::Counted),
    text("internalizeAction", "outputs@1[].paymentRemittance@2.senderIdentityKey@2", Held::Counted),
    text("internalizeAction", "outputs@1[].insertionRemittance@3.basket@0", BASKET),
    text("internalizeAction", "outputs@1[].insertionRemittance@3.customInstructions@1", Held::Counted),
    text("internalizeAction", "outputs@1[].insertionRemittance@3.tags@2[]", TAG),
    text("internalizeAction", "description@2", Held::Counted),
    text("internalizeAction", "labels@3[]", LABEL),

    text("insertCertificate", "certType|type@0", Held::Counted),
    text("insertCertificate", "serialNumber@1", Held::Counted),
    text("insertCertificate", "certifier@2", Held::Counted),
    text("insertCertificate", "subject@3", Held::Counted),
    text("insertCertificate", "verifier@4", Held::Counted),
    text("insertCertificate", "revocationOutpoint@5", Held::Counted),
    text("insertCertificate", "signature@6", Held::Counted),
    text("insertCertificate", "fields@7[]", Held::Row),
    text("insertCertificate", "fields@7[].fieldName@0", Held::Counted),
    text("insertCertificate", "fields@7[].fieldValue@1", Held::Counted),
    text("insertCertificate", "fields@7[].masterKey@2", Held::Counted),

    text("insertCertificateAuth", "certType|type@0", Held::Counted),
    text("insertCertificateAuth", "serialNumber@1", Held::Counted),
    text("insertCertificateAuth", "certifier@2", Held::Counted),
    text("insertCertificateAuth", "subject@3", Held::Counted),
    text("insertCertificateAuth", "verifier@4", Held::Counted),
    text("insertCertificateAuth", "revocationOutpoint@5", Held::Counted),
    text("insertCertificateAuth", "signature@6", Held::Counted),
    text("insertCertificateAuth", "fields@7[]", Held::Row),
    text("insertCertificateAuth", "fields@7[].fieldName@0", Held::Counted),
    text("insertCertificateAuth", "fields@7[].fieldValue@1", Held::Counted),
    text("insertCertificateAuth", "fields@7[].masterKey@2", Held::Counted),

    text("updateTransactionStatusAfterBroadcast", "txid", LOOKED_UP),
    text("updateTransactionStatusAfterBroadcast", "notes", Held::Json),
];

/// The methods that store no text of a caller's: they read, or they write a
/// state, a time or a number on rows the caller names.
pub const STORES_NO_TEXT: &[&str] = &[
    "makeAvailable",
    "getSettings",
    "migrate",
    "getCapabilities",
    "destroy",
    "listOutputs",
    "listActions",
    "findProvenTxReqs",
    "getBalance",
    "getAnalyticsSummary",
    "getBeefForTxid",
    "abortAction",
    "listCertificates",
    "relinquishCertificate",
    "relinquishOutput",
    "reserveOutputs",
    "unreserveOutputs",
    "reviewStatus",
    "beginStorageTransaction",
    "commitStorageTransaction",
    "rollbackStorageTransaction",
];

/// `field` as a refusal names it: the first spelling of each member, no places.
fn public_name(field: &str) -> String {
    let members: Vec<String> = field
        .split('.')
        .map(|step| {
            let (member, list) = split_list(step);
            let names = member.split_once('@').map_or(member, |(names, _)| names);
            let name = names.split('|').next().unwrap_or(names);
            format!("{name}{}", if list { "[]" } else { "" })
        })
        .collect();
    members.join(".")
}

fn split_list(step: &str) -> (&str, bool) {
    step.strip_suffix("[]")
        .map_or((step, false), |member| (member, true))
}

/// Hands `found` every value of `args` at `path`, whichever way it is written.
fn visit<'a>(args: &'a Value, path: &str, found: &mut dyn FnMut(&'a Value)) {
    let (step, rest) = match path.split_once('.') {
        Some((step, rest)) => (step, Some(rest)),
        None => (path, None),
    };
    let (member, list) = split_list(step);
    let (names, place) = match member.split_once('@') {
        Some((names, place)) => (names, place.parse::<usize>().ok()),
        None => (member, None),
    };
    let mut enter = |value: &'a Value| match rest {
        Some(rest) => visit(value, rest, found),
        None => found(value),
    };
    let mut each = |value: &'a Value| match value {
        Value::Array(items) if list => items.iter().for_each(&mut enter),
        _ if list => {}
        _ => enter(value),
    };
    match args {
        Value::Object(members) => names
            .split('|')
            .filter_map(|name| members.get(name))
            .for_each(&mut each),
        Value::Array(places) => {
            if let Some(value) = place.and_then(|at| places.get(at)) {
                each(value);
            }
        }
        _ => {}
    }
}

/// The bytes of the text `method` would store of `params`, and the weights
/// beside them; or the refusal of a name over its own bound.
///
/// An argument of another form than the method reads is passed over here: the
/// method's own reading refuses it.
fn weigh(method: &str, params: &Value) -> Result<(u64, u64), String> {
    let mut text = 0u64;
    let mut weights = 0u64;
    let mut names = HashSet::new();
    for row in TEXT.iter().filter(|row| row.method == method) {
        let mut over = false;
        let args = crate::dispatch::text_args(method, params);
        match row.held {
            Held::Not(_) => {}
            Held::Row => visit(args, row.field, &mut |_| {
                weights = weights.saturating_add(ROW_BYTES);
            }),
            Held::Json => visit(args, row.field, &mut |value| {
                text = text.saturating_add(super::bounds::json_len(value));
            }),
            Held::Name { .. } | Held::Counted => visit(args, row.field, &mut |value| {
                let Some(given) = value.as_str() else { return };
                let bytes = given.len() as u64;
                if let Held::Name { of, mention, once } = row.held {
                    over |= bytes > MAX_NAME_BYTES;
                    weights = weights.saturating_add(mention);
                    if names.insert((of, given)) {
                        weights = weights.saturating_add(once);
                    }
                }
                text = text.saturating_add(bytes);
            }),
        }
        if over {
            return Err(format!(
                "{} must be at most {MAX_NAME_BYTES} bytes",
                public_name(row.field)
            ));
        }
    }
    Ok((text, weights))
}

/// Holds the text `method` would store of `params` to the two bounds. The
/// refusal's text names the argument, or the call's text, and the bound; where
/// the text alone is inside the bound, what counts a weight too.
pub fn check_text(method: &str, params: &Value) -> Result<(), String> {
    let (text, weights) = weigh(method, params)?;
    if text > MAX_CALL_TEXT_BYTES {
        return Err(format!(
            "the call's text must be at most {MAX_CALL_TEXT_BYTES} bytes"
        ));
    }
    if text.saturating_add(weights) > MAX_CALL_TEXT_BYTES {
        return Err(format!(
            "the call's text must be at most {MAX_CALL_TEXT_BYTES} bytes, \
             each label and output tag counting {NAME_BYTES} beside its own \
             and {NAME_BYTES} more once for each different name, each different \
             basket name and each certificate field {ROW_BYTES}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::certificates::InsertCertificateArgs;
    use serde_json::json;

    const TOTAL_TEXT: &str = "the call's text must be at most 65536 bytes";
    const TOTAL_WITH_ROWS: &str = "the call's text must be at most 65536 bytes, each label \
        and output tag counting 128 beside its own and 128 more once for each different name, \
        each different basket name and each certificate field 256";

    /// The weights a call with one value at `row` and nothing else counts: one
    /// where the value is in a certificate's field.
    fn rows_to(row: &Text) -> u64 {
        TEXT.iter()
            .filter(|item| item.method == row.method && item.held == Held::Row)
            .filter(|item| row.field.starts_with(item.field))
            .count() as u64
    }

    /// The arguments of `method` with `value` at `field` and nothing else,
    /// named (the spelling `name` of a member read under more than one).
    fn named(field: &str, name: usize, value: Value) -> Value {
        field.rsplit('.').fold(value, |inner, step| {
            let (member, list) = split_list(step);
            let names = member.split_once('@').map_or(member, |(names, _)| names);
            let names: Vec<&str> = names.split('|').collect();
            let key = names[name.min(names.len() - 1)];
            json!({ key: if list { json!([inner]) } else { inner } })
        })
    }

    /// The same, each part written as an array; `None` where a member has no place.
    fn placed(field: &str, value: Value) -> Option<Value> {
        field.rsplit('.').try_fold(value, |inner, step| {
            let (member, list) = split_list(step);
            let place: usize = member.split_once('@')?.1.parse().ok()?;
            let mut places = vec![Value::Null; place + 1];
            places[place] = if list { json!([inner]) } else { inner };
            Some(Value::Array(places))
        })
    }

    /// Every form of the arguments a caller may send `value` at `field` in.
    fn forms(row: &Text, value: &Value) -> Vec<Value> {
        let auth = json!({ "identityKey": "" });
        if row.held == Held::Json {
            let last = named(row.field, 0, value.clone());
            return vec![
                last.clone(),
                json!(["txid", true, last]),
                json!([auth, "txid", true, last]),
            ];
        }
        let mut args: Vec<Value> = (0..2)
            .map(|name| named(row.field, name, value.clone()))
            .collect();
        args.extend(placed(row.field, value.clone()));
        args.iter()
            .flat_map(|a| [json!([auth, a]), json!([a])])
            .chain(args.iter().filter(|a| a.is_object()).cloned())
            .collect()
    }

    /// Text whose length in its own column is `bytes`: a string, or JSON of
    /// that length.
    fn sized(held: Held, bytes: u64) -> Value {
        match held {
            Held::Json => json!([{ "w": "x".repeat(bytes as usize - r#"[{"w":""}]"#.len()) }]),
            _ => json!("x".repeat(bytes as usize)),
        }
    }

    #[test]
    fn every_method_answered_stands_in_the_table() {
        let source = include_str!("../dispatch.rs");
        let arms = source
            .split_once("let result = match method {")
            .and_then(|(_, rest)| rest.split_once("// Not yet implemented"))
            .expect("the dispatch's arms")
            .0;
        let mut answered = Vec::new();
        for line in arms.lines().filter(|l| !l.trim_start().starts_with("//")) {
            if let Some((names, _)) = line.split_once("=>") {
                answered.extend(names.split('"').skip(1).step_by(2));
            }
        }
        assert!(answered.len() > 25, "{answered:?}");
        for method in &answered {
            let stores = TEXT.iter().any(|row| row.method == *method);
            assert_ne!(
                stores,
                STORES_NO_TEXT.contains(method),
                "{method}: its text arguments in TEXT, or its name in STORES_NO_TEXT"
            );
        }
        for method in TEXT
            .iter()
            .map(|row| row.method)
            .chain(STORES_NO_TEXT.iter().copied())
        {
            assert!(answered.contains(&method), "{method} is not answered");
        }
    }

    #[test]
    fn each_argument_is_held_at_its_bound_in_every_form() {
        for row in TEXT {
            let (bound, refusal) = match row.held {
                Held::Name { .. } => (
                    MAX_NAME_BYTES,
                    format!("{} must be at most 300 bytes", public_name(row.field)),
                ),
                Held::Counted | Held::Json => match rows_to(row) {
                    0 => (MAX_CALL_TEXT_BYTES, TOTAL_TEXT.to_string()),
                    rows => (
                        MAX_CALL_TEXT_BYTES - rows * ROW_BYTES,
                        TOTAL_WITH_ROWS.to_string(),
                    ),
                },
                Held::Row => continue,
                Held::Not(_) => {
                    for params in forms(row, &sized(row.held, MAX_CALL_TEXT_BYTES + 1)) {
                        assert_eq!(check_text(row.method, &params), Ok(()), "{row:?}");
                    }
                    continue;
                }
            };
            for bytes in [bound - 1, bound] {
                for params in forms(row, &sized(row.held, bytes)) {
                    assert_eq!(check_text(row.method, &params), Ok(()), "{row:?} {bytes}");
                }
            }
            for params in forms(row, &sized(row.held, bound + 1)) {
                assert_eq!(
                    check_text(row.method, &params),
                    Err(refusal.clone()),
                    "{row:?}"
                );
            }
        }
    }

    #[test]
    fn many_small_texts_are_held_together() {
        let labels =
            |n: usize| json!([{}, { "description": "", "labels": vec!["l".repeat(256); n] }]);
        assert_eq!(check_text("createAction", &labels(170)), Ok(()));
        assert_eq!(
            check_text("createAction", &labels(171)),
            Err(TOTAL_WITH_ROWS.to_string())
        );
        assert_eq!(
            check_text("createAction", &labels(257)),
            Err(TOTAL_TEXT.to_string())
        );
        // Across arguments: 65,536 bytes with 256 for each of four different
        // names (the label, the basket and the two tags), and one more in
        // another argument.
        let call = |description: &str| {
            json!([{}, {
                "description": description,
                "labels": ["l".repeat(300)],
                "inputs": [{ "inputDescription": "i".repeat(10_000) }],
                "outputs": [{
                    "lockingScript": "00".repeat(100_000),
                    "outputDescription": "o".repeat(20_000),
                    "basket": "b".repeat(300),
                    "customInstructions": "c".repeat(34_336 - 4 * 256),
                    "tags": ["t".repeat(300), "u".repeat(300)],
                }],
            }])
        };
        assert_eq!(check_text("createAction", &call("")), Ok(()));
        assert_eq!(
            check_text("createAction", &call("d")),
            Err(TOTAL_WITH_ROWS.to_string())
        );
    }

    /// A certificate's fields, in every form: as many with no text as the
    /// bound holds, and one more.
    #[test]
    fn each_certificate_field_counts_its_weight() {
        let mut lists = 0;
        for item in TEXT.iter().filter(|row| row.held == Held::Row) {
            lists += 1;
            let list = text(
                item.method,
                item.field.strip_suffix("[]").unwrap(),
                Held::Row,
            );
            for params in forms(&list, &json!(vec![json!({}); 256])) {
                assert_eq!(check_text(item.method, &params), Ok(()), "{item:?}");
            }
            for params in forms(&list, &json!(vec![json!({}); 257])) {
                assert_eq!(
                    check_text(item.method, &params),
                    Err(TOTAL_WITH_ROWS.to_string()),
                    "{item:?}"
                );
            }
        }
        assert_eq!(lists, 2);
    }

    #[test]
    fn an_empty_name_counts_as_a_name_and_an_absent_one_none() {
        let labels = |n: usize| json!([{}, { "labels": vec![""; n] }]);
        let tagged = |n: usize| json!([{}, { "outputs": vec![json!({ "tags": [""] }); n] }]);
        for call in [&labels as &dyn Fn(usize) -> Value, &tagged] {
            assert_eq!(check_text("createAction", &call(511)), Ok(()));
            assert_eq!(
                check_text("createAction", &call(512)),
                Err(TOTAL_WITH_ROWS.to_string())
            );
        }
        let absent = json!([{}, { "outputs": vec![json!({ "basket": null }); 1_000] }]);
        assert_eq!(check_text("createAction", &absent), Ok(()));
    }

    /// The arguments of `method` with `n` outputs described in 10 bytes, each
    /// with the same `tags` (and, internalized, in one basket).
    fn tagged_outputs(method: &str, n: usize, tags: &[&str]) -> Value {
        let output = match method {
            "createAction" => json!({ "outputDescription": "o".repeat(10), "tags": tags }),
            _ => json!({ "insertionRemittance": { "basket": "one basket", "tags": tags } }),
        };
        json!([{}, { "description": "", "outputs": vec![output; n] }])
    }

    const TAGS: [&str; 4] = ["tag-000001", "tag-000002", "tag-000003", "tag-000004"];

    #[test]
    fn an_action_and_a_payment_of_144_outputs_with_three_tags_each_are_served() {
        for method in ["createAction", "internalizeAction"] {
            let params = tagged_outputs(method, 144, &TAGS[..3]);
            assert_eq!(check_text(method, &params), Ok(()), "{method}");
        }
    }

    #[test]
    fn outputs_with_one_to_four_tags_each_are_held_together() {
        for (tags, most) in [(1, 441), (2, 228), (3, 153), (4, 115)] {
            let call = |n: usize| tagged_outputs("createAction", n, &TAGS[..tags]);
            assert_eq!(check_text("createAction", &call(most)), Ok(()), "{tags}");
            assert_eq!(
                check_text("createAction", &call(most + 1)),
                Err(TOTAL_WITH_ROWS.to_string()),
                "{tags}"
            );
        }
    }

    #[test]
    fn a_label_or_a_tag_counts_each_mention_and_its_name_once() {
        assert_eq!(
            weigh(
                "createAction",
                &tagged_outputs("createAction", 1_000, &TAGS[..1])
            ),
            Ok((20_000, 1_000 * 128 + 128))
        );
        let labels = json!([{}, { "labels": ["a", "a", "b"] }]);
        for method in ["createAction", "internalizeAction"] {
            assert_eq!(weigh(method, &labels), Ok((3, 3 * 128 + 2 * 128)));
        }
        // A label and a tag of one name are two names.
        let both = json!([{}, { "labels": ["a"], "outputs": [{ "tags": ["a"] }] }]);
        assert_eq!(weigh("createAction", &both), Ok((2, 4 * 128)));
    }

    #[test]
    fn very_many_different_tiny_labels_or_tags_are_refused() {
        for method in ["createAction", "internalizeAction"] {
            let names = |n: usize| (0..n).map(|i| format!("{i:03}")).collect::<Vec<_>>();
            let labels = |n: usize| json!([{}, { "labels": names(n) }]);
            let tags = |n: usize| {
                let output = match method {
                    "createAction" => json!({ "tags": names(n) }),
                    _ => json!({ "insertionRemittance": { "tags": names(n) } }),
                };
                json!([{}, { "outputs": [output] }])
            };
            for call in [&labels as &dyn Fn(usize) -> Value, &tags] {
                assert_eq!(check_text(method, &call(253)), Ok(()));
                for n in [254, 10_000] {
                    assert_eq!(
                        check_text(method, &call(n)),
                        Err(TOTAL_WITH_ROWS.to_string())
                    );
                }
            }
        }
    }

    #[test]
    fn a_basket_counts_once_however_many_outputs_name_it() {
        let call = |method: &str, names: Vec<String>| {
            let outputs: Vec<Value> = names
                .iter()
                .map(|name| match method {
                    "createAction" => json!({ "basket": name }),
                    _ => json!({ "insertionRemittance": { "basket": name } }),
                })
                .collect();
            check_text(method, &json!([{}, { "outputs": outputs }]))
        };
        let apart = |n: usize| (0..n).map(|i| format!("{i:03}")).collect::<Vec<_>>();
        for method in ["createAction", "internalizeAction"] {
            assert_eq!(call(method, vec!["default".to_string(); 1_000]), Ok(()));
            assert_eq!(call(method, apart(253)), Ok(()));
            assert_eq!(call(method, apart(254)), Err(TOTAL_WITH_ROWS.to_string()));
        }
    }

    #[test]
    fn an_output_counts_its_text_and_no_weight() {
        let create = |n: usize, description: &str| {
            let output = json!({
                "lockingScript": "51", "satoshis": 1, "outputDescription": description,
            });
            json!([{}, { "description": "", "outputs": vec![output; n] }])
        };
        assert_eq!(
            check_text("createAction", &create(1_000, "an output")),
            Ok(())
        );
        assert_eq!(
            check_text("createAction", &create(1_024, &"o".repeat(64))),
            Ok(())
        );
        assert_eq!(
            check_text("createAction", &create(1_025, &"o".repeat(64))),
            Err(TOTAL_TEXT.to_string())
        );
        // A remittance of 82 bytes: two of 8 and an identity key's 66.
        let pay = |n: usize| {
            let output = json!({ "outputIndex": 0, "protocol": "wallet payment", "paymentRemittance": {
                "derivationPrefix": "cHJlZml4", "derivationSuffix": "c3VmZml4",
                "senderIdentityKey": "0".repeat(66),
            }});
            json!([{}, { "description": "", "outputs": vec![output; n] }])
        };
        for n in [500, 799] {
            assert_eq!(check_text("internalizeAction", &pay(n)), Ok(()));
        }
        assert_eq!(
            check_text("internalizeAction", &pay(800)),
            Err(TOTAL_TEXT.to_string())
        );
    }

    #[test]
    fn very_many_tiny_certificate_fields_are_refused() {
        let fields = |n: usize| {
            let fields: Vec<Value> = (0..n)
                .map(|i| json!({ "fieldName": format!("{i:x}"), "fieldValue": "" }))
                .collect();
            json!([{}, { "type": "t", "serialNumber": "s", "fields": fields }])
        };
        for method in ["insertCertificate", "insertCertificateAuth"] {
            assert_eq!(check_text(method, &fields(254)), Ok(()));
            for n in [255, 10_000] {
                assert_eq!(
                    check_text(method, &fields(n)),
                    Err(TOTAL_WITH_ROWS.to_string())
                );
            }
        }
    }

    #[test]
    fn a_name_is_counted_in_utf8_bytes() {
        let label = |s: String| json!([{}, { "labels": [s] }]);
        assert!(check_text("createAction", &label("é".repeat(150))).is_ok());
        assert_eq!(
            check_text("createAction", &label("é".repeat(151))),
            Err("labels[] must be at most 300 bytes".to_string())
        );
    }

    #[test]
    fn a_description_has_no_bound_of_its_own() {
        let call = json!([{}, { "description": "d".repeat(65_536) }]);
        for method in ["createAction", "internalizeAction"] {
            assert_eq!(check_text(method, &call), Ok(()));
        }
    }

    /// The table's places are the places the typed readings take: each type
    /// read from an array whose every text is its own name.
    #[test]
    fn the_places_are_the_types_own() {
        let create = json!([
            "description",
            null,
            [[
                format!("{}.0", "11".repeat(32)),
                "inputDescription",
                null,
                null,
                null
            ]],
            [[
                "51",
                1,
                "outputDescription",
                "basket",
                "customInstructions",
                ["tags"]
            ]],
            null,
            null,
            ["labels"],
            null
        ]);
        let args = crate::dispatch::create_action_args(create.clone()).unwrap();
        let output = &args.outputs.as_ref().unwrap()[0];
        assert_eq!(args.description, "description");
        assert_eq!(
            args.inputs.as_ref().unwrap()[0].input_description,
            "inputDescription"
        );
        assert_eq!(output.output_description, "outputDescription");
        assert_eq!(output.basket.as_deref(), Some("basket"));
        assert_eq!(
            output.custom_instructions.as_deref(),
            Some("customInstructions")
        );
        assert_eq!(output.tags, Some(vec!["tags".to_string()]));
        assert_eq!(args.labels, Some(vec!["labels".to_string()]));
        reads_its_own_names("createAction", &create);

        let internalize = json!([
            [1],
            [
                [
                    0,
                    "wallet payment",
                    ["derivationPrefix", "derivationSuffix", "senderIdentityKey"]
                ],
                [
                    1,
                    "basket insertion",
                    null,
                    ["basket", "customInstructions", ["tags"]]
                ]
            ],
            "description",
            ["labels"],
            null
        ]);
        let params = json!([{}, internalize]);
        let crate::beef_at_rest::InternalizeParams::Inline(args) =
            crate::beef_at_rest::parse_internalize_params(&params).unwrap()
        else {
            panic!("the inline form");
        };
        let payment = args.outputs[0].payment_remittance.as_ref().unwrap();
        let insertion = args.outputs[1].insertion_remittance.as_ref().unwrap();
        assert_eq!(payment.derivation_prefix, "derivationPrefix");
        assert_eq!(payment.derivation_suffix, "derivationSuffix");
        assert_eq!(payment.sender_identity_key, "senderIdentityKey");
        assert_eq!(insertion.basket, "basket");
        assert_eq!(
            insertion.custom_instructions.as_deref(),
            Some("customInstructions")
        );
        assert_eq!(insertion.tags, Some(vec!["tags".to_string()]));
        assert_eq!(args.description, "description");
        assert_eq!(args.labels, Some(vec!["labels".to_string()]));
        reads_its_own_names("internalizeAction", &internalize);

        let certificate = json!([
            "certType",
            "serialNumber",
            "certifier",
            "subject",
            "verifier",
            "revocationOutpoint",
            "signature",
            [["fieldName", "fieldValue", "masterKey"]]
        ]);
        let args: InsertCertificateArgs = serde_json::from_value(certificate.clone()).unwrap();
        // Every member named: one added to the type does not build until it is
        // read here, and in the table.
        let InsertCertificateArgs {
            cert_type,
            serial_number,
            certifier,
            subject,
            verifier,
            revocation_outpoint,
            signature,
            fields,
        } = args;
        assert_eq!(cert_type, "certType");
        assert_eq!(serial_number, "serialNumber");
        assert_eq!(certifier, "certifier");
        assert_eq!(subject, "subject");
        assert_eq!(verifier.as_deref(), Some("verifier"));
        assert_eq!(revocation_outpoint.as_deref(), Some("revocationOutpoint"));
        assert_eq!(signature.as_deref(), Some("signature"));
        let crate::storage::certificates::CertificateFieldInput {
            field_name,
            field_value,
            master_key,
        } = fields.unwrap().remove(0);
        assert_eq!(field_name, "fieldName");
        assert_eq!(field_value, "fieldValue");
        assert_eq!(master_key.as_deref(), Some("masterKey"));
        reads_its_own_names("insertCertificate", &certificate);
        reads_its_own_names("insertCertificateAuth", &certificate);
    }

    /// Each counted argument of `method`, read by the table from `args`, is the
    /// one text there: its own name.
    fn reads_its_own_names(method: &str, args: &Value) {
        for row in TEXT.iter().filter(|row| row.method == method) {
            if matches!(row.held, Held::Not(_) | Held::Row) {
                continue;
            }
            let mut read = Vec::new();
            visit(args, row.field, &mut |v| read.push(v.clone()));
            let name = public_name(row.field);
            let own = name.rsplit('.').next().unwrap().trim_end_matches("[]");
            assert_eq!(read, [json!(own)], "{row:?}");
        }
    }
}
