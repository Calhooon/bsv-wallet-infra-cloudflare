//! The text a call stores, bounded before anything is written: a label, an
//! output tag and a basket name each, and all the text of one call together,
//! with a fixed weight for each name and each certificate field, within one
//! bound; each output the call names has an allowance for its own fields, and
//! only what passes it counts toward the call's. No single text is longer than
//! [`MAX_TEXT_BYTES`].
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
/// ([`NAME_BYTES`], [`ROW_BYTES`]) among them: 64 KiB, whatever the call names.
/// Of an output's own fields, what passes [`OUTPUT_BYTES`]. This server's own
/// bound.
pub const MAX_CALL_TEXT_BYTES: u64 = 65_536;

/// The most bytes of any single text of a call, an output's own among them: its
/// allowance makes no text longer. This server's own bound.
pub const MAX_TEXT_BYTES: u64 = 65_536;

/// What a label or an output tag counts beside its bytes at each mention, for
/// the row that maps it, and as much again once for each different name of the
/// call, for the name's own row. Labels and tags are told apart.
pub const NAME_BYTES: u64 = 128;

/// What a basket name counts beside its bytes, once a call however many outputs
/// name it, and what each field of a certificate counts beside its own. An
/// output counts its own fields and no weight.
pub const ROW_BYTES: u64 = 256;

/// What each output a call names has for its own fields: its description, custom
/// instructions, remittance and basket name, and its tags as each mention counts
/// (its bytes and [`NAME_BYTES`]). Only what passes it counts toward
/// [`MAX_CALL_TEXT_BYTES`], so that bound refuses no count of outputs whose own
/// fields are within it. What an output leaves of it is no other text's: not
/// another output's, a label's or the call's description's. What a name counts
/// once a call is the call's.
pub const OUTPUT_BYTES: u64 = 256;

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
    /// Counted in the call's text, and at most [`MAX_TEXT_BYTES`].
    Counted,
    /// JSON kept as it is given: its whole text is counted, and held as
    /// [`Held::Counted`] is.
    Json,
    /// A certificate's field: its weight, [`ROW_BYTES`]. Its texts are counted
    /// in their own lines.
    Row,
    /// An output the call names: the lines under it are its own fields, held
    /// together to [`OUTPUT_BYTES`] before they count toward the call's bound.
    Output,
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
    text("createAction", "outputs@3[]", Held::Output),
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
    text("internalizeAction", "outputs@1[]", Held::Output),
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
pub(super) fn visit<'a>(args: &'a Value, path: &str, found: &mut dyn FnMut(&'a Value)) {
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

/// What a part of a call counts: the bytes of its text, what its names and
/// fields weigh at each mention, and what they weigh once a call.
#[derive(Default)]
struct Count {
    bytes: u64,
    mentions: u64,
    once: u64,
}

/// What is kept across the parts of one call: the names it has given, and the
/// first lines of [`TEXT`] with a name over [`MAX_NAME_BYTES`] and with a text
/// over [`MAX_TEXT_BYTES`].
#[derive(Default)]
struct Seen<'a> {
    names: HashSet<(&'static str, &'a str)>,
    long_name: Option<usize>,
    long_text: Option<usize>,
}

impl<'a> Seen<'a> {
    /// Adds to `count` every value of `args` at `path`, held as the line `at` of
    /// [`TEXT`] is.
    ///
    /// An argument of another form than the method reads is passed over here:
    /// the method's own reading refuses it.
    fn add(&mut self, count: &mut Count, at: usize, args: &'a Value, path: &str) {
        let first = |line: &mut Option<usize>| *line = Some(line.map_or(at, |was| was.min(at)));
        let held = TEXT[at].held;
        if matches!(held, Held::Not(_) | Held::Output) {
            return;
        }
        visit(args, path, &mut |value| {
            let bytes = match (held, value.as_str()) {
                (Held::Row, _) => {
                    count.mentions = count.mentions.saturating_add(ROW_BYTES);
                    return;
                }
                (Held::Json, _) => super::bounds::json_len(value),
                (_, Some(given)) => given.len() as u64,
                (_, None) => return,
            };
            count.bytes = count.bytes.saturating_add(bytes);
            if let (Held::Name { of, mention, once }, Some(name)) = (held, value.as_str()) {
                count.mentions = count.mentions.saturating_add(mention);
                if self.names.insert((of, name)) {
                    count.once = count.once.saturating_add(once);
                }
                if bytes > MAX_NAME_BYTES {
                    first(&mut self.long_name);
                }
            } else if bytes > MAX_TEXT_BYTES {
                first(&mut self.long_text);
            }
        });
    }
}

/// What a call counts toward [`MAX_CALL_TEXT_BYTES`].
#[derive(Debug, Default)]
struct Weighed {
    /// Its text alone.
    text: u64,
    /// Its text and the weights.
    all: u64,
    /// Whether an output's own fields pass [`OUTPUT_BYTES`].
    past_output: bool,
    /// The first argument with a text over [`MAX_TEXT_BYTES`], as a refusal
    /// names it.
    long_text: Option<String>,
}

/// What `method` would store of `params`, counted; or the refusal of a name over
/// its own bound.
fn weigh(method: &str, params: &Value) -> Result<Weighed, String> {
    let args = crate::dispatch::text_args(method, params);
    let lines: Vec<(usize, &'static Text)> = TEXT
        .iter()
        .enumerate()
        .filter(|(_, row)| row.method == method)
        .collect();
    let outputs = lines
        .iter()
        .find(|(_, row)| row.held == Held::Output)
        .map(|(_, row)| row.field);
    // The path of an output's own field from the output; none for the call's.
    let own_path = |row: &'static Text| {
        outputs.and_then(|list| row.field.strip_prefix(list)?.strip_prefix('.'))
    };

    let mut seen = Seen::default();
    let mut call = Count::default();
    for &(at, row) in &lines {
        if own_path(row).is_none() {
            seen.add(&mut call, at, args, row.field);
        }
    }
    let mut weighed = Weighed {
        text: call.bytes,
        all: call
            .bytes
            .saturating_add(call.mentions)
            .saturating_add(call.once),
        ..Weighed::default()
    };
    if let Some(list) = outputs {
        let own: Vec<(usize, &str)> = lines
            .iter()
            .filter_map(|&(at, row)| Some((at, own_path(row)?)))
            .collect();
        visit(args, list, &mut |output| {
            let mut count = Count::default();
            for &(at, path) in &own {
                seen.add(&mut count, at, output, path);
            }
            let past = |counted: u64| counted.saturating_sub(OUTPUT_BYTES);
            let past_all = past(count.bytes.saturating_add(count.mentions));
            weighed.text = weighed.text.saturating_add(past(count.bytes));
            weighed.all = weighed
                .all
                .saturating_add(past_all)
                .saturating_add(count.once);
            weighed.past_output |= past_all > 0;
        });
    }
    let name = |at: usize| public_name(TEXT[at].field);
    if let Some(at) = seen.long_name {
        return Err(format!(
            "{} must be at most {MAX_NAME_BYTES} bytes",
            name(at)
        ));
    }
    weighed.long_text = seen.long_text.map(name);
    Ok(weighed)
}

/// Holds the text `method` would store of `params` to its bounds: each name's,
/// the call's, and each single text's. The refusal's text names the argument, or
/// the call's text, and the bound; where the text alone is inside the call's
/// bound, what counts a weight too; and where an output's own fields pass its
/// allowance, the allowance.
pub fn check_text(method: &str, params: &Value) -> Result<(), String> {
    let call = weigh(method, params)?;
    let outputs = if call.past_output {
        format!("; each output's own fields and tags count only past {OUTPUT_BYTES}")
    } else {
        String::new()
    };
    if call.text > MAX_CALL_TEXT_BYTES {
        return Err(format!(
            "the call's text must be at most {MAX_CALL_TEXT_BYTES} bytes{outputs}"
        ));
    }
    if let Some(field) = call.long_text {
        return Err(format!("{field} must be at most {MAX_TEXT_BYTES} bytes"));
    }
    if call.all > MAX_CALL_TEXT_BYTES {
        return Err(format!(
            "the call's text must be at most {MAX_CALL_TEXT_BYTES} bytes, \
             each label and output tag counting {NAME_BYTES} beside its own \
             and {NAME_BYTES} more once for each different name, each different \
             basket name and each certificate field {ROW_BYTES}{outputs}"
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

    /// The end of either refusal where an output's own fields pass its 256.
    const PAST_OUTPUT: &str = "; each output's own fields and tags count only past 256";

    fn total_text_past() -> String {
        format!("{TOTAL_TEXT}{PAST_OUTPUT}")
    }
    fn total_with_rows_past() -> String {
        format!("{TOTAL_WITH_ROWS}{PAST_OUTPUT}")
    }

    /// The refusal of a call with a text at `row` over the single text's bound.
    fn single_text(row: &Text) -> String {
        format!("{} must be at most 65536 bytes", public_name(row.field))
    }

    /// The outputs a call with one value at `row` and nothing else names: one
    /// where the value is an output's.
    fn outputs_to(row: &Text) -> u64 {
        TEXT.iter()
            .filter(|item| item.method == row.method && item.held == Held::Output)
            .filter(|item| row.field.starts_with(item.field))
            .count() as u64
    }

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
                // An output's text is inside the call's bound at one byte over
                // its own.
                Held::Counted | Held::Json => match (rows_to(row), outputs_to(row)) {
                    (0, 0) => (MAX_CALL_TEXT_BYTES, TOTAL_TEXT.to_string()),
                    (0, _) => (MAX_TEXT_BYTES, single_text(row)),
                    (rows, _) => (
                        MAX_CALL_TEXT_BYTES - rows * ROW_BYTES,
                        TOTAL_WITH_ROWS.to_string(),
                    ),
                },
                Held::Row | Held::Output => continue,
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
        // Across arguments: 65,536 bytes past the one output's 256, with 256
        // for each of four different names (the label, the basket and the two
        // tags), and one more in another argument.
        let call = |description: &str| {
            json!([{}, {
                "description": description,
                "labels": ["l".repeat(300)],
                "inputs": [{ "inputDescription": "i".repeat(10_000) }],
                "outputs": [{
                    "lockingScript": "00".repeat(100_000),
                    "outputDescription": "o".repeat(20_000),
                    "basket": "b".repeat(300),
                    "customInstructions": "c".repeat(34_336 + 256 - 4 * 256),
                    "tags": ["t".repeat(300), "u".repeat(300)],
                }],
            }])
        };
        assert_eq!(check_text("createAction", &call("")), Ok(()));
        assert_eq!(
            check_text("createAction", &call("d")),
            Err(total_with_rows_past())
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
        let tags = |n: usize| json!([{}, { "outputs": [{ "tags": vec![""; n] }] }]);
        for (call, most, refusal) in [
            (
                &labels as &dyn Fn(usize) -> Value,
                511,
                TOTAL_WITH_ROWS.to_string(),
            ),
            (
                &tags as &dyn Fn(usize) -> Value,
                513,
                total_with_rows_past(),
            ),
        ] {
            assert_eq!(check_text("createAction", &call(most)), Ok(()));
            assert_eq!(check_text("createAction", &call(most + 1)), Err(refusal));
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
        // One tag of 10 bytes and a description of 10 are within the output's
        // 256.
        let one = tagged_outputs("createAction", 50_000, &TAGS[..1]);
        assert_eq!(check_text("createAction", &one), Ok(()));
        for (tags, most) in [(2, 2_176), (3, 387), (4, 212)] {
            let call = |n: usize| tagged_outputs("createAction", n, &TAGS[..tags]);
            assert_eq!(check_text("createAction", &call(most)), Ok(()), "{tags}");
            assert_eq!(
                check_text("createAction", &call(most + 1)),
                Err(total_with_rows_past()),
                "{tags}"
            );
        }
    }

    #[test]
    fn a_label_or_a_tag_counts_each_mention_and_its_name_once() {
        let all = |method: &str, params: &Value| weigh(method, params).unwrap().all;
        // An output's description and its tag, 148 bytes, are its own: the call
        // counts the name's 128, once.
        let shared = tagged_outputs("createAction", 1_000, &TAGS[..1]);
        assert_eq!(all("createAction", &shared), 128);
        // Two tags pass the output's 256 by 30 bytes.
        let two = tagged_outputs("createAction", 1_000, &TAGS[..2]);
        assert_eq!(all("createAction", &two), 1_000 * 30 + 2 * 128);
        let labels = json!([{}, { "labels": ["a", "a", "b"] }]);
        for method in ["createAction", "internalizeAction"] {
            assert_eq!(all(method, &labels), 3 + 3 * 128 + 2 * 128);
        }
        // A label and a tag of one name are two names; the tag's mention is its
        // output's own.
        let both = json!([{}, { "labels": ["a"], "outputs": [{ "tags": ["a"] }] }]);
        assert_eq!(all("createAction", &both), 1 + 3 * 128);
    }

    #[test]
    fn a_name_of_its_own_for_each_output_counts_once_toward_the_call() {
        let call = |n: usize, tagged: bool| {
            let outputs: Vec<Value> = (0..n)
                .map(|i| match tagged {
                    true => json!({ "tags": [format!("tag-{i:06}")] }),
                    false => json!({ "basket": format!("bkt-{i:06}") }),
                })
                .collect();
            check_text("createAction", &json!([{}, { "outputs": outputs }]))
        };
        // 128 for a tag's name, 256 for a basket's.
        for (tagged, most) in [(true, 512), (false, 256)] {
            assert_eq!(call(most, tagged), Ok(()));
            assert_eq!(call(most + 1, tagged), Err(TOTAL_WITH_ROWS.to_string()));
        }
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
            for (call, most, refusal) in [
                (
                    &labels as &dyn Fn(usize) -> Value,
                    253,
                    TOTAL_WITH_ROWS.to_string(),
                ),
                (
                    &tags as &dyn Fn(usize) -> Value,
                    254,
                    total_with_rows_past(),
                ),
            ] {
                assert_eq!(check_text(method, &call(most)), Ok(()));
                for n in [most + 1, 10_000] {
                    assert_eq!(check_text(method, &call(n)), Err(refusal.clone()));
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
        // A name of 300 bytes for each output, all different: 44 past the
        // output's own 256, and the name's 256.
        let apart = |n: usize| (0..n).map(|i| format!("{i:0300}")).collect::<Vec<_>>();
        for method in ["createAction", "internalizeAction"] {
            assert_eq!(call(method, vec!["default".to_string(); 1_000]), Ok(()));
            assert_eq!(call(method, vec!["b".repeat(300); 1_000]), Ok(()));
            assert_eq!(call(method, apart(218)), Ok(()));
            assert_eq!(call(method, apart(219)), Err(total_with_rows_past()));
        }
    }

    /// A created action of `n` outputs, each described in `bytes` bytes.
    fn described(n: usize, bytes: usize) -> Value {
        let output = json!({
            "lockingScript": "51", "satoshis": 1, "outputDescription": "o".repeat(bytes),
        });
        json!([{}, { "description": "", "outputs": vec![output; n] }])
    }

    /// A payment's call of `n` outputs for one wallet, each with a remittance
    /// of `bytes` bytes: an identity key's 66, and the prefix and the suffix.
    fn remitted(n: usize, bytes: usize) -> Value {
        let outputs: Vec<Value> = (0..n)
            .map(|i| {
                json!({ "outputIndex": i, "protocol": "wallet payment", "paymentRemittance": {
                    "derivationPrefix": "p".repeat((bytes - 66) / 2),
                    "derivationSuffix": "s".repeat(bytes - 66 - (bytes - 66) / 2),
                    "senderIdentityKey": "0".repeat(66),
                }})
            })
            .collect();
        json!([{}, { "description": "", "outputs": outputs }])
    }

    #[test]
    fn a_payment_of_5_000_and_of_50_000_outputs_for_one_wallet_is_served() {
        for n in [5_000, 50_000] {
            for bytes in [82, 194, 256] {
                assert_eq!(
                    check_text("internalizeAction", &remitted(n, bytes)),
                    Ok(()),
                    "{n} {bytes}"
                );
            }
        }
    }

    #[test]
    fn a_created_action_of_2_000_outputs_with_descriptions_is_served() {
        for bytes in [50, 256] {
            assert_eq!(
                check_text("createAction", &described(2_000, bytes)),
                Ok(()),
                "{bytes}"
            );
        }
    }

    #[test]
    fn an_output_within_its_256_bytes_leaves_the_calls_64_kib_whole() {
        let mut call = described(2_000, 256);
        call[1]["description"] = json!("d".repeat(65_536));
        assert_eq!(check_text("createAction", &call), Ok(()));
        call[1]["description"] = json!("d".repeat(65_537));
        assert_eq!(
            check_text("createAction", &call),
            Err(TOTAL_TEXT.to_string())
        );
    }

    /// Each text of an action and of a payment's call, in a call that names
    /// 10,000 outputs.
    #[test]
    fn no_single_text_is_over_64_kib_whatever_the_outputs() {
        let mut held = Vec::new();
        for row in TEXT
            .iter()
            .filter(|row| ["createAction", "internalizeAction"].contains(&row.method))
            .filter(|row| row.held == Held::Counted)
        {
            let call = |bytes: u64| {
                let mut args = named(row.field, 0, sized(row.held, bytes));
                let mut outputs = args["outputs"].as_array().cloned().unwrap_or_default();
                outputs.resize(10_000, json!({}));
                args["outputs"] = json!(outputs);
                json!([{}, args])
            };
            // One of an output's own counts only past its 256: the call's total is
            // inside its bound a byte over the single text's.
            let (single, total) = match outputs_to(row) {
                0 => (TOTAL_TEXT.to_string(), TOTAL_TEXT.to_string()),
                _ => (single_text(row), total_text_past()),
            };
            assert_eq!(check_text(row.method, &call(65_536)), Ok(()), "{row:?}");
            for (bytes, refusal) in [(65_537, single), (2_000_001, total)] {
                assert_eq!(
                    check_text(row.method, &call(bytes)),
                    Err(refusal),
                    "{row:?} {bytes}"
                );
            }
            held.push(row.field);
        }
        assert_eq!(held.len(), 9, "{held:?}");
    }

    /// 10,000 outputs with no text of their own leave every other text of the
    /// call the bound it has without them.
    #[test]
    fn outputs_with_no_text_raise_the_bound_of_no_other_text() {
        let names = |n: usize| (0..n).map(|i| format!("{i:03}")).collect::<Vec<_>>();
        for (method, output) in [
            (
                "createAction",
                json!({ "lockingScript": "51", "satoshis": 1, "outputDescription": "" }),
            ),
            (
                "internalizeAction",
                json!({ "protocol": "wallet payment", "paymentRemittance": {
                    "derivationPrefix": "", "derivationSuffix": "", "senderIdentityKey": "",
                }}),
            ),
        ] {
            let call = |first: Value, more: Value| {
                let mut outputs = vec![output.clone(); 10_000];
                if !first.is_null() {
                    outputs[0] = first;
                }
                let mut args = json!({ "description": "", "outputs": outputs });
                for (name, value) in more.as_object().unwrap() {
                    args[name] = value.clone();
                }
                check_text(method, &json!([{}, args]))
            };
            let none = Value::Null;
            // Labels, many and small, and long: 253 of 3 bytes are the most.
            assert_eq!(call(none.clone(), json!({ "labels": names(253) })), Ok(()));
            for n in [254, 10_000] {
                assert_eq!(
                    call(none.clone(), json!({ "labels": names(n) })),
                    Err(TOTAL_WITH_ROWS.to_string()),
                    "{method} {n}"
                );
            }
            let long: Vec<String> = (0..2_490).map(|i| format!("{i:0300}")).collect();
            assert_eq!(
                call(none.clone(), json!({ "labels": long })),
                Err(TOTAL_TEXT.to_string())
            );
            // The call's description, alone and beside one label.
            let described = |bytes: usize| json!({ "description": "d".repeat(bytes) });
            assert_eq!(call(none.clone(), described(65_536)), Ok(()));
            assert_eq!(
                call(none.clone(), described(65_537)),
                Err(TOTAL_TEXT.to_string())
            );
            let mut beside = described(65_536);
            beside["labels"] = json!(["l"]);
            assert_eq!(call(none, beside), Err(TOTAL_TEXT.to_string()));
            // One output's instructions, a certificate's text say: past its own
            // 256 they are the call's, whatever the others leave of theirs.
            let instructed = |bytes: usize| {
                let own = json!({ "customInstructions": "c".repeat(bytes) });
                match method {
                    "createAction" => own,
                    _ => json!({ "insertionRemittance": own }),
                }
            };
            assert_eq!(call(instructed(256), described(65_536)), Ok(()));
            assert_eq!(
                call(instructed(257), described(65_536)),
                Err(total_text_past())
            );
        }
    }

    #[test]
    fn an_output_over_its_256_bytes_takes_the_excess_from_the_calls_64_kib() {
        // 64 bytes over: 1,024 of them are the call's 65,536.
        for (method, call) in [
            ("createAction", &described as &dyn Fn(usize, usize) -> Value),
            (
                "internalizeAction",
                &remitted as &dyn Fn(usize, usize) -> Value,
            ),
        ] {
            assert_eq!(check_text(method, &call(1_024, 320)), Ok(()));
            assert_eq!(
                check_text(method, &call(1_025, 320)),
                Err(total_text_past())
            );
        }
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
            if matches!(row.held, Held::Not(_) | Held::Row | Held::Output) {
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
