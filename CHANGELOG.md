# Changelog

The tag is the release of record. From 0.4.2 on, the crate on crates.io,
`bsv-wallet-infra-cloudflare`, carries the tag's version; entries before it
are named by their program and their date, and the manifest then read 0.1.0.

## 0.8.11+p8, 2026-12-29

- A received payment that was marked failed is completed when this server has
  checked its proof against its own headers; its outputs are offered once and
  its record carries the label `recovered by its proof`.
- The repair of a row's link offers its outputs and marks its inputs in the
  same write. An output is offered by a repair only where the row's own write
  held it; one that another write holds is left, with a line in the log.
- The proof of a transaction marks the coins it spends, those that are held
  too.
- A broadcast request is kept while a received row that needs it reads failed.
  A kept request is asked on its schedule for thirty days and once in thirty
  days after; a request made in the last thirty days is asked first.
- `RECEIVED_RECOVERY` (`off`, `dry`, `on`; off when absent) runs a one-time
  look at received rows that read failed; it writes a record for every row. The
  look judges every output of a row before it completes it, and writes only
  what it judged. It offers a received output only where its row holds the
  sender's key, the derivation prefix and the derivation suffix. A row with no
  answer is asked three times, twelve hours apart.

## 0.8.11+p7, 2026-12-29

- A `true` result posted by `updateTransactionStatusAfterBroadcast` is not
  counted. A `false` result is counted by the scripts this server runs for it,
  each read before it runs: with a stored parent not held it runs none.
- A transaction with a stored proof is not counted: no script of it is run, and
  a result posted for it is noted.
- Where the bucket alone holds a stored transaction's bytes and they are more
  than 102,400, they are weighed by their length before they are read. A
  transaction whose bytes are held nowhere is not counted. A read of its bytes
  that fails ends the call before the first note.

## 0.8.11+p6, 2026-12-29

- A call of at most 16,384 bytes whose scripts are ordinary operations, at most
  1,024 of them, is never counted; any other is counted by the caller's
  address. A small call that is counted is counted with those of at most
  102,400 bytes, 30 a minute, and over the count it meets the same signed 429.
- A call's scripts are those of the inputs this server judges: each unlocking
  script and the locking script it spends. Each is read before it runs. The
  ordinary operations are one list, `door::scripts::is_ordinary`; an
  operation that puts two or three elements on the stack counts two or three; a
  push is no operation, except in an input that checks a multi-signature.
- A call that waits writes nothing. A `processAction` refused before a script
  that counts it is read is answered by that refusal and is not counted. A
  read of the stored payment that fails is answered as before and is no reason
  to count.
- The test of the confiscation form comes after the count, over the same bytes.
  A call's stored parents are read once, for its class, the test and the
  judgment. Those whose bytes hold the form's marker elsewhere are read to
  900,000 bytes together; an action that rests on more is refused as too large.
  A result posted by `updateTransactionStatusAfterBroadcast` for a
  transaction with no stored proof is weighed by its bytes whatever the result.
- `GET /` says what is counted, as `counted`.
- No setting, no binding and no table changes. No verdict of a payment or an
  action changes but for the refusal named above.

## 0.8.11+p5, 2026-12-29

- The payment doors refuse a payment or an action whose bundle carries an
  unproven transaction of the node's confiscation form.

## 0.8.11+p4, 2026-12-29

- Built on the key library's 0.9.16.

## 0.8.11+p3, 2026-12-28

- How often one address may have this server run large scripts is counted: a
  call that can have it run more than 16,384 bytes of scripts. Two counts, each
  by the caller's address (an IPv6 by its /56): 30 a minute for a call of at
  most 102,400 bytes, 1 a minute for a larger one.
- A call is weighed before its first script and its first write: a payment by
  its bytes, inline or at rest; `processAction` by the signed transaction with
  its stored ancestry, and each `sendWith` companion with its own; a result
  posted by `updateTransactionStatusAfterBroadcast` by the stored transaction
  and the stored parents it spends.
- Over a count the answer is the signed 429 `ERR_RATE_LIMITED` with
  `Retry-After: 60`: not judged yet, present the same payment again. It is no
  verdict, nothing is written, and it adds nothing to the count.
- The first large call of a window is always judged. A call of 16,384 bytes or
  less is never counted and meets what it met before.
- Two rate-limit bindings to declare: `RATE_LIMIT_MEDIUM` and
  `RATE_LIMIT_LARGE`. Unbound, the calls are not counted.

## 0.8.11+p2, 2026-12-27

- The first broadcaster's word is taken for the transaction the send is for: an
  answer on another transaction of the bundle is no word for it.

## 0.8.11+p1, 2026-12-27

- A node's word is taken for the payment's own transaction: an answer that
  names another transaction is no word for the payment.

## 0.8.11, 2026-12-27: amounts are held to the supply and their sums are checked

- An amount is a whole number. An amount of satoshis in a call, and the total
  of a call's amounts, is at most the coin's whole supply; a call over it is
  refused whole, as an invalid parameter, and nothing of it is stored.
- A transaction given to be processed is held to the same rule, read from its
  own bytes, in every mode of sending.
- Sums of amounts are checked: a call whose amounts cannot be added ends in a
  refusal.
- A call of amounts inside the supply meets what it met before.

## 0.8.10, 2026-12-27: what a call stores for its text is bounded

- What one call stores for its text is bounded: all the text of one call at
  64 KiB; a label and an output tag each count 128 bytes a mention beside
  their own and 128 more once for each different name of the call; a basket
  name and a certificate's field each count 256.
- Each output a call names has 256 bytes of its own for its own fields (its
  description, custom instructions, remittance and tags); only what passes
  them counts toward the call's 64 KiB: the text's bound refuses no count of
  outputs.
- No single text of a call is longer than 64 KiB.
- A payment whose outputs' own fields are longer than 256 bytes, and together
  over the call's bound, is presented in several calls; each output is
  credited once.
- A call inside the bounds meets what it met before.

## 0.8.9, 2026-12-27: a pass's reads and a call's text are bounded

- The monitor's reads of many requests return ids and fixed-size fields; a
  request's bytes are read one request at a time, when it is acted on, so a
  pass's read is bounded whatever a request holds.
- **The text a call stores is bounded before anything is written**: a label,
  an output tag and a basket name at 300 bytes each; all the text of one call
  at 64 KiB. A call over a bound is refused whole, as an invalid parameter,
  and nothing of it is stored. The 300 bytes are the wallet interface's own
  bound, its types `LabelStringUnder300Bytes`, `OutputTagStringUnder300Bytes`
  and `BasketStringUnder300Bytes` (`@bsv/sdk` 3.2.0); a description has no
  bound of its own.
- A call inside the bounds meets what it met before.

## 0.8.8, 2026-12-27: the monitor's send ends inside its period

- **The monitor's send starts no request once 90 seconds of its task have
  gone**, and finishes the one it has begun; requests it did not reach wait
  for the next pass as they are, and every pass runs its other tasks.
- Its sends go to the least-tried requests first, then the oldest; a request
  the monitor puts back among the waiting ones keeps its count of tries.
  Where a send's record cannot be written, the try is counted if the store
  takes that smaller write, the pass's result says what was not written, and
  the pass goes on. The pass reads the time once, at its start, for every
  task that runs on a minute of the hour or the day.
- A caller meets what it met before: a send not yet taken is sent again by a
  later pass.

## 0.8.7, 2026-12-27: a payment is credited when the network holds it

- **A payment the network does not hold yet is not credited**: the call is
  answered `ERR_NOT_JUDGED`, `cause: "other"`, the payment on record and none
  of its outputs spendable; present the same payment again, and do not pay a
  second time. A node is known to hold a payment when a broadcaster's status
  says so (`SEEN_ON_NETWORK`, `SEEN_MULTIPLE_NODES`, `MINED`, `IMMUTABLE`,
  the same list for every broadcaster) or a network source answers known or
  mined; a payment that carries its checked proof needs no such word.
- **Presented again once a node holds it, the payment is credited once.** In
  the ordinary order, one call after another, the presentation that credits
  it answers as a first credit (`isMerge: false` and its satoshis) and a
  later one as a merge. Where the monitor's send credited it before the
  presentation, the answer is a merge. A caller treats `accepted: true` for a
  payment it holds open, a merge included, as that payment's credit.
- **The monitor's send and `processAction`'s own** record a transaction as
  taken on a node's word: the broadcaster's status, or, where its answer is
  neither that nor a verdict (a double spend, an invalid transaction), the
  network source's known or mined, asked once a send. With the take the
  monitor offers the held outputs; a basket insertion without
  `customInstructions` is offered by the next presentation. Until then the
  request waits for the next pass, and `processAction` answers `sending`.
- `INTERNALIZE_ZERO_CONF` governs nothing: the answers are the same under
  either value.

### Tests

- `tests/worker_answers.mjs`, `q1` to `q18`, under each value of the setting;
  unit tests in `src/services/mod.rs`, `src/services/arc.rs`,
  `src/services/woc.rs` and `src/storage/internalize_action.rs`.

## 0.8.6, 2026-12-26: the lock holds serde_json 1.0.157 and ecdsa 0.17.1

- **serde_json 1.0.157**, the requirement and the lock; **ecdsa 0.17.1**, the
  lock.

### Tests

- `src/door/payment.rs`, `tests/worker_door_policies.mjs` (7b), in the shapes
  they send, a level being an array or an object, the parameters themselves
  the first: parameters nested 127 levels or more are `-32700`; short of
  that, a value inside more than 64 levels, an empty array or object too, is
  refused `-32602`; the rest pass the door (three methods) and are served
  (`beginStorageTransaction`). The strings of 1 to 1,000,000 brackets they
  send, and an ordinary call after each, pass the door (three methods) and
  are served (`beginStorageTransaction`).
- `src/json_rpc.rs`: five texts, one of them an answer the server's own writer
  wrote, read as raw JSON, are written as the same bytes.

## 0.8.5, 2026-12-24: bsv-rs 0.9.15; refusals' words pinned; no outside-spend scan

### The key library and the work budget

- **bsv-rs 0.9.15**, the requirement and the lock. Both payment doors and
  `processAction` name bsv-rs's own finding that the eras an unproven coin's
  height can lie in read it differently: `ERR_NOT_JUDGED`,
  `cause: "coinEraUnsettled"`.
- **An input whose coin's height can lie in two eras is charged to the work
  budget the sum of its runs in both**: one whose two runs together pass
  2^31 units is answered `ERR_NOT_JUDGED`, `cause: "workBudget"`, at both
  payment doors.
- **What a signature check reads is part of a transaction's work**; a
  transaction past the work figure is `ERR_NOT_JUDGED`, `cause: "workBudget"`.

### What a payment is answered

- **A payment this server did not judge is answered not judged**,
  `ERR_NOT_JUDGED`, `cause: "other"`, nothing stored, and the message says
  what the caller does:
  - at both payment doors, an input whose parent was read by its id alone,
    the parent's proof carried: present the same payment again with that
    parent's bytes, naming its proof, ahead of the transaction that spends it
    (for a parent of 64 bytes, its own ancestry too), and do not pay a second
    time;
  - at rest (`beefAtRest`), an output the judgment finds is not there to
    spend, where a transaction in the bundle that the payment is not seen to
    rest on takes it: present the same payment again without that
    transaction, and do not pay a second time.
- **Inline (`tx`), a bundle that carries a transaction the payment does not
  rest on is refused as a structure**: `-32602` with no `data.code`, nothing
  stored, under `BEEF_VERIFICATION` `strict`, the default. Present the same
  payment again without that transaction.
- **An output that is not there refuses a payment only for what the payment
  rests on.** The judgment stops at the first such output it comes to, and
  answers `ERR_SPEND_REFUSED` where two transactions it judges, both of which
  the payment is seen to rest on, spend that output, or where one does and
  its creator's bytes do not hold that output. What a payment rests on is
  read of a bundle of at most 32,768 transactions and inputs together, more
  than the default `MAX_PAYMENT_BYTES` admits; past that, such a payment is
  not judged. For any other reason, `ERR_SPEND_REFUSED` is answered only
  where a script ran and failed or a transaction breaks a rule of its own.
- **The messages in the table of `tests/refusal_messages.rs` are pinned**:
  each is part of the wire, and changes only with that table and a line here.
  `ERR_NOT_JUDGED` for a transaction's total work, over one input or several,
  and `ERR_SPEND_REFUSED` for an input value past the money range are this
  server's own sentences. So is that of `ERR_NOT_JUDGED`,
  `cause: "coinEraUnsettled"`, which says what the caller does: present the
  creator's proof, or the payment again once the creator is mined.
- **A refusal's `data.txid` names a transaction, or is absent.**
- **`ERR_TX_REFUSED`'s message says what holds for its `data.refusal`**:
  "Transaction {txid} was refused at this time." (`invalidTx`,
  `doubleSpend`); "The sending of transaction {txid} was ended here before
  the network was known to take it." (`aborted`); "Transaction {txid} is not
  taken at this time, and this answer carries no reason." (`unrecorded`).
  Then, for every value: the payment is on record and may still be credited;
  present the same payment again, and do not pay a second time. Its `data` is
  `code`, `txid` and `refusal`. The message names no refuser, and the
  broadcaster's words stay on the request.
- **What each refusal of a payment means is stated once**, in the README:
  whether anything is stored when it is answered, and what the caller does.

### What each method answers

- **`updateTransactionStatusAfterBroadcast` takes both forms**: `[txid,
  success]` and `[auth, txid, success]`, each with its optional last member
  `{notes: [...]}`, beside the named object. The user is the authenticated
  connection's in every form; the `auth` member is not read.
- **`findProvenTxReqs`**: `notify` is the caller's own transaction ids.
- **`getBeefForTxid`**: a proven transaction, or one the caller holds;
  otherwise `null`.
- **`reviewStatus`**: `{"status_synced": 0}`. The store's review runs on the
  monitor's schedule and at `/monitor/run`.
- **`processAction` judges a spend at one height with the payment doors**:
  above the tip and above every proof the stored input BEEF carries.

### The monitor and the settings

- **The monitor asks no explorer whether a coin was spent elsewhere.** A coin
  spent outside this server stays offered, also after a spend of it is
  refused, until its wallet relinquishes it (`relinquishOutput`) or
  internalizes the transaction that spent it, or the checked proof of that
  transaction is stored here. The pass's record and the answer of
  `POST /monitor/run` carry `ext_spends_scanned` and `ext_spends_found`,
  always 0.
- **The monitor's review of a refused transaction is one write**: the
  transaction failed, its inputs freed and its outputs withdrawn.
- **`CHAINTRACKS_URL` in `wrangler.toml` and `wrangler.arcade-stage.toml` is a
  placeholder**: an operator sets its header service's URL there before a
  deploy. With no header service of its own the server asks WhatsOnChain for
  each proof's root and has no mining tip.

### The crate as a library

- A host that builds against this crate meets the rule that refused in
  `beef_at_rest::AtRestError::SpendRefused`: its field `rule`, a `SpendRule`
  (`Script`, `Output` or `Own`).

### Tests

- `tests/refusal_messages.rs`: messages of the typed refusals of a payment,
  word for word, in one table: both payment doors' and `processAction`'s.
- `tests/worker_coin_era.mjs`, section 14: each refusal given before anything
  is stored, at both doors, every row of every table as it was;
  `tests/worker_answers.mjs`, `v1`: the rows `ERR_TX_REFUSED` leaves.
- `tests/worker_reorg_gate.mjs`: a monitor pass asks the explorer's
  spent-status route nothing. `tests/worker_answers.mjs`, `r10`: the review's
  writes.
- `src/dispatch.rs`, `tests/worker_tracker_rule.mjs`,
  `tests/worker_reference_client.mjs`: each form of
  `updateTransactionStatusAfterBroadcast`, its rows the connection's user's
  whomever the `auth` member names.
- `tests/worker_answers.mjs`: what the reader methods answer a caller.
- `tests/every_form.rs`: the property's tips lie on both sides of each
  activation, and one and two blocks below the newest proof carried; a
  transaction's first copy unnamed and a later one named, a wrong BUMP
  index, a txid alone in every position; transactions of version 1 and 2;
  and `processAction`'s judgment under the same property.
- `tests/every_form.rs`, `tests/worker_coin_era.mjs`,
  `tests/worker_tracker_rule.mjs`: a parent given by its txid alone. Neither
  payment door judges it, and nothing is written; an own action is ended only
  where a reading refuses it, so one over such a parent is sent. Each form in
  which a parent is read so, and what makes the same payment judged.
- `tests/every_form.rs`, `tests/worker_coin_era.mjs` (section 15): an output
  that is not there to spend, taken by what the payment rests on and by what
  it does not, the first in every order of the entries.

## 0.8.4, 2026-12-17: every payment door judges a payment under the node's word at the mining tip

### Changed

- **Both forms of `internalizeAction`, inline (`tx`) and at rest
  (`beefAtRest`), judge a payment's scripts once, by one function, under
  the node's word of the spend's era**: bsv-rs's stream verifier with the
  chain's parameters and the mining tip, which resolves the standard word
  of the spend's era (the tip plus one; with no tip, the latest era the
  parameters know) and each coin's
  bits of the height its BUMP proves it at. One place builds the
  parameters and names the two budgets (`src/node_word.rs`). The same
  payment gets the same verdict at both doors, and it is the node's.
- **An unproven coin's era is an interval, and each era it can lie in is
  read** (`src/coin_era.rs`). Its floor is the highest height its
  creator's ancestry in the BEEF proves (a proven creator's own height; an
  unproven creator's, the highest its own inputs' creators give, followed
  back); its ceiling is the spend's height, never below the floor: the tip
  plus one, and never below the highest height the payment proves plus
  one. Floors and readings are settled from every transaction the payment
  carries, whatever their order on the wire, each transaction placed where
  bsv-rs's verifier folds it: one whose entry names a BUMP that carries its
  txid is proven; any other, even one a BUMP carries, waits for every
  transaction it spends, and those one entry releases are placed in wire
  order; a coin's height is that of the first BUMP that carries its
  creator. Each transaction is placed once, where bsv-rs's verifier first
  takes it: a copy whose entry names a BUMP that carries its txid is placed
  proven where it is read, as the verifier folds it, even where an earlier
  copy of it waits for a parent. A door takes a payment only where its walk
  placed the subject and read its inputs: a payment the verifier takes is
  `ERR_NOT_JUDGED`, `cause: "other"`, where the walk has not placed the
  subject, has not placed a transaction it came to, or holds an input whose
  coin's interval touches more than one era without that coin, naming the
  transaction and the input. The spend's height is one value for a
  payment, fixed when the tip is taken, after every proof is checked and
  before any transaction is placed. The walk that settles them takes one
  step for each transaction and each input, whatever the order: the
  transactions that wait are keyed by txid, each with the count of its
  creators not yet placed, and a creator's placing wakes only those that
  wait on it. Whether the subject is proven is, at both doors, whether a
  checked BUMP carries its txid, whichever copy of it names one. A creator
  the payment does not carry gives no floor; a spend of its output is
  refused by the verifier as an output not there, never taken. Two
  transactions the payment does not prove that spend one coin are refused,
  whatever their order. A coin
  whose interval is one era is read once, as before. One whose interval
  spans eras is read in each, by bsv-rs's one-input door at that era's
  first height, beside the stream verifier's reading in the spend's era:
  every reading passes, taken; every reading fails, `ERR_SPEND_REFUSED`;
  the readings differ, `ERR_NOT_JUDGED` with `cause: "coinEraUnsettled"`,
  whose cure is to present the creator's proof, or to present the payment
  again once the creator is mined; an interval that reaches before
  Genesis (no proven ancestry at all), `ERR_NOT_JUDGED`, `cause:
  "beforeGenesis"`, cured by the creator's proof. A floor is taken only
  from a root checked against the header service before the payment is
  accepted, never from the proof of a 64-byte transaction, and not at all
  where `BEEF_VERIFICATION` is not strict.
- **`BEEF_VERIFICATION` is `strict` unless set otherwise**, and any word
  it does not name is `strict`: every root of a payment is checked against
  the header service. Set to `log_only` (a failing root is logged) or
  `skip` (no root is checked), no proof height is trusted for a coin's era,
  so every payment that spends an unproven parent's output is refused
  `ERR_NOT_JUDGED`, `cause: "beforeGenesis"`, an honest chained payment
  included. Both deployments set `strict`.
- **Finality and a coinbase's maturity are judged as the node judges them,
  at the mining tip**: a lock time against the tip's height plus one, or
  against the tip's median time past for a time lock, when a sequence is
  not final; a coinbase output's spend against 100 blocks from the tip plus
  one. The tip is the header service's own: its tip route
  (`/findChainTipHeaderHex`) and its range route (`/getHeaders`) give the
  tip's height and the eleven headers that end at it, each linked to the
  one before; the median time past is the library's `median_time_past`. No
  explorer is asked for it.
- **The tip is a cached chain fact, held one minute**
  (`node_word::TIP_LIFETIME_MS`, 60,000 ms, the header service's own ingest
  interval), in the isolate's memory, and ended sooner when the server
  learns of a header above it (a root the header client confirms,
  `node_word::saw_header_at`). A cold payment makes two calls for it, a
  warm one none. **The tip is never older than the payment's own proofs**:
  both doors check the BEEF's roots first, a root above the held tip ends
  that tip, and only then is the tip taken; a tip still below the highest
  height the payment proves is lifted to it. **A tip is never below a
  height the server has seen**: the server keeps the highest height it has
  seen confirmed (a root its header client checked, or a tip it read); a
  read that answers below it (one begun before a newer root was checked)
  is not held, and its answer is lifted to that height for the payments
  waiting on it. **The tip's read is bounded
  and shared**: its two calls together have
  `node_word::TIP_READ_LIMIT_MS` (1,500 ms), past which there is no tip;
  one read in flight serves every payment waiting on it, each waiting at
  most that limit by the clock; a read that ends
  with no tip is remembered for `node_word::TIP_SILENT_MS` (10,000 ms), in
  which no payment asks again and every payment meets the header service
  as silent; no tip past its age is ever kept. Only a read begun after the
  newest read to answer, in the order reads begin whatever the clock says,
  changes the held tip or the silence: a read that ends late leaves a newer
  held tip held, and a clock set back holds no older tip. A tip that lags
  judges a lock time and a coinbase's depth
  more strictly, never less. When the header service does not answer, or
  answers fewer than eleven linked headers, there is no tip: a payment with
  lock time 0 or every sequence final and no coinbase spend is judged as
  before; one whose lock time or coinbase spend only a tip settles is not
  judged and refused (`needsTip`); a held tip past its age is never used.
- **Every transaction of the BEEF that it does not prove is run, each input
  once; one it proves is not**, the subject included when it carries its
  own proof.
- **An unmined payment that the network's mempool would refuse is refused**:
  the standard word applies its rules (minimal pushes, a clean stack, a
  null dummy, upgradable no-ops, the number-length policy and the rest)
  to every spend the BEEF does not prove.
- **The budgets, the same at both doors and at `processAction`'s check, and
  named in each call**: 8,000,000 bytes of stack per input; and a work
  budget, in units of an opcode reached or a byte fed to a hash, of
  2,147,483,648 (2^31) units for one input and the same figure for the total
  of one transaction's inputs (bsv-rs's `WorkBudget`, both bounds,
  `node_word::SCRIPT_WORK_BUDGET`). A caller meets them so: an input whose
  run would pass 2^31 units is stopped there, and a transaction whose inputs
  together pass 2^31 units is stopped after the input that crosses it; either
  is refused `ERR_NOT_JUDGED`, `cause: "workBudget"`, naming the transaction
  and that input, never as invalid and never taken. Each other reading of a
  coin's era is bounded the same way: one reading of a transaction, read
  once and shared by its inputs as the verifier's own pass shares it, its
  inputs that pass charged in order to one total under both bounds, and
  stopped at its first input that is not taken (the payment's answer is the
  least transaction and input not taken): a transaction's other readings
  spend at most 2^31 units in inputs that pass and one input's 2^31 units
  in the input that ends them. So one
  transaction, however often it is written, costs at most two passes (the
  spend's era, and the one older era its coins' intervals can touch), each
  stopped after the input that crosses 2^31 units. The other readings of a
  transaction run once, only after the verifier has run it and read past
  it without a refusal, and a payment the
  verifier refuses for a reason every era shares (its structure, an
  output's shape, an amount, finality, a coinbase's depth, a budget, a
  script whose coin has one era) keeps that refusal: only a failing script
  at an input whose coin's era is not settled is settled by its other
  readings. The two bounds are per input and per transaction. 2^31 units is a figure
  of this stack's, not a constant of the node's: it is anchored on the
  node's own bound for validating a non-standard transaction. The most an
  input of the stored production bundles spends is 14,660 units.
- **A refusal carries a typed member** at both doors, beside its text,
  `-32602`, `parameter: "tx"`, so a caller tells the refusals apart by the
  member alone. The contract a client keys on is `data.code` and, for
  `ERR_NOT_JUDGED`, `data.cause`; the message's prose is not a contract
  and may change:
  - `data: { code: "ERR_SPEND_REFUSED", txid, input }`: the node's word
    refuses a spend (a script fails, or the transaction pays a P2SH output,
    creates value, or spends an output not there);
  - `data: { code: "ERR_NOT_FINAL", txid, input: null, lockTime }`: the
    transaction is not final for the next block at the tip; never taken as
    paid, it may be presented again once final;
  - `data: { code: "ERR_IMMATURE_COINBASE", txid, input, coinbaseHeight }`:
    an input spends a coinbase output not matured for the next block;
  - `data: { code: "ERR_NOT_JUDGED", cause, txid, input }`: the server did
    not judge the spend, and refuses it: `cause` `beforeGenesis` (a coin or
    a spend from before Genesis, or an unproven coin whose era can lie
    before it), `coinEraUnsettled` (an unproven coin read differently in
    the eras it can lie in), `memoryBudget` or `workBudget` (a run
    that would pass a budget), `needsTip` (a lock time or a coinbase's
    maturity, which only a mining tip judges, with the header service
    silent).
  `txid` names the transaction whose spend it is, the subject or an
  ancestor; `input` its input, or `null` for a rule of the whole
  transaction.
- **`processAction` judges what it sends in the call once, before anything
  is written**: the action it sends, and each held action a `sendWith` sends
  with it, each with its stored input BEEF, by the payment doors' own
  judgment under the node's word at the tip, the tip never below the
  highest height its input BEEF proves, as the doors take theirs. Each
  coin's era is settled as at the doors by the same function: a coin its
  input BEEF proves, at that height; an unproven one, under every era its
  creator's interval touches. A refusal refuses the call with the payment
  doors' member, `-32602`: `ERR_SPEND_REFUSED` (a script fails in every
  era its coin can lie in, or the transaction pays a P2SH output, creates
  value or spends an output not there),
  `ERR_NOT_FINAL`, `ERR_IMMATURE_COINBASE`. Nothing is written and nothing
  sent: the action keeps its status and its inputs, a held action named in
  `sendWith` stays held, and the same call can be made again once the
  transaction is final or the coinbase matured.
- **A held action is judged for finality and maturity when it is sent, not
  before**: a no-send action whose lock time is ahead of the tip, or which
  spends a coinbase not yet matured, is stored `nosend` with its inputs
  held; the call that sends it with `sendWith` judges it then. A delayed
  action is taken for the monitor's send, as any other.
- **At `processAction` the server sends what it does not judge**: a coin
  whose readings in the eras it can lie in differ, a coin or a spend from
  before Genesis, a run past a budget, a lock time or a
  coinbase's depth with the header service silent, an input BEEF it cannot
  read. The action is sent as any other and the network judges it; nothing
  is marked failed or invalid and no refusal is recorded. Only a script that
  fails under the node's word in every era its coin can lie in ends the
  caller's own action before a send.
  The same holds where a client reports its own post failed
  (`updateTransactionStatusAfterBroadcast`). The payment doors still refuse
  a payment they do not judge (`ERR_NOT_JUDGED`).
- **Where the server holds no input BEEF for the action** (a held or
  delayed action, or none stored), `processAction` ends the caller's own
  action only for a coin whose proof it holds: each input is checked by
  bsv-rs's one-input door under the same word and budgets, against the
  caller's own stored parent and that parent's stored proof, every input
  read. A coin proven at or after Genesis whose script fails there fails
  the action and releases its inputs, whatever inputs come before it. A coin with no stored proof has no known era (it
  may be from before Genesis), so it is not judged: the action is sent as
  any other and the network judges it, nothing marked failed or invalid
  and no refusal recorded; the same for a coin proven before Genesis and
  for a parent not held here.
- **A payment whose subject spends a proven transaction and which also
  carries that transaction's unproven ancestors is judged on them**: where
  one of them spends a coin whose era its interval does not settle, both
  doors answer `ERR_NOT_JUDGED`, `cause: "coinEraUnsettled"`, naming that
  transaction, and `processAction` sends such an action with no verdict.
  The remedy is to present the payment without what lies above its proven
  transactions. Nothing above a proven transaction makes a door take
  (`docs/DIVERGENCES.md` row 38).
- **An AtomicBEEF that is not a payment by a check a stream can make
  only at its end is refused at both doors**: a transaction waiting for
  a parent the bytes never carry, the subject missing, or a transaction
  the subject does not reach. Inline, the door that holds the whole
  bytes, with `BEEF_VERIFICATION` `strict` (the default), refuses them
  `-32602` with no member before any script is run; at rest, the door
  that reads a stream answers the first refusal its stream meets: where
  another transaction of the bytes is refused or not judged before the
  stream's end (a script, `ERR_NOT_JUDGED`, `ERR_NOT_FINAL`,
  `ERR_IMMATURE_COINBASE`, a budget), that typed answer, and where none
  is, their structure. The answer of record for such bytes is the
  structure refusal (`docs/DIVERGENCES.md` row 39).
- **A payment presented at rest that no broadcaster has taken stays
  `unproven`** and is sent again by the monitor on each pass, whatever a
  broadcaster answers; with `INTERNALIZE_ZERO_CONF` on, a basket
  insertion's output is listed while it waits. The same as 0.7.12
  (`docs/DIVERGENCES.md` row 37).

### Added

- `tests/payment_doors_agree.rs`: one payment through both doors beside the
  node's word, for each rule, the two budgets' boundaries and a subject
  with its own proof; and a property over every rule at six transaction
  versions, coins and tips on both sides of each era boundary: the inline
  door's verdict, the at-rest door's and the node's word are equal in
  every case, and the table of differences is empty; the property gains
  lock times on both sides of each tip's height and of the median time
  past, three sequences, coinbases on both sides of maturity and tips on
  both sides and none (1,440 cases), and the three refusals at each door.
- `tests/worker_beef_at_rest.mjs`: the same bytes inline and at rest in the
  Worker runtime, each refusal's member; a lock time above the tip and one
  at the tip's height with the header service silent and serving its tip.
- `tests/worker_tracker_rule.mjs`: `processAction` at the header service's
  tip in the Worker runtime: a no-send action not final, and one spending a
  coinbase not matured, held; each sent with `sendWith` while it cannot be
  mined, refused, and the first sent once its lock time has passed; a delayed action
  taken; a P2SH output, a coin's era by its input BEEF and a failing script
  refused before any write; a coin from before Genesis sent, with an input
  BEEF and with none, and after a client's failed post kept as it was; a
  delayed action with no input BEEF and a failing script, queued for its
  send when its coin has no stored proof or one before Genesis, ended when
  its coin's stored proof is after Genesis; a pay-to-public-key-hash spend
  of a coin with no stored proof queued; a spend of an unproven coin over a
  coin proven before Chronicle, locked by `OP_0 OP_IF OP_VERIF OP_ENDIF
  OP_1`, sent with no verdict, and the same lock on a coin proven after
  Chronicle refused before any write; a send whose two inputs are not
  taken, sent with no verdict; a send
  over a proven transaction whose input BEEF carries its unproven parent
  above it, in both halves of row 38, sent with no verdict; and the
  wallet's own spend, built by `createAction` and signed, of a coin whose
  stored input BEEF carries an unproven chain down to a proven creator,
  one transaction of which spends with a signature by a key not its
  coin's: refused before any write, naming that transaction and its
  input, nothing posted, and the coin freed by `abortAction`; with that
  transaction signed rightly, sent.
- `tests/tracker_rule.rs`: the one-input check of a failing script by the
  coin's stored proof: none, before Genesis and after Genesis; a
  failing script after a coin with no stored proof; and the judgment
  before a send of that signed own spend over that stored chain: refused,
  naming the transaction signed by the wrong key and its input; with it
  signed rightly, taken.
- `tests/coin_era_doors.rs`: the rule for a coin's era on every row of the
  stack's coin-era vectors (`tests/fixtures/coin-era-vectors.json`), and
  those rows through both doors; an unproven parent over old coins with a
  lock only the newer era passes, an honest chain over a newer coin, an
  honest key-hash parent over old coins; `OP_0 OP_IF OP_VERIF OP_ENDIF
  OP_1`, which passes only for a coin before Chronicle, at both doors and at
  `processAction`; a property over a coin of every true height in its
  interval, where the doors never take what the node at that height
  refuses and `processAction` refuses only what the doors refuse and sends
  what they do not judge; each case and each row written in every order of
  its transactions, with each written twice and with its prefix written
  again, and with its floor given by a transaction a BUMP carries, its
  entry naming that BUMP and not, the at-rest door also read 13 bytes at a
  time; and payments of eleven and twelve transactions in orders shuffled
  from a named seed, the twelfth a BUMP carries written named and not, the
  verdict never moving; and the work budget of the other readings.
- `tests/payment_walk.rs`: at both doors, a chain written every child
  ahead of its parent, taken, its walk growing with the chain's length
  alone; a subject whose every input is read in both eras, taken, its
  readings growing with the inputs alone; an amount out of range at an
  input whose coin's era is not settled, refused; a subject carried twice
  in each order, proven alike at both doors; two transactions spending
  one coin, refused in every order; a transaction a BUMP carries written
  without naming it, ahead of its parent, not judged as in the usual
  order; a chain and its prefixes written again, each transaction's other
  readings run once.
- `tests/every_form.rs`: a property over every form a payment's
  transactions can be written in, drawn from a named seed: small sets of
  proven roots at heights on each side of both activations and unproven
  chains and fans over them, each output locked to pass in every era, in
  none, or in one; each transaction written one to three times, each copy
  naming its proof or not, now and then naming a BUMP that does not carry
  it, a proof carried or left out, the entries in any order. Each door's
  answer (its code, cause, transaction and input) equals its answer on the
  usual form of what bsv-rs's verifier took the form to be (each
  transaction once, in the order the verifier takes it, proven where it
  proves it); a form the verifier refuses as a form is refused so at both
  doors; each transaction's other readings run at most once; both doors
  agree. 20,000 forms in the suite, more under `EVERY_FORM_COUNT`. And at
  both doors, five payments in which a copy names its proof after an
  earlier copy waits for a parent, each answered as its usual form; a
  walk that has not placed the subject, one that holds an unsettled input
  without its coin, and one with a transaction it could not place, each
  not judged; no form answered with the walk's own `other`; and a payment
  whose proofs lie on both sides of Chronicle, in each order, with no tip
  and a tip below them, read 1, 13 and 65,536 bytes at a time: one spend
  height, the same answer at both doors. The property's forms are BEEF V1
  and V2, with a carried transaction's txid alone now and then, 64-byte
  transactions, transactions of one to three outputs, a coin from outside
  the payment below a transaction it does not prove, transactions above a
  proven one, and a lock whose other reading is charged in units; and
  three more lines: no transaction's other readings charge more than its
  total's bound or run more than one input not charged; a door takes only
  what bsv-rs's verifier, alone on the bytes, takes; a form taken is taken
  without what lies above its proven transactions. At both doors, a
  subject whose two inputs are not taken, one input's other reading run;
  and a payment over a proven transaction carrying its unproven parent
  above it, both halves of row 38, not judged naming that parent, and
  taken without it.
- `tests/worker_coin_era.mjs`: in the Worker runtime, the tip's read past
  its limit, one read shared by concurrent payments, a silent header
  service remembered and asked again, a proof above the held tip at both
  doors, and the coin-era rows at both doors; a payment in four orders and
  with a transaction written twice at both doors; the work budget of the
  other readings; a tip read
  that answers below a root checked while it was in flight; a chain
  written child first at both doors and a subject whose every input is
  read in both eras; and at both doors a transaction a BUMP carries
  written without naming it ahead of its parent, and a chain with its
  prefixes written again, read once; and five payments in which a copy
  names its proof after an earlier copy waits for a parent, each answered
  at both doors as its usual form; at both doors, a subject whose two
  inputs are not taken, not judged at its input 0; both halves of row
  38; and row 39's two answers.

## 0.8.3, 2026-12-13: bsv-rs 0.9.10; relinquish answers for the caller's own row; processAction compares the signed outputs

0.8.2 was never tagged; its changes are released here.

### Changed

- **`relinquishCertificate` by serial number finds the caller's own
  certificate**, matched on the caller, the serial number, and the `type`
  and `certifier` when given, as the reference keys it. A caller whose
  serial number another user also holds is answered `1` for its own; a
  caller who holds no such certificate is answered `0`.
- **A relinquish answers what it changed.** `relinquishOutput` and
  `relinquishCertificate` answer `1` only when the call relinquished a row
  still held; of two calls at once for one row, one is answered `1` and
  the other `0`.
- **`processAction` refuses a signed transaction whose output differs from
  the script the action stored for it** at creation, with the reference's
  text, "rawTx output locking script for vout N not equal to expected
  output script.", before anything is written; and the same when the
  signed transaction lacks an output the action stored. Change, whose
  script the caller derives, is not compared. A stored script the server
  cannot read back is answered `WERR_INTERNAL`, nothing written; the
  action can be processed again or aborted.
- **A payment that spends an output whose script shifts by a count above
  the signed 64-bit range is accepted**, as the node accepts it: an
  `OP_LSHIFT` or `OP_RSHIFT` whose non-negative count is encoded wider
  than 64 signed bits zeroes the element and the script runs on
  (GHSA-wwvq-gqg2-v2pj). This holds at `internalizeAction`, inline and at
  rest, and at `processAction`'s local script check; 0.8.1 refused such a
  spend. A negative count is still refused. Pinned by
  `tests/shift_count_doors.rs`, and through the doors on the Worker's
  wasm32 build by `tests/worker_tracker_rule.mjs`.
- **bsv-rs 0.9.10** (from 0.9.8). No other answer changes: the library's
  other fixes in 0.9.9 and 0.9.10 (GHSA-cghw-ff4j-6h52 among them) reach
  no path a call to this server takes, and a BEEF's parse now holds each
  transaction's bytes once; the parse estimate is kept as it was
  (`docs/beef-measure-audit.md`, brought to 0.9.10).
- **The payment figure is kept** (`MAX_PAYMENT_BYTES`, 614,400 bytes where
  unset): read again at this pin, it stays, because the request's own
  decoding still holds one JSON value for each byte of a payment. It is
  raised when a request's byte fields are read without that.

## 0.8.1, 2026-12-12: answers written from their types

### Changed

- **Every answer is written from its result's type straight to the
  response's text**, through one path for every method (`dispatch::answer`,
  `json_text`): a byte field's numbers (`inputBeef`, `sourceTransaction`,
  `BEEF`, `competingBeef`, `rawTx`) go into the text as they are written,
  and an answer's peak memory is bounded by a small multiple of its length
  (at the 8 MiB response bound, at most 30 MiB from the method's result to
  the signed response in the counted model: `tests/beef_measure.rs`,
  `every_answer_that_carries_bytes_stays_under_the_ceiling`). The text is
  the one written before, byte for byte, every object's members in key
  order; a caller meets nothing new.
- **A sign-later `createAction` is filled up to the response bound.** The
  fill's own bound, `MAX_FILLED_RESPONSE_BYTES`, is the 8 MiB response
  bound (it was 2 MiB): a `createAction` with `isSignAction` and
  `includeAllSourceTransactions` whose filled response is within 8 MiB
  carries every input's `sourceTransaction`; past it, every one is `null`,
  as before. The decision is still arithmetic first, all or none.

## 0.8.0, 2026-12-12: bsv-rs 0.9.8 and bsv-middleware-cloudflare 0.8.1

### Changed

- **bsv-rs 0.8.16 and 0.8.17, crossed on the way to 0.9 with no line
  until 0.8.4.** 0.8.16: a 64-byte transaction is never taken as proven by
  a merkle path, and a 64-byte entry whose named BUMP does not carry it is
  refused; a caller of `internalizeAction` meets a 64-byte subject recorded
  unproven and broadcast, and the false claim refused `-32602`
  (`TxidNotInBump`), inline and at rest. 0.8.17: a count, index or length
  read from outside is judged at full width before it is narrowed; on the
  Worker (wasm32) a caller meets the same verdicts as on a 64-bit host.

- **bsv-rs `0.9.8`** (the caret, from `0.8.15`) and
  **bsv-middleware-cloudflare `=0.8.1`** (core `0.5.0`, from `=0.7.2` and
  `0.4.1`); the lock holds one bsv-rs. The server's code moves to the 0.9
  types (`Txid`, `MerkleHash`, a BEEF's rows changed through its doors, a
  transaction's members through its accessors); what a call answers is the
  same except in the rows below.
- **A byte field of an argument is read in both wire forms.**
  `internalizeAction`'s `tx` is read as an array of numbers (the reference's
  form, the form bsv-rs 0.9 writes) and as a hex text, and the BEEF is built
  from the decoded bytes. An array element that is not an integer from 0 to
  255 is refused `-32602`, "tx: element N is not a byte (an integer from 0 to
  255)"; a `tx` of any other JSON type is refused `-32602`, "tx: expected an
  array of bytes or a hex text". A remittance member sent as `null` is read
  as an absent one, as before. The arguments are read the same way named
  and positional. `createAction`'s `options.knownTxids` and
  `options.sendWith` are read as hex texts of 64 digits (the reference's
  form) and as arrays of 32 numbers, and `options.returnTXIDOnly` (the
  reference's name) is the member the typed arguments hold, a value of it
  that is not a boolean refused `-32602`; the storage acts on none of the
  three. `inputBEEF` is not read by this server, in either form and under
  either name. What the server writes is unchanged: a
  byte field of an answer (`inputBeef`, `sourceTransaction`, `competingBeef`,
  `beef`) is an array of numbers, a script and a txid are hex texts.
- **A BEEF is read by bsv-rs 0.9's rules.** An entry under a format byte
  other than 0, 1 or 2 is refused; an entry of exactly 64 bytes that names a
  BUMP which does not carry its txid is refused like an entry of any other
  length (at rest: "TxidNotInBump"); an entry of 64 bytes carried by a BUMP
  of its own is taken as unproven, as before. The words after "Failed to
  parse AtomicBEEF: " and the names in an at-rest refusal's message are the
  library's 0.9 words; the code is `-32602` as before.
- **The estimate's BUMP constants pay for what bsv-rs 0.9.8's reader
  keeps** (`door::beef_measure`), each from the size of the structures it
  pays for at their worst, as a table grows: over every BUMP, 110 heap
  bytes a BUMP, 230 a level, 70 a leaf and 80 a hash; in the BUMP that
  carries the most, 210 a leaf and 320 a hash (from 64, 230, 85, 40, 510
  and 355). The reader keeps an entry for every hash of every BUMP until
  the parse ends. A BEEF of one BUMP of many leaves, or of leaves that are
  duplicates, is admitted at a larger size than before; one of many BUMPs
  whose leaves carry hashes, at a size about 11% smaller.
- **The estimate pays for every transaction's bytes as 0.9.8's reader
  keeps them** (`door::beef_measure`): an entry's body (up to twice its
  bytes), its transaction's serialization cache and its scripts, held
  until the parse ends. Every transaction's bytes are charged 5 heap bytes
  a byte (2 on every byte of the BEEF, as before, and 3 more on a
  transaction's, new); the transaction whose own read costs the most is
  charged 1 a byte for its read (from 7). A BEEF of one large transaction
  is admitted up to about 4.19 MB (from about 2.80 MB); one of 3 to 100
  transactions carrying large scripts, up to about 4.7 to 5.0 MB (from
  5.8 to 12.0 MB). Each allocation of the reader, the term that pays for it
  and the family that measures it: `docs/beef-measure-audit.md`. The
  budget (24 MiB), the payment figure and the refusals' wire shapes are
  unchanged.
- **The measure reads what the library's decoder reads.** Every varint is
  read at the decoder's full 64 bits, on every target alike.
- **The measure admits only what it read to the end.** An inline AtomicBEEF
  it cannot read whole is refused `-32602`, "Failed to parse AtomicBEEF: the
  BEEF cannot be read to its end" (a BEEF cut short among them), without
  reaching the parser; `processAction`'s signed transaction, "Failed to parse
  the transaction: it cannot be read to its end"; a signed transaction whose
  stored input BEEF it cannot read whole, "the transaction is too large to
  process".
- **`processAction` reads a signed transaction's outputs the same way.**
  Every count and length is read at 64 bits on every target, a script or
  input that runs past the bytes is refused as above, and no more outputs
  are set aside than the bytes can hold; a transaction read before is read
  the same.
- **The authentication door is bsv-middleware-cloudflare 0.8.1's.** A
  sign-in session held across the move is read as before (the stored
  session's form and key are the same in both). An identity key that is not
  a compressed public key (02 or 03 and 64 hex digits) is refused 401
  `ERR_INVALID_AUTH`. A body that declares no length and passes 8 MiB is
  refused by the middleware as it arrives, 413 `ERR_AUTH_BODY_TOO_LARGE`
  with the bound in `budget`; unsigned bodies past the isolate's bound are
  answered 503 `ERR_AUTH_BODIES_FULL` with `Retry-After`; a body that does
  not arrive in 30 seconds is answered 408 `ERR_AUTH_BODY_TIMEOUT`. A body
  that declares more than 8 MiB is refused as before, 413
  `ERR_BODY_TOO_LARGE`.
- **`docs/DIVERGENCES.md`** gains two rows kept on purpose: `createAction`
  takes an input that names one of the wallet's own change outputs (row 18,
  `tests/worker_answers.mjs` n5), and `internalizeAction` reads a `null`
  remittance member as absent (row 19).
- **Tests.** `tests/beef_at_rest.rs`: `tx` in both forms, an element that is
  no byte, a `tx` of neither form, a `null` remittance, and the two answers
  for a subject of 64 bytes, named and positional. `src/dispatch.rs`:
  `createAction`'s txid lists in both forms and `inputBEEF` unread, named
  and positional. `tests/beef_measure.rs` holds the estimate over 0.9.8's
  measured parse on every family, and just past each growth of the
  reader's tables on BEEFs of many BUMPs and of one (their leaves hashes,
  txids or duplicates) and of many minimal transactions, and on BEEFs of
  1 to 100 transactions each carrying a lock or an unlock of 8,000 to
  285,000 bytes, chained or not, with the largest of each shape the door
  admits: the estimate at least 1.19 times the parse, every admitted parse
  within the budget. The generated BEEFs carry scripts up to 20,000
  bytes. On the compiled Worker,
  `tests/worker_beef_at_rest.mjs` holds both answers for a subject of 64
  bytes at rest and inline, and the route fixture of a BEEF cut short
  carries the measure's words. `tests/beef_measure.rs` holds the measure to
  64-bit varints and, over generated and mutated BEEFs, to reading whole
  every BEEF the library reads; `tests/worker_door_policies.mjs` sends a BUMP
  with a 64-bit leaf offset to the compiled Worker.
- **The reference's storage client can use this server (#23).** The
  settings are answered by a mapping, with no write: `makeAvailable`, the new
  `getSettings` and `migrate` answer a stored `mainnet` as `main` and a
  stored `D1` as `SQLite`; every other stored value as stored; the row is not
  rewritten. The dates stay `createdAt` and `updatedAt` (the snake-case
  names are not added beside them: this estate's toolbox reads either name,
  and both at once are refused there). `getCapabilities` answers `{}` (no
  scheduled concurrent access, no BRC-177 no-send expiry, no action
  batches). `destroy` answers `null` and destroys nothing.
  `insertCertificateAuth(auth, certificate)` inserts as `insertCertificate`
  does and answers the new certificate's id.
- **An error carries the reference's `WalletError` members beside its own.**
  Every JSON-RPC error keeps its `code`, `message` and `data` byte for byte
  and adds `isError: true` and `name`: `WERR_INVALID_PARAMETER` for -32602
  and -32001, `WERR_INTERNAL` for -32603, `WERR_UNAUTHORIZED` for -32003,
  `WERR_NOT_IMPLEMENTED` for -32601, `WERR_BAD_REQUEST` for -32700 and
  -32600; `parameter` where the refusal names one (the outpoint of
  `ERR_INPUT_UNAVAILABLE`, `tx` for `ERR_TX_REFUSED` and `ERR_PAYMENT_SIZE`).
  The response bound's 413 -32005 is unchanged.
- **`findOrInsertUser` with an identity other than the session's** is
  answered as the reference answers it: HTTP 200 (was 401), its `code`
  -32003, `message` and `data` as before, with `name: "WERR_UNAUTHORIZED"`.
  It is the one method that takes an identity from its arguments; every
  other acts for the session's identity.
- **`createAction`'s inputs carry `type`** beside `inputType` (the
  reference's signer reads `type`), and **a new action's `reference` is
  twelve random bytes in base64**, as the reference writes it and as the
  reference's wallet requires it back; a reference written before is read as
  any text.
- **The reference's wallet can use this server as its only store.** A new
  user is stored with `activeStorage` set to this store's identity key, as
  the reference writes it; a user stored before with an empty one is
  answered with the key by `findOrInsertUser`, the row not rewritten (the
  reference's `WalletStorageManager` takes a store as active only when the
  two are equal). `relinquishOutput` and `relinquishCertificate` answer the
  number of rows relinquished, `1` or `0`, as the reference does (they
  answered `{"relinquished": bool}`). `listOutputs` still answers each
  `outpoint` as the object `{txid, vout}`.
- **A wallet can sign later.** A `createAction` that sends both
  `isSignAction` and `includeAllSourceTransactions` as `true` is answered
  with every input's `sourceTransaction`, the raw transaction it spends, as
  an array of bytes like `inputBeef`, as the reference's storage answers it
  and as the reference's signer needs it. When the filled response would
  pass 2 MiB, the fill's own bound within the response bound of 8 MiB,
  every one is `null`, as before, and the call still succeeds. The filled
  length is decided by arithmetic before anything is filled, and the answer
  is filled in place: the whole answer path stays under the request ceiling
  of `tests/beef_measure.rs` (96 MiB). Any other `createAction` is answered
  as before.
- **`tests/worker_reference_client.mjs`**, the CI job `reference-client`:
  the reference's `StorageClient` (`@bsv/wallet-toolbox-client` 2.18.1)
  completes `makeAvailable`, `findOrInsertUser`, `internalizeAction`,
  `listOutputs`, `listActions`, `createAction`, `abortAction`,
  `processAction`, `relinquishCertificate` and `destroy` against the
  compiled Worker; and the reference's `Wallet` over a
  `WalletStorageManager` holding that one store receives a payment
  (`internalizeAction`), lists it, spends it signed and processed by its
  own signer, lists its actions, takes back an action left to sign later
  with `abortAction`, signs another later with `signAction` and has it
  processed, and relinquishes an output.
  `tests/stored_beef_readers.rs` reads an export of stored transactions
  (`STORED_TX_ROWS`, skipped without it) through the readers `createAction`
  and `listOutputs` use. `docs/DIVERGENCES.md` gains rows 20 to 22, 25
  to 30, 32 and 33; row 24 is mended and gone, and the numbers 23 and 31
  are not used.
- No migration, no `wrangler.toml` change.

### Migration

A caller that sends `tx` as hex or as an array of bytes, txid lists in either
form, and its optional members absent or `null`, changes nothing. A caller of
`makeAvailable` or `migrate` that compares `chain` with `mainnet`, or `dbtype`
with `D1`, compares with `main` and `SQLite` (or accepts both). A caller that
reads an error by `code`, `message` or `data` meets them unchanged, beside the
added `isError`, `name` and `parameter`. A caller that calls
`findOrInsertUser` with another identity meets HTTP 200 where it met 401.
`getSettings`, `getCapabilities`, `destroy` and `insertCertificateAuth` are
answered where they were -32601. A new action's `reference` is a base64 text.
A caller of `createAction` that sends both `isSignAction` and
`includeAllSourceTransactions` as `true` meets each input's
`sourceTransaction` as an array of bytes where it met `null`, unless the
filled response would pass 2 MiB. A caller that sends an inline AtomicBEEF cut
short meets "Failed to parse AtomicBEEF: the BEEF cannot be read to its end". A reader of `findOrInsertUser` meets `activeStorage` as
this store's key where it met an empty text. A reader of `relinquishOutput`
or `relinquishCertificate` meets `1` or `0` where it met
`{"relinquished": bool}`. A caller
whose identity key is sent uncompressed sends the compressed form. A client
that holds a sign-in session keeps it across the deploy; a client that is
answered 401 signs in again, as it does today.

## 0.7.12, 2026-12-09: the at-rest scripts pass runs under a memory budget of 8,000,000 bytes

### Changed

- **The at-rest reader of `internalizeAction` runs the script interpreter under
  a memory budget of 8,000,000 bytes.** The BEEF object spooled at rest is read
  as a stream (`beef_at_rest.rs`), and its scripts pass now runs under a
  per-stack memory budget of 8,000,000 bytes, the opt-in of GHSA-752g-c73c-cpq3
  (a sixteenth of a 128 MB isolate's ceiling). An ordinary payment's scripts
  hold far less than that.

## 0.7.11, 2026-12-09: what a call answers names the outcome, and a payment presented again writes its broadcast request

### Changed

- **`createAction` adds no input of its own under `options.namedInputsOnly`.**
  With the member `true`, the call is refused `-32602` when it names no
  input, or when the named inputs that can be spent do not cover the
  outputs and the fee ("the named inputs (N sats) do not cover the outputs
  (M sats) and the fee (~F sats); options.namedInputsOnly adds no other
  input"). Absent, `null` or `false`, the call selects inputs to cover the
  outputs and the fee; any other value is refused `-32602`.
- **`processAction` answers what the broadcaster said in its own send.**
  Taken: `sendWithResults` `unproven` and `notDelayedResults` `success`, the
  row `unproven`. Refused as invalid: `sending` and `invalidTx`; a double
  spend: `sending` and `doubleSpend`; no verdict or a policy refusal:
  `sending` and `serviceError`; each such row stays `sending` and the
  monitor sends it again. Refused by the local script check: `failed`, no
  `notDelayedResults`, `log` the reason, the row `failed`. Each `sendWith`
  companion: `sending`, queued for the monitor's send; with companions, a
  taken send answers no `notDelayedResults`. A delayed call answers
  `sending` and no `notDelayedResults`; a no-send call, no `sendWithResults`
  entry. A wallet on the reference's toolbox raises `WERR_REVIEW_ACTIONS`
  from `createAction` or `signAction` when its send in the call is refused,
  is a double spend or gets no verdict; the action stays `sending` for the
  monitor's next send.
- **`listActions` lists failed actions under the reference's label**
  `specOpFailedActions`
  (its label id `97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153`): the
  caller's actions whose status is `failed`; the other labels named beside it
  filter as labels do; `unfail` beside it is refused `-32602`. Without the
  label, failed actions are not listed.
- **A named input `createAction` cannot use carries why in `error.data`**,
  where the server can read why: `-32602` with its text, and `data`
  `{code: "ERR_INPUT_UNAVAILABLE", outpoint, reason}`, `reason` one of
  `heldByAction` (locked by an action not yet signed, or taken by another
  call), `spent` (spent by an action past signing, or marked spent),
  `unknown` (no row of this user), `sourceFailed` (its transaction failed or
  its broadcast was refused), `sourcePending` (its transaction is not
  completed and waits on its send, its proof or its broadcast request, or is
  not yet signed). The text names no row id; the id of an action that holds
  the input is logged.
- **A broadcast request marked refused records why** under its history's own
  `refusal` key, `{when, by, outcome, detail, secondSource}`: `by` the path
  (`internalizeAction`'s own send; `processAction`'s or
  `updateTransactionStatusAfterBroadcast`'s local script check; the monitor;
  `abortAction`), `outcome` `invalidTx`, `doubleSpend` or `aborted`,
  `detail` the broadcaster's words as kept (below), the check's or the
  monitor's, at most 512 characters, none for an abort; `secondSource` what
  the second source answered where it was asked. It is written only onto the
  request that mark moved.
- **What is kept of a broadcaster's words** is its status word and its short
  reason: from an answer in JSON, its own top-level status and reason
  fields; a URL without its query; no word that names a token, a key, a
  secret or a header, nor the word after it; at most 160 characters. The
  refusal record and the text of `internalizeAction`'s refusal carry these
  words alone, and `error.data` carries the refusal's member alone.
- **`findProvenTxReqs` returns a request's history without its `notes` and
  without its `refusal` record**, to every caller that holds the
  transaction; its other keys, such as `broadcastTaken`, stay. A history
  that is not JSON is returned `{}`. A reader on the reference's toolbox
  takes a history without `notes`.
- **An `internalizeAction` refused because its transaction was refused
  carries one member** beside its text, on the first presentation ("rejected
  by network", or a refusal held on the request) and on a later one whose
  own row failed: `data` `{code: "ERR_TX_REFUSED", txid, refusal}`,
  `refusal` `invalidTx`, `doubleSpend` or `aborted` from the request's
  refusal record; with no record, `doubleSpend` for a request marked
  `doubleSpend`, else `unrecorded`. A refusal held on the request is named
  from its own words.
- **A payment presented again with no broadcast request writes one.** A
  merge with no proof onto the caller's row that is not completed, when no
  broadcast request stands for its txid, goes through the send-or-hold step
  a first presentation does: the request is written and the transaction
  sent or queued. What the merge writes that the monitor frees is written
  held, and what the first presentation held stays held, until the take
  offers it; with no answer from the broadcaster, an error in a later step,
  or the call cut off, it stays held. A merge onto a row whose request
  stands sends nothing and writes no request.
- **A merge writes a held output held in the statement that writes it**: a
  wallet payment's, and a basket insertion's that carries its instructions,
  when the merge holds; an insertion without instructions is written
  offered. A held output the monitor frees, presented again as a basket
  insertion without instructions, is not re-classed: the merge writes
  nothing for it (`mergeResults` `merged: false`) and the monitor frees it
  at the send's take or the stored proof.
- **The monitor offers held outputs again by one statement**,
  `REMARK_FREED_OUTPUTS_SQL`, at the send's take, the stored proof, the
  canary's SEEN and the unfail proof; the native test that ties what
  `internalizeAction` holds to what the monitor frees reads it, pins its
  text, and fails on a re-mark written out beside it.
- **The ARC hosts asked:** `https://arc.gorillapool.io` alone, for a send and
  for a proof. A refusal or a take is read only from an ARC answer's own
  fields: on a 2xx its JSON, on a 4xx or 5xx its JSON carrying ARC's own
  status (460 to 475). Any other page is no answer from that host, whatever
  its words.
- **A host changes nothing:** no migration, no setting, binding, variable or
  secret, no scheduled task.
- **Tests.** `tests/worker_answers.mjs` (in the Worker gate): named inputs
  only (`n1` to `n4`); `processAction`'s answer by the broadcaster stub's
  take, refusal, double spend and no verdict, a delayed call, and a call
  with a `sendWith` companion (`p1` to `p3`); the failed-actions label
  (`l1`); each reason of an unavailable named input (`u1` to `u6`); the
  refusal record on each path and the words it keeps (`r1` to `r5`); what
  `findProvenTxReqs` returns of a history, to the maker and to a second
  holder (`r6`); one
  member on both presentations (`v1` to `v3`); a held output written held
  and kept freeable (`h1` to `h3`); a payment presented again with no
  broadcast request (`x1` to `x4`); the ARC host asked and what is read
  from a page (`a1`). `tests/worker_tracker_rule.mjs` reads the record of
  the monitor's double-spend mark (`mk12`) and of its unfail pass's mark
  (`st17`), and the notes of a request's history from the stored row (`d`,
  `e`, `m`). Native tests read the reasons and members, the refusal record's
  statement, the words kept of a broadcaster's answer, what is read from an
  ARC answer, and the merge's INSERTs against the monitor's statement.

## 0.7.10, 2026-12-08: internalizeAction reads a standing broadcast request before it sends

### Changed

- **When `internalizeAction` takes a transaction that carries no proof and a
  broadcast request for its txid already stands, it answers from that request
  when the request records a proof, a broadcaster's take, or the network's
  refusal; otherwise the call sends the transaction itself and answers by the
  broadcaster's outcome.** The request is read first:
  - **proven** (the request `completed`, or a proof stored for the txid):
    answered from the record, nothing sent;
  - **taken**: a broadcaster's take recorded on the request
    (`broadcastTaken` in its history) while the request is in flight
    (`unmined`, `unknown`, `unconfirmed`, `callback`, `reorg`): answered from
    the record, nothing sent;
  - **refused** (`invalid`, `doubleSpend`): nothing sent; the second source
    is asked once. When it says the network holds the transaction, the call
    is answered as for a take, and the request is `unmined` with the take
    recorded. Otherwise the call is refused `-32602`, "Transaction {txid}
    rejected by network (invalid tx | double-spend)", the caller's own row is
    `failed` and its outputs are not offered, as for any transaction the
    network refuses;
  - a refusal held on the request: answered with the held refusal;
  - any other state (no proof, take or refusal recorded): the call sends the
    transaction itself and answers by the broadcaster's outcome, as for a
    transaction it has never seen.
- **What a send of a standing request leaves.** Taken: a request waiting on a
  send (`nosend`, `unsent`, `sending`, `unprocessed`) is `unmined`; every
  request the send was taken for has the take recorded; and the rows waiting
  on a send (`nosend`, `sending`, `unprocessed`) are `unproven`, as the
  monitor's send leaves them. No verdict, or a policy hint: a `nosend`
  request is queued `unsent` for the monitor's next send. Refused by the
  network: the standing request and every other user's rows are left as they
  are; only the caller's own row is failed.
- **What is held.** With `INTERNALIZE_ZERO_CONF` on (`true`, `1` or `yes`),
  an output held on the three paths below is one the monitor frees at the
  send's take or at the stored proof: a wallet payment's, and a basket
  insertion's that carries its instructions (`customInstructions`). With it
  off or unset, a payment presented at rest holds every output the call
  wrote, as a transient fault does; the other two paths hold the outputs the
  monitor frees. An output the monitor frees is held (spendable `0`) until
  the monitor's send of the transaction is taken or its proof is stored.
- **A payment presented at rest** (`beefAtRest`, past the D1 line) is never
  posted from the call. When the second source says the network holds it, it
  is answered as a take. Otherwise, or when the second source gives no
  answer, the outputs the monitor frees are held with `INTERNALIZE_ZERO_CONF`
  on, and every output the call wrote with it off or unset; the caller's
  inputs are given back, and a request the call writes, or a standing
  `nosend` request, is queued `unsent` for the monitor's send; the answer
  carries `sendWithResults` `unproven` and `notDelayedResults` `serviceError`.
- **A call that ends in an error at its broadcast request holds what the
  monitor frees.** When `internalizeAction` answers an error at its broadcast
  request (a read or a write of the request, its BEEF or its notes) before
  any broadcaster's take, the outputs the call wrote that the monitor frees
  are held and the caller's inputs are given back; an error of either step is
  logged.
- **A merge with no proof of its own onto a row whose request records neither
  a proof nor a take holds what the monitor frees.** Onto a row that is not
  `completed`, whose request records neither a proof nor a take, such a
  merge writes a new output the monitor frees held, and an output it names
  now as a wallet payment keeps the spendable it had; onto a row whose
  request is proven or taken, a merge offers what it writes.
- **The second source's word.** In WhatsOnChain's `/txs/status` answer, an
  entry with no error says the network holds the transaction; an entry with
  the error `unknown` says it does not; any other entry is no answer for its
  txid (status `error`). `abortAction` refuses to abort a `nosend`,
  `sending` or `unprocessed` transaction whose entry is answered with such an
  error, as it refuses one the network holds.
- **The writes after a take are best-effort.** Once a broadcaster has taken
  the transaction (or the second source says the network holds it, or the
  payment carries a checked proof), the call's own writes for it (the
  request, its BEEF, the take record, the moves of the request and of the
  waiting rows) are best-effort: an error is logged (`internalize: ... was
  not written after its take`) and not retried, and the call answers the
  take, the caller's inputs still spent.
- **A take is recorded on the request** under the history's own
  `broadcastTaken` key (`{when, by}`, never among the bounded notes) at this
  server's own sends (`internalizeAction`'s, `processAction`'s, the
  monitor's) and wherever the second source's word moves a request
  (`internalizeAction`, a client's report of its own send by
  `updateTransactionStatusAfterBroadcast`, and the monitor's re-checks of
  `unfail` and refused requests). A request in flight with no take recorded
  is sent again; a broadcaster's "already known" counts as a take.
- **A host changes nothing:** no migration, no setting, binding, variable or
  secret, no scheduled task.
- **Tests.** `tests/worker_tracker_rule.mjs` drives two users and a counting
  broadcaster through each standing state and the paths that record a take
  (`st1` to `st23`, `mk15`, `mk16`), a request write that errs on a held
  path (`st20`), a second presentation onto a held, a taken and a proven row
  (`st21`, `st22`), and an abort whose second-source entry carries an error
  (`st23`), and one transaction named as a wallet payment and as two basket
  insertions, one carrying its instructions, at rest, through the monitor's
  take, the stored proof, a request write that errs and a second
  presentation (`st24` to `st28`); `tests/worker_beef_at_rest.mjs` reads a
  payment at rest the network does not know queued `unsent`; native tests
  read the standing request's classes over the real migrations, and hold the
  call's and the merge's holds to the monitor's own statements that free
  them.

## 0.7.9, 2026-11-28: bsv-rs 0.8.15

### Changed

- **bsv-rs `0.8.15`** (the caret, from `0.8.11`), the newest 0.8 on the index;
  bsv-middleware-cloudflare stays `=0.7.2` and the lock holds one bsv-rs. The
  lock moves bsv-rs and this crate's own version, nothing else. The published
  advisories of bsv-rs this release takes, by the release that carries each
  fix: 0.8.12, GHSA-33fm-jcm5-4m3m; 0.8.13, GHSA-j4w5-4g84-q3f4; 0.8.14,
  GHSA-wh67-gjx6-4qqh, GHSA-56fp-4337-6vfh, GHSA-7vx5-cf5p-5c48,
  GHSA-63w6-rpmj-r9gg, GHSA-grrj-gwrr-v7r3, GHSA-mqr8-3gvc-hhg3,
  GHSA-fm3p-cmwv-rf6h, GHSA-4gp5-q4cj-4qjf, GHSA-33px-hj7f-4cpj and
  GHSA-43mf-m7fg-m74w; 0.8.15, GHSA-pfv3-7r7f-mhgh, GHSA-f2rq-878r-pgxv,
  GHSA-mp9c-g2q9-q3qw, GHSA-jx5m-j63r-7fgw, GHSA-jgrp-wvcx-vxf3 and
  GHSA-jjhc-7hvh-c3hm.
- **The estimate's constants are measured against bsv-rs 0.8.15's reader.**
  The measure of a BEEF (`door::beef_measure`) counts, beside each BUMP's
  leaves, the leaves that carry a hash, over every BUMP and in the BUMP that
  carries the most; the estimate has a term for each. The four BUMP leaf
  constants are the least that hold the estimate a fifth over every measured
  parse of 0.8.15, rounded up. The budget (24 MiB), the payment figure and the refusals'
  wire shapes are unchanged.
- **Tests.** The many-leaves BUMP fixtures are as tall as their offsets need.
  `tests/support/beef_shapes.rs` builds five more BUMP families (a row of
  txids, leaves on every level of 64, txids on paths apart, one BUMP and
  many); `tests/beef_measure.rs` holds the estimate over the measured parse
  on every family at the payment figure and on the BUMP families at the sizes
  between, and holds the largest payment the doors admit within the payment
  figure, through `internalizeAction`'s steps, under the request ceiling.
- **`internalizeAction` takes a subject of exactly 64 bytes as unproven**: a
  BUMP is not read as its proof, in the inline and the at-rest form; it is
  posted and waits for its proof like any unproven subject. The rule is the
  library's (bsv-rs 0.8.15, GHSA-jjhc-7hvh-c3hm); one function,
  `beef_at_rest::bump_proves_subject`, says it for both forms. Every other
  length is read as before.
- **Tests.** The function at 63, 64 and 65 bytes; the at-rest reading and the
  inline form's word for a 64-byte subject; `tests/worker_beef_at_rest.mjs`
  holds both forms on the compiled Worker: unproven, posted, a request left
  for the monitor, no proof stored.
- No migration, no `wrangler.toml` change.

## 0.7.8, 2026-11-28: the monitor's reorg passes store a proof only after it is checked

### Changed

- **The monitor's two reorg passes store a provider's proof only after it is
  checked.** The hourly shallow sweep and the pass on a drop of the chain's
  height check a provider's proof against the transaction's own txid and the
  header service's root at that height before they store it. A stored row
  takes the check's own height, index and root; a proof that is not stored
  leaves the row as it is and is named in one log line (the txid, the
  provider, the reason).
- **On a drop of the chain's height, a stored proof whose root the header
  service no longer carries at its height is replaced only by a checked proof
  from a provider.** Otherwise the row and its request are left as they are,
  the pass records the row as the deep sweep does (`deep_reorg_unrepaired`),
  and the deep sweep asks for a proof again on each of its passes. When the
  header service does not answer, nothing is changed and nothing is stored.
  Neither pass writes a request, a transaction or an output.
- **Proof answers carry the name of the provider that gave them**, for the
  monitor's log lines.

## 0.7.7, 2026-11-28: a door reads at most 600 KiB of a payment's bytes

### Changed

- **A door reads at most the payment figure of a payment's bytes**: the
  Worker's setting `MAX_PAYMENT_BYTES`, in bytes; missing, zero or malformed,
  614,400 (600 KiB), and a zero or malformed value is named in the log once
  for each isolate.
  `GET /` shows the figure in force as `max_payment_bytes`. An ordinary
  payment is about a kilobyte; an operator who must take a larger one raises
  the setting. `internalizeAction`'s AtomicBEEF, inline (`tx`, a JSON array of
  bytes or a hex string) or at rest (`beefAtRest`, on the length the reference
  names, before the caller's user is looked up), and `processAction`'s signed
  transaction (`rawTx`) over it are
  refused before any of it is parsed or verified and before anything is
  written, with the arguments named or positional. A JSON array is decoded no
  further than the figure (an array between the figure and the request's
  1,000,000-item bound is refused by the figure); a hex string is held on its
  length before it is decoded. The answer is `-32602`, the code of every
  refused argument here, with the message `Not judged: this payment is {size}
  bytes, and this host reads at most {budget} bytes of a payment: ...` (or
  `... is more than {budget} bytes, the most this host reads of a payment:
  ...` where the size is not known) and `data` `{code: "ERR_PAYMENT_SIZE",
  budget, size}`; each refusal is counted by one `payment.not_judged` log
  line. A Worker's isolate is memory-limited and a door bounds what it reads.
  The reference names no such figure (its storage server holds a request's
  bodies at 8 MiB and its arrays at 1,000,000 items); this host differs on
  purpose. The figure is provisional; its reading at the next bsv-rs pin is in 0.8.3.
- **A provider's answer that carries a proof, a BEEF, a transaction, a
  transaction's status or a broadcast's outcome is read within a bound**: a
  merkle proof from ARC, WhatsOnChain or Bitails, a raw transaction from
  WhatsOnChain, Arcade's stored record, the answers of ARC, WhatsOnChain and
  Arcade to a posted transaction, the WhatsOnChain proof `GET
  /monitor/probe-woc` shows, and the body of `/arcade/callback` are read no
  further than twice the figure and 64 KiB (an answer declaring a longer
  length is not read); the merkle path or transaction inside is then held to
  the figure. Past either, that provider
  is taken as unavailable at that moment, as on its error; each is counted by
  one `provider.answer_not_read` log line. WhatsOnChain's status answers
  (`/txs/status`, the second source asked after a broadcaster's refusal) and
  its spent answers are read within the same bound; past it, the answer is
  WhatsOnChain's error, so after a refusal it is no answer and the rows are
  held without credit, as in 0.7.6. A broadcaster's answer to a post past
  the bound is no answer, the road of a broadcaster that cannot be reached
  (ARC: the next endpoint, then WhatsOnChain; WhatsOnChain: its service
  error; Arcade: asked again, then the outage's fallback to ARC and
  WhatsOnChain), never a refusal and never an acceptance. The answers that
  carry a block header, a chain height or a fee policy, and Arcade's event
  stream, are not held to this bound. No dependency moves; no migration, no
  `wrangler.toml` change.

### Tests

- `door::payment`'s and `services::arc`'s unit tests, the setting's fallback
  and its log line, the positional form, the answer bound, and a door under
  another figure; `tests/worker_door_policies.mjs` 1b and 8b-8e,
  `tests/worker_beef_at_rest.mjs` 3b and 3c and `tests/worker_proof_hold.mjs` g-j:
  one byte over refused at each door, named and positional, with no row
  written (the users table included) and the log line pinned, exactly the
  figure passed to the door's own handling, a Worker with
  `MAX_PAYMENT_BYTES = "2000"` following it and one with `"600k"` serving
  the default and saying so once, and a provider's answer over the figure or
  past the bound not read on any proof path. The at-rest suite's accepted
  chain is one of exactly the figure. 3c: a caller the store has never seen
  presents a reference one byte over the figure: the pinned refusal and log
  line, and no table gains a row, the users table included; a fresh caller's
  reference of exactly the figure is accepted.
- `tests/worker_beef_at_rest.mjs` 1c: ARC's answer to a post past the bound,
  one that read whole would accept and one that would refuse: each leaves
  the payment as an unanswered post leaves it (accepted, its row unproven,
  its output held), and a line names the answer not read.
- `tests/worker_tracker_rule.mjs` mk14: the broadcaster refuses and the
  second source's answer passes the bound (one that, read whole, would say
  "not known"): the caller is answered the refusal and the rows are held
  without credit, as in mk9.

## 0.7.6, 2026-11-28: a coin's row is marked from a checked proof of its spender

### Changed

- **`internalizeAction`: a coin's row is marked from a checked proof of its
  spender.** A call marks the internalizing user's own rows at the subject
  transaction's inputs. Any other user's row at an outpoint the subject spends
  is marked when the subject's checked proof is stored, from the stored bytes
  of the subject, and only when those bytes hash to the proven txid. Nothing
  changes for a row that another transaction already spends.
- **`internalizeAction`: a call's own transitions are restored unless its
  transaction is taken.** What the call marked at the subject's inputs is
  restored on every outcome of the broadcast except acceptance: a double-spend
  or invalid refusal, a policy refusal (460 to 475), and a transient fault
  under either `INTERNALIZE_ZERO_CONF` setting. When the broadcaster later
  accepts a policy-held transaction on a re-announce, the monitor marks those
  inputs again.
- **`internalizeAction`: a transaction whose inputs' parents are absent is
  refused.** If the subject of a BEEF passed in the call's `tx` carries no
  merkle proof and names an input whose parent the BEEF does not hold, the
  call is refused with `-32602` and the reference's message, "The tx parameter
  must be valid AtomicBEEF". The refusal comes before any write or broadcast,
  under every `BEEF_VERIFICATION` setting.
- **`internalizeAction`: a refused payment fails only the internalizing user's
  own row.** The compensation after a broadcaster's refusal fails only the
  internalizing call's own transactions row. It never touches a row that is
  `completed` or carries a proof, and it zeroes that row's outputs only while
  the row reads `failed`. The compensation runs even when the restore of the
  call's inputs returns a storage error, and the call then answers that error.
- **`internalizeAction`: a refusal the second source cannot answer holds the
  rows without credit.** If the broadcaster refuses the subject and the second
  source cannot be asked (an error rather than an answer), the caller is
  answered as before, with the refusal (`-32602`, "Transaction <txid> rejected
  by network (...)"). The transaction's rows are held without credit, its row
  `unproven`, its outputs `spendable = 0` and its request `unmined`, until one
  of three endings: its checked proof is stored (its outputs are credited
  then, once); the broadcaster accepts it on the monitor's re-announce (its
  outputs are credited then, as a taken transaction's are); or it fails by the
  request's own road (nothing of it was ever offered). A later presentation of
  the same transaction while it is held is answered the same refusal, without
  a broadcast: by the same user before any write, and by another user once
  that user's own rows are written, which are held the same way, without
  credit.

## 0.7.5, 2026-11-28: the script check runs under a stack-memory budget

### Changed

- **The local script check runs under a stack-memory budget of 1,000,000
  bytes** (`tracker_rule::SCRIPT_MEMORY_LIMIT`). The check behind `internalizeAction`,
  `processAction` and `updateTransactionStatusAfterBroadcast` passes the
  budget to every `Spend` it builds; the count is the interpreter's under the
  block word (both stacks, each element with its per-element overhead). A
  script whose stacks would pass the budget is declined by the interpreter as
  a resource limit, which the check answers as no verdict, as it answers any
  local resource limit: the broadcaster's answer decides, and no transaction
  is refused for it. A host that verifies a caller's script in a
  memory-limited isolate sets such a budget (GHSA-7vx5-cf5p-5c48). The lock
  is unchanged (bsv-rs 0.8.11); no migration, no `wrangler.toml` change.

### Tests

- `storage::tracker_rule::tests`: a spend whose stack passes the budget is
  no verdict; a small script keeps its verdict (with `tests/tracker_rule.rs`,
  which pins the honest verdicts); one element filling the budget exactly is
  judged and one byte more is declined, so the check runs under the named
  budget.

## 0.7.4, 2026-11-27: one row per payment under concurrent calls

### Changed

- **`internalizeAction`: the transaction row and the output row are written
  by guarded inserts.** The transaction row's insert carries, inside the
  statement, the predicate of the read that decides "new" or "merge" (the
  user and the txid), and writes the row only when that read would still find
  none; a call whose insert writes nothing reads the row that stands and goes
  on as the merge a later call is. The output row's insert holds the schema's
  key, one row to (`transaction_id`, `vout`, `user_id`); an output whose
  insert writes nothing is merged onto the row that stands. So a user holds
  one transaction row for an internalized txid and one output row for an
  outpoint, in whatever order the statements of concurrent calls reach D1;
  each call is answered as accepted, one as new and the others as merges, and
  the satoshis of the answers sum to the payment.
- **The other inserts on that path hold their keys the same way**: the proof
  request (one to a txid), the default basket, a named basket, a label and a
  tag (each insert carries its read's predicate), and the label and tag map
  rows (one to their pair). A call that finds a row standing uses it.
- **A call names each output index once.** A call whose `outputs` name one
  output index more than once is refused: under whichever protocols (two
  wallet payments, two basket insertions, one of each), and whether or not
  the storage holds the transaction or the output. The answer is `-32602`,
  the code of every refused argument here, with the message
  `The outputs parameter must be unique outputIndex values`
  (`WERR_INVALID_PARAMETER` of `outputs`). The message is the reference's,
  which gives it in one form only: a transaction held whose output row
  stands at the index, the index named as a wallet payment and as a basket
  insertion (the other forms: `docs/DIVERGENCES.md`, row 17). The reference
  was read at its head of 2026-11-27, `bsv-blockchain/ts-stack`
  57c5f13055b555b83c1ef368fff3650abd21b6ef, not run. The answer is given
  where the call's specifications are read, after an index out of range or
  a missing remittance is answered: no row of the transaction, of an output
  or of a proof request is written, and nothing is announced. The same call
  naming the index once is then answered as a call alone is
  (`docs/DIVERGENCES.md`, row 17).
- Every other call alone writes the rows it wrote and is answered as it was.
  No migration and no configuration change.

### Tests

- `storage::internalize_action` (`test_one_row_*`): the statements on SQLite
  over the actual migrations, a call's deciding statements run one at a time:
  two calls for one payment in a named order and in every order of their
  statements, the same with the second call naming another output index, one
  call after another, and each insert's condition against its read's
  predicate and the schema's key.
- `storage::writers` (`find_or_create_*`): the basket, label and tag
  statements the same way.
- `tests/worker_tracker_rule.mjs`, now run by the `worker` check: the
  compiled Worker on workerd's D1, one AtomicBEEF posted by two sessions of a
  user at the same moment, 40 payments in turn; each leaves one transaction
  row and one spendable output, the balance grows by one payment, and both
  answers are accepted. Then another output of a transaction the storage
  already holds, by two calls at once, 20 payments in turn: one row for the
  output, one payment more on the balance, both answers accepted as merges.
  Then the first two calls of a new user at once, 10 users, a basket
  insertion with a new basket, label and tag: one default basket, one row of
  each, both answers accepted.
- `storage::internalize_action` (`test_one_index_once_*`): the refusal and
  its answer on the wire; a call naming an index twice runs the read that
  decides "new" or "merge" and no statement after it, for a transaction the
  storage does not hold and for one it holds; and beside a call naming the
  index once, in every order of their statements, the first is refused and
  the second is answered as a call alone is.
- `tests/worker_tracker_rule.mjs` (checks `z1` to `z6`): one call, alone,
  naming an index twice, on the compiled Worker: as two wallet payments of a
  new transaction, as two basket insertions into two baskets, as two wallet
  payments of another output of a transaction held, and as a wallet payment
  and a basket insertion in either order; then for an output the storage
  holds and with another index between the two. Each is answered `-32602`
  with the message, every row of every table is as it was, nothing is
  announced and the balance stands; the same call naming the index once is
  then accepted, as new or as a merge. An index out of range among them is
  answered first. Nothing of the payment is written for a caller the server
  has not seen before either: its user row and its default basket are made
  first, as they are before every other refusal given where the
  specifications are read. Check `z6` is a user who holds no basket yet:
  answered the same, nothing announced, and the one row written is that
  user's default basket.

## 0.7.3, 2026-11-17: a list page of more than 100 rows is served

### Fixed

- **A page of more than 100 rows** of `listActions`, `listOutputs` and
  `listCertificates` is served. D1 binds at most 100 parameters a statement
  and answered `too many SQL variables` (the call `-32603`) when a page's
  labels, tags or certificate fields were fetched with every row's key bound
  in one statement; the door admits limits up to 1,000. Those fetches now run
  a statement a slice of at most 100 keys (`d1::chunks`), each key once
  across the slices; a page of 100 rows or fewer is the one statement it was,
  and its answer is the same bytes.
- **`listActions` with `includeOutputs`** fetches the page's outputs and
  their tags for the whole page, a statement a slice, where it ran one
  statement for each action and one for each output: a page of 1,000 actions
  with everything included makes about forty D1 statements, within the
  thousand a Worker invocation may make. Each action's outputs are in `vout`
  order with their own tags, as before.
- **A filter list** (the `labels` of `listActions`, the `tags` of
  `listOutputs`, the `certifiers` and `types` of `listCertificates`, the
  `txids` and `status` of `findProvenTxReqs`) binds as one JSON array read
  with `json_each`, so a filter of any length is one parameter and the paged,
  counted statement it filters stays one statement.
- **The stored BEEF's proof lookup** (`compact_stored_beef`) slices its txids
  at 100 a statement, not 400.

### Tests

- `storage::list_binds`: each of those statements on SQLite with the
  variable limit set to D1's 100 on the connection, over the actual
  migrations and 250 rows; the one-statement form is refused, the sliced
  rows are the one statement's rows, each once, in the same order within a
  key.
- `tests/worker_list_pages.mjs` (the `worker` check): the compiled Worker on
  workerd's D1, a wallet of 250 actions and 250 outputs with labels, tags and
  custom instructions, `listActions` and `listOutputs` at limits 100, 101,
  250 and 1,000 with and without each include, label and tag filters of 150
  names, `listCertificates` and `findProvenTxReqs` over filters of 260 names:
  every row once, the stated total, each row's labels, tags and outputs its
  own; a limit of 1,001 still `-32602`.

## 0.7.2, 2026-11-17: a BEEF is measured before it is parsed

### Added

- **A BEEF is measured before it is parsed** (`door::beef_measure`). One pass
  over the bytes in the BEEF layout (V1, V2 and the AtomicBEEF prefix: each
  BUMP with its levels and leaves, each entry with its format byte, its inputs
  and outputs by their varints) counts what bsv-rs's `Beef::from_binary` and
  `sort_txs` spend heap on, holding nothing per element; an estimate from the
  counts bounds the parse's heap, and a BEEF whose estimate is over the budget,
  24 MiB, is refused before it is parsed. The constants are measured on bsv-rs
  0.8.11 under a counting allocator, and `tests/beef_measure.rs` holds the
  estimate at or over the measured heap on every shape it builds and on random
  BEEFs. Bytes the walk cannot read go to the parser and its refusal, as
  before, unless what was read is already over the budget.
- **`internalizeAction`** measures the AtomicBEEF (`tx`, hex or bytes) before
  its parse (`storage::internalize_action::parse_inline_beef`) and answers one
  over the budget `-32602` "the BEEF is too large to process", the code and
  shape of a BEEF the parser refuses; nothing is written. The BEEF at rest
  (`beefAtRest`) is read as before.
- **`processAction`** measures the signed transaction with the stored BEEF it
  is merged into, before anything is written
  (`storage::process_action::admit_signed_tx`), and answers a pair over the
  budget `-32602` "the transaction is too large to process"; the action stays
  as `createAction` left it.

## 0.7.1, 2026-11-17: the Extended Format conversion writes from the spent output; /healthz serves the build

### Changed

- **The Extended Format conversion** (`services::arcade::beef_to_ef_batch`,
  the Arcade broadcast) writes each input from its own fields and the
  satoshis and locking script of the one output it spends, read in place
  from the source transaction the BEEF holds; it no longer copies source
  transactions. Each transaction's bytes are unchanged: the tests pin them
  against bsv-rs `Transaction::to_ef` over the linked transaction, for every
  BEEF fixture in the tree and 600 generated graphs. A transaction the BEEF
  carries twice is written once, and a batch whose transactions spend one
  outpoint twice is refused (`inconsistent BEEF`); every other refusal keeps
  its words.

### Added

- **`GET /healthz` serves the build object** beside its status:
  `build: { lib_rev, built_at, dirty, crates }`, the crates being bsv-rs,
  bsv-middleware-cloudflare, bsv-middleware-core and this crate, at the
  versions the lock names, as the stack's other Workers serve it. Captured at
  build time by `build.rs` through `bsv-worker-build-info` `=0.4.0` (new;
  the lock adds that package only). `GET /` is unchanged.

## 0.7.0, 2026-11-17: bsv-rs 0.8.11, and the work main carried past 0.6.0

### Changed

- **bsv-rs `0.8.11`** (the caret, from `0.8.1`), the newest 0.8 on the index;
  bsv-middleware-cloudflare stays `=0.7.2` (core 0.4.1) and the lock holds one
  bsv-rs. The lock moves bsv-rs and the dependencies its 0.8.3 brought, nothing
  else: k256 and p256 to 0.14 (RUSTSEC-2026-0387), with ecdsa 0.17,
  elliptic-curve 0.14, sha2 0.11, sha1 0.11, hmac 0.13, pbkdf2 0.13, ripemd 0.2,
  rfc6979 0.6, digest 0.11 and their own (hybrid-array, crypto-bigint 0.7,
  primefield, wnaf, ctutils, cmov, cpubits, serdect, rand_core 0.10;
  pem-rfc7468 leaves). No source change: the Worker calls none of the doors
  0.8.11 bounds or tightens (`from_beef`, `from_atomic_beef`,
  `find_atomic_transaction`, `HttpRequest::from_payload`,
  `sighash::parse_transaction`), no template classifier, no broadcaster and
  no fee policy of bsv-rs's, and `from_ef` only in two tests over bytes they
  build (GHSA-82g9-h6jw-r99f has no patched version; no production read of
  Extended Format bytes is left to bound). Builds with the `overlay`,
  `kvstore`, `registry` and `identity` features off, so the KVStore,
  registry and discovery advisories reach no code here.
- **What a client sees.** An honest request is answered as on 0.8.1. Three
  refusals are new, each of bytes no miner accepts: `internalizeAction` with
  `beefAtRest` refuses, as `-32602` "does not spend", a spend of a coin proven
  below the Genesis height that the rules of its era refuse, and a spend of a
  coin locked `OP_HASH160 <20 bytes> OP_EQUAL` whose redeem script fails
  (GHSA-h4m7-c6p8-725m, GHSA-fr33-7jw7-mwwh); a BRC-103 signature in DER
  with bytes after it, a wrong sequence length or an unneeded zero is refused
  at the door as any bad signature is (0.8.6, GHSA-9c8r-76f3-m426); and a
  `processAction` raw transaction with bytes after it is no longer read by
  the local script check (0.8.5, GHSA-j8hr-pjhm-6h27): it goes to the
  broadcaster, whose answer decides, where 0.8.1 judged the prefix.
- **The version is 0.7.0**, a minor: the first tag over what main carried
  past v0.6.0, all of it in production at `0bfbf2a` since 2026-10-27. The
  door's policies (#22): bodies and responses bounded at 8 MiB (413), 300
  requests a minute per IP before auth and 1,000 per identity after (429
  with the draft-8 RateLimit headers), 24 requests in flight per isolate
  (503), list, offset, array and nesting limits, `findOrInsertUser` for the
  session's own key only, internal errors collapsed to `WERR_INTERNAL`'s
  text, `GET /healthz` and `GET /robots.txt`, `monitor/status` and
  `monitor/audit` behind the trigger key, and `GET /` naming each rate-limit
  binding. The route fixtures replayed on the compiled Worker (#15). The
  proof held pending until the header service answers (#49). Arcade's 400
  carrying 460 to 475 read as a policy refusal, a hint, never `InvalidTx`,
  its 466 a conflict hint, `/policy` read once per provider, and the local
  script check run on the inline BEEF before any write (#50). No migration.

## 0.6.0, 2026-10-22: bsv-rs 0.8.1 and the agents' adapter 0.7.2

### Changed

- **bsv-rs `0.8.1`** (the caret, from `=0.7.0`) and
  **bsv-middleware-cloudflare `=0.7.2`** (core 0.4.1, from `=0.7.0`; the
  adapter is on bsv-rs `^0.8`), so the lock holds one bsv-rs; the version is
  0.6.0, a dependency minor. bsv-rs 0.8.1 reads an AtomicBEEF by the
  subject's graph (BRC-95), so the BEEF at rest is accepted or refused by
  that rule; it types the wallet's busy answer, writes BSC3 stream cursors
  and marks `Error` non_exhaustive. No `match` here is over bsv-rs's
  `Error` and the Worker keeps no stream cursor, so the library source is
  unchanged. No wire change.
- **Two tests follow the library.** `to_binary_atomic` now writes only the
  subject's closure, so the inconsistent-atomic case of
  `ef_batch_prefers_consistent_atomic_and_rejects_inconsistent` frames the
  whole BEEF under the parent's prefix by hand; `beef_to_ef_batch` still
  refuses it. The at-rest stream index keeps each raw transaction's input
  txids for the atomic walk, so 135,299 links read 42.9 MiB (333 B per
  element, from 259); the bound in `tests/beef_at_rest.rs` moves from a
  third of the isolate to three eighths.

## 0.5.0, 2026-10-19: the agents' adapter 0.7.0 and bsv-rs 0.7.0

### Changed

- **bsv-middleware-cloudflare `=0.7.0`** (core 0.4.0, from `=0.6.2` and core
  0.3.2) and **bsv-rs `=0.7.0`** (from `=0.6.0`); the version is 0.5.0, a
  dependency minor. The adapter and core now hash and MAC through bsv-rs's
  `primitives::hash` and no longer depend on `sha2` or `hmac`, so
  `cargo deny check` is green against `deny.toml` unchanged: no wrapper added,
  no ignore. `cargo tree -i sha2` names bsv-rs, k256 and p256; `-i hmac`
  names bsv-rs, pbkdf2 and rfc6979. No source change was needed: the public
  API this crate calls (`process_auth`, `sign_json_response`, the CORS
  helpers, `AuthCloudflareError`) did not move.
- **The signing digest.** bsv-rs 0.7.0 moves `SigningContext::compute_sighash`
  to the node's dispatch for a hash type without FORKID or with CHRONICLE.
  The Worker signs no transaction (the client's wallet signs every input), so
  the change reaches no code here. Its signatures are BRC-103 auth messages
  (the handshake's and every response's), all made by core's `sign_message`
  through `ProtoWallet::create_signature` with `data`: ONE SHA-256 of the
  signing data, for a response its BRC-104 payload. `tests/response_signing_digest.rs` pins it:
  the signature `sign_http_response` makes equals the same key's signature
  over `sha256(payload)` given directly and differs from one over the double
  SHA-256, the client verifies it, and the fixed payload's digest is pinned
  from bytes built outside the crate.
- **The payment claims migration does not apply.** The adapter's 0.7.0 line
  for wallet-infra asks for a `PaymentPrefixStore` and a one-time
  `payment_claims` migration where a host runs the payment path with storage.
  This crate enables neither `refund` nor `d1-claims`, calls no payment
  helper, and has no `payment_claims` table, so there is nothing to migrate.

- `read_varint` in `src/storage/process_action.rs` is deleted: it was a
  wrapper over bsv-rs's `from_var_int`, and the fleet reading counted it by
  name as a hand-rolled primitive (bsv-stack-lean #105). `parse_output_scripts`
  now calls `bsv_sdk::primitives::from_var_int` itself; the refusals and the
  `varint at {pos}` message are unchanged, except that a varint past the end
  of the bytes now carries bsv-rs's message in place of "Unexpected end of
  transaction data". The varint tests read the same bytes through the new
  call, and one test adds the parser's refusal of a wide and a missing count.

## 0.4.2, 2026-10-18: published from the tag, the README refreshed

### Added

- `.github/workflows/release.yml`: a `v*` tag push checks the tag against the
  manifest's version and that the commit is on `main`, runs the gate of
  `ci.yml` (now callable), verifies the package with `cargo publish --dry-run`
  on the host, and publishes through crates.io trusted publishing. No token is
  stored.

### Changed

- The package is named `bsv-wallet-infra-cloudflare` on crates.io (it was
  `rust-wallet-infra` in the manifest); the library keeps the identifier
  `rust_wallet_infra`, so no `use` path moves. The manifest carries a
  description, the repository, the README and an `include` list (the sources,
  the migrations, `wrangler.toml`, the README, the licence and this file).
- The README is refreshed to the code at this tag and gains a "Releases"
  section.

Nothing else changes in the Worker: no route, binding, behaviour or wrangler
setting.

## L2, 2026-10-15: bsv-rs 0.6.0 exact, the deny file (the next tag after `v0.3.1`)

### Changed

- **bsv-rs `=0.6.0`** (from `=0.4.5`) and **bsv-middleware-cloudflare
  `=0.6.2`** (from `=0.5.1`; its core 0.3.2 is the one middleware line on
  bsv-rs 0.6, so the graph holds one bsv-rs).
- **One varint.** `processAction`'s output-script parser and the monitor's
  input-outpoint parser read bsv-rs's canonical `from_var_int`; the two
  hand-written decoders are deleted. A varint written wider than its value
  needs (`fd fc 00` for 252) is now refused, as the node's `ReadCompactSize`
  refuses it.
- **A decline at rest.** bsv-rs 0.6.0 checks an unproven subject's finality
  and a coinbase's maturity, and declines (`Verdict::Unverifiable`) when no
  mining tip is supplied; none is supplied here. `internalizeAction` with a
  reference at rest now answers such a BEEF (a nonzero lock time with a
  non-final sequence) with a validation error that names the decline,
  "not judged invalid", and writes nothing. 0.4.5 accepted it.
- **Memory at rest.** 0.6.0's stream index keeps a proven coinbase's height
  per transaction: the relay's 8 MiB line reads 33.4 MiB at peak where it read
  27.4 MiB. The test's bound is a third of the 128 MiB isolate, from a
  quarter.

### Added

- `deny.toml`, the stack's template byte for byte. `cargo deny check` is red
  on two facts outside this crate's code: `sha2` and `hmac` direct under
  bsv-middleware-cloudflare and bsv-middleware-core, and no license field on
  this crate. No local allowance.

## Unreleased

- bsv-rs 0.4.5: the lone leaf at offset 0 only; the LOCAL work bound; no behavior change under the defaults.
- Pin bsv-middleware-cloudflare to =0.5.1 (core 0.2.1).

## L2, 2026-10-11: broadcast refusals are history hints; request history is served (#72, #73)

### Fixed

- **The server post and the remote post result.** `processAction` no longer
  writes `failed`, `invalid` or `doubleSpend`, releases inputs or removes
  created outputs on a broadcaster's refusal. It records the word in the
  request's history and queues `unsent` for the existing five-minute monitor
  cadence. `updateTransactionStatusAfterBroadcast(false)` does the same,
  including when no status source knows the transaction. The monitor's next
  post also records a hint and retains the locks; a re-ask cannot turn the
  same refusal into a failure. Acceptance records a note too.
- **The local script verdict.** Both immediate paths run bsv-rs's `Spend`
  against locally stored, hash-matched parent transactions. A script that
  refuses under every supported block era and both UTXO eras can write
  `failed` / `invalid` and release inputs in an atomic D1 batch. A completed request blocks every book write. Policy flags
  are never used. Missing local parent bytes, an unavailable store, missing
  input context and local resource exhaustion cannot write a verdict.
  This is a conservative script check, not a complete transaction evaluator.
- **History writes.** Notes append against the current D1 value, preserve
  other history keys, mark client notes with their source, and retain the newest 32 notes as toolbox v0.7.4 does.
  The existing `history` column suffices; no D1 migration.

### Added

- **`findProvenTxReqs`.** Authenticated, scoped through the caller's
  transactions, with txid/status filters, since, ordering and pagination;
  named and positional arguments. Rows carry history and inline or R2 bytes.
- **Client post notes on the write path.** The status method accepts an
  optional third argument `{notes: [...]}` after `[txid, success]`, or
  `notes` beside `txid` and `success` in named arguments. Notes use the
  toolbox's `{when, what, ...}` shape and are read back from the same history.
  Legacy bool-only clients get a `clientBroadcastHint` recording exactly
  that bool. Toolbox v0.7.4 sends no detailed notes: the server cannot recover
  words that never crossed the wire; carrying those words needs a client
  change outside this lane. No client changed here.
- Tests: `tests/worker_tracker_rule.mjs`, the compiled Worker in Miniflare
  through BRC-31 with local D1 and mocked outbound requests, and
  `tests/tracker_rule.rs`, the pure evaluator's refusal, pass, policy and
  missing-context witnesses. `npm run test:worker` includes both Worker files.

## Broadcast body, 2026-10-09: ARC is handed the plain BEEF, never the AtomicBEEF (bsv-stack-lean #63)

### Fixed

- **The inline door's post to ARC.** `internalizeAction` with an inline `tx`
  (or an object at rest of at most 4,096 bytes) handed ARC the caller's
  AtomicBEEF, its 36-byte BRC-95 prefix kept, as `{"rawTx": hex}`. ARC tells a
  BEEF by bytes 2 and 3, `BE EF` (bitcoin-sv/arc@e7efc5b
  `internal/beef/beef.go:24-34`, `internal/validator/helpers.go:36-46`); the
  prefix's are `01 01`, so ARC read the body as a raw transaction and answered
  400 before any validation, both endpoints alike, and the payment's broadcast
  waited for the monitor's escalation (three blocks) to re-post it in a form
  ARC parses (bsv-stack-lean `docs/readings/broadcast-body-forms.md`, F1).
  ARC's BEEF post (`arc_beef_request`) now slices the prefix off and posts the
  BEEF's bytes as `application/octet-stream`, the same bytes the monitor's
  stream of a BEEF at rest posts (NL-7c). Every caller of `broadcast_beef`
  reaches ARC through it: the inline door, the Arcade outage fallback (which
  handed ARC the same AtomicBEEF), and the monitor's and `processAction`'s
  plain BEEFs, whose bytes are unchanged and now go as octet-stream instead
  of hex in JSON. Arcade still gets EF. A body that is not hex is not posted.

### Added

- `services::arc::arc_beef_request`.
- Tests: `tests/broadcast_body.rs` against bsv-stack-lean's six replay rows
  (`corpus/runners/broadcast-body/`, copied under
  `tests/fixtures/broadcast-body/` with their sha256 checked): the bytes ARC
  reads from the request are a BEEF for every row, an AtomicBEEF's byte for
  byte its plain row (the row the replay parses at ARC's pin) still holding
  its subject, a plain row unchanged; red at `bc4c9ba`'s body on the three
  AtomicBEEF rows. `tests/worker_beef_at_rest.mjs` gains the inline door's
  post of an unproven payment, received by ARC as octet-stream, leading
  `0200beef`, byte for byte the BEEF behind the prefix.

## NL-7c, 2026-10-09: a BEEF at rest is read only for the caller the object names; the monitor posts it as a stream

The two remaining items of NL-7 (bsv-stack-lean #62), before the binding
deploys. An abuse bound, never a size.

### Changed

- **The caller on the object.** A `beefAtRest` reference is honoured only when
  the object's custom metadata `recipient-identity-key` (the key the relay
  writes on every object it spools, rust-message-box NL-7b) equals the
  signed-in caller's BRC-31 identity key (hex, either case). The object's head
  is read first and carries no body; the caller is held before the etag and
  the size, so a refusal never says another caller's object's etag, size or
  owner; the etag-conditioned get is held again before its body is handed
  out. A missing or different key is a `-32602` by reason (`beefAtRest: the
  object at <key> names another recipient than the caller; it is read only
  for the caller it names`, or `names no recipient`), with no body read and
  no copy. Objects spooled without the metadata are refused: the relay's
  NL-7b writes it.
- **The monitor's broadcast of a subject at rest streams.** `send_waiting`
  reads a stored R2 `input_beef`'s 36-byte BRC-95 prefix (a ranged get); when
  it names the row's subject, the BEEF behind it is posted to ARC as an
  `application/octet-stream` body piped from R2 through a `FixedLengthStream`
  (its length known), one fresh etag-conditioned body per endpoint of the
  race, the bytes never in the Worker. ARC knows a BEEF by its marker
  (bitcoin-sv/arc@e7efc5b6 `internal/api/handler/parsers.go:50-51`,
  `internal/beef/beef.go:24-34`), so the AtomicBEEF prefix stays behind.
  Arcade's `/tx` takes no BEEF (bsv-blockchain/arcade@1ae1208
  `openapi/arcade.openapi.yaml:209-238`): under `BROADCASTER = "arcade"` the
  stream goes to ARC too. Any other stored shape (the `createAction`
  ancestors to merge, a BEEF in D1, another subject) takes the route it took.
  A store that does not answer leaves the row for the next cycle, no attempt
  counted.

### Added

- `beef_at_rest::{RECIPIENT_IDENTITY_KEY, hold_to}`; `src/broadcast_at_rest.rs`
  (`StoredBeef`, `StreamBroadcast`, `post_stored`, `R2Stored`);
  `StreamBroadcast` for ARC, `MultiProvider` and `SelectedProvider`.
- Tests: `tests/beef_at_rest_caller.rs` (the key's name, the caller honoured,
  another's and none refused by reason, the caller held first);
  `tests/broadcast_at_rest.rs` (the 100,000-link payment: 212.1 MiB on the
  base's route, 130.5 KiB streamed over two endpoints on the host, byte for
  byte); `tests/worker_beef_at_rest.mjs` gains the caller's refusals (bytes
  that are no BEEF, named for another, refused for the caller and never for
  the bytes; nothing copied) and the monitor's streamed post under `arc` and
  `arcade`, received by ARC byte for byte with its content-length.

## NL-7, 2026-10-09: `internalizeAction` takes bytes at rest

The posture of the no-limits program (bsv-stack-lean
`docs/charters/beef-of-any-size.md`): a BEEF is refused only for invalid bytes,
never for its size or its counts, and is read one element in hand.

### Added

- **The reference form of `internalizeAction`.** Beside the inline `tx`, the
  arguments may carry `beefAtRest: { r2Key, size, etag, bucket }`, a reference
  to an AtomicBEEF at rest in the R2 bucket bound as `BEEF_AT_REST` and named
  by `BEEF_AT_REST_BUCKET`. Exactly one of `tx` and `beefAtRest` is given. The
  object is held to the reference (the bucket, the etag as a conditional get
  and again on the object, the size), read as its body stream (never
  `bytes()`), and verified by bsv-rs 0.4.1's `AsyncStreamVerifier` with the
  scripts, one element in hand; every root is then asked of the header
  service. The storage is handed the subject alone; the BEEF is stored in
  `BLOBS` by a streamed copy (`transactions/<id>/input_beef`,
  `proven_tx_reqs/<id>/input_beef`) and never made whole. A refusal names the
  offset and the kind (`the BEEF at rest is refused at offset 41:
  RootNotCarried (..)`) or the refused spend; a store or header service that
  cannot answer is an internal error, never an acceptance.
- `src/beef_at_rest.rs`: the argument, the reading (host-tested over a chunked
  source), the R2 body stream as the reader's source.
- `[[r2_buckets]] BEEF_AT_REST` (the relay's `bsv-messagebox-beefs`) and
  `BEEF_AT_REST_BUCKET` in `wrangler.toml`: the deploy's item. Without them the
  reference form is refused and nothing else changes.
- Tests: `tests/beef_at_rest.rs` (the argument, the 100,000-link payment and
  the first chain over 8 MiB read at rest, the refusals by offset and kind,
  the size, a header service that fails); `tests/inline_beef_witness.rs`
  (what the inline door holds); `tests/worker_beef_at_rest.mjs` (the release
  Worker in Miniflare with D1, KV and both buckets, through BRC-31;
  `npm run test:worker` with `MINIFLARE_MODULE` and `BSV_SDK_MODULE` set).

### Changed

- bsv-rs 0.4.0 to 0.4.1 in the lock (the streaming reader's `NoInputs` kind).
- `internalizeAction` is split at the subject: the inline door parses and
  verifies as before (`BEEF_VERIFICATION` governs it) and hands the same
  subject on. The reference form is verified in full whatever
  `BEEF_VERIFICATION` says.

### Not changed, and named

- The inline door holds the BEEF many times over: measured on the host, 342 MiB
  for the 100,000-link payment (6.2 MB) and 539 MiB for 8 MiB, over an
  isolate's 128 MB. It stays for the callers that send `tx`.
- A subject at rest whose BUMP is not in the BEEF and that the broadcast
  services do not know is not posted from the request (posting it would make
  the BEEF whole); it is left to the monitor as a transient fault is, and
  `INTERNALIZE_ZERO_CONF` decides whether its outputs are spendable
  meanwhile. The monitor read a stored `input_beef` whole when it posted it
  (since NL-7c an AtomicBEEF naming its subject is posted as a stream).
- `createAction`'s `inputBEEF` is decoded by its argument type and never read
  by the storage; no reference form is built for it.
