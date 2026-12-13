# What the parse estimate pays for

`src/door/beef_measure.rs` admits a caller's BEEF to `Beef::from_binary`
only when `estimate` of its counts is within `PARSE_BUDGET`. The rule rests
on the estimate being at least the heap the parse and `Beef::sort_txs`
reach. This table holds, for every allocation of that path in the library
the server is built on, the term of the estimate that pays for it and the
test family that measures it at its worst.

**On a library bump, or a change to a constant:** run
`cargo test --test beef_measure` (every family, every case measured before
any is judged). A red family names its rows below: read those rows at the
new version, change the term that pays for them, and bring this table to
the new version's lines. A row the new version adds needs a term and a
family before the bump is merged.

Library: bsv-rs `v0.9.10`; lines at that tag (brought from `v0.9.8`
for 0.8.3: one row removed, C2; one added, C9; two resized, A1 and C1;
every other row's allocation unchanged and its lines moved where the
library's code moved). Sizes native 64-bit (a
wasm32 build's are no larger); every block is charged 16 bytes over its
size. A `Vec` grown by pushes holds less than twice its length, and while
it grows its old block and its new one (twice as large) are live at once;
a hash table holds an entry and a control byte a bucket at a load of at
most 7/8, and while it grows its old and its new buckets are live at once.
Where the truth depends on that growth, the term pays for the worst.

Retained: held in the returned `Beef`. Parse-long: held until `collect`
returns (its judge), live beside everything retained. Transient: freed
inside the element, BUMP or sort that made it.

Families: `the_estimate_bounds_the_parse` (`P`, the families of
`tests/support/beef_shapes.rs`, numbered as there, and random BEEFs),
`the_estimate_bounds_the_parse_just_past_each_table_growth` (`G`, the
named shape), `the_estimate_bounds_the_parse_of_many_large_scripts` (`L`,
K transactions each carrying an S-byte script), all in
`tests/beef_measure.rs`.

## The decoder (`src/transaction/beef_stream/decoder.rs`)

It reads the caller's bytes in place; its only field buffer is a 32-byte
array inside the decoder. No copy of the whole BEEF is made.

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| A1 | `beef_stream.rs:281`; grown at `decoder.rs:410`, `:428`; moved out at `:792`; shrunk to its length at `collect.rs:241` (C9) | a raw transaction's body | under 2 a byte while it is read (grown by doubling); 3 a byte for the moment of a growth; 1 a byte once shrunk | retained (becomes C1) | `PER_BYTE` + `PER_TX_BYTE`, 1 of their 5 a byte once shrunk; while it is read and at a growth: `TX_PER_BYTE`, the largest transaction | L (every shape); P 22 to 25 |
| A2 | `beef_stream.rs:283`; `decoder.rs:684` | an input's reference | 64, a `Vec` under twice its length | transient, one transaction | `TX_PER_INPUT`, with what `PER_INPUT` pays over C3 | P 4, 5 |
| A3 | `beef_stream.rs:284`; `decoder.rs:230` | an output's reference | 32, likewise | transient, one transaction | `TX_PER_OUTPUT`, with what `PER_OUTPUT` pays over C5 | P 3 |
| A4 | `content.rs:58` to `:59` | the set of outpoints spent | 36 + 1, sized once | transient, one transaction | `TX_PER_INPUT`, with what `PER_INPUT` pays over C3 | P 4, 5 |
| A5 | `beef_stream.rs:253`; `decoder.rs:630` | a BUMP level's leaves as read | 56, a `Vec` under twice its length | transient, one BUMP | `BUMP_PER_LEAF` (largest BUMP) | P 7, 17; G all in one BUMP |
| A6 | `beef_stream.rs:252`; `decoder.rs:645` | a BUMP's levels | 24, a `Vec` under twice its length | transient, one BUMP | `PER_BUMP_LEVEL` | P 8, 18 |
| A7 | `beef_stream.rs:258`; `decoder.rs:612` | every (level, offset) seen in a BUMP | 16 + 1, grown | transient, one BUMP | `BUMP_PER_LEAF` | P 7, 18; G all in one BUMP |
| A8 | `decoder.rs:650` | the decoder's root walk (rows E) | | transient, one BUMP | as E | as E |

## The reader's judge (`src/transaction/beef/collect.rs`, `beef_stream/index.rs`, `beef_stream/deferred.rs`)

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| B1 | `collect.rs:115`, `:242`, `:245` | the entries (`BeefTx`) | 352, under twice the count | retained until the sort replaces it (G9) | `PER_ENTRY` | P 1, 2, 10; G minimal transactions |
| B2 | `collect.rs:115`, `:221` | the BUMPs (`MerklePath`) | 32 | retained | `PER_BUMP` | P 6, 8; G 2 a BUMP |
| B3 | `index.rs:191` | each BUMP's (height, root) | 40 | parse-long | `PER_BUMP` | P 6, 8; G 2 a BUMP |
| B4 | `index.rs:197` | every level-0 hash or txid of every BUMP, and its BUMP | 40 + 1, grown | parse-long | `PER_BUMP_HASH` (with the hash's `PER_BYTE`) | G txid and hash leaves, every grouping, just past each growth |
| B5 | `index.rs:200` | a level-0 hash an earlier BUMP proved | 40 + 1, grown | parse-long | `PER_BUMP_HASH` | P 19, 21 |
| B6 | `index.rs:366`, `:533` | every entry's txid and its index entry | 104 + 1, grown | parse-long | `PER_ENTRY`; a txid-only entry's `PER_TXID_ONLY` | P 0, 16; G minimal transactions |
| B7 | `collect.rs:77` to `:78` | the leading root of each block height | 40 + 1, grown | parse-long | `PER_BUMP` | P 6 |
| B8 | `index.rs:277`; its set at `content.rs:58` to `:59` | the judge's own set of outpoints spent | 36 + 1, sized once | transient, one transaction | `TX_PER_INPUT`, with what `PER_INPUT` pays over C3 | P 4, 5 |
| B9 | `deferred.rs:376` to `:381` | the parents a transaction waits for | 32 + 1, grown | transient | `TX_PER_INPUT`, with what `PER_INPUT` pays over C3 | P 5, 13 |
| B10 | `deferred.rs:86` to `:95`, `:293` | a transaction held for a parent, its inputs | 48 an input; a tree node an entry | parse-long when the parent never comes | `PER_INPUT`, `PER_ENTRY` | P 5, 13 |
| B11 | `deferred.rs:288` | who waits on each missing parent | 56 + 1, and 32 at least a list | parse-long | `PER_INPUT` | P 5, 13 |
| B12 | `deferred.rs:285`, `:290`, `:307` | the held transactions' counts and readiness | 16 + 1; a tree node | parse-long | `PER_ENTRY` | P 13 |
| B13 | `index.rs:189` | the judge's root walk (rows E) | | transient, one BUMP | as E | as E |

The atomic subject is 32 bytes inside the `Beef` (`collect.rs:144`): `PER_PARSE`.

## One raw transaction (`collect.rs:238` to `:242`)

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| C1 | `collect.rs:240` to `:242`, `beef_tx.rs:158` | the body (A1), moved in shrunk (C9) | 1 a byte, exact | retained | `PER_BYTE` + `PER_TX_BYTE` | L every shape |
| C2 | removed in `v0.9.10` (bsv-rs #1607): the entry is read through `transaction/reader.rs:51` (`from_binary_uncached`, reading at `:56`), which keeps no cached serialization | nothing | 0 | | its 1 a byte of `PER_TX_BYTE` kept (see the terms) | L every shape |
| C3 | `reader.rs:184` | the inputs | 288, exact | retained | `PER_INPUT` | P 4, 13 |
| C4 | `reader.rs:196`; `script/script.rs:104`; `script/script_cache.rs:58` | each unlocking script's bytes | 1 a byte, exact | retained | `PER_BYTE` + `PER_TX_BYTE` | L unlocks, chained and each its own parent |
| C5 | `reader.rs:214` | the outputs | 120, exact | retained | `PER_OUTPUT` | P 3, 12 |
| C6 | `reader.rs:220`; `script.rs:104` | each locking script's bytes | 1 a byte, exact | retained | `PER_BYTE` + `PER_TX_BYTE` | L locks, chained and each its own parent |
| C7 | `beef_tx.rs:517` | the distinct parents, while they are listed | 32 + 1, grown | transient, one transaction | `TX_PER_INPUT`, with what `PER_INPUT` pays over C3 | P 5 |
| C8 | `beef_tx.rs:518`, `:524` | the parents' txids | 32, under twice the count, 4 at least | retained | `PER_INPUT`; the least, `PER_ENTRY` | P 1, 5, 13 |
| C9 | `collect.rs:241` (new in `v0.9.10`, bsv-rs #1607) | the body shrunk to its length: a new block, A1's block live beside it while it is copied, then freed | 1 a byte, exact; for the moment of the copy A1's under 2 beside it | the new block retained (C1); A1's freed at once | `PER_BYTE` + `PER_TX_BYTE` for the new block (as C1); the moment's old block (under 2 a byte, beside the new block and the scripts: 4 a byte at once): `TX_PER_BYTE`, the largest transaction, with what `PER_BYTE` + `PER_TX_BYTE` pay over the 2 a byte retained | L every shape (its least case is one transaction at the budget: 4 a byte at this moment) |

Scripts are not cut into chunks on this path (`script_cache.rs:57`).

## A BUMP in its in-memory form (`src/transaction/beef/in_memory.rs`)

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| D1 | `in_memory.rs:34` to `:51` | a path's levels | 24, exact | retained | `PER_BUMP_LEVEL` | P 8, 19 |
| D2 | `in_memory.rs:38` to `:49` | a level's leaves | 48, exact | retained | `PER_BUMP_LEAF` | P 7, 14, 18; G every leaf shape |
| D3 | `in_memory.rs:99` | the sort of a level's leaves by offset | 48 a leaf, past 85 leaves | transient, one level | `BUMP_PER_LEAF` | P 7, 17; G all in one BUMP |

## The root walk (`src/transaction/beef_stream/bump_root.rs`), twice a BUMP, one at a time

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| E1 | `bump_root.rs:57` to `:68` | the path nodes needed | 56, under twice the hashes | transient, one walk | `BUMP_PER_HASH` | P 17, 20; G hash and txid leaves, all in one BUMP |
| E2 | `bump_root.rs:107` to `:108` | a level's leaves by offset | 48 + 1, sized once | transient, one level | `BUMP_PER_LEAF`; per level `PER_BUMP_LEVEL` | P 7, 18 |
| E3 | `bump_root.rs:113` to `:114` | a level's computed nodes | 48 + 1, sized once | transient, one level | `BUMP_PER_HASH` | P 17, 20 |
| E4 | `bump_root.rs:118` to `:119` | a level's parents | 40 + 1, sized once | transient, one level | `BUMP_PER_HASH` | P 17, 20 |
| E5 | `bump_root.rs:120`, `:92` | the next level's path nodes | 56, exact | transient, one level | `BUMP_PER_HASH` | P 17, 20 |

## The rows and the sort (`src/transaction/beef/rows.rs`, `inherent.rs:576`, `src/transaction/beef.rs:231`)

`Rows::of` and `of_rows` (`rows.rs:156`, `:481`) allocate nothing; the
txid index (`rows.rs:207`) is not filled on this path. The sort copies no
transaction and no byte of one.

| row | v0.9.10 | holds | bytes an element at worst | life | term | family |
|---|---|---|---|---|---|---|
| G1 | `inherent.rs:578` | each entry's parents, lent | 16, exact | transient, the sort | `PER_ENTRY` | P 1, 2 |
| G2 | `beef.rs:237` | every entry's txid, copied | 32, exact | transient, the sort | `PER_ENTRY` | P 1, 2 |
| G3 | `beef.rs:236`; grown at `:266`, `:330`, `:333` | the txids found valid | 33 + 1, grown | transient, the sort | `PER_ENTRY` | P 1, 6 |
| G4 | `beef.rs:316` | every txid held | 32 + 1, sized once | transient, the sort | `PER_ENTRY` | P 0, 1 |
| G5 | `beef.rs:319` to `:321`, `:342`, `:343`; grown at `:331`, `:334`, `:337`, `:357`, `:360` | the entries by kind | 8, under twice the count | transient, the sort | `PER_ENTRY` | P 1, 11 |
| G6 | `beef.rs:243`, `:254`, `:255` | each entry's wait, scan and acceptance | 17, exact | transient, the sort | `PER_ENTRY` | P 1 |
| G7 | `beef.rs:244`; grown at `:388` | the entries waiting on each parent | 56 + 1, and 32 at least a list | transient, the sort | `PER_INPUT` | P 2, 15 |
| G8 | `beef.rs:256` to `:262`; grown at `:265`, `:274` | the work list and the pending order | 16, 8, grown | transient, the sort | `PER_ENTRY` | P 1, 10 |
| G9 | `inherent.rs:597` | the entries in their new order | 352, under twice the count; with its old block at a growth | retained (replaces B1) | `PER_ENTRY` | P 1, 2; G minimal transactions |
| G10 | `beef.rs:408` | the entries not valid | in place, nothing new | | | |
| G11 | `beef.rs:282` | the new order | 8, exact | transient, the sort | `PER_ENTRY` | P 1 |
| G12 | `inherent.rs:588` to `:596` | the entries taken out | 352, in B1's block (not verified: else an exact new block) | transient, the sort | `PER_ENTRY` | P 1, 2; G minimal transactions |
| G13 | `beef.rs:335`, `:352`, `:358`, `:410`, `:414` | the sort's answer: missing, not valid, valid, with missing, txid-only | 32, under twice the count | returned to the caller | `PER_ENTRY`; the missing parents, `PER_INPUT` | P 5, 13 |

## The terms

| term | value | pays for |
|---|---|---|
| `PER_PARSE` | 4,096 | each table's least block, the subject |
| `PER_BYTE` | 2 a byte | every byte: B4's hash, a txid-only entry's txid, a BUMP's structures (beside their own terms); with `PER_TX_BYTE`, rows A1, C1, C4, C6, C9 |
| `PER_TX_BYTE` | 3 a transaction byte, every transaction | with `PER_BYTE`'s 2: the body 1 once shrunk (C1, C9), the scripts at most 1, and 3 over, which with `TX_PER_BYTE` pays the largest transaction's shrink (C9: 4 a byte at once); at `v0.9.8` the body under 2 and the cache 1 (C2), 1 over |
| `PER_ENTRY` | 2,700 | B1, B6, B12, C8's least, G1 to G13 |
| `PER_TXID_ONLY` | 300 | a txid-only entry's B6 |
| `PER_INPUT` | 950 | B10, B11, C3, C8, G7, G13's missing parents |
| `PER_OUTPUT` | 175 | C5 |
| `PER_BUMP` | 110 | B2, B3, B7 |
| `PER_BUMP_LEVEL` | 230 | A6, D1, E2's levels |
| `PER_BUMP_LEAF` | 70 | D2 |
| `PER_BUMP_HASH` | 80 | B4, B5 |
| `TX_PER_PARSE`, `TX_PER_BYTE`, `TX_PER_INPUT`, `TX_PER_OUTPUT` | 256; 1, 32, 110 (the largest transaction) | the transient of one transaction's read: A1's growth, A2 to A4, B8, B9, C7 |
| `BUMP_PER_LEAF`, `BUMP_PER_HASH` | 210, 320 (the largest BUMP) | the transient of one BUMP's read: A5, A7, D3, E1 to E5 |

## What could be lowered later

`v0.9.10` keeps about 2 a transaction byte where `v0.9.8` kept about 4
(C1 under 2 to 1, C2's 1 removed; the scripts' at most 1 unchanged), but
the largest transaction still reaches 4 a byte for the moment of its
shrink (C9). Family L's least case is that moment: one transaction at the
budget, parsed at 16.00 MiB under an estimate of 24.00 MiB (1.500x; 1.256x
on `v0.9.8`). `PER_TX_BYTE` could fall by 1 (3 to 2), which leaves that
case about 1.25x, the margin `v0.9.8` held; by 2 it would put the estimate
at the parse. It is not lowered in 0.8.3: an estimate too generous refuses
no payment this server reads today, and lowering one needs its own
measurement, family L at the new value red first.
