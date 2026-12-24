# Signed messages and serial numbers

Three leaves under `self.wire.*` for zone copies. None of them computes or checks a MAC, knows a key or reads a clock.

| Leaf | What it answers |
|---|---|
| `tsig.split(data)` | The TSIG record of a message and the octets before it, as its MAC was made over them. `null` when there is no TSIG. |
| `tsig.variables(record, { timers })` | The octets that go into the digest after the message. |
| `serial.compare(a, b)` | What `a` is, seen from `b`: `"newer"`, `"older"`, `"same"` or `"none"`. |

Refusals are the codec's own errors (`errors.is(err)`, `err.code`). No leaf keeps or changes its argument.

## tsig.split

```js
const found = self.wire.tsig.split(data); // { record, unsigned }, or null
```

`unsigned` is a copy of the octets before the TSIG, with the additional count one lower and the TSIG's original ID in the first two octets (RFC 8945 section 4.3.2). Nothing is encoded again, so the sender's name compression stays. `record` is the TSIG as `decode` gives it.

A message the decoder refuses is refused with the decoder's error: a TSIG that isn't last is `TSIG_MISPLACED`, octets after the last section are `TRAILING_DATA`, and one question at most is taken. A TSIG whose class isn't ANY or whose TTL isn't 0 on the wire is `BAD_RDATA`.

A signature doesn't cover the ID a message arrived with, because `unsigned` holds the original ID instead. A caller that waits for a reply compares the arrived ID with the question's itself.

Once the MAC fits, read the message from `unsigned`, not from the octets that arrived: `self.wire.decode(found.unsigned)`. A pointer in an earlier record may lead to a label that runs on into the TSIG, so a name in the arrived message can hold octets that no MAC covers. In `unsigned` such a name is refused as `TRUNCATED`.

## tsig.variables

```js
self.wire.tsig.variables(record); // name, class, TTL, algorithm, time signed, fudge, error, other length, other data
self.wire.tsig.variables(record, { timers: true }); // time signed and fudge, 8 octets
```

Both names are in lower case and uncompressed. `record` is one `split` gave, or one made for signing. The full form is for a question, a reply and the first message of a transfer, `timers: true` for the later messages (RFC 8945 sections 4.3.3 and 5.3.1).

## serial.compare

```js
self.wire.serial.compare(0, 4294967295); // "newer": the serial wrapped round
self.wire.serial.compare(0, 2147483648); // "none": exactly half the range apart
```

Both are whole numbers from 0 to 4294967295 (RFC 1982 section 3.2).
