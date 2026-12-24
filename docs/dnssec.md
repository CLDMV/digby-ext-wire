# What the codec does for DNSSEC

Six leaves under `self.wire.*` give the forms that DNSSEC signs and orders by. None of them hashes, signs, verifies or touches the network.

| Leaf | What it answers |
|---|---|
| `rdata.canonical(type, data)` | The rdata octets in the form that gets signed. |
| `domain.compare(a, b)` | Canonical name order: `-1`, `0` or `1`. |
| `domain.octets(name)` | The name in wire form, lower case, uncompressed. |
| `key.tag(data)` | The key tag of a DNSKEY or CDNSKEY rdata. |
| `base32.encode(octets)` | Base32hex without padding, upper case. |
| `base32.decode(text)` | The octets of unpadded base32hex, in either case. |

Names are absolute, in presentation form. Refusals are the codec's own errors (`errors.is(err)`, `err.code`). No leaf keeps or changes its argument.

```js
self.wire.rdata.canonical(15, { preference: 10, exchange: "Mail.Example.com." }); // 000a 046d61696c 076578616d706c65 03636f6d 00
self.wire.domain.compare("yljkjljk.a.example.", "Z.a.example."); // -1
self.wire.domain.octets("WWW.example.com."); // 03777777 076578616d706c65 03636f6d 00
self.wire.key.tag({ flags: 257, protocol: 3, algorithm: 13, publicKey }); // 0 to 65535
self.wire.base32.encode(new TextEncoder().encode("foobar")); // "CPNMUOJ1E8"
self.wire.base32.decode("cpnmuoj1e8"); // the six octets of "foobar"
```

## Canonical rdata

`data` is what `rdata.encode` takes: the typed data of a type with a typed codec, `{ data: Uint8Array }` of any other. The answer has no compression, and the names of the types below are in lower case (RFC 4034 section 6.2 point 3, as RFC 3597 section 7 and RFC 6840 section 5.1 leave it). Every other octet is as `rdata.encode` writes it.

| Type | Held as | Lowered |
|---|---|---|
| NS, CNAME, PTR | typed | the name |
| SOA | typed | both names |
| MX | typed | the exchange |
| SRV | typed | the target |
| NAPTR | typed | the replacement |
| RRSIG | typed | the signer (RFC 6840 section 5.1) |
| MD, MF, MB, MG, MR, DNAME | raw octets | the name |
| MINFO, RP | raw octets | both names |
| AFSDB, RT, KX | raw octets | the name behind the 16-bit number |
| PX | raw octets | both names |
| SIG | raw octets | the signer |
| NXT | raw octets | the next name |
| A6 | raw octets | the prefix name |

For a raw type the octets must hold the names where the type says, without compression pointers, or the call is refused (`BAD_RDATA`, `TRUNCATED`, `BAD_LABEL_TYPE`, `NAME_TOO_LONG`, `RDLENGTH_MISMATCH`).

Kept as they are:

- NSEC: the next name keeps its case (RFC 6840 section 5.1).
- HINFO: it is on RFC 4034's list but holds no name (RFC 6840 section 5.1).
- SVCB, HTTPS, TSIG and every unknown type: they are not on the list (RFC 3597 section 7).
- A, AAAA, TXT, CAA, TLSA, SSHFP, DS, CDS, DNSKEY, CDNSKEY, NSEC3, NSEC3PARAM, OPT: no names.

The owner name and the TTL are not part of the rdata. `domain.octets` gives the owner in canonical form.

## Name order

Labels are compared from the right, each as a string of unsigned octets with US-ASCII letters in lower case, a shorter label before a longer one that starts with it; a name with fewer labels sorts before the names under it (RFC 4034 section 6.1).

## Key tag

The sum of RFC 4034 appendix B. Algorithm 1 (RSA/MD5) has a rule of its own (appendix B.1, erratum 193) and is not to be used, so it is refused with `VALUE_OUT_OF_RANGE`. Leave out the keys whose algorithm you don't support before you ask for tags: one such key in a set must not fail the others.

## Base32hex

RFC 4648 section 7 as NSEC3 writes it (RFC 5155 section 3.3). Decoding is strict: `0-9`, `A-V` and `a-v` only, no padding or whitespace, a length that whole octets can give, and zero in the bits left over.

## DNAME

DNAME (type 39) has no typed codec yet: its rdata is raw octets and its text is the generic `\# <length> <hex>` form.

## Names and addresses

One answer each for the extensions that ask about names and addresses.

| Leaf | What it answers |
|---|---|
| `domain.within(name, zone)` | Whether the name is at or below the zone, by whole labels, ASCII letters alike. Strictly below is this and not `domain.equal`. |
| `domain.last(name, count)` | The name made of the last `count` labels; 0 gives `.`. |
| `domain.rebase(name, owner, target)` | The name, strictly below `owner`, moved under `target`; `null` when that is over 255 octets. |
| `address.octets(text)` | The 4 or 16 octets of an address, or `null`. A zone index, a port or brackets make it `null`. |
| `address.inner(octets)` | `{ form, octets }` of the IPv4 address in a `mapped`, `translated` or `tunnelled` one, or `null`. |
| `address.range(text)` | `{ octets, length, exact }` of an address or `address/length`, or `null`. Bits after the prefix are cleared and `exact` is false. |
| `address.holds(range, octets)` | Whether the range holds the address. |
| `address.standard(octets)` | Whether the address is in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16, 100.64.0.0/10, ::1/128, fe80::/10 or fc00::/7, as given. |
| `address.private(octets)` | `standard`, or the IPv4 address inside it is, or it lies in 64:ff9b:1::/48. |
| `address.text(octets)` | The address written as A and AAAA rdata are; 16 octets stay IPv6, also a mapped one. |
| `address.table(entries)` | A table over `{ range }` entries; its `find(octets)` gives the entry with the longest range that holds the address, or `null`. |

When two entries of a table have the same range, the first one in the list is the one found. A table never looks inside an address: `::ffff:10.0.10.5` is found in no IPv4 range, so a caller that wants it there asks `address.inner` first. (`address.range` does turn a mapped range of /96 or longer into the IPv4 one.)

The nine private ranges stand in the codec because zones, views and the resolver all have to give the same answer, and each of them already calls the codec. A list kept in each of them would drift apart.
