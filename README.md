# xmip-core-library-codec

Encoding primitives every layer of Xmip shares: how a format's characters
and bytes are written and read back, never what they mean. What a format
means stays with the format's own crate.

One copy lives here, and every reader uses it, because copies drift apart:
when each capability wrote these by hand, the two Security Assertion
Markup Language (SAML) gates unescaped the same assertion differently, so
one name could be two principals.

| Module | What it is |
| --- | --- |
| `base64` | Base 64 (RFC 4648 section 4) and base64url (section 5), padded or not, and a strict decoder: nothing outside the alphabet, padding only where the length needs it, no bits past the last byte; a refusal says the byte and the length, never the text |
| `ceiling` | `within`, the one refusal of a size over the most that carries it whole, `"<size> bytes is over the <ceiling> <carrier>"`: `net::ceiling` words a protocol's here, and `prepare` the most a decompressing step makes, without reaching a network |
| `char_reader` | `CharReader`, the character reader every lexer walks its text with: positions always on a character boundary, lines and columns kept, Unicode whitespace skipped whole |
| `charset` | `Charset`, the WHATWG Encoding Standard's encodings by any of their labels — `windows-1252`, `iso-8859-1`, `shift_jis`, UTF-16 — read into UTF-8 whole (`decode`) or a piece at a time (`Decoder`) and written from it (`Encoder`), strictly: bytes not the encoding and characters it cannot write are refused, never replaced. The one decoding: `xml::decoded` and the Character Encoding prepare unit read through it, over `encoding_rs`, which no other crate names |
| `civil` | The civil calendar: `CivilTime`, seconds since the epoch to a UTC date and time of day and back, the weekday, RFC 3339 written and read — the date-time whole, or its date, time of day and offset one by one, each field in its range. The moment is always a parameter (`CivilTime::from_unix`, `CivilTime::from_unix_nanos` to the whole second): it reads no clock, `xcore::Clock` does where a moment is taken (ADR-0068, amendment 2026-11-14) |
| `constant_time` | `equal`: two byte strings compared in time that depends on their lengths and never on where they differ — every password, token, key, MAC (message authentication code) and scramble in the estate is compared through it, the far ends' included |
| `crc` | `Crc`, the one cyclic redundancy check (CRC), parameterized as the CRC catalogue writes each down, and each CRC a protocol frames with as a named constant held to its catalogue check value: `CRC_16_KERMIT` (IEEE 802.15.4), `CRC_16_DNP`, `CRC_16_EN_13757`, `CRC_16_IBM_SDLC` (X-25, the HDLC frame check sequence IMST's WiMOD host controller interface closes each message with), `CRC_32_ISCSI` (CRC-32C), `CRC_8_TS_27_010` (RFCOMM). `checksum` is a method of each register width, not of any, so it is compiled here, optimized, and not unoptimized in each debug caller, where a Kafka batch took over 400 µs to check |
| `cursor` | `Cursor`, the one byte cursor a message's bytes are read with: bytes, NUL-terminated fields, varints, and integers — to 128 bits, an identifier or a time in nanoseconds — and floats in either byte order, never past the end; and for a text grammar — JSON, XML, an Avro schema — a step over what it peeked at, whitespace, and what it walked since a position |
| `depth` | `MAX_DEPTH`, the 64 levels a recursive reader goes down, and `within`, the one refusal past it: the Avro datum walk, the Protocol Buffers message walk, the GraphQL type reference and SNMP's BER each pass the depth they are at |
| `cmac` | AES-128-CMAC (RFC 4493), whole (`cmac`), in parts (`Cmac`) or checked by its leading bytes in constant time (`verifies`), from RustCrypto's `cmac` and `aes`: SMB 3's signature and a LoRaWAN frame's MIC |
| `digest` | SHA-256 (`sha256`, and `Sha256` taken in parts, so a body read a piece at a time is digested as it is written on, never held — S3's payload hash of a Message), HMAC-SHA256 (`hmac_sha256`, and `HmacSha256`, whose `verify` compares in constant time) and PBKDF2-HMAC-SHA256, from `sha2`, pure Rust, on the processor's SHA extensions: the estate's one SHA-256 and HMAC, a key's pads and what a digest holds wiped once used. SHA-512, HMAC-SHA512 and PBKDF2-HMAC-SHA512 for SCRAM-SHA-512, from the same backend, and `Sha`, one of the three where a protocol names the hash at run time. HMAC-SHA1 and PBKDF2-HMAC-SHA1 for Kerberos are RFC 2104's construction over `sha1` (`hmac_by`), which NTLM's HMAC-MD5 takes too |
| `encoding` | `Encoding`, what a text is written in, whether `charset`'s or `unicode`'s, by its name: ISO-8859-1 stays itself, not the Windows-1252 the standard reads it as. `marked` and `declared` find it in the head of a text, by its byte order mark or its XML declaration, and `Translator` writes text of one in another a piece at a time, holding none of it: the byte order mark where the order of its bytes is a question, and an XML declaration that names what is written (`declaring`). What a Stream says it is in, and what a Message leaves in (ADR-0038, amendment 2026-12-29) |
| `field` | The fields a compact record form writes besides numbers, once: bytes and text counted by a varint, a value that may be absent, a run of values counted, and a value of a closed list by its place — what a Message's and a Journey's forms in the Ledger are written with |
| `filetime` | Windows' `FILETIME`, hundred-nanosecond ticks since 1601-01-01, the count SMB's times, NTLM's timestamp and OPC UA's `DateTime` keep: `AT_UNIX_EPOCH`, `from_unix_nanos` and `to_unix_nanos`, the one copy of the 1601 epoch |
| `form` | `Form`, a value's one binary form: `write` after what a buffer holds, `read` from where a cursor is, `bytes`, written in the room `capacity` says (64 bytes unless a form with a body says more), and `from_bytes`, which refuses bytes left over; a boxed value as the value, its room the value's, and a `Vec` counted in four bytes big-endian, its room its count's and each value's. Xmip Storage's records and a Work Process's forms are written with it |
| `header` | The header fields' names two modules or more use, as MIME and HTTP spell them, each a constant written out here alone (`CONTENT_TYPE`, `HOST`, `AUTHORIZATION`) |
| `hex` | Base 16: bytes as lower-case hex pairs, and either case back; and a number in hex — `number`, the digits alone as wide as the caller's integer, and `prefixed_number`, the `0x7e8` a target names a CAN identifier, an object index or a node address in — never with a sign |
| `mime` | The media types two modules or more name, each a constant written out here alone (`JSON`, `XML`, `OCTET_STREAM`; `test/PropertyName.Test.ps1`), `known` the program's own text for one read off the wire; a header's media type and its parameters (RFC 2045), and a multipart body (RFC 2046) written and read: `Part`, its headers and its bytes, a delimiter only at the start of a line, a boundary of 128 random bits, and `boundary_of`, the boundary a multipart type declares, refused where the type is another or the boundary not one RFC 2046 allows. `write` is `leading`, the body's last part's body and `closing`, so a last part too large to hold — MSMQ's attachment, a Message — is written between the two as it is read (open problem 38) |
| `pem` | PEM (RFC 7468): `encode` under a label in lines of 64 (`encode_wrapped` for OpenSSH's 70), `decode`, every block under one label, others passed over, and `first_of`, the first block under any of several — a private key's three. The estate's one PEM reader: certificates, chains, anchors, revocation lists, requests and keys, and `OPENSSH PRIVATE KEY` |
| `percent` | Percent-encoding (RFC 3986 section 2.1), written with the unreserved set and read leniently or strictly; a URI's query read by `decode_pairs`, a `+` kept, and the one form decoder, `decode_form_pairs` and `decode_form_strict`, a `+` read as a space (`application/x-www-form-urlencoded`) |
| `place` | Where a byte of text is as a person counts, its line and its column in characters from 1: `line_and_column` over text held, `line_and_column_read` over bytes read again a piece at a time, never held. The one counter a refusal is placed by: the XML Schema contract's and the CSV contract's |
| `random` | Bytes from the operating system's random source (`getrandom`): `fill` and `array`. Every key, salt, nonce, challenge, masking key and unique id in the estate is drawn here, never from the clock or a generator seeded in the process |
| `repeat` | `repeated`: where the first of several items lies that was given before, each looked at once however many there are — an element's attributes, a CSV header's fields |
| `sha1` | SHA-1 (FIPS 180-4), for the protocols that still name it: the WebSocket accept key, `MariaDB`'s native password, and Kerberos's HMAC-SHA1 through `digest` |
| `toml` | Quoting text as a TOML 1.0 basic string, every control character escaped, each run that needs no escape written whole, and reading one back strictly |
| `unicode` | `Form`: Unicode's encoding forms — UTF-8 (the default), UTF-16 and UTF-32 in either byte order — named by the word a setting declares (`utf-8`, `utf-16le`, …), encoded and decoded strictly: bytes that are not the declared form are refused, never repaired (ADR-0038, amendment 2026-09-26) |
| `utf16` | UTF-16 in either byte order; little-endian as NTLM, SMB2 and TDS write text: a strict reading that refuses an odd length or an unpaired surrogate, and a lossy one for a protocol's own name that is only shown, never a payload |
| `wide` | A wide string, as the Windows API takes text and gives it back: UTF-16 code units ended by one NUL — `encode` for text, `terminated` for a path's units — refusing a NUL inside it, which Windows would read as its end; and `decode_lossy`, read to the first NUL. The named pipe, the Event Log writer, the private file and the runtime's directory watch write and read theirs here |
| `version` | A Windows version resource: `Version`, what an executable says it is — description, product, company, version, the name it was built as — written as the `VS_VERSIONINFO` block (`block`) Task Manager, Explorer and `Get-Process` read, filed as a resource (`resource`), and read back strictly (`strings`, `numbers`). What each executable says is `xmip-core-node`'s `executable` (ADR-0053, amendment 2026-12-06) |
| `resource` | A Windows resource file, `.res`: `file` writes the resources a linker takes beside an executable's objects, `resources` reads which a file holds, and `Icon` reads an `.ico` and files it as its images and the group naming them. Every executable's one resource file, its icon and its version, is written here; no resource compiler runs. Until 2026-12-06 `Write-XmipBrand` wrote the mark's icon as a resource file in PowerShell, and it makes the icons now, one for each purpose |
| `varint` | The base-128 varint (unsigned LEB128) and the zig-zag mapping of a signed integer onto it; an eleventh byte is refused, and so is a tenth above 1, whose bits fall past the sixty-fourth. Written once, in room on the stack (`encoded`), which `encode`, `encode_into` and the byte writer each write from, so no varint takes memory from the heap |
| `writer` | `ByteWriter`, the one byte writer, on `Vec<u8>`: the counterpart of `Cursor`; a varint written from the stack, nothing taken from the heap but the room the buffer grows by |
| `xml` | The estate's one XML reader, and XML's character data written and read. `decoded` reads bytes in the encoding their byte order mark or XML declaration says — ISO-8859-1, Windows-1252, UTF-16 — through `encoding`, strictly, UTF-8 borrowed as it is. `file` reads a file so: a schema, a stylesheet or rules. `quick-xml` cuts the pieces — the one XML backend the estate links (`test/ThirdParty.Test.ps1`) — and `event` gives each back in the estate's terms with where it lies; `Reader` reads text in memory a piece at a time and holds a document to its order — one root, every element closed by its own end tag — saying the byte where it leaves it; `streamed::Streamed` does the same over bytes as they arrive, holding one piece; `tree::Document` reads a document into nodes in document order, its namespaces resolved, its text read as XML 1.0 reads it (`line_ends`, `attribute_value`, `entity`), a document type declaration refused, its depth capped by `depth`, and where each node lies (a finding placed by `place`); `well_formed` holds bytes as they arrive to what the tree refuses, in the same words at the same byte, never holding them whole — the bare XML contract's check — the namespace rules both hold placed once in `namespaces`; and the flat scan a protocol's XML is read with — `elements`, `content`, `text`, `texts` and `attribute` by local name, whatever the prefix, text broken or cut short refused; and `expressible`, which refuses text holding a character XML cannot carry. The XML shape and UBL walk through `Reader`; the XML Schema contract bound, Schematron and WSDL, SOAP, BPMN, both SAML gates and the `XPath` path technology read the tree; Convert streams; S3, Azure Blob, the AWS and Azure answers, AS4, Peppol, `WebDAV` and MSMQ scan |

## Who reads through it

The lexers of FHIRPath, the predicate language, JSONPath, GraphQL, SQL, the
proto3 language and the SQL archive's statement read through `CharReader`,
so none counts positions itself or steps over whitespace a byte at a time.
The node's declaration and the file archive's sidecar quote through
`toml`.

AS2's receipt, AS4's SOAP with attachments, MSMQ's SRMP and the message
capability's multipart shape write and read MIME (Multipurpose Internet
Mail Extensions) through `mime`.

Every binary technology — Kafka, TDS, `PostgreSQL`, `MariaDB`, MQTT, AMQP,
XDR, OPC UA, SSH, Matter TLV — reads through `Cursor` and writes through
`ByteWriter`; what a field means (XDR's padding, AMQP's short string, a
length-encoded integer) stays in the protocol's crate, as a trait over
them.

Every random value — the WebSocket masking and handshake keys, the
`MariaDB` and SMB server challenges, a password verifier's salt, the Digest and
SCRAM nonces, the multipart boundary and the AS2, AS4 and NATS
`JetStream` ids — is drawn through `random`, so no server challenge is as
guessable as the time.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
