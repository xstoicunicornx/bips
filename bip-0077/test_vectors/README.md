# BIP 77 post-quantum test vectors

`bip77-pq-vectors.json` holds test vectors for the [post-quantum
encryption](../../bip-0077.md#post-quantum-encryption) layer of BIP 77. This
file describes its fields. With the BIP, it is meant to be enough to write an
independent verifier.

## Conventions

- Byte strings are lowercase hex. Integers are JSON numbers. `||` is concatenation, `u16be` 2-byte big-endian.
- Every random input is listed. BHTTP padding is random too, and each request field that is padded includes its
  padding bytes. Nothing in an output depends on randomness that is not in the file.
- secp256k1 private keys are 32-byte scalars, public keys 33-byte compressed unless noted.
- HPKE suites: classic = DHKEM(secp256k1, HKDF-SHA256) 0x0016, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003 (RFC
  9180 with the secp256k1 DHKEM BIP 77 uses). PQ = ML-KEM-768 0x0041 (draft-ietf-hpke-pq-05), 0x0001, 0x0003.
- `ikm_e` fields are the encapsulation randomness an HPKE sender draws:
  - for DHKEM(secp256k1) it is the 32-byte input to `DeriveKeyPair` that produces the ephemeral key (RFC 9180
    §4.1 `Encap` with `GenerateKeyPair` = `DeriveKeyPair(random(Nsk))`);
  - for ML-KEM-768 it is FIPS 203's 32-byte message `m` in `ML-KEM.Encaps_internal(ek, m)`.
- ElligatorSwift: a BIP 77 message contains the HPKE `enc` (an uncompressed secp256k1 point) as its 64-byte
  ElligatorSwift encoding, computed by libsecp256k1's `secp256k1_ellswift_encode` with 32 **zero** bytes of
  auxiliary randomness (rust-secp256k1 `ElligatorSwift::from_pubkey`). Decoding is unique; encoding is not, so a
  verifier that encodes differently must compare decoded points, not bytes, for `message_a` / `message_b`.
- HKDF is HKDF-SHA256 (RFC 5869). An empty salt equals 32 zero bytes.

## Top level

| key | content |
|---|---|
| `version` | `1` |
| `inputs` | every secret and parameter the rest is derived from |
| `keys` | public keys derived from `inputs`, and the directory's key configuration list |
| `tweak` | the receiver key tweak, the tweaked receiver key and the URI |
| `key_message` | the key mailbox and the key message |
| `message_a`, `message_b` | one post-quantum Message A and the post-quantum Message B replying to it |
| `negative` | inputs an implementation must reject, and the few it must accept or treat as classic |
| `ohttp` | nested OHTTP exchanges |

## `inputs`

| key | meaning |
|---|---|
| `receiver_internal_sk` | the receiver's internal key `p`, before the tweak |
| `reply_secp256k1_sk` | sender's reply key |
| `receiver_mlkem_seed` | 64-byte ML-KEM-768 seed `d \|\| z` (FIPS 203 `ML-KEM.KeyGen_internal(d, z)`) |
| `directory_classic_ikm` | IKM of the directory's secp256k1 OHTTP key: `(sk, pk) = DeriveKeyPair(ikm)` for DHKEM(secp256k1) |
| `directory_classic_config` | RFC 9458 §3.1 config: `0x01 \|\| 0x0016 \|\| pk(65, uncompressed) \|\| 0x0004 \|\| 0x0001 \|\| 0x0003` |
| `directory_pq_ikm` | IKM of the directory's ML-KEM-768 OHTTP key: `DeriveKeyPair(ikm)` per draft-ietf-hpke-pq-05 §3, which is `seed = SHAKE256(ikm \|\| "HPKE-v1" \|\| "KEM" \|\| u16be(0x0041) \|\| u16be(13) \|\| "DeriveKeyPair" \|\| u16be(64))` with 64 bytes of output (`LabeledDerive` of draft-ietf-hpke-hpke-03 §4.4 with an empty context), then `ML-KEM.KeyGen_internal(d, z)` with `d = seed[0:32]`, `z = seed[32:64]` |
| `directory_pq_key_id` | its key ID (2) |
| `directory_url` | `https://payjo.in/` |
| `expiration_unix` | the `EX` value |

## `keys`

`receiver_internal_pk` (`P`), `reply_secp256k1_pk` (compressed); `receiver_mlkem_ek` (1184); `directory_pq_config`
= `key_id || 0x0041 || ek(1184) || 0x0004 || 0x0001 || 0x0003` (1193 bytes); `directory_config_list` = the
`application/ohttp-keys` list the directory serves for `?config_list`: `u16be(len) || directory_classic_config ||
u16be(len) || directory_pq_config`.

## `tweak`

```
preimage              = receiver_internal_pk(33) || u16be(0x0041) || u16be(1184) || receiver_mlkem_ek
                        || u16be(len(directory_pq_config)) || directory_pq_config                    # 2416
t                     = SHA256(SHA256("PjV2PqTweak") || SHA256("PjV2PqTweak") || preimage)   # BIP 340 tagged hash
receiver_secp256k1_sk = receiver_internal_sk + t mod n
receiver_secp256k1_pk = receiver_internal_pk + t·G                                                  # RK
pq_param              = "PQ1"
```

`t` is read as a 256-bit big-endian integer and must be below the curve order. Bytes 33 and 34 of the preimage are
the KEM ID of the receiver's key. `RK` commits to it, so a later suite is a new KEM ID under the same `PQ` flag.

`pj_endpoint` is the receiver's `pj` endpoint: `directory_url` + the receiver's short ID (SHA256 of `RK`, first 8
bytes) + `#` + `EX1…-OH1…-PQ1-RK1…`. `EX` is the 4-byte little-endian (Bitcoin consensus) encoding of
`expiration_unix`; `OH` is `key_id || compressed pk` of the classic config; `RK` the compressed tweaked receiver
key; all bech32 no-checksum uppercase. `PQ1` has an empty value.

## `key_message`

```
prk                  = HKDF-Extract(salt = "", IKM = receiver_secp256k1_pk)      # the 33-byte compressed RK
key_mailbox_id       = HKDF-Expand(prk, "PjV2PqKeyId", 8)
key_mailbox_short_id = uppercase bech32 characters of key_mailbox_id: 8->5 bit conversion, not hashed again
key_message_key      = HKDF-Expand(prk, "PjV2PqKey", 32)
key_message          = ChaCha20Poly1305(key_message_key, nonce = 12 zero bytes, aad = "",
                         tweak.preimage || zero padding to 7152)  -> ciphertext(7152) || tag(16)
```

## `message_a`

```
(mlkem_ciphertext, ctx) = SetupBaseS(receiver_mlkem_ek, info = "PjV2PqInnerA")   # PQ suite, m = inner_ikm_e
inner_layer   = mlkem_ciphertext(1088)
                || ctx.Seal(aad = "", pt = reply_secp256k1_pk(33) || body || zeros to 5951)          # 7088
reply_secret  = ctx.Export("PjV2PqInnerB", 32)
outer         = SetupBaseS(tweak.receiver_secp256k1_pk, info = "PjV2PqMsgA")   # classic suite, ikmE = outer_ikm_e
message_a     = ellswift(enc)(64) || Seal(aad = "", pt = inner_layer)                              # 7168
```
`body` is `u16be(len(psbt)) || psbt || query`: the Original PSBT in binary (BIP 174) and the UTF-8 query string. The
reply key is inside the inner layer, so `inner_layer` is the whole outer plaintext.

## `message_b`

```
outer      = SetupAuthPSKS(pkR = reply_secp256k1_pk, info = "PjV2PqMsgB", psk = message_a.reply_secret,
                           psk_id = "PjV2PqInnerB", skS = tweak.receiver_secp256k1_sk)   # classic suite, ikmE = ikm_e
message_b  = ellswift(enc)(64) || Seal(aad = "", pt = body || zeros to 7088)                       # 7168
```
`body` is the binary Payjoin proposal PSBT.

## `negative`

Each entry has `name`, `kind`, `expected` and the fields its kind needs. Keys not listed come from `inputs`.

| kind | fields | `expected` |
|---|---|---|
| `pq_param` | `pj_endpoint` | `accept`: the URI parses and offers the post-quantum layer. `pq_param_with_data` and `pq_param_with_long_data` have a value after `PQ1`, which is reserved and ignored. `unknown_fragment_parameter` has a fragment parameter this version does not define, which is ignored. |
| `key_message` | `receiver_secp256k1_pk`, `key_message` | the outcome of the first check that decides, in this order: `length` (not 7168); `decryption` (AEAD under the key from `receiver_secp256k1_pk` fails); `field_length` (parsing `P(33) \|\| kem_id(2) \|\| u16be(ek_len) \|\| ek \|\| u16be(len) \|\| config` overruns the 7152-byte plaintext; `config_len_max` has `1223 + len = 7152` exactly and fails only the next check); `tweak_mismatch` (`P` is not a valid compressed point, the tagged hash of exactly the parsed preimage bytes is not below the curve order, or `P + t·G` is not `receiver_secp256k1_pk`); then, once the tweak matches: `classic` if the KEM ID is not 0x0041; `invalid_encapsulation_key` if `ek_len` ≠ 1184 or the FIPS 203 §7.2 modulus check fails; `config` if the config is shorter than its 3-byte header; `classic` if the config's KEM is not 0x0041, whatever follows its KEM ID (`config_header_only_other_kem` is just those 3 bytes); `config` if the ML-KEM-768 config is shorter than 1189 bytes, has an invalid key, a suites length that is not a nonzero multiple of 4 matching the rest, or no (0x0001, 0x0003) suite; `config_not_listed` if the config is not one of the post-quantum configs in `keys.directory_config_list`. `classic` means the receiver chose a suite this sender doesn't implement: the sender continues without the post-quantum layer (a `PjV2MsgA` message, requests not nested) instead of aborting. (`config_max_len_bad_suites` has a 5929-byte config, the longest that fits, whose suites lack ChaCha20Poly1305, and must fail `config`, not `field_length`.) |
| `message_a` | `message_a`, `inner_layer`, `outer_ikm_e` | `reject`: the PQ outer layer opens with the receiver key, the inner does not; the receiver must not retry the bytes as classic. |
| `message_b` | `message_b`, `ikm_e`, `body`, and for `message_b_wrong_psk` `reply_secret` | `reject`. `classic_message_b_after_pq_a`: a classic `PjV2MsgB` (secp256k1 HPKE Auth, info `PjV2MsgB`, `body` zero-padded to 7088) in a session whose Message A was post-quantum. `message_b_wrong_psk`: a `PjV2PqMsgB` built as in `message_b` but with `reply_secret` as the PSK instead of `message_a.reply_secret`. |
| `config_list` | `config_list` | `no_pq`: an `application/ohttp-keys` body from which a client must conclude the directory offers no post-quantum OHTTP. `config_list_bare_classic_config` is what a directory without it serves for `?config_list` (one bare config, not a list); `config_list_oversized_config` and `config_list_config_too_long_by_4` (5933 bytes) list an ML-KEM-768 config whose suites make it too long for a key message (`1223 + len > 7152`), which therefore isn't usable. `pq`: `config_list_largest_config` lists the largest usable config (5929 bytes, the most whole suites that fit); a client must use it. A usable config is at most 5929 bytes. |

## `ohttp`

Nested exchanges with the directory at authority `payjo.in`, scheme `https`. Entries are in order and share
mailbox state: `post_message_a` stores `message_a.message_a` in the receiver's mailbox, `get_200` reads it,
`get_202` polls the (empty) reply mailbox.

```
inner_bhttp_request   RFC 9292 known-length request: method, "https", "payjo.in", "/<short id>", no headers,
                      content (POST) or none; the remaining bytes up to 8104 are padding, given as part of the field
inner_request         RFC 9458 §4.3 encapsulation of inner_bhttp_request to (inner_key_id, inner_kem_id, 0x0001, 0x0003)
                      with ikmE = inner_ikm_e. The key is the directory's PQ key (or, in inner_to_classic_config, the
                      classic key). 7 + 1088 + 8104 + 16 = 9215 bytes for the PQ key.
outer_bhttp_request   known-length request: POST, "https", "payjo.in", "/.well-known/ohttp-gateway",
                      header content-type: message/ohttp-req, content = inner_request; padding to 9640 included
outer_request         RFC 9458 encapsulation to (1, 0x0016, 0x0001, 0x0003) with ikmE = outer_ikm_e    # 9728
inner_bhttp_response  known-length response: status, no headers, content; zero padding to 8144
inner_response        RFC 9458 §4.4 response on the inner context: inner_response_nonce(32) || AEAD || tag   # 8192
outer_bhttp_response  outer_status 200: header content-type: message/ohttp-res, content = inner_response;
                      outer_status 400: no headers, no content. Zero padding to 8272
outer_response        RFC 9458 §4.4 response on the outer context with outer_response_nonce              # 8320
```

The RFC 9458 HPKE `info` of each layer is `"message/bhttp request" || 0x00 || hdr(7)`, and each response is keyed
from `Export("message/bhttp response", 32)` of that layer's context, as RFC 9458 specifies.

Cases with `outer_status` 400 (`inner_unknown_key_id`, `inner_to_classic_config`, `inner_targets_gateway`) have
no inner response: the gateway refuses the inner request and says so only in the outer layer, at the same 8320
bytes. `non_nested_pq` is a single RFC 9458 request (`request`, `ikm_e`) to the PQ config with no outer layer; the
gateway must reject it (`expected: reject`).
