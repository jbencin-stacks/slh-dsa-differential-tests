// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

//! One-shot JSON adapter for the two native Rust SLH-DSA implementations.

use std::convert::Infallible;
use std::{env, io, thread};

use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Digest;
use sha3::digest::{ExtendableOutput, Update};
use slh_dsa::signature::rand_core::{utils, TryCryptoRng, TryRng};
use slh_dsa::signature::{Keypair, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner};
use slh_dsa::{ParameterSet, Signature, SigningKey, VerifyingKey};

/// Message framing selected by a request.
#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Interface {
    /// FIPS 205 Algorithms 22 to 25: the context and optional pre-hash are framed by the library.
    #[default]
    External,
    /// FIPS 205 Algorithms 19 and 20: `message` is M' and no context applies.
    Internal,
}

/// Inputs are raw FIPS 205 octet strings encoded as hex in transit.
#[derive(Deserialize)]
struct Input {
    /// Unhashed message, or M' on the internal interface.
    #[serde(with = "hex::serde")]
    message: Vec<u8>,
    /// Binary domain-separation context.
    #[serde(with = "hex::serde", default)]
    context: Vec<u8>,
    /// Pre-hash function name selecting HashSLH-DSA, in NIST ACVP spelling.
    ph: Option<String>,
    /// External (default) or internal interface.
    #[serde(default)]
    interface: Interface,
}

/// Where hedged signing takes addrnd from when the request supplies none.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Rng {
    /// The random source that the library itself opens.
    Library,
}

/// Both crates take randomness from a caller's random source in places, which fixes its length.
const FIXED_LENGTH: &str = "randomness of another length";
/// RustCrypto opens no random source of its own.
const CALLER_RNG: &str = "library-drawn randomness: the caller supplies the random source";

/// A hex-encoded octet string of a length that the parameter set decides.
#[derive(Deserialize)]
struct Bytes(#[serde(with = "hex::serde")] Vec<u8>);

/// Each batch uses one parameter set and preserves request order.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request {
    /// Derive the key pair with slh_keygen_internal, or generate one from the library's own random source.
    Keygen {
        /// SK.seed || SK.prf || PK.seed. Without it the library draws them itself.
        seed: Option<Bytes>,
    },
    /// Derive or import the key pair, then sign the supplied input.
    Sign {
        /// SK.seed || SK.prf || PK.seed, the inputs of slh_keygen_internal.
        seed: Option<Bytes>,
        /// Encoded secret key SK.seed || SK.prf || PK.seed || PK.root, used when `seed` is absent.
        sk: Option<Bytes>,
        /// Supplied n bytes select hedged signing with this value as addrnd.
        rnd: Option<Bytes>,
        /// `library` selects hedged signing with addrnd from the library's own random source.
        rng: Option<Rng>,
        /// Message, context and framing.
        #[serde(flatten)]
        input: Input,
    },
    /// Decode the public inputs and check the signature.
    Verify {
        /// Encoded public key PK.seed || PK.root.
        #[serde(with = "hex::serde")]
        pk: Vec<u8>,
        /// Encoded signature to verify.
        #[serde(with = "hex::serde")]
        sig: Vec<u8>,
        /// Message, context and framing.
        #[serde(flatten)]
        input: Input,
    },
}

/// Return the encodings of a derived key pair.
fn keys(pk: impl AsRef<[u8]>, sk: impl AsRef<[u8]>) -> Value {
    json!({ "pk": hex::encode(pk), "sk": hex::encode(sk) })
}

/// Return the key encodings alongside the signature.
fn signed(pk: impl AsRef<[u8]>, sk: impl AsRef<[u8]>, sig: impl AsRef<[u8]>) -> Value {
    json!({ "pk": hex::encode(pk), "sk": hex::encode(sk), "sig": hex::encode(sig) })
}

/// The answer for a request that the library has no interface for.
fn unsupported(what: &str) -> Value {
    json!({ "unsupported": what })
}

/// Test-only RNG for RustCrypto's public API that hands out the supplied octets once, in order.
struct TraitRng<'a>(&'a [u8]);

impl TryRng for TraitRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        // Panics when the library draws more randomness than the request supplies.
        let (head, tail) = self.0.split_at(dst.len());
        dst.copy_from_slice(head);
        self.0 = tail;
        Ok(())
    }
}

impl TryCryptoRng for TraitRng<'_> {}

/// Split a message into three parts for the multipart signing and verification traits.
fn parts(message: &[u8]) -> [&[u8]; 3] {
    let (first, rest) = message.split_at(message.len() / 3);
    let (second, third) = rest.split_at(rest.len() / 2);
    [first, second, third]
}

/// Derive a RustCrypto signing key from SK.seed || SK.prf || PK.seed.
fn rustcrypto_keygen<P: ParameterSet>(seed: &[u8], traits: bool) -> SigningKey<P> {
    assert!(seed.len() % 3 == 0, "seed must be three equal parts");
    if traits {
        // The public constructor draws SK.seed, SK.prf and PK.seed from its random source, in that order.
        let mut rng = TraitRng(seed);
        let key = SigningKey::<P>::new(&mut rng);
        assert!(rng.0.is_empty(), "key generation did not draw the whole seed");
        return key;
    }
    // slh_keygen_internal panics on parts that are not n bytes.
    let n = seed.len() / 3;
    SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..])
}

/// Run one request with RustCrypto's parameter-independent API.
///
/// Without `traits`, requests use the inherent methods that take a context and optional randomness.
/// With `traits`, keys come from the public RNG constructor, and requests with an empty context go
/// through the `signature` crate's multipart traits with the message split into three parts.
///
/// Seeds and randomness of a wrong length reach the inherent methods as they are, to show what the
/// library does with them. The traits draw n bytes from a random source, so they cannot be given any.
fn rustcrypto<P: ParameterSet>(request: Request, traits: bool, n: usize) -> Value {
    match request {
        Request::Keygen { seed: None } => unsupported(CALLER_RNG),
        Request::Keygen { seed: Some(Bytes(seed)) } => {
            if traits && seed.len() != 3 * n {
                return unsupported(FIXED_LENGTH);
            }
            let key = rustcrypto_keygen::<P>(&seed, traits);
            keys(key.verifying_key().to_bytes(), key.to_bytes())
        }
        Request::Sign { seed, sk, rnd, rng, input } => {
            if input.ph.is_some() {
                return unsupported("HashSLH-DSA");
            }
            if rng.is_some() {
                return unsupported(CALLER_RNG);
            }
            let rnd = rnd.map(|Bytes(rnd)| rnd);
            if traits && rnd.as_ref().is_some_and(|rnd| rnd.len() != n) {
                return unsupported(FIXED_LENGTH);
            }
            let key = match (seed, sk) {
                (Some(Bytes(seed)), None) => rustcrypto_keygen::<P>(&seed, traits),
                (None, Some(Bytes(sk))) => match SigningKey::<P>::try_from(sk.as_slice()) {
                    Ok(key) => key,
                    Err(_) => return Value::Null,
                },
                _ => panic!("expected exactly one of seed and sk"),
            };
            let encoded = key.to_bytes();
            let message: &[&[u8]] = if traits { &parts(&input.message) } else { &[&input.message] };
            let sig = if input.interface == Interface::Internal {
                assert!(input.context.is_empty(), "the internal interface takes no context");
                key.slh_sign_internal(message, rnd.as_deref())
            } else if traits && input.context.is_empty() {
                let result = match &rnd {
                    Some(rnd) => {
                        let mut rng = TraitRng(rnd);
                        let result = key.try_multipart_sign_with_rng(&mut rng, message);
                        assert!(rng.0.is_empty(), "hedged signing did not draw the supplied randomness");
                        result
                    }
                    None => key.try_multipart_sign(message),
                };
                result.unwrap_or_else(|err| panic!("signing failed: {err}"))
            } else {
                match key.try_sign_with_context(&input.message, &input.context, rnd.as_deref()) {
                    Ok(sig) => sig,
                    Err(_) if input.context.len() > 255 => return Value::Null,
                    Err(err) => panic!("signing failed: {err}"),
                }
            };
            signed(key.verifying_key().to_bytes(), encoded, sig.to_bytes())
        }
        Request::Verify { pk, sig, input } => {
            if input.ph.is_some() {
                return unsupported("HashSLH-DSA");
            }
            let Ok(key) = VerifyingKey::<P>::try_from(pk.as_slice()) else {
                return json!(false);
            };
            let Ok(signature) = Signature::<P>::try_from(sig.as_slice()) else {
                return json!(false);
            };
            let message: &[&[u8]] = if traits { &parts(&input.message) } else { &[&input.message] };
            let result = if input.interface == Interface::Internal {
                assert!(input.context.is_empty(), "the internal interface takes no context");
                key.slh_verify_internal(message, &signature)
            } else if traits && input.context.is_empty() {
                key.multipart_verify(message, &signature)
            } else {
                key.try_verify_with_context(&input.message, &input.context, &signature)
            };
            json!(result.is_ok())
        }
    }
}

/// Test-only RNG for fips205 that hands out the supplied addrnd once. Deterministic signing must not draw from it.
struct VectorRng(Option<Vec<u8>>);

impl fips205::RngCore for VectorRng {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }

    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.try_fill_bytes(dst).unwrap();
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), fips205::RngError> {
        let coins = self.0.take().expect("signing drew randomness that the request did not supply");
        dst.copy_from_slice(&coins);
        Ok(())
    }
}

impl fips205::CryptoRng for VectorRng {}

/// PH(M) and the DER-encoded OID for a NIST pre-hash name. fips205 signs the digest and does not hash.
fn pre_hash(name: &str, message: &[u8]) -> Option<(Vec<u8>, [u8; 11])> {
    use fips205::pre_hash as oid;
    fn xof(mut hasher: impl ExtendableOutput + Update, message: &[u8], len: usize) -> Vec<u8> {
        hasher.update(message);
        let mut out = vec![0; len];
        hasher.finalize_xof_into(&mut out);
        out
    }
    Some(match name {
        "SHA2-224" => (sha2::Sha224::digest(message).to_vec(), oid::SHA2_224),
        "SHA2-256" => (sha2::Sha256::digest(message).to_vec(), oid::SHA2_256),
        "SHA2-384" => (sha2::Sha384::digest(message).to_vec(), oid::SHA2_384),
        "SHA2-512" => (sha2::Sha512::digest(message).to_vec(), oid::SHA2_512),
        "SHA2-512/224" => (sha2::Sha512_224::digest(message).to_vec(), oid::SHA2_512_224),
        "SHA2-512/256" => (sha2::Sha512_256::digest(message).to_vec(), oid::SHA2_512_256),
        "SHA3-224" => (sha3::Sha3_224::digest(message).to_vec(), oid::SHA3_224),
        "SHA3-256" => (sha3::Sha3_256::digest(message).to_vec(), oid::SHA3_256),
        "SHA3-384" => (sha3::Sha3_384::digest(message).to_vec(), oid::SHA3_384),
        "SHA3-512" => (sha3::Sha3_512::digest(message).to_vec(), oid::SHA3_512),
        // FIPS 205 section 10.2.2 fixes the XOF output lengths at 256 and 512 bits.
        "SHAKE-128" => (xof(sha3::Shake128::default(), message, 32), oid::SHAKE_128),
        "SHAKE-256" => (xof(sha3::Shake256::default(), message, 64), oid::SHAKE_256),
        _ => return None,
    })
}

/// fips205 exports a separate module with fixed-size array types for each parameter set.
macro_rules! fips205_request {
    ($module:ident, $request:expr) => {{
        use fips205::$module::{PrivateKey, PublicKey, KG, N, PK_LEN, SIG_LEN, SK_LEN};
        let keygen = |seed: &[u8]| {
            assert!(seed.len() == 3 * N, "seed must be 3n bytes");
            let part = |i: usize| <[u8; N]>::try_from(&seed[i * N..(i + 1) * N]).unwrap();
            KG::keygen_from_seed(&part(0), &part(1), &part(2))
        };
        match $request {
            Request::Keygen { seed: None } => {
                // The default-rng feature draws the three seeds from the operating system.
                let (pk, sk) = KG::try_keygen().unwrap_or_else(|err| panic!("key generation failed: {err}"));
                keys(pk.into_bytes(), sk.into_bytes())
            }
            // Key generation takes three arrays of n bytes.
            Request::Keygen { seed: Some(Bytes(seed)) } if seed.len() != 3 * N => unsupported(FIXED_LENGTH),
            Request::Keygen { seed: Some(Bytes(seed)) } => {
                let (pk, sk) = keygen(&seed);
                keys(pk.into_bytes(), sk.into_bytes())
            }
            Request::Sign { seed, sk, rnd, rng, input } => 'sign: {
                // Signing draws addrnd as n bytes from a random source.
                if rnd.as_ref().is_some_and(|Bytes(rnd)| rnd.len() != N) {
                    break 'sign unsupported(FIXED_LENGTH);
                }
                let key = match (seed, sk) {
                    (Some(Bytes(seed)), None) => keygen(&seed).1,
                    (None, Some(Bytes(sk))) => {
                        let Ok(bytes) = <[u8; SK_LEN]>::try_from(sk.as_slice()) else {
                            break 'sign Value::Null;
                        };
                        match PrivateKey::try_from_bytes(bytes) {
                            Ok(key) => key,
                            Err("Corrupted key") => break 'sign Value::Null,
                            Err(err) => panic!("secret key import failed: {err}"),
                        }
                    }
                    _ => panic!("expected exactly one of seed and sk"),
                };
                let hedged = rnd.is_some();
                let own = rng.is_some();
                assert!(!(own && hedged), "expected at most one of rnd and rng");
                let mut rng = VectorRng(rnd.map(|Bytes(rnd)| rnd));
                let result = if input.interface == Interface::Internal {
                    assert!(input.context.is_empty(), "the internal interface takes no context");
                    if own {
                        break 'sign unsupported("library-drawn randomness on the internal interface");
                    }
                    #[allow(deprecated)]
                    key.sign_internal(&mut rng, &input.message, hedged)
                } else if let Some(name) = &input.ph {
                    let Some((digest, oid)) = pre_hash(name, &input.message) else {
                        break 'sign unsupported("pre-hash function");
                    };
                    if own {
                        key.try_hash_sign(&digest, &input.context, &oid, true)
                    } else {
                        key.try_hash_sign_with_rng(&mut rng, &digest, &input.context, &oid, hedged)
                    }
                } else if own {
                    // The default-rng feature draws addrnd from the operating system.
                    key.try_sign(&input.message, &input.context, true)
                } else {
                    key.try_sign_with_rng(&mut rng, &input.message, &input.context, hedged)
                };
                assert!(rng.0.is_none(), "hedged signing did not draw the supplied randomness");
                match result {
                    Ok(sig) => signed(key.get_public_key().into_bytes(), key.into_bytes(), sig),
                    Err("SLH-DSA.Sign: ctx too long" | "HashSLH-DSA.Sign: ctx too long") => Value::Null,
                    Err(err) => panic!("signing failed: {err}"),
                }
            }
            Request::Verify { pk, sig, input } => 'verify: {
                let Some(key) = <[u8; PK_LEN]>::try_from(pk.as_slice())
                    .ok()
                    .and_then(|bytes| PublicKey::try_from_bytes(bytes).ok())
                else {
                    break 'verify json!(false);
                };
                let Ok(signature) = <&[u8; SIG_LEN]>::try_from(sig.as_slice()) else {
                    break 'verify json!(false);
                };
                if input.interface == Interface::Internal {
                    assert!(input.context.is_empty(), "the internal interface takes no context");
                    #[allow(deprecated)]
                    let valid = key.verify_internal(&input.message, signature);
                    json!(valid)
                } else if let Some(name) = &input.ph {
                    let Some((digest, oid)) = pre_hash(name, &input.message) else {
                        break 'verify unsupported("pre-hash function");
                    };
                    json!(key.hash_verify(&digest, signature, &input.context, &oid))
                } else {
                    json!(key.verify(&input.message, signature, &input.context))
                }
            }
        }
    }};
}

/// Dispatch one request to the implementation and parameter set selected by the driver.
fn answer(backend: &str, set: &str, request: Request) -> Value {
    // RustCrypto is reached through two API surfaces. See `rustcrypto`.
    const RC: &str = "rustcrypto";
    let traits = backend == "rustcrypto-traits";
    let n = match set.get(set.len().saturating_sub(4)..set.len().saturating_sub(1)) {
        Some("128") => 16,
        Some("192") => 24,
        Some("256") => 32,
        _ => panic!("unknown parameter set"),
    };
    match (if traits { RC } else { backend }, set) {
        (RC, "SLH-DSA-SHA2-128s") => rustcrypto::<slh_dsa::Sha2_128s>(request, traits, n),
        (RC, "SLH-DSA-SHA2-128f") => rustcrypto::<slh_dsa::Sha2_128f>(request, traits, n),
        (RC, "SLH-DSA-SHA2-192s") => rustcrypto::<slh_dsa::Sha2_192s>(request, traits, n),
        (RC, "SLH-DSA-SHA2-192f") => rustcrypto::<slh_dsa::Sha2_192f>(request, traits, n),
        (RC, "SLH-DSA-SHA2-256s") => rustcrypto::<slh_dsa::Sha2_256s>(request, traits, n),
        (RC, "SLH-DSA-SHA2-256f") => rustcrypto::<slh_dsa::Sha2_256f>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-128s") => rustcrypto::<slh_dsa::Shake128s>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-128f") => rustcrypto::<slh_dsa::Shake128f>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-192s") => rustcrypto::<slh_dsa::Shake192s>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-192f") => rustcrypto::<slh_dsa::Shake192f>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-256s") => rustcrypto::<slh_dsa::Shake256s>(request, traits, n),
        (RC, "SLH-DSA-SHAKE-256f") => rustcrypto::<slh_dsa::Shake256f>(request, traits, n),
        ("fips205", "SLH-DSA-SHA2-128s") => fips205_request!(slh_dsa_sha2_128s, request),
        ("fips205", "SLH-DSA-SHA2-128f") => fips205_request!(slh_dsa_sha2_128f, request),
        ("fips205", "SLH-DSA-SHA2-192s") => fips205_request!(slh_dsa_sha2_192s, request),
        ("fips205", "SLH-DSA-SHA2-192f") => fips205_request!(slh_dsa_sha2_192f, request),
        ("fips205", "SLH-DSA-SHA2-256s") => fips205_request!(slh_dsa_sha2_256s, request),
        ("fips205", "SLH-DSA-SHA2-256f") => fips205_request!(slh_dsa_sha2_256f, request),
        ("fips205", "SLH-DSA-SHAKE-128s") => fips205_request!(slh_dsa_shake_128s, request),
        ("fips205", "SLH-DSA-SHAKE-128f") => fips205_request!(slh_dsa_shake_128f, request),
        ("fips205", "SLH-DSA-SHAKE-192s") => fips205_request!(slh_dsa_shake_192s, request),
        ("fips205", "SLH-DSA-SHAKE-192f") => fips205_request!(slh_dsa_shake_192f, request),
        ("fips205", "SLH-DSA-SHAKE-256s") => fips205_request!(slh_dsa_shake_256s, request),
        ("fips205", "SLH-DSA-SHAKE-256f") => fips205_request!(slh_dsa_shake_256f, request),
        _ => panic!("unknown backend or parameter set"),
    }
}

/// Process one batch. Both crates keep whole signatures on the stack, so the work runs on a large one.
fn main() {
    let worker = thread::Builder::new().stack_size(256 << 20).spawn(|| {
        let args: Vec<_> = env::args().skip(1).collect();
        let [backend, set] = args.as_slice() else {
            panic!("expected BACKEND PARAMETER-SET")
        };
        let requests: Vec<Request> = serde_json::from_reader(io::stdin().lock()).unwrap();
        let answers: Vec<_> = requests.into_iter().map(|request| answer(backend, set, request)).collect();
        serde_json::to_writer(io::stdout().lock(), &answers).unwrap();
    });
    if worker.unwrap().join().is_err() {
        std::process::exit(101);
    }
}
