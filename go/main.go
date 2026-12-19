// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Command circl-adapter signs and verifies a JSON batch with Cloudflare CIRCL's SLH-DSA.
package main

import (
	"bytes"
	"crypto"
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
)

// request carries hex-encoded FIPS 205 inputs for one operation. Absent optional fields stay nil.
type request struct {
	Op, Message, Context, Pk, Sig     string
	Seed, Sk, Rnd, Rng, Ph, Interface *string
}

// unsupported is the answer for a request that CIRCL has no public interface for.
type unsupported struct {
	Unsupported string `json:"unsupported"`
}

// CIRCL reads key seeds and addrnd from a caller's random source, n bytes at a time.
var (
	fixedLength = unsupported{"randomness of another length"}
	callerRng   = unsupported{"library-drawn randomness: the caller supplies the random source"}
)

// must propagates adapter errors to the parent via a nonzero exit.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

var hashes = map[string]crypto.Hash{
	"SHA2-224": crypto.SHA224, "SHA2-256": crypto.SHA256, "SHA2-384": crypto.SHA384, "SHA2-512": crypto.SHA512,
	"SHA2-512/224": crypto.SHA512_224, "SHA2-512/256": crypto.SHA512_256,
	"SHA3-224": crypto.SHA3_224, "SHA3-256": crypto.SHA3_256, "SHA3-384": crypto.SHA3_384, "SHA3-512": crypto.SHA3_512,
}

var xofs = map[string]xof.ID{"SHAKE-128": xof.SHAKE128, "SHAKE-256": xof.SHAKE256}

// message wraps the input for pure SLH-DSA, or pre-hashes it with CIRCL's own HashSLH-DSA encoder.
func message(r request) (*slhdsa.Message, bool) {
	msg := must(hex.DecodeString(r.Message))
	if r.Ph == nil {
		return slhdsa.NewMessage(msg), true
	}
	var ph *slhdsa.PreHash
	if h, ok := hashes[*r.Ph]; ok {
		ph = must(slhdsa.NewPreHashWithHash(h))
	} else if x, ok := xofs[*r.Ph]; ok {
		ph = must(slhdsa.NewPreHashWithXof(x))
	} else {
		return nil, false
	}
	must(ph.Write(msg))
	return must(ph.BuildMessage()), true
}

// keygen derives the key pair. GenerateKey reads SK.seed, SK.prf and PK.seed from its random source, in that order.
func keygen(id slhdsa.ID, encoded string) slhdsa.PrivateKey {
	seed := bytes.NewReader(must(hex.DecodeString(encoded)))
	if seed.Len() != 3*id.Scheme().PublicKeySize()/2 {
		panic("seed must be 3n bytes")
	}
	_, sk := must2(slhdsa.GenerateKey(seed, id))
	return sk
}

// run uses CIRCL's exported key generation, signing and verification functions.
func run(id slhdsa.ID, r request) any {
	n := id.Scheme().PublicKeySize() / 2
	if r.Op == "keygen" {
		if r.Seed == nil {
			return callerRng
		}
		if len(*r.Seed) != 6*n {
			return fixedLength
		}
		sk := keygen(id, *r.Seed)
		return map[string]string{
			"pk": hex.EncodeToString(must(sk.PublicKey().MarshalBinary())),
			"sk": hex.EncodeToString(must(sk.MarshalBinary())),
		}
	}
	// slh_sign_internal and slh_verify_internal are not exported.
	if r.Interface != nil && *r.Interface == "internal" {
		return unsupported{"internal interface"}
	}
	msg, ok := message(r)
	if !ok {
		return unsupported{"pre-hash function"}
	}
	context := must(hex.DecodeString(r.Context))
	switch r.Op {
	case "sign":
		if r.Rng != nil {
			return callerRng
		}
		if r.Rnd != nil && len(*r.Rnd) != 2*n {
			return fixedLength
		}
		var sk slhdsa.PrivateKey
		switch {
		case r.Seed != nil && r.Sk == nil:
			sk = keygen(id, *r.Seed)
		case r.Seed == nil && r.Sk != nil:
			sk = slhdsa.PrivateKey{ID: id}
			if sk.UnmarshalBinary(must(hex.DecodeString(*r.Sk))) != nil {
				return nil
			}
		default:
			panic("expected exactly one of seed and sk")
		}
		var sig []byte
		var err error
		if r.Rnd != nil {
			// SignRandomized reads addrnd from its random source.
			rnd := bytes.NewReader(must(hex.DecodeString(*r.Rnd)))
			sig, err = slhdsa.SignRandomized(&sk, rnd, msg, context)
			if rnd.Len() != 0 {
				panic("hedged signing did not draw the supplied randomness")
			}
		} else {
			sig, err = slhdsa.SignDeterministic(&sk, msg, context)
		}
		if errors.Is(err, slhdsa.ErrContext) {
			return nil
		}
		return map[string]string{
			"pk":  hex.EncodeToString(must(sk.PublicKey().MarshalBinary())),
			"sk":  hex.EncodeToString(must(sk.MarshalBinary())),
			"sig": hex.EncodeToString(must(sig, err)),
		}
	case "verify":
		pk := slhdsa.PublicKey{ID: id}
		if pk.UnmarshalBinary(must(hex.DecodeString(r.Pk))) != nil {
			return false
		}
		return slhdsa.Verify(&pk, msg, must(hex.DecodeString(r.Sig)), context)
	default:
		panic("unknown operation")
	}
}

// must2 is must for functions that return two values and an error.
func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

// main processes one batch for the requested parameter set.
func main() {
	id := must(slhdsa.IDByName(os.Args[1]))
	var requests []request
	if err := json.NewDecoder(os.Stdin).Decode(&requests); err != nil {
		panic(err)
	}
	answers := make([]any, len(requests))
	for i, r := range requests {
		answers[i] = run(id, r)
	}
	if err := json.NewEncoder(os.Stdout).Encode(answers); err != nil {
		panic(err)
	}
}
