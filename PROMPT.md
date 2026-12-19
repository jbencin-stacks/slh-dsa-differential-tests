We are evaluating Rust crates for SLH-DSA, for usage on the Stacks blockchain.

I want to build a differential test harness like we did to evaluate ML-DSA crates.
See here for the ML-DSA test harness: https://github.com/cylewitruk-stacks/ml-dsa-differential-tests

We want to include at least the following Rust crates for evaluation:
- `slh-dsa` from RustCrypto
- `fips205`

I'd like to compare them to the leading SLH-DSA implementations in the following languages:
- Javascript/TypeScript (maybe `@noble` has one?)
- Go
- Python

It should be similar the the ML-DSA test harness, and include the following:
- NIST test vectors
- Property tests using large amounts of pseudo-random data
- Both success and failure cases
- Focus on testing edge cases if possible

Try to follow the same conventions as the ML-DSA project also, like tooling and project layout, unless there's a clear gain by doing something differently
All test vectors should be sign and verified on all implementations.
Try to exercise as many of the configuration parameters as possible (SHAKE/SHA2 variants, different security levels, etc.)
Signatures should be byte-identical across all variants: Report ANY deviations from ANY of the libraries, even the non-Rust ones 
The purpose of this is not to replace a full audit, it's to check the correctness of signing and verifying, because once signatures start appearing on-chain, they are part of consensus and impossible to change or fix if incorrect.
