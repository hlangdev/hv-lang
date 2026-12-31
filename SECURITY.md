# Security

Only supported branch is `main`. There is no security bounty.

Report a vulnerability in the compiler, provenance analyzer, Broker/Target runtime, sandbox enforcement, HVBC verifier, Guest VM, or standard library through [GitHub private vulnerability reporting](https://github.com/hlangdev/hv-lang/security/advisories/new). Do not open a public issue for a vulnerability.

A crash or a wrong compile of a non-sensitive program is a normal bug. Use a public issue for that.

## Cryptography Notes

- HV uses H's pure-H `std/crypto/` and `std/hash/` implementations (ML-DSA-87, ML-KEM-1024, AES-256-GCM, LMS, P-384, SHA-384/512, SHA-3/SHAKE) alongside HV's `runtime/hv_crypto.hln` (Ed25519, ChaCha20-Poly1305) and `runtime/hv_blake3.hln` (BLAKE3). None of these implementations are FIPS 140-3 validated or third-party audited.
- `runtime/hv_crypto.hln` uses constant-time Ed25519 scalar multiplication (`ge_cswap`), branchless `fe_car25519`, masked Poly1305 reduction, constant-time tag checks (zeroing `out_pt` on auth failure), and volatile zeroization of transient keys and Broker key material on exit.
- Host-delegated TLS 1.3 uses OpenSSL on POSIX and Schannel on Windows (through `hl_tls.c`). On Windows, CNSA 2.0 TLS mode enforces TLS 1.3 only and relies on OS policy for ciphersuite, group, and signature restrictions.
- Broker ML-DSA-87 signing (`Crypto.sign_mldsa87`) uses deterministic FIPS 204 signing derived from the Broker key; commercial deployments in regulated environments should perform their own security and legal/patent review.
