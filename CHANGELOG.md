# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0]

### Added

- `verify()` now never throws: any malformed input (e.g. unserializable body, non-finite timestamp, invalid method) returns `false`.
- The constructor validates the configured HMAC algorithm against the runtime's supported hashes and fails fast with a descriptive error instead of failing at first use. Algorithm names are normalized to lowercase.
- Deterministic canonicalization of `BigInt` values (serialized as decimal strings) and circular references (replaced with a `[Circular]` sentinel), so both signer and verifier always agree on the canonical form. Signing a body with circular references now produces a verifiable signature instead of a signature that cannot be verified.
- The HTTP method is validated as an RFC 7230 token in `sign()` (throws) and `verify()` (returns `false`), preventing injection of the canonical string delimiter (`;`) via the method. This closes a canonicalization ambiguity without changing the wire format.
- `engines` requirement (Node.js >= 20) and `sideEffects: false` are now declared.
- `types` conditions were added to the `exports` map so TypeScript resolves declarations correctly under `NodeNext`/`Bundler` resolution.
- This changelog.

### Changed

- `sign()` now throws a descriptive error for invalid methods instead of silently signing them as `GET`.
- `maxTimestampAgeMs` now uses nullish coalescing, so explicitly passing `0` is respected instead of falling back to the default.
- Signature verification performs an explicit buffer length check before the constant-time comparison, instead of relying on `timingSafeEqual` throwing on length mismatch. Hex input must have an even length.
- Body canonicalization no longer assigns keys directly onto a plain object accumulator (proto-safe), and duplicate `!signature` checks were consolidated.
- Replaced the `license-compliance` development dependency (which pulled in a vulnerable `joi` chain) with `license-checker-rseidelsohn`, checking the full dependency tree (the previous `--direct` check silently never failed).
- Added `overrides` pins for `glob`, `minimatch`, and `tar` to clear all `npm audit` findings; the license checker was verified to work correctly against them.
- Development dependencies were upgraded to their latest releases (Biome 2, Vitest 5, tsup 9, TypeScript 5.9, @types/node 26).

### Removed

- The broken circular-reference fallback in `sign()` that silently signed a
  simplified copy of the body, producing signatures that could never verify.
- The bogus `bin` entry pointing at `lib/index.js` (the package is a library, not a CLI).
- The pointless `git config` steps in the release workflow.
- `package-lock.json` is no longer git-ignored; it is committed so CI installs are reproducible via `npm ci`.

### Fixed

- `verify()` no longer crashes with a stack overflow when the body contains circular references or throws when the body is not JSON-serializable.
- The key-sorting accumulator no longer exposes prototype setter/`__proto__` assignment behavior.

### Security

- GitHub Actions workflows now use `actions/checkout@v7` and `actions/setup-node@v7` with Node.js 26, `npm ci`, least-privilege `permissions`, and npm publish provenance (`id-token: write`, `npm publish --provenance`) in the release workflow.
