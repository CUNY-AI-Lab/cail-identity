# `@cuny-ai-lab/cail-identity`

The shared stable-subject and signed-identity contract for CAIL applications.
It runs on Web Crypto in Cloudflare Workers, Bun, and Node.

The package has two deliberately separate jobs:

1. A trusted CUNY authentication boundary can derive the stable pseudonymous
   `cail-…` subject.
2. CAIL services can verify an identity JWT containing that subject, signed
   with RS256 or with ML-DSA (FIPS 204), a post-quantum signature algorithm.

Neither operation trusts request headers or user-supplied identity fields.

## Runtime requirements

To verify ML-DSA tokens, run on a runtime whose Web Crypto implements ML-DSA:

- Cloudflare Workers: add the `webcrypto_modern_algorithms` compatibility
  flag to the Worker's Wrangler configuration, and to every test
  configuration that loads this package. Use Wrangler 4.147 or newer with
  this flag. `@cloudflare/vitest-pool-workers` 0.23.0 bundles a workerd that is
  too old; use `@cloudflare/vitest-plugin` for Workers test pools.
- Node 24.7 or newer.
- Bun 1.4 or newer.

On runtimes without ML-DSA, the loader still accepts a JWKS that contains
only RSA keys, and the verifier accepts RS256 tokens. A JWKS that contains an
ML-DSA key fails to load there with the `runtime_unsupported` reason described
below.

## Installation

The package is published to the public npm registry as
`@cuny-ai-lab/cail-identity`. Install it like any npm package; no registry
mapping or token is needed:

```
bun add @cuny-ai-lab/cail-identity@6.0.0
```

Pin an exact published release. Releases use the workflow described below.

## Upgrading from 5.x

In 6.0.0 the verifier accepts ML-DSA identity JWTs as well as RS256.

Breaking changes:

- `IdentityVerifierConfigErrorReason` gains `runtime_unsupported`. Handle it
  like the other reasons: answer 503 and log the reason.
- `createTestIdentityIssuer()` now creates an ML-DSA-87 key. For an RSA kit,
  pass `{ alg: "RS256" }`; change tests that read the kit's JWKS expecting
  `kty: "RSA"` or `n`/`e`. Run ML-DSA kits on an ML-DSA runtime; in Workers
  test configurations, add the compatibility flag.
- `engines.node` is `>=24.7`; CI runs on Node 24 and Bun 1.4.
- `jose` is 6.2.18.

Additions:

- RFC 9964 `AKP` JWKS keys with `alg` `ML-DSA-44`, `ML-DSA-65`, or
  `ML-DSA-87`, verified per kid (see Verification contract).
- The optional `jwksNext` loader input (`CAIL_IDENTITY_JWKS_NEXT`).
- `IDENTITY_JWT_ALGORITHMS` and the `IdentityJwtAlgorithm` type.
- The `alg` option (`CreateTestIdentityIssuerOptions`) and the `alg` property
  of `TestIdentityIssuer`.
- Keyring legs may be up to 16 KiB (was 8 KiB).

A 5.x verifier rejects the whole JWKS once it contains an ML-DSA key, and
the service answers 503. Upgrade every receiver in this order:

1. Add the `webcrypto_modern_algorithms` flag (Workers) or move to Node 24.7+
   or Bun 1.4+, in production and test configurations.
2. Pin 6.0.0, pass `jwksNext: env.CAIL_IDENTITY_JWKS_NEXT`, and deploy with
   the JWKS unchanged (RSA only). Nothing changes for current tokens.
3. Only after that deployment is live, set `CAIL_IDENTITY_JWKS` to the RSA key
   plus the ML-DSA public key. If the service then reports
   `runtime_unsupported`, the runtime lacks ML-DSA; restore the RSA-only
   JWKS and fix step 1.

## Auth and SSO failure envelope

The package exports the strict auth boundary used by Doorway and browser-facing
Workers. Its only JSON shape is:

```json
{
  "error": {
    "code": "authentication_required",
    "message": "Sign in to continue.",
    "launch": "/launch/agent-studio"
  }
}
```

The finite codes are `authentication_required`, `authentication_failed`,
`invalid_credential`, `session_invalid`, `admission_required`,
`admission_unavailable`, `identity_unavailable`, and
`identity_verification_misconfigured`. `launch` is optional. When present it
must be a root-relative path or a path on
`https://tools.ailab.gc.cuny.edu`; query strings, fragments, dot segments,
backslashes, protocol-relative values, and other origins are rejected.

```ts
import {
  createCailAuthError,
  parseCailAuthErrorJson,
  serializeCailAuthError,
} from "@cuny-ai-lab/cail-identity";

const body = createCailAuthError(
  "authentication_required",
  "Sign in to continue.",
  "/launch/agent-studio",
);
const json = serializeCailAuthError(body);
const parsed = parseCailAuthErrorJson(json); // null for malformed/legacy body
```

The parser rejects flat `{ "error": "..." }` responses and every unknown or
extra field. Consumers continue to own HTTP status, cache headers, browser
redirect timing, and response construction; they should migrate their auth
surfaces to this package's nested body before pinning the release. The package
does not provide session, redirect, or provider policy behavior. The machine-
readable contract is exported as
`@cuny-ai-lab/cail-identity/contract/auth-error-envelope-v1.json`.

## Stable subject

```ts
import { deriveCailSubject } from "@cuny-ai-lab/cail-identity";

const subject = await deriveCailSubject({
  issuer: CUNY_OIDC_ISSUER,
  oidcSubject: trustedUserInfo.sub,
  subjectSalt: CAIL_SUBJECT_SALT,
});
```

The v2 algorithm is:

1. Trim ASCII edge whitespace and uppercase ASCII letters in the trusted OIDC
   subject.
2. Remove one trailing `@LOGIN.CUNY.EDU` realm.
3. Frame the issuer and canonical subject injectively as
   `cail-identity/ownership-subject:v2:` followed by each value's UTF-8 byte
   length and value.
4. Compute `HMAC-SHA256(subjectSalt, framedMaterial)`.
5. Return `cail-` followed by the first 32 lowercase hexadecimal characters.

This function does not authenticate its input. Call it only with a subject
obtained from a verified CUNY token or trusted user-info response. The salt is a
server secret containing at least 32 UTF-8 bytes. The salt and all options are
read once, and the exact validated salt bytes are passed to Web Crypto; the
issuer namespaces otherwise identical subjects. Inputs that canonicalize to
empty or retain an ASCII control
character are rejected; the Lua and TypeScript output vectors cover the
accepted production CUNY shapes.

The v2 framing intentionally changes every derived user ownership ID from the
delimiter-based v1 result. The package contains no migration, aliasing,
backfill, or dual-read behavior. Doorway is the current trusted derivation
boundary and uses this package's v2 algorithm for CUNY sign-in and its private
subject-derivation entrypoint. Other stores and consumers must reconcile their
own persisted ownership data before changing derivation inputs or salts. The
language-neutral `contract/subject-derivation-v2.json` vectors and adjacent Lua
reference support independent implementations without assigning derivation to
the Gateway.

## Stable app-principal subject (ADR-0007)

```ts
import { deriveAppSubject, isAppSubject } from "@cuny-ai-lab/cail-identity";

const appSubject = await deriveAppSubject(appControlPlaneId, APP_SUBJECT_SALT);
```

Headless apps with their own spend partition get `app-` + the first 32
lowercase hexadecimal characters of `HMAC-SHA256(subjectSalt, "app|" + appId)`
— the same construction as the user subject, namespaced by the `app|`
domain-separation prefix. The disjoint `app-` output prefix
(`isAppSubject`) means an app subject can never collide
with a user `cail-` subject in a spend partition, audit row, or workspace key.
The app id is a stable control-plane identifier used byte-exact (no
canonicalization) and must come from a trusted issuing service, never from
user-controlled request data. Its salt has the same 32-UTF-8-byte minimum as
the user-subject derivation salt.

## Signed identity

```ts
import {
  CAIL_CANONICAL_ISSUER,
  loadIdentityVerifierConfig,
  verifyIdentityJwt,
} from "@cuny-ai-lab/cail-identity";

const loaded = await loadIdentityVerifierConfig({
  jwks: env.CAIL_IDENTITY_JWKS,
  jwksNext: env.CAIL_IDENTITY_JWKS_NEXT,
  issuer: env.CAIL_IDENTITY_ISSUER,
  expectedAudience: "cail:agent-studio",
  supportedIssuers: [CAIL_CANONICAL_ISSUER],
});
if (!loaded.ok) return new Response("Service Unavailable", { status: 503 });

const identity = await verifyIdentityJwt(token, loaded.config);
if (!identity) return new Response("Unauthorized", { status: 401 });
```

The result is:

```ts
type CailIdentity = {
  subject: `cail-${string}`;
  operationalSubject?: `cail-v1-${string}`;
  email?: string;
  name?: string;
  entitlements: string[];
};
```

`operationalSubject` comes only from a validated `log_sub` claim. The trusted
identity boundary derives it with `deriveCailOperationalSubject` using a
dedicated salt and the injective
`cail-identity/operational-subject:v2` input domain. It is not a reversible
prefix change from `subject`. Services that did not receive this claim omit
subject-bearing operational events rather than inventing a conversion.

In the TypeScript declaration `subject` remains `string`, but runtime
verification requires the exact pattern `^cail-[0-9a-f]{32}$`.

## Verification contract

Call `loadIdentityVerifierConfig` before invoking the verifier. The loader
reads each input option once and returns either a frozen verifier snapshot or
a typed operator-error reason. It requires one canonical HTTPS issuer, one
non-whitespace scalar audience, finite representable test time when supplied,
clock tolerance from 0 through 300 seconds, and a nonempty JWKS. The default
issuer authority contains only the canonical standalone Doorway issuer;
callers may supply an exact canonical authority list.

Each JWKS key has a nonempty `kid`, no private material, `use` absent or
`sig`, `key_ops` absent or exactly `["verify"]`, and `ext` absent or a
boolean. Each key is one of two kinds, and its kind fixes the one algorithm
it verifies:

| Key | `kty` | `alg` | Public key | Verifies |
|---|---|---|---|---|
| RSA | `RSA` | absent or `RS256` | canonical Base64urlUInt `n` and `e` | `RS256` |
| ML-DSA ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) | `AKP` | `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` (required) | canonical base64url `pub` of 1312, 1952, or 2592 bytes for that level | that `alg` |

The RSA modulus must be an odd integer of at least 2048 bits. The exponent
must be an odd integer from 3 through JavaScript's maximum safe integer; the
normal `65537` exponent is accepted. A key containing any private member (`d`,
`p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, or the AKP seed `priv`), any other
`kty`, or any other `alg` makes the whole JWKS a configuration error. These
eligibility checks run before Web Crypto key import because import alone does
not enforce them. Kids must be distinct within each JWKS document; across
`jwks` and `jwksNext` a kid may repeat only for the same key (see Key rotation
below). JWKS input is parsed from JSON so key fields have own-data semantics,
then frozen and imported before the snapshot is returned. The verifier never
follows `jku`, `x5u`, or any other token-controlled URL. Signature and
registered-claim verification use
[`jose`](https://github.com/panva/jose).

With a valid snapshot, the verifier accepts a canonical three-part JWT with a
known nonempty `kid`, a header `alg` equal to that kid's key algorithm, no
`crit`, `b64` absent or `true`, finite `exp`, optional finite `nbf`, the exact
scalar audience and issuer, and a canonical CAIL subject. An RS256 token that
names an ML-DSA kid, an ML-DSA token that names an RSA kid, or a token whose
ML-DSA level differs from its key's is rejected. Invalid tokens resolve to
`null` without exposing a failure oracle. Passing a forged/non-loader config
throws a configuration error. The verifier performs no network access, JWKS
refresh, logging, or token minting.

### Key rotation and `jwksNext`

Callers own bounded JWKS loading and rotation. Publish old and new public keys
under distinct `kid` values during an overlap, switch the signer, then remove
the old key after issued tokens and clock tolerance have expired.

Cloudflare limits each Worker variable or secret to 5 KB. One RSA key plus
one ML-DSA-87 key (about 4 KB of JSON) fits in `CAIL_IDENTITY_JWKS`; two
ML-DSA-87 keys do not. The optional `jwksNext` input, conventionally the
`CAIL_IDENTITY_JWKS_NEXT` variable, holds a second JWKS document that the
loader merges with `jwks`:

1. Put the incoming key in `CAIL_IDENTITY_JWKS_NEXT` on every receiver.
2. Switch the signer to the incoming key.
3. After the overlap, set `CAIL_IDENTITY_JWKS` to the incoming key alone.
4. Delete `CAIL_IDENTITY_JWKS_NEXT`.

Each step changes one variable, and every intermediate state loads. Between
steps 3 and 4 the incoming key appears in both documents, which is allowed:
a kid may repeat across `jwks` and `jwksNext` when both entries name the same
algorithm and public key. A kid that repeats within one document, or identifies two
different keys, is `jwks_malformed`.

`jwks` is required; `jwksNext` is optional. Leave `jwksNext` `undefined` (an
unset variable) when it is not in use. Any supplied value, including an empty
string, must be a JWKS with at least one eligible key; otherwise loading fails
with `jwks_malformed`.

The exact `aud: "cail:gateway"` identity leg uses this same identity-only
shape. Model access and accounting policy are owned by Registry/Gateway after
verification; this package does not parse or return signed policy claims.

## Config errors are not token errors

The loader validates audience and timing along with the issuer and JWKS. A
token that fails against a successfully loaded snapshot is a client error
(`verifyIdentityJwt` → `null` → 401). A service that cannot load its config is
an operator error the caller must surface as 503 with a structured log, or a
misconfiguration presents as every user's auth silently failing.

```ts
import { loadIdentityVerifierConfig } from "@cuny-ai-lab/cail-identity";

const loaded = await loadIdentityVerifierConfig({
  jwks: env.CAIL_IDENTITY_JWKS,
  issuer: env.CAIL_IDENTITY_ISSUER,
  expectedAudience: "cail:agent-studio",
  supportedIssuers: [CAIL_CANONICAL_ISSUER], // optional
});
if (!loaded.ok) {
  // Includes JWKS, issuer, audience, and timing config-error reasons.
  return new Response("Service Unavailable", { status: 503 });
}
const identity = await verifyIdentityJwt(token, loaded.config);
```

The loader returns config-invalid as a value and does not throw for invalid
caller input. Empty JWKS, empty objects, duplicate kids (within a document,
or naming different keys across `jwks` and `jwksNext`), private keys, and
structurally ineligible keys are `jwks_malformed`. Per-token unknown kids, algorithm mismatches, and bad
signatures remain token failures.

`runtime_unsupported` means the JWKS is well formed but contains an ML-DSA key
that this runtime cannot import: a Worker without the
`webcrypto_modern_algorithms` compatibility flag, Node before 24.7, or Bun
before 1.4. The loader attempts the import and returns this reason instead of
`jwks_malformed` when the import throws a `NotSupportedError`, or when
`SubtleCrypto.supports` reports the algorithm as unsupported where that method
exists. Fix the runtime, or restore an RSA-only JWKS.

## Platform role

CAIL applications verify incoming identity JWTs at their own trusted boundary.
Every JWT has one scalar audience and an app-audience token must not be relayed
to another service. A keyring's `cail:gateway` leg may be forwarded verbatim to
CAIL Model API only after `verifyKeyringGatewayJwt` verifies its signature,
claims, and same-subject invariant. Registry/Gateway then applies model-access
and accounting policy to the verified subject; this package does not provide
that policy.

Subject derivation (`deriveCailSubject`) exists for the trusted authentication
boundary only. Doorway derives the canonical subject from verified CUNY OIDC
input and mints audience-bound identity JWTs. Application code, including the
Gateway, does not derive a person from provider input; it consumes the
canonical subject only after verifying the appropriate identity or Registry
boundary. `contract/subject-derivation-v2.json` and its adjacent Lua reference
provide common vectors for any separately reviewed non-TypeScript producer.

This package does not provide sessions, CAIL API keys, model routing, quotas,
or custom error handling.

## Identity keyring transport (`contract/identity-keyring-v1.json`)

A signed-in person may need more than one audience-bound token: one for the
application they are using, and one for CAIL Model API when that application
acts on their behalf. Forwarding the application's own token to the gateway is
the token-passthrough anti-pattern and fails exact-audience verification by
design. The keyring is the sanctioned alternative: the issuing doorway mints
every leg in one sign-in event and delivers them as two headers, one compact
JWS each. A leg may be up to 16 KiB (16,384 characters); ML-DSA-87 legs are
about 6.5 KB.

- `x-cail-identity-jwt` — the token addressed to the receiving application's
  own audience.
- `x-cail-gateway-identity-jwt` —
  optional; the same person's `cail:gateway`-audience token, forwarded
  verbatim to CAIL Model API and never read as authority by the application.

`readIdentityKeyring(headers)` is transport parsing only and fails the whole
keyring closed on any present-but-malformed leg. Before storing or forwarding
the gateway leg, applications MUST call `verifyKeyringGatewayJwt(keyring,
gatewayConfig, verifiedAppSubject)` — full verification against a
`cail:gateway`-audience config plus the invariant that both legs name the
same person. A keyring never weakens each service's own verification: every
receiver still verifies its own leg with `verifyIdentityJwt`.

## Test fixtures (`@cuny-ai-lab/cail-identity/testing`)

Consumers used to invent structurally invalid subjects in tests
(`cail-abc123`, `user:${email}`), which broke when canonical-subject
enforcement arrived. Build fixtures from the blessed subpath instead:

```ts
import {
  loadIdentityVerifierConfig,
  verifyIdentityJwt,
} from "@cuny-ai-lab/cail-identity";
import {
  TEST_SUBJECTS,
  canonicalTestSubject,
  createTestIdentityIssuer,
} from "@cuny-ai-lab/cail-identity/testing";

// Deterministic canonical subjects — no hand-maintained hex literals.
const owner = canonicalTestSubject("owner");          // cail-<32 lowercase hex>
const other = TEST_SUBJECTS.bob;                      // ready-made, distinct

// An in-memory ML-DSA-87 issuer whose tokens verify via verifyIdentityJwt.
const issuer = await createTestIdentityIssuer();
const jwt = await issuer.mintIdentityJwt({
  audience: "cail:agent-studio",
  subject: owner,
  email: "owner@gc.cuny.edu",
});
const loaded = await loadIdentityVerifierConfig({
  jwks: issuer.jwksJson,
  issuer: issuer.issuer,
  expectedAudience: "cail:agent-studio",
});
if (!loaded.ok) throw new Error(loaded.reason);
const identity = await verifyIdentityJwt(jwt, loaded.config);
```

`canonicalTestSubject(seed)` is `cail-` + the first 32 lowercase hex
characters of SHA-256(seed): deterministic, distinct per seed, and always the
same shape `deriveCailSubject` emits. It is unsalted and test-only — never a
pseudonymization function. The subpath is additive test support: the runtime
entry never imports it, and it imports no test framework.

`mintIdentityJwt` can also mint well-formed-but-edge-case tokens — signed by
the same real key the kit's JWKS advertises — so verifier negatives don't need
consumer-local signers:

```ts
// auth_time (session-binding contracts, e.g. the gateway keys facade).
await issuer.mintIdentityJwt({ audience: AUD, authTime: now });

// nbf (not-yet-valid negatives).
await issuer.mintIdentityJwt({ audience: AUD, notBefore: now + 3600 });

// Array-valued aud — a shape CAIL verifiers must REJECT.
await issuer.mintIdentityJwt({ audience: [AUD] });

// Gateway legs are ordinary claimless identity JWTs.
await issuer.mintIdentityJwt({
  audience: "cail:gateway",
});

// Arbitrary payload claim overrides: set any claim, or `undefined` to omit.
await issuer.mintIdentityJwt({
  audience: AUD,
  claims: { acr: "custom", exp: undefined },
});
```

The kit's key is ML-DSA-87 by default, the level chosen for Doorway's
tokens. Pass `alg` to choose `RS256`, `ML-DSA-44`, or `ML-DSA-65` instead;
for existing RS256 tests, use `createTestIdentityIssuer({ alg: "RS256" })`.
Run ML-DSA kits on an ML-DSA runtime (see Runtime requirements); in Workers
test configurations, add the compatibility flag. The kit's public JWK
carries only `kty`, `alg`, `kid`, `use`, `key_ops`, and the public members
(`n`/`e` or `pub`).

The kit signs REAL tokens with its own key and algorithm only. It will never
mint `alg:"none"`, a header `alg` other than its key's, or wrong-key
signatures; consumers build other malformed tokens in their own tests.

## Principal contract

`isCailPrincipalSubject` accepts either a canonical verified user subject
(`cail-<32 lowercase hex>`) or a trusted application accounting subject
(`app-<32 lowercase hex>`). It validates only the identifier shape; it does
not authenticate the caller. The packaged
`@cuny-ai-lab/cail-identity/contract/principal-v1.json` schema is the
language-neutral conformance surface.
The adjacent `contract/identity-jwt-claims-v1.json` schema pins the optional,
separately keyed `log_sub` claim used by operational event producers.

## Development

```bash
bun install
bun run verify
bun audit
```

`bun run verify` first runs the vendored full generic
[anti-slop](https://github.com/dmmulroy/anti-slop) profile, then builds the
package, runs the TypeScript and standalone LuaJIT derivation tests, and checks
an actual packed tarball installed in a disposable consumer with lifecycle
scripts disabled. The consumer exercises public runtime and testing exports,
packaged JSON and Lua contracts, subject derivation, and valid and wrong-audience
RS256 and ML-DSA-87 JWTs across `jwks` and `jwksNext`, then typechecks those
imports against installed declarations. CI runs the tests on Node 24 and the
consumer on Node 24 and Bun 1.4; lint uses Bun to load the TypeScript Oxlint
configuration.
Resolve lint findings at the parsing or contract
boundary; do not suppress them, hide them behind generic wrappers, or add a
`SAFETY` comment unless it names the runtime invariant established immediately
before the assertion. The vendored source and upstream commit are recorded in
[`tools/oxlint/anti-slop/UPSTREAM.md`](tools/oxlint/anti-slop/UPSTREAM.md).

`bun run check` runs the package checks without linting. The build output ships
in the published package, so consumers install without a build step.
Publishing a stable (non-prerelease) GitHub release whose tag matches `v` plus
the package version runs verification once and publishes the same tested
`.release/package.tgz` to npm through trusted publishing: npm accepts the
workflow's short-lived GitHub identity, so no npm token exists, and each release
carries a provenance attestation. Publishing an existing tarball skips lifecycle
scripts; direct directory publication retains the `prepublishOnly` verification
hook. Package
publication does not update a production deployment.

## License

MIT. See [LICENSE](LICENSE).
