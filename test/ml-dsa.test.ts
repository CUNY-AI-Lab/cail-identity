/**
 * Per-kid key typing: RS256 RSA keys and RFC 9964 AKP ML-DSA keys in one
 * JWKS, the optional second JWKS, and the runtime-capability error.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { base64url, decodeProtectedHeader } from "jose";

import {
  IDENTITY_JWT_ALGORITHMS,
  loadIdentityVerifierConfig,
  readIdentityKeyring,
  verifyIdentityJwt,
  type LoadIdentityVerifierConfigInput,
} from "../src/index.js";
import {
  encodeJson,
  flipLowBit,
  makeKeyFixture,
  mintJwt,
  signSegments,
  withPaddingBitSet,
  type JsonObject,
  type JsonValue,
  type KeyFixture,
} from "./fixtures.js";

const NOW = 1_000_000;
const ISS = "https://issuer.example/cail-sso";
const AUD = "cail:ml-dsa-test";
const SUB = "cail-0123456789abcdef0123456789abcdef";

const ML_DSA_ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
const PUBLIC_KEY_BYTES = {
  "ML-DSA-44": 1312,
  "ML-DSA-65": 1952,
  "ML-DSA-87": 2592,
} as const;

const [rsa, mlDsa44, mlDsa65, mlDsa87, otherMlDsa87] = await Promise.all([
  makeKeyFixture("rsa-2026-07", "RS256"),
  makeKeyFixture("ml-dsa-44-2026-12", "ML-DSA-44"),
  makeKeyFixture("ml-dsa-65-2026-12", "ML-DSA-65"),
  makeKeyFixture("ml-dsa-87-2026-12", "ML-DSA-87"),
  makeKeyFixture("ml-dsa-87-other", "ML-DSA-87"),
]);
const ML_DSA_FIXTURES = {
  "ML-DSA-44": mlDsa44,
  "ML-DSA-65": mlDsa65,
  "ML-DSA-87": mlDsa87,
} as const;

function claims(over: JsonObject = {}): JsonObject {
  return { sub: SUB, aud: AUD, iss: ISS, exp: NOW + 3600, ...over };
}

function jwksOf(...keys: Array<KeyFixture["publicJwk"]>): string {
  return JSON.stringify({ keys });
}

type ConfigOverrides = { jwks?: JsonValue; jwksNext?: JsonValue };

function input(over: ConfigOverrides): LoadIdentityVerifierConfigInput {
  const raw = {
    jwks: jwksOf(rsa.publicJwk, mlDsa87.publicJwk),
    issuer: ISS,
    expectedAudience: AUD,
    supportedIssuers: [ISS],
    now: NOW,
    ...over,
  };
  // SAFETY: negative tests forward malformed JSON-shaped values into the
  // public configuration boundary on purpose.
  return raw as LoadIdentityVerifierConfigInput;
}

async function load(over: ConfigOverrides = {}) {
  return loadIdentityVerifierConfig(input(over));
}

async function verify(token: string, over: ConfigOverrides = {}) {
  const loaded = await load(over);
  if (!loaded.ok) throw new Error(`invalid test config: ${loaded.reason}`);
  return verifyIdentityJwt(token, loaded.config);
}

function withMember(fixture: KeyFixture, over: JsonObject): JsonObject {
  return { ...fixture.publicJwk, ...over };
}

function pubOfLength(bytes: number): string {
  return base64url.encode(new Uint8Array(bytes).fill(7));
}

describe("ML-DSA identity JWTs", () => {
  it("exports exactly the four supported algorithms", () => {
    expect(IDENTITY_JWT_ALGORITHMS).toEqual([
      "RS256",
      "ML-DSA-44",
      "ML-DSA-65",
      "ML-DSA-87",
    ]);
    expect(Object.isFrozen(IDENTITY_JWT_ALGORITHMS)).toBe(true);
  });

  it.each(ML_DSA_ALGORITHMS)("verifies an %s token by kid", async (alg) => {
    const fixture = ML_DSA_FIXTURES[alg];
    const token = await mintJwt(claims({ email: "user@gc.cuny.edu" }), fixture);
    expect(decodeProtectedHeader(token).alg).toBe(alg);
    await expect(
      verify(token, { jwks: jwksOf(fixture.publicJwk) }),
    ).resolves.toEqual({
      subject: SUB,
      email: "user@gc.cuny.edu",
      name: undefined,
      entitlements: [],
    });
  });

  it.each(ML_DSA_ALGORITHMS)(
    "verifies an %s signature over hand-built segments",
    async (alg) => {
      const fixture = ML_DSA_FIXTURES[alg];
      const token = await signSegments(
        encodeJson({ alg, kid: fixture.kid }),
        encodeJson(claims()),
        fixture,
      );
      await expect(
        verify(token, { jwks: jwksOf(fixture.publicJwk) }),
      ).resolves.not.toBeNull();
    },
  );

  it.each([
    ["RS256", rsa],
    ["ML-DSA-87", mlDsa87],
  ])("verifies the %s key of a mixed RSA and AKP JWKS", async (_alg, signer) => {
    const token = await mintJwt(claims(), signer);
    await expect(verify(token)).resolves.toMatchObject({ subject: SUB });
  });

  it("verifies every level side by side in one JWKS", async () => {
    const jwks = jwksOf(
      rsa.publicJwk,
      mlDsa44.publicJwk,
      mlDsa65.publicJwk,
      mlDsa87.publicJwk,
    );
    for (const signer of [rsa, mlDsa44, mlDsa65, mlDsa87]) {
      const token = await mintJwt(claims(), signer);
      await expect(verify(token, { jwks })).resolves.not.toBeNull();
    }
  });
});

describe("token algorithm must equal the key algorithm of its kid", () => {
  const allLevels = jwksOf(
    rsa.publicJwk,
    mlDsa44.publicJwk,
    mlDsa65.publicJwk,
    mlDsa87.publicJwk,
  );

  it("rejects an RS256 token that names an AKP kid", async () => {
    const token = await mintJwt(claims(), rsa, { kid: mlDsa87.kid });
    await expect(verify(token, { jwks: allLevels })).resolves.toBeNull();
  });

  it("rejects an ML-DSA token that names an RSA kid", async () => {
    const token = await mintJwt(claims(), mlDsa87, { kid: rsa.kid });
    await expect(verify(token, { jwks: allLevels })).resolves.toBeNull();
  });

  it("rejects an ML-DSA-65 token that names an ML-DSA-87 kid", async () => {
    const token = await mintJwt(claims(), mlDsa65, { kid: mlDsa87.kid });
    await expect(verify(token, { jwks: allLevels })).resolves.toBeNull();
  });

  it("rejects a header alg that differs from the key even when signed by that key", async () => {
    const token = await signSegments(
      encodeJson({ alg: "ML-DSA-65", kid: mlDsa87.kid }),
      encodeJson(claims()),
      mlDsa87,
    );
    await expect(verify(token, { jwks: allLevels })).resolves.toBeNull();
  });

  it.each([
    { crit: [] },
    { crit: ["b64"], b64: true },
    { b64: false },
    { kid: "" },
    { kid: undefined },
  ])("keeps the header rules for ML-DSA tokens: %j", async (header) => {
    const token = await signSegments(
      encodeJson({ alg: "ML-DSA-87", kid: mlDsa87.kid, ...header }),
      encodeJson(claims()),
      mlDsa87,
    );
    await expect(verify(token)).resolves.toBeNull();
  });
});

const signedMlDsa87 = await mintJwt(claims(), mlDsa87);

describe("ML-DSA signature integrity", () => {
  const [header, payload, signature] = signedMlDsa87.split(".");

  it("rejects a token whose signature has one flipped bit", async () => {
    // A middle character carries only signature bits, so the spelling stays
    // canonical and only the signature check can reject the token.
    const tampered = `${header}.${payload}.${flipLowBit(signature!, 1_000)}`;
    await expect(verify(tampered)).resolves.toBeNull();
  });

  it("rejects a token whose payload was replaced after signing", async () => {
    const replaced = encodeJson(
      claims({ sub: "cail-fedcba9876543210fedcba9876543210" }),
    );
    await expect(verify(`${header}.${replaced}.${signature}`)).resolves.toBeNull();
  });

  it("rejects a token signed by a different ML-DSA-87 key under the kid", async () => {
    const forged = await mintJwt(claims(), otherMlDsa87, { kid: mlDsa87.kid });
    await expect(verify(forged)).resolves.toBeNull();
  });

  it("accepts the untouched token", async () => {
    await expect(verify(signedMlDsa87)).resolves.not.toBeNull();
  });
});

/** Members that make an otherwise valid ML-DSA-87 JWK ineligible. */
const INELIGIBLE_ML_DSA_87_MEMBERS: Array<[string, JsonObject]> = [
  ["a private seed", { priv: base64url.encode(new Uint8Array(32).fill(1)) }],
  ["an empty private seed", { priv: "" }],
  ["a null private seed", { priv: null }],
  ["an RSA private exponent", { d: "private-material" }],
  ["symmetric key material", { k: "c2VjcmV0LWtleQ" }],
  ["a missing alg", { alg: undefined }],
  ["RS256 as alg", { alg: "RS256" }],
  ["an unknown ML-DSA level", { alg: "ML-DSA-128" }],
  ["a lowercase alg", { alg: "ml-dsa-87" }],
  ["a non-string alg", { alg: 87 }],
  ["a lowercase kty", { kty: "akp" }],
  ["OKP kty", { kty: "OKP" }],
  ["RSA kty", { kty: "RSA" }],
  ["a missing kty", { kty: undefined }],
  ["encryption use", { use: "enc" }],
  ["key_ops without verify", { key_ops: ["sign"] }],
  ["key_ops with a signing usage", { key_ops: ["verify", "sign"] }],
  ["a non-boolean ext", { ext: "yes" }],
  ["a missing pub", { pub: undefined }],
  ["an empty pub", { pub: "" }],
  ["a non-string pub", { pub: 7 }],
  ["a pub one byte short", { pub: pubOfLength(2591) }],
  ["a pub one byte long", { pub: pubOfLength(2593) }],
  ["an ML-DSA-44-sized pub", { pub: pubOfLength(1312) }],
  ["a padded pub", { pub: `${pubOfLength(2591)}=` }],
  ["a non-base64url pub character", { pub: `+${pubOfLength(2592).slice(1)}` }],
  ["a missing kid", { kid: undefined }],
  ["an empty kid", { kid: "" }],
];

describe("AKP JWK eligibility", () => {
  it.each(ML_DSA_ALGORITHMS)(
    "accepts an %s public key of exactly the encoded length",
    async (alg) => {
      const jwks = jwksOf(withMember(ML_DSA_FIXTURES[alg], { pub: pubOfLength(PUBLIC_KEY_BYTES[alg]) }));
      await expect(load({ jwks })).resolves.toMatchObject({ ok: true });
    },
  );

  it("accepts an AKP key without use or key_ops", async () => {
    const { kty, alg, pub, kid } = mlDsa87.publicJwk;
    await expect(
      load({ jwks: jwksOf({ kty, alg, pub, kid }) }),
    ).resolves.toMatchObject({ ok: true });
  });

  it.each(INELIGIBLE_ML_DSA_87_MEMBERS)("flags an ML-DSA-87 JWK with %s", async (_name, over) => {
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk, withMember(mlDsa87, over)) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("flags a non-canonical pub spelling", async () => {
    // 1312 bytes leave padding bits in the last character; 2592 bytes do not.
    const pub = withPaddingBitSet(String(mlDsa44.publicJwk.pub));
    await expect(
      load({ jwks: jwksOf(withMember(mlDsa44, { pub })) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it.each([
    ["ML-DSA-44", "ML-DSA-65"],
    ["ML-DSA-65", "ML-DSA-87"],
    ["ML-DSA-87", "ML-DSA-44"],
  ] as const)("flags an %s key relabelled %s", async (actual, claimed) => {
    await expect(
      load({ jwks: jwksOf(withMember(ML_DSA_FIXTURES[actual], { alg: claimed })) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("flags an RSA kid reused by an AKP key", async () => {
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk, withMember(mlDsa87, { kid: rsa.kid })) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });
});

describe("optional second JWKS (jwksNext)", () => {
  it("merges both sets and verifies a token from either", async () => {
    const over = {
      jwks: jwksOf(rsa.publicJwk),
      jwksNext: jwksOf(mlDsa87.publicJwk),
    };
    const loaded = await load(over);
    expect(loaded).toMatchObject({
      ok: true,
      config: { keyIds: [rsa.kid, mlDsa87.kid] },
    });
    for (const signer of [rsa, mlDsa87]) {
      await expect(verify(await mintJwt(claims(), signer), over)).resolves.not.toBeNull();
    }
  });

  it("holds two ML-DSA-87 keys across the two sets for a key-to-key rotation", async () => {
    const over = {
      jwks: jwksOf(mlDsa87.publicJwk),
      jwksNext: jwksOf(otherMlDsa87.publicJwk),
    };
    for (const signer of [mlDsa87, otherMlDsa87]) {
      await expect(verify(await mintJwt(claims(), signer), over)).resolves.not.toBeNull();
    }
  });

  it("ignores an undefined jwksNext", async () => {
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk), jwksNext: undefined }),
    ).resolves.toMatchObject({ ok: true, config: { keyIds: [rsa.kid] } });
  });

  it("does not trust a jwksNext key when jwksNext is absent", async () => {
    const token = await mintJwt(claims(), mlDsa87);
    await expect(verify(token, { jwks: jwksOf(rsa.publicJwk) })).resolves.toBeNull();
  });

  it("walks a key-to-key rotation one variable update at a time", async () => {
    const tokenA = await mintJwt(claims(), mlDsa87);
    const tokenB = await mintJwt(claims(), otherMlDsa87);
    const steps = [
      // Before: A signs.
      { over: { jwks: jwksOf(mlDsa87.publicJwk) }, trusted: [true, false] },
      // 1. Add B to jwksNext; then the signer switches to B.
      {
        over: { jwks: jwksOf(mlDsa87.publicJwk), jwksNext: jwksOf(otherMlDsa87.publicJwk) },
        trusted: [true, true],
      },
      // 2. Replace jwks with B while jwksNext still holds B.
      {
        over: { jwks: jwksOf(otherMlDsa87.publicJwk), jwksNext: jwksOf(otherMlDsa87.publicJwk) },
        trusted: [false, true],
      },
      // 3. Delete jwksNext.
      { over: { jwks: jwksOf(otherMlDsa87.publicJwk) }, trusted: [false, true] },
    ];
    for (const { over, trusted } of steps) {
      const results = [await verify(tokenA, over), await verify(tokenB, over)];
      expect(results.map((result) => result !== null)).toEqual(trusted);
    }
  });

  it("lists a kid repeated for the same key once", async () => {
    await expect(
      load({
        jwks: jwksOf(rsa.publicJwk, mlDsa87.publicJwk),
        // The same key with different optional metadata is still the same key.
        jwksNext: jwksOf(withMember(mlDsa87, { use: undefined, key_ops: undefined })),
      }),
    ).resolves.toMatchObject({
      ok: true,
      config: { keyIds: [rsa.kid, mlDsa87.kid] },
    });
  });

  it.each<[string, JsonValue]>([
    ["names a different key of the same level", jwksOf(withMember(otherMlDsa87, { kid: mlDsa87.kid }))],
    ["names an AKP key where jwks has an RSA key", jwksOf(withMember(mlDsa87, { kid: rsa.kid }))],
    ["names an RSA key where jwks has an AKP key", jwksOf(withMember(rsa, { kid: mlDsa87.kid }))],
  ])("flags a kid repeated across sets that %s", async (_name, jwksNext) => {
    await expect(load({ jwksNext })).resolves.toEqual({
      ok: false,
      reason: "jwks_malformed",
    });
  });

  it.each<[string, JsonObject]>([
    ["a signing usage", { key_ops: ["verify", "sign"] }],
    ["a non-boolean ext", { ext: "yes" }],
  ])("fully validates a repeated entry: flags the same key with %s", async (_name, over) => {
    await expect(
      load({
        jwks: jwksOf(rsa.publicJwk, mlDsa87.publicJwk),
        jwksNext: jwksOf(withMember(mlDsa87, over)),
      }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("flags a kid repeated within jwksNext", async () => {
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk), jwksNext: jwksOf(mlDsa87.publicJwk, mlDsa87.publicJwk) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it.each<[string, JsonValue]>([
    ["an empty string", ""],
    ["whitespace", "   "],
    ["null", null],
    ["a number", 42],
    ["non-JSON text", "not json"],
    ["a JSON array", "[]"],
    ["empty keys", '{"keys": []}'],
    ["an ineligible key", jwksOf(withMember(mlDsa87, { priv: "c2VlZA" }))],
    ["an unknown kty", '{"keys": [{"kty": "EC", "kid": "ec"}]}'],
  ])("flags a supplied jwksNext that is %s", async (_name, jwksNext) => {
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk), jwksNext }),
    ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("still requires the primary JWKS", async () => {
    await expect(
      load({ jwks: undefined, jwksNext: jwksOf(mlDsa87.publicJwk) }),
    ).resolves.toEqual({ ok: false, reason: "jwks_missing" });
  });
});

describe("runtime without ML-DSA", () => {
  const importKey = crypto.subtle.importKey;
  const supportsDescriptor = Object.getOwnPropertyDescriptor(SubtleCrypto, "supports");

  afterEach(() => {
    vi.restoreAllMocks();
    if (supportsDescriptor === undefined) {
      delete Object(SubtleCrypto).supports;
    } else {
      Object.defineProperty(SubtleCrypto, "supports", supportsDescriptor);
    }
  });

  /**
   * Reject every import whose algorithm names `match` with `failure`, the way
   * workerd without `webcrypto_modern_algorithms`, Node 22, and Bun 1.3 reject
   * ML-DSA with a NotSupportedError; every other import runs for real.
   */
  function failImportsOf(match: string, failure: Error) {
    vi.spyOn(crypto.subtle, "importKey").mockImplementation(function (
      this: SubtleCrypto,
      ...args: Parameters<SubtleCrypto["importKey"]>
    ) {
      if (JSON.stringify(args[2]).includes(match)) return Promise.reject(failure);
      return importKey.apply(this, args);
    });
  }

  function reportSupport(supported: boolean) {
    Object.defineProperty(SubtleCrypto, "supports", {
      configurable: true,
      value: (_operation: string, algorithm: string) =>
        !algorithm.startsWith("ML-DSA") || supported,
    });
  }

  const notSupported = () =>
    new DOMException("Unrecognized algorithm name", "NotSupportedError");

  it("still loads and verifies an RSA-only JWKS", async () => {
    failImportsOf("ML-DSA", notSupported());
    const over = { jwks: jwksOf(rsa.publicJwk) };
    await expect(load(over)).resolves.toMatchObject({ ok: true });
    await expect(verify(await mintJwt(claims(), rsa), over)).resolves.not.toBeNull();
  });

  it.each(ML_DSA_ALGORITHMS)(
    "reports runtime_unsupported, not jwks_malformed, for an %s key",
    async (alg) => {
      failImportsOf("ML-DSA", notSupported());
      await expect(
        load({ jwks: jwksOf(rsa.publicJwk, ML_DSA_FIXTURES[alg].publicJwk) }),
      ).resolves.toEqual({ ok: false, reason: "runtime_unsupported" });
    },
  );

  // The library's own eligibility checks, not Web Crypto import, must reject
  // these: on a runtime without ML-DSA, import cannot tell them apart.
  it.each(INELIGIBLE_ML_DSA_87_MEMBERS)(
    "reports jwks_malformed, not runtime_unsupported, for an ML-DSA-87 JWK with %s",
    async (_name, over) => {
      failImportsOf("ML-DSA", notSupported());
      await expect(
        load({ jwks: jwksOf(rsa.publicJwk, withMember(mlDsa87, over)) }),
      ).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
    },
  );

  it("reports runtime_unsupported for an ML-DSA key in jwksNext", async () => {
    failImportsOf("ML-DSA", notSupported());
    await expect(
      load({ jwks: jwksOf(rsa.publicJwk), jwksNext: jwksOf(mlDsa87.publicJwk) }),
    ).resolves.toEqual({ ok: false, reason: "runtime_unsupported" });
  });

  it("uses SubtleCrypto.supports when the import error is not a NotSupportedError", async () => {
    failImportsOf("ML-DSA", new TypeError("unrecognized algorithm"));
    reportSupport(false);
    await expect(load()).resolves.toEqual({
      ok: false,
      reason: "runtime_unsupported",
    });
  });

  it("reports jwks_malformed for an ML-DSA import failure the runtime does not explain", async () => {
    failImportsOf("ML-DSA", new TypeError("bad key data"));
    reportSupport(true);
    await expect(load()).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("reports jwks_malformed when feature detection itself throws", async () => {
    failImportsOf("ML-DSA", new TypeError("bad key data"));
    Object.defineProperty(SubtleCrypto, "supports", {
      configurable: true,
      value: () => {
        throw new Error("hostile feature detection");
      },
    });
    await expect(load()).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });

  it("never reports runtime_unsupported for an RSA import failure", async () => {
    failImportsOf("RSASSA", notSupported());
    await expect(load()).resolves.toEqual({ ok: false, reason: "jwks_malformed" });
  });
});

describe("keyring transport cap (16 KiB)", () => {
  function compactOfLength(length: number): string {
    return `a.b.${"c".repeat(length - 4)}`;
  }

  it.each([
    [16_384, true],
    [16_385, false],
  ])("reads a %i-character leg: %s", (length, accepted) => {
    const headers = new Headers({
      "x-cail-identity-jwt": compactOfLength(length),
      "x-cail-gateway-identity-jwt": compactOfLength(length),
    });
    expect(readIdentityKeyring(headers) !== null).toBe(accepted);
  });

  it("reads and verifies a real ML-DSA-87 leg longer than the former 8 KiB cap", async () => {
    const token = await mintJwt(
      claims({
        entitlements: Array.from({ length: 120 }, (_, index) => `entitlement-${index}`),
      }),
      mlDsa87,
    );
    expect(token.length).toBeGreaterThan(8_192);
    const keyring = readIdentityKeyring(new Headers({ "x-cail-identity-jwt": token }));
    expect(keyring).toEqual({ appJwt: token });
    await expect(verify(keyring!.appJwt)).resolves.toMatchObject({ subject: SUB });
  });
});
