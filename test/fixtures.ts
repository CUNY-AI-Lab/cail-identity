import {
  SignJWT,
  base64url,
  exportJWK,
  generateKeyPair,
  type CryptoKey,
  type JSONWebKeySet,
  type JWK,
} from "jose";

import type { IdentityJwtAlgorithm } from "../src/index.js";

export interface KeyFixture {
  kid: string;
  alg: IdentityJwtAlgorithm;
  privateKey: CryptoKey;
  publicJwk: JWK;
  jwks: JSONWebKeySet;
}
export type RsaFixture = KeyFixture;

export type JsonValue =
  | boolean
  | null
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue }
  | undefined;
export type JsonObject = { [key: string]: JsonValue };

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * A fresh keypair and its public JWK, built from named members so no exported
 * member with an `undefined` value can reach the JWKS.
 */
export async function makeKeyFixture(
  kid: string,
  alg: IdentityJwtAlgorithm,
): Promise<KeyFixture> {
  const { privateKey, publicKey } = await generateKeyPair(alg);
  const exported = await exportJWK(publicKey);
  const members: JWK =
    alg === "RS256"
      ? { kty: "RSA", n: exported.n, e: exported.e }
      : { kty: "AKP", pub: exported.pub };
  const publicJwk: JWK = {
    ...members,
    alg,
    kid,
    key_ops: ["verify"],
    use: "sig",
  };
  return { kid, alg, privateKey, publicJwk, jwks: { keys: [publicJwk] } };
}

export function makeRsaFixture(kid: string): Promise<RsaFixture> {
  return makeKeyFixture(kid, "RS256");
}

/** Sign with the fixture's own algorithm unless `header` overrides `alg`. */
export async function mintJwt(
  claims: JsonObject,
  fixture: KeyFixture,
  header: JsonObject = {},
): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: fixture.alg, kid: fixture.kid, ...header })
    .sign(fixture.privateKey);
}

export const mintRsaJwt = mintJwt;

/**
 * Sign the exact signing input `<header>.<payload>` as given with the
 * fixture's key, so a token whose segments the verifier must reject still
 * carries a valid signature and only the rule under test can reject it.
 */
export async function signSegments(
  headerSegment: string,
  payloadSegment: string,
  fixture: KeyFixture,
): Promise<string> {
  const signingInput = `${headerSegment}.${payloadSegment}`;
  const signature = await crypto.subtle.sign(
    fixture.alg === "RS256" ? "RSASSA-PKCS1-v1_5" : fixture.alg,
    fixture.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64url.encode(new Uint8Array(signature))}`;
}

export function encodeJson<Value>(value: Value): string {
  return base64url.encode(new TextEncoder().encode(JSON.stringify(value)));
}

/** Flip the lowest bit of the base64url character at `index`. */
export function flipLowBit(segment: string, index: number): string {
  const position = BASE64URL_ALPHABET.indexOf(segment.charAt(index));
  if (position === -1) throw new Error("index is outside the segment");
  return (
    segment.slice(0, index) +
    BASE64URL_ALPHABET.charAt(position ^ 1) +
    segment.slice(index + 1)
  );
}

/**
 * Spell a base64url segment non-canonically: flip a padding bit in its last
 * character, which leaves the decoded bytes unchanged.
 */
export function withPaddingBitSet(segment: string): string {
  if (segment.length % 4 === 0) {
    throw new Error("segment has no padding bits");
  }
  return flipLowBit(segment, segment.length - 1);
}
