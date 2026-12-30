/**
 * Client-side extraction and verification of delivery receipts (§8).
 */

import { decodePaymentResponseHeader, decodePaymentSignatureHeader } from "@x402/core/http";
import type { PaymentPayload, PaymentRequirements, SettleResponse } from "@x402/core/types";
import { OFFER_RECEIPT, type SignedReceipt } from "../offer-receipt/types";
import { extractReceiptPayload } from "../offer-receipt/signing";
import { getAlgorithm, verifySignatureWithEngine } from "./algorithms";
import {
  DEFAULT_CLOCK_SKEW_SECONDS,
  fetchKeyDirectoryChain,
  keyAuthorizationError,
  pathAlgorithm,
  verifyKeyDirectoryChain,
  type DirectoryVerificationOptions,
} from "./directory";
import {
  canonicalJson,
  computeReceiptId,
  fromCanonicalBase64,
  parseJsonStrict,
  receiptSignedMessage,
  sha256Hex,
} from "./encoding";
import { acceptedDestination } from "./destination";
import { computeStreamDigest, parseSse, splitSseStream } from "./stream";
import {
  ARCHIVAL_ALGORITHM,
  DELIVERY_RECEIPT,
  KEY_DIRECTORY_WELL_KNOWN_PATH,
  SESSION_ALGORITHM,
  type DeliveryReceipt,
  type DeliveryReceiptDeclarationInfo,
  type DeliveryReceiptPayload,
  type DeliveryReceiptPayloadV1,
  type DeliveryReceiptSettleInfo,
  type KeyDirectoryEntry,
  type ReceiptDestination,
  type ReceiptPayloadVersion,
  type ReceiptVerificationLevels,
  type ReceiptVerificationResult,
  type StreamTrailer,
  type VerificationPath,
} from "./types";

const HEX64 = /^[0-9a-f]{64}$/;
const REGISTERED_FRAMINGS = ["sse"];

/**
 * Extracts the delivery-receipt info from a SettleResponse, if present and well-shaped.
 *
 * @param settle - Decoded SettleResponse (PAYMENT-RESPONSE)
 * @returns Inline receipt or reference, or null
 */
export function extractDeliveryReceipt(
  settle: SettleResponse | undefined | null,
): DeliveryReceiptSettleInfo | null {
  const info = (settle?.extensions as Record<string, { info?: unknown }> | undefined)?.[
    DELIVERY_RECEIPT
  ]?.info as Record<string, unknown> | undefined;
  if (!info || typeof info !== "object") return null;
  if (info.receipt && typeof info.receipt === "object") {
    return { receipt: info.receipt as DeliveryReceipt };
  }
  if (typeof info.receiptId === "string" && typeof info.receiptUrl === "string") {
    // A reference without a well-formed digest is still returned, so that it fails (closed) in
    // resolveDeliveryReceipt instead of being mistaken for "no receipt".
    return {
      receiptId: info.receiptId,
      receiptUrl: info.receiptUrl,
      digest: typeof info.digest === "string" ? info.digest : "",
    };
  }
  return null;
}

/**
 * Resolves a receipt delivered by reference (§5.5) and checks it is the one announced, in this
 * order: the reference is well-formed and its URL is acceptable (before any fetch); the served
 * octets hash to `digest` (before parsing); they are the canonical JCS text of a wire object
 * (strict parse, no duplicate members); the payload hashes to `receiptId` and names the URL's
 * origin as issuer. Only then is the receipt returned for verification.
 *
 * @param info - Settle info (inline receipt or reference)
 * @param fetchImpl - fetch implementation
 * @param expectedIssuers - Origins the receipt may be fetched from (checked before fetching)
 * @param maxBytes - Maximum size of the fetched receipt
 * @returns The receipt
 */
export async function resolveDeliveryReceipt(
  info: DeliveryReceiptSettleInfo,
  fetchImpl: typeof fetch = fetch,
  expectedIssuers?: string[],
  maxBytes = 256 * 1024,
): Promise<DeliveryReceipt> {
  if ("receipt" in info) return info.receipt;
  if (typeof info.receiptId !== "string" || !HEX64.test(info.receiptId)) {
    throw new Error("invalid receiptId");
  }
  if (typeof info.digest !== "string" || !HEX64.test(info.digest)) {
    throw new Error("invalid reference digest");
  }
  // Decide whether to fetch BEFORE fetching: the URL comes from the server's response, so an
  // unchecked fetch lets it point the client at any host (intranet, metadata service, …).
  const u = new URL(info.receiptUrl);
  const loopback = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
    throw new Error("receiptUrl must be https");
  }
  if (expectedIssuers && !expectedIssuers.some(i => new URL(i).origin === u.origin)) {
    throw new Error("receiptUrl is not same-origin with an accepted issuer");
  }
  if (u.search || u.hash || u.pathname.split("/").pop() !== info.receiptId) {
    throw new Error("receiptUrl is not addressed by receiptId");
  }
  const res = await fetchImpl(info.receiptUrl, { redirect: "error" });
  if (!res.ok) throw new Error(`receipt fetch failed: HTTP ${res.status}`);
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > maxBytes) throw new Error("referenced receipt too large");
  // The digest is checked on the octets, before they are parsed or trusted.
  if ((await sha256Hex(buf)) !== info.digest) {
    throw new Error("referenced receipt does not match digest");
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  const receipt = parseJsonStrict(text, maxBytes) as DeliveryReceipt;
  let canonical = false;
  try {
    canonical = canonicalJson(receipt) === text;
  } catch {
    canonical = false;
  }
  if (!canonical) throw new Error("referenced receipt is not served as JCS");
  if (
    !receipt?.payload ||
    typeof receipt.payload !== "object" ||
    new URL(info.receiptUrl).origin !== receipt.payload.issuer ||
    (await computeReceiptId(receipt.payload)) !== info.receiptId
  ) {
    throw new Error("referenced receipt does not match receiptId");
  }
  return receipt;
}

/** What the client observed, for the settlement and delivery levels (§8.3). */
export interface ReceiptExpectations {
  settle?: SettleResponse;
  requirements?: PaymentRequirements;
  resourceUrl?: string;
  method?: string;
  paymentId?: string | null;
  /** Body octets received (body mode). */
  responseBody?: Uint8Array;
  responseStatus?: number;
  /** Frames received before the terminal frame, in order (stream mode). */
  frames?: (Uint8Array | string)[];
  /** `frameCount`/`digest` read from the terminal frame (stream mode). */
  trailer?: { frameCount: unknown; digest: unknown };
  /** `offer-receipt` receipt found in the same SettleResponse (§2.1 composition rule). */
  offerReceipt?: OfferReceiptFacts;
}

/** Fields of an `offer-receipt` receipt payload that the composition rule compares (§2.1). */
export interface OfferReceiptFacts {
  network: string;
  payer: string;
  /** `null` when the offer-receipt omitted the optional transaction. */
  transaction: string | null;
}

export interface VerifyDeliveryReceiptOptions {
  /** Key directory documents: the current one and/or archives / saved copies of any epochs. */
  directories?: unknown[];
  /** Single directory document (shorthand for `directories: [directory]`). */
  directory?: unknown;
  /** Directory trust options (pinned governance keys, rollback state). */
  directoryTrust?: Omit<DirectoryVerificationOptions, "expectedIssuer" | "path">;
  /**
   * `session` verifies the Ed25519 signature (in-session, WebCrypto where available);
   * `archival` (default) verifies the ML-DSA-65 signature and is required for long-term evidence.
   */
  path?: VerificationPath;
  /**
   * Issuers accepted in addition to the resource origin (e.g. an independent notary).
   * Never inferred from the receipt (§8.2).
   */
  acceptedIssuers?: string[];
  expected?: ReceiptExpectations;
  /** Verifier clock (unix seconds). */
  now?: number;
  skewSeconds?: number;
  /**
   * Third-party / authenticity-only evaluation (§8.1): `settlement` (checked against the chain
   * instead) and `delivery` (when the content is not at hand) may stay unevaluated. Without it,
   * `valid` requires all five levels to pass — the client verdict of §8.1.
   */
  offline?: boolean;
}

type FieldType = "string" | "int" | "nstring" | "nint" | "hex64" | "object" | "nobject" | "pint";

const PAYLOAD_FIELDS_V1: Record<keyof DeliveryReceiptPayloadV1, FieldType> = {
  version: "int",
  issuer: "string",
  resourceUrl: "string",
  method: "string",
  scheme: "string",
  network: "string",
  asset: "string",
  payTo: "string",
  amount: "string",
  payer: "string",
  transaction: "string",
  logIndex: "nint",
  paymentId: "nstring",
  responseStatus: "nint",
  responseContentType: "nstring",
  delivery: "object",
  keyDirectoryEpoch: "pint",
  keyDirectoryDigest: "hex64",
  issuedAt: "int",
};

/** Members of each payload version this verifier knows (§5.2, §5.2.1). */
const PAYLOAD_FIELDS: Record<ReceiptPayloadVersion, Record<string, FieldType>> = {
  1: PAYLOAD_FIELDS_V1,
  2: { ...PAYLOAD_FIELDS_V1, destination: "nobject" },
};

const DESTINATION_FIELDS: Record<keyof ReceiptDestination, FieldType> = {
  network: "string",
  asset: "string",
  amount: "string",
  recipient: "string",
  transaction: "nstring",
  logIndex: "nint",
};

/**
 * Type check of one payload field.
 *
 * @param v - Value
 * @param t - Declared type
 * @returns Whether the value has the type
 */
function hasType(v: unknown, t: FieldType): boolean {
  const isInt = Number.isSafeInteger(v) && (v as number) >= 0;
  switch (t) {
    case "string":
      return typeof v === "string";
    case "int":
      return isInt;
    case "pint":
      return isInt && (v as number) >= 1;
    case "nstring":
      return v === null || typeof v === "string";
    case "nint":
      return v === null || isInt;
    case "hex64":
      return typeof v === "string" && HEX64.test(v);
    case "object":
      return !!v && typeof v === "object" && !Array.isArray(v);
    case "nobject":
      return v === null || hasType(v, "object");
  }
}

/**
 * Structural check of the delivery commitment (§5.4, §5.6).
 *
 * @param d - Candidate commitment
 * @returns Whether it is well-formed
 */
function deliveryOk(d: Record<string, unknown>): boolean {
  const keys = Object.keys(d).sort().join(",");
  if (d.mode === "body") return keys === "mode,sha256" && hasType(d.sha256, "hex64");
  if (d.mode === "stream") {
    return (
      keys === "digest,frameCount,framing,mode" &&
      hasType(d.digest, "hex64") &&
      hasType(d.frameCount, "int") &&
      // Only registered framings: what the digest commits to depends on the framing (§5.6).
      REGISTERED_FRAMINGS.includes(d.framing as string)
    );
  }
  return false;
}

/**
 * Structural check of a version 2 `destination` (§5.2.1).
 *
 * @param d - Candidate destination, already known to be null or an object
 * @returns Whether it is well-formed
 */
function destinationOk(d: Record<string, unknown> | null): boolean {
  if (d === null) return true;
  return (
    Object.keys(d).length === Object.keys(DESTINATION_FIELDS).length &&
    Object.entries(DESTINATION_FIELDS).every(([k, t]) => hasType(d[k], t)) &&
    d.transaction !== "" &&
    (d.transaction !== null || d.logIndex === null)
  );
}

/**
 * Structural check of the payload (§5.2): exactly the fields of its version, with their types.
 *
 * @param p - Candidate payload
 * @returns Reason code or null
 */
function payloadError(p: unknown): string | null {
  if (!p || typeof p !== "object" || Array.isArray(p)) return "PAYLOAD_INVALID";
  const obj = p as Record<string, unknown>;
  // The version decides which members are expected, so it is checked before counting them: a later
  // version with one more member must be reported as an unknown version, not as a malformed v1.
  if (!hasType(obj.version, "int")) return "PAYLOAD_FIELD_version";
  if (obj.version !== 1 && obj.version !== 2) return "PAYLOAD_VERSION";
  const fields = PAYLOAD_FIELDS[obj.version];
  if (Object.keys(obj).length !== Object.keys(fields).length) return "PAYLOAD_FIELDS";
  for (const [k, t] of Object.entries(fields)) {
    if (!hasType(obj[k], t)) return `PAYLOAD_FIELD_${k}`;
  }
  if (!deliveryOk(obj.delivery as Record<string, unknown>)) return "PAYLOAD_FIELD_delivery";
  if ((obj.transaction as string).length === 0) return "PAYLOAD_FIELD_transaction";
  if (obj.version === 2 && !destinationOk(obj.destination as Record<string, unknown> | null))
    return "PAYLOAD_FIELD_destination";
  try {
    if (new URL(obj.issuer as string).origin !== obj.issuer) return "PAYLOAD_FIELD_issuer";
    new URL(obj.resourceUrl as string);
  } catch {
    return "PAYLOAD_URL";
  }
  return null;
}

/**
 * Structural check of `signatures[]` (§5.3): 2–4 entries, distinct registered algs, both
 * baseline algorithms present, canonical base64 of the right length.
 *
 * @param list - Candidate list
 * @returns Reason code or null
 */
function signaturesError(list: unknown): string | null {
  if (!Array.isArray(list) || list.length < 2 || list.length > 4) return "SIGNATURES_SHAPE";
  const seen = new Set<string>();
  for (const s of list) {
    if (!s || typeof s !== "object" || Object.keys(s).length !== 3) return "SIGNATURES_SHAPE";
    const e = s as Record<string, unknown>;
    const suite = getAlgorithm(e.alg);
    if (!suite) return "ALG_UNSUPPORTED";
    if (seen.has(e.alg as string)) return "SIGNATURES_DUPLICATE_ALG";
    seen.add(e.alg as string);
    if (typeof e.kid !== "string" || e.kid.length === 0) return "KID_INVALID";
    const sig = fromCanonicalBase64(e.signature);
    if (!sig || sig.length !== suite.signatureBytes) return "SIGNATURE_ENCODING";
  }
  if (!seen.has(SESSION_ALGORITHM) || !seen.has(ARCHIVAL_ALGORITHM))
    return "SIGNATURE_PAIR_MISSING";
  return null;
}

const sameAddress = (a: unknown, b: unknown): boolean =>
  typeof a === "string" &&
  typeof b === "string" &&
  (a === b || (/^0x[0-9a-fA-F]{40}$/.test(a) && a.toLowerCase() === b.toLowerCase()));

/**
 * Binding of a version 2 `destination` (§8.3): against the terms the client accepted, and against
 * the delivery transaction its SettleResponse reported.
 *
 * @param destination - Signed destination
 * @param e - What the client observed
 * @returns Checks as `[field, matches]`
 */
function destinationChecks(
  destination: ReceiptDestination | null,
  e: ReceiptExpectations,
): [string, boolean][] {
  const checks: [string, boolean][] = [];
  if (e.requirements) {
    const terms = acceptedDestination(e.requirements);
    // Present exactly when the accepted terms have a second transfer: neither left out nor added.
    if (!terms || !destination) return [["destination", !terms && !destination]];
    checks.push(
      ["destination.network", destination.network === terms.network],
      ["destination.asset", sameAddress(destination.asset, terms.asset)],
      ["destination.amount", destination.amount === terms.amount],
      ["destination.recipient", sameAddress(destination.recipient, terms.recipient)],
    );
  }
  if (e.settle && destination) {
    const reported = e.settle.extra?.destinationTxHash ?? null;
    checks.push(["destination.transaction", destination.transaction === reported]);
  }
  return checks;
}

/**
 * Settlement binding (§8.3). Returns null when nothing was expected, else the mismatching fields.
 *
 * @param payload - Receipt payload
 * @param e - What the client observed
 * @returns Mismatching field names, or null if not evaluated
 */
function settlementMismatches(
  payload: DeliveryReceiptPayload,
  e: ReceiptExpectations,
): string[] | null {
  if (
    !e.settle &&
    !e.requirements &&
    !e.resourceUrl &&
    !e.method &&
    e.paymentId === undefined &&
    !e.offerReceipt
  ) {
    return null;
  }
  const checks: [string, boolean][] = [];
  if (e.offerReceipt) {
    // Composition with offer-receipt (§2.1): both receipts describe the same payment.
    checks.push(
      ["offer-receipt.network", payload.network === e.offerReceipt.network],
      ["offer-receipt.payer", sameAddress(payload.payer, e.offerReceipt.payer)],
      [
        "offer-receipt.transaction",
        e.offerReceipt.transaction === null || payload.transaction === e.offerReceipt.transaction,
      ],
    );
  }
  if (e.settle) {
    checks.push(
      ["transaction", payload.transaction === e.settle.transaction],
      ["network", payload.network === e.settle.network],
      ["payer", !!e.settle.payer && sameAddress(payload.payer, e.settle.payer)],
      ["amount", e.settle.amount === undefined || payload.amount === e.settle.amount],
    );
  }
  if (e.requirements) {
    checks.push(
      ["scheme", payload.scheme === e.requirements.scheme],
      ["asset", sameAddress(payload.asset, e.requirements.asset)],
      ["payTo", sameAddress(payload.payTo, e.requirements.payTo)],
      ["amount", e.settle?.amount !== undefined || payload.amount === e.requirements.amount],
    );
  }
  if (payload.version === 2) checks.push(...destinationChecks(payload.destination, e));
  if (e.resourceUrl !== undefined)
    checks.push(["resourceUrl", payload.resourceUrl === e.resourceUrl]);
  if (e.method !== undefined) {
    checks.push([
      "method",
      typeof e.method === "string" && payload.method === e.method.toUpperCase(),
    ]);
  }
  if (e.paymentId !== undefined)
    checks.push(["paymentId", payload.paymentId === (e.paymentId ?? null)]);
  return [...new Set(checks.filter(([, ok]) => !ok).map(([field]) => field))];
}

/**
 * Delivery binding: body digest or stream digest, and (when signed) status. Returns null when
 * nothing was observed.
 *
 * @param payload - Receipt payload
 * @param e - What the client observed
 * @returns Reason codes (empty when delivery matches), or null if not evaluated
 */
async function deliveryMismatches(
  payload: DeliveryReceiptPayload,
  e: ReceiptExpectations,
): Promise<string[] | null> {
  const d = payload.delivery;
  const codes: string[] = [];
  if (e.responseBody) {
    if (d.mode !== "body") codes.push("DELIVERY_MODE_MISMATCH");
    else if ((await sha256Hex(e.responseBody)) !== d.sha256) codes.push("BODY_DIGEST_MISMATCH");
  } else if (e.frames || e.trailer) {
    if (d.mode !== "stream") {
      codes.push("DELIVERY_MODE_MISMATCH");
    } else {
      if (e.trailer && (e.trailer.frameCount !== d.frameCount || e.trailer.digest !== d.digest)) {
        codes.push("STREAM_TRAILER_MISMATCH");
      }
      if (e.frames) {
        const got = await computeStreamDigest(e.frames);
        if (got.frameCount !== d.frameCount) codes.push("STREAM_FRAME_COUNT_MISMATCH");
        if (got.digest !== d.digest) codes.push("STREAM_DIGEST_MISMATCH");
      }
    }
  } else {
    return null;
  }
  if (
    payload.responseStatus !== null &&
    e.responseStatus !== undefined &&
    payload.responseStatus !== e.responseStatus
  ) {
    codes.push("STATUS_MISMATCH");
  }
  return codes;
}

/**
 * Evaluates the settlement and delivery levels into `levels`/`reasons`.
 *
 * @param payload - Receipt payload
 * @param e - What the client observed
 * @param levels - Levels to update
 * @param reasons - Reasons to append to
 * @param done - Builds the verdict
 * @param offline - True for an explicitly requested third-party evaluation (§8.1)
 * @returns The verdict
 */
async function evaluateBindings(
  payload: DeliveryReceiptPayload,
  e: ReceiptExpectations,
  levels: ReceiptVerificationLevels,
  reasons: ReceiptVerificationResult["reasons"],
  done: () => ReceiptVerificationResult,
  offline: boolean,
): Promise<ReceiptVerificationResult> {
  const mism = settlementMismatches(payload, e);
  if (mism) {
    levels.settlement = mism.length === 0;
    for (const m of mism) {
      reasons.push({
        level: "settlement",
        code: m.startsWith("offer-receipt.") ? "OFFER_RECEIPT_MISMATCH" : "SETTLEMENT_MISMATCH",
        detail: m,
      });
    }
  }
  const codes = await deliveryMismatches(payload, e);
  if (codes) {
    levels.delivery = codes.length === 0;
    for (const code of codes) reasons.push({ level: "delivery", code });
  } else if (!offline) {
    // §8.4 / A.7: the client holds no observed content, so delivery cannot be confirmed. The level
    // stays unevaluated (it is not a mismatch), but the verdict says why it did not pass. An
    // offline third-party evaluation asked not to have it, so no reason is reported there.
    reasons.push({ level: "delivery", code: "DELIVERY_UNCONFIRMED" });
  }
  return done();
}

/**
 * Archival path (§6.1): verifies every signature other than the path's own.
 *
 * @param signatures - Receipt signatures
 * @param pathAlg - Algorithm already verified by the path
 * @param directory - Directory epoch named by the payload
 * @param directory.keys - Its receipt keys
 * @param receiptId - Receipt id
 * @param verified - List of verified signatures to append to
 * @param reasons - Reasons to append to
 * @returns Whether all verified, and the directory entries of the verified keys
 */
async function verifyOtherSignatures(
  signatures: DeliveryReceipt["signatures"],
  pathAlg: string,
  directory: { keys: KeyDirectoryEntry[] },
  receiptId: string,
  verified: ReceiptVerificationResult["signaturesVerified"],
  reasons: ReceiptVerificationResult["reasons"],
): Promise<{ ok: boolean; entries: { alg: string; entry: KeyDirectoryEntry }[] }> {
  let ok = true;
  const entries: { alg: string; entry: KeyDirectoryEntry }[] = [];
  for (const s of signatures) {
    if (s.alg === pathAlg) continue;
    const e = directory.keys.find(k => k.kid === s.kid);
    const v =
      e && e.alg === s.alg
        ? await verifySignatureWithEngine(
            s.alg,
            fromCanonicalBase64(e.publicKey)!,
            receiptSignedMessage(receiptId),
            fromCanonicalBase64(s.signature)!,
          )
        : { ok: false, engine: "none" };
    if (v.ok && e) {
      verified.push({ alg: s.alg, kid: s.kid, engine: v.engine });
      entries.push({ alg: s.alg, entry: e });
    } else {
      ok = false;
      reasons.push({
        level: "authentic",
        code: e ? "SIGNATURE_INVALID" : "KEY_NOT_LISTED",
        detail: s.alg,
      });
    }
  }
  return { ok, entries };
}

/**
 * Verifies a delivery receipt (§8). Never throws.
 *
 * Levels `integrity`, `authentic` and `trusted` are always evaluated, on the requested path.
 * `settlement` is evaluated when settlement facts are given; `delivery` when a body, frames or a
 * trailer are given. `valid` requires every evaluated level to pass. `longTermEvidence` is true
 * only on the archival path.
 *
 * @param input - Receipt wire object (parsed JSON)
 * @param options - Verification options
 * @returns Verdict with per-level results and reason codes
 */
export async function verifyDeliveryReceipt(
  input: unknown,
  options: VerifyDeliveryReceiptOptions,
): Promise<ReceiptVerificationResult> {
  const path: VerificationPath = options.path ?? "archival";
  const levels: ReceiptVerificationLevels = {
    integrity: false,
    authentic: null,
    trusted: null,
    settlement: null,
    delivery: null,
  };
  const reasons: ReceiptVerificationResult["reasons"] = [];
  const signaturesVerified: ReceiptVerificationResult["signaturesVerified"] = [];
  let receiptId: string | null = null;
  let trustBasis: ReceiptVerificationResult["trustBasis"] = "none";
  let directoryEpoch: number | null = null;
  let latestDirectoryEpoch: number | null = null;
  let version: number | null = null;
  const done = (): ReceiptVerificationResult => {
    // A verifier exception never yields a passing verdict, whatever was evaluated before it.
    const errored = reasons.some(x => x.code === "VERIFIER_ERROR");
    const valid =
      !errored &&
      levels.integrity === true &&
      levels.authentic === true &&
      levels.trusted === true &&
      (levels.settlement === true || (options.offline === true && levels.settlement === null)) &&
      (levels.delivery === true || (options.offline === true && levels.delivery === null));
    // Only for terms that match the receipt: other terms say nothing about this payment.
    const accepted = options.expected?.requirements;
    const depositOnly =
      version === 1 && levels.settlement === true && !!accepted && !!acceptedDestination(accepted);
    return {
      valid,
      path,
      longTermEvidence:
        !errored && path === "archival" && levels.authentic === true && levels.trusted === true,
      unverifiedAlgorithms:
        levels.integrity && Array.isArray((input as DeliveryReceipt)?.signatures)
          ? (input as DeliveryReceipt).signatures
              .map(s => s.alg)
              .filter(a => !signaturesVerified.some(v => v.alg === a))
          : [],
      signaturesVerified,
      levels,
      receiptId,
      trustBasis,
      notes: depositOnly ? ["DEPOSIT_ONLY"] : [],
      directoryEpoch,
      latestDirectoryEpoch,
      reasons,
    };
  };

  try {
    // ── integrity ──
    const r = input as Partial<DeliveryReceipt> | null;
    if (!r || typeof r !== "object" || Object.keys(r).length !== 2) {
      reasons.push({ level: "integrity", code: "RECEIPT_SHAPE" });
      return done();
    }
    const sErr = signaturesError(r.signatures);
    const pErr = payloadError(r.payload);
    if (sErr) reasons.push({ level: "integrity", code: sErr });
    if (pErr) reasons.push({ level: "integrity", code: pErr });
    if (reasons.length) return done();
    const payload = r.payload as DeliveryReceiptPayload;
    receiptId = await computeReceiptId(payload);
    levels.integrity = true;
    version = payload.version;
    directoryEpoch = payload.keyDirectoryEpoch;

    // ── directory chain (§7.5) ──
    const alg = pathAlgorithm(path);
    const sigEntry = r.signatures!.find(s => s.alg === alg)!;
    const docs = options.directories ?? (options.directory ? [options.directory] : []);
    const chain = await verifyKeyDirectoryChain(docs, payload.keyDirectoryEpoch, {
      ...options.directoryTrust,
      expectedIssuer: payload.issuer,
      path,
    });
    const skew = options.skewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
    const entry = chain.directory?.keys.find(k => k.kid === sigEntry.kid);

    if (!chain.ok || !chain.directory || !entry) {
      levels.authentic = false;
      levels.trusted = false;
      reasons.push(
        chain.ok
          ? { level: "authentic", code: "KEY_NOT_LISTED", detail: sigEntry.kid }
          : { level: "trusted", code: chain.code ?? "DIRECTORY_INVALID", detail: chain.detail },
      );
      return await evaluateBindings(
        payload,
        options.expected ?? {},
        levels,
        reasons,
        done,
        options.offline === true,
      );
    }

    // ── authentic ──
    const verified =
      entry.alg === alg
        ? await verifySignatureWithEngine(
            alg,
            fromCanonicalBase64(entry.publicKey)!,
            receiptSignedMessage(receiptId),
            fromCanonicalBase64(sigEntry.signature)!,
          )
        : { ok: false, engine: "none" };
    levels.authentic = verified.ok;
    if (verified.ok) signaturesVerified.push({ alg, kid: sigEntry.kid, engine: verified.engine });
    else reasons.push({ level: "authentic", code: "SIGNATURE_INVALID", detail: alg });
    // Archival path: every signature the receipt carries must verify, so that a receipt valid on
    // the archival path is valid on every path (no split verdict, §6.1).
    const otherEntries =
      path === "archival"
        ? await verifyOtherSignatures(
            r.signatures!,
            alg,
            chain.directory,
            receiptId,
            signaturesVerified,
            reasons,
          )
        : { ok: true, entries: [] };
    if (!otherEntries.ok) levels.authentic = false;

    // ── trusted ──
    trustBasis = chain.trustBasis;
    latestDirectoryEpoch = chain.latest!.epoch;
    const now = options.now ?? Math.floor(Date.now() / 1000);
    const trustCodes: string[] = [];
    if (chain.directory.root !== payload.keyDirectoryDigest) {
      trustCodes.push("KEY_DIRECTORY_DIGEST_MISMATCH");
    }
    if (chain.directory.publishedAt > payload.issuedAt + skew) {
      trustCodes.push("KEY_DIRECTORY_NOT_IN_FORCE");
    }
    if (chain.successor && chain.successor.publishedAt + skew < payload.issuedAt) {
      trustCodes.push("KEY_DIRECTORY_SUPERSEDED");
    }
    const latestEntry = chain.latest!.keys.find(k => k.kid === sigEntry.kid)!;
    for (const e of latestEntry === entry ? [entry] : [entry, latestEntry]) {
      const keyErr = keyAuthorizationError(e, alg, payload.issuedAt, now, skew);
      if (keyErr && !trustCodes.includes(keyErr)) trustCodes.push(keyErr);
    }
    for (const o of otherEntries.entries) {
      const later = chain.latest!.keys.find(k => k.kid === o.entry.kid)!;
      for (const e of later === o.entry ? [o.entry] : [o.entry, later]) {
        const keyErr = keyAuthorizationError(e, o.alg, payload.issuedAt, now, skew);
        if (keyErr && !trustCodes.includes(keyErr)) trustCodes.push(keyErr);
      }
    }
    const resourceOrigin = new URL(payload.resourceUrl).origin;
    const issuerOk =
      payload.issuer === resourceOrigin ||
      (options.acceptedIssuers ?? []).some(i => new URL(i).origin === payload.issuer);
    if (!issuerOk) trustCodes.push("ISSUER_NOT_AUTHORIZED");
    for (const code of trustCodes) {
      reasons.push({
        level: "trusted",
        code,
        ...(code === "ISSUER_NOT_AUTHORIZED" ? { detail: payload.issuer } : {}),
      });
    }
    levels.trusted = levels.authentic && trustCodes.length === 0;
    return await evaluateBindings(
      payload,
      options.expected ?? {},
      levels,
      reasons,
      done,
      options.offline === true,
    );
  } catch (error) {
    reasons.push({
      level: "integrity",
      code: "VERIFIER_ERROR",
      detail: error instanceof Error ? error.message : String(error),
    });
    // Levels that were being evaluated when the error happened did not pass.
    if (levels.settlement === null) levels.settlement = false;
    if (levels.delivery === null) levels.delivery = false;
    return done();
  }
}

/**
 * Verifies a paid SSE stream end to end: splits the event-stream text into content frames and the
 * terminal frame, resolves the receipt, and checks the running digest, the frame count and the
 * receipt (§5.6). Alteration, reordering, insertion and truncation of frames are all detected.
 *
 * @param text - The full event-stream text received
 * @param options - Verification options (as {@link verifyDeliveryReceipt}); `expected.frames` and
 *   `expected.trailer` are filled in from the stream
 * @param fetchImpl - fetch implementation, used only for receipts delivered by reference
 * @returns Verdict
 */
export async function verifySseDelivery(
  text: string,
  options: VerifyDeliveryReceiptOptions,
  fetchImpl: typeof fetch = fetch,
): Promise<ReceiptVerificationResult> {
  const { frames, trailer, eventsAfterTrailer } = splitSseStream(parseSse(text));
  const base = await verifyDeliveryReceiptOrMissing(trailer, options, frames, fetchImpl);
  if (eventsAfterTrailer > 0) {
    base.reasons.push({ level: "delivery", code: "STREAM_EVENTS_AFTER_TRAILER" });
    base.levels.delivery = false;
    base.valid = false;
  }
  return base;
}

/**
 * Resolves the receipt from a trailer (inline or by reference) and verifies it with the frames.
 *
 * @param trailer - Parsed trailer, or null if the stream ended without one
 * @param options - Verification options
 * @param frames - Content frames received
 * @param fetchImpl - fetch implementation
 * @returns Verdict
 */
async function verifyDeliveryReceiptOrMissing(
  trailer: StreamTrailer | null,
  options: VerifyDeliveryReceiptOptions,
  frames: string[],
  fetchImpl: typeof fetch,
): Promise<ReceiptVerificationResult> {
  if (!trailer || typeof trailer !== "object") {
    return failedResult(options.path ?? "archival", "STREAM_TRAILER_MISSING");
  }
  const t = trailer as Record<string, unknown>;
  const carried: DeliveryReceiptSettleInfo | null =
    t.receipt && typeof t.receipt === "object"
      ? { receipt: t.receipt as DeliveryReceipt }
      : t.reference && typeof t.reference === "object"
        ? (t.reference as DeliveryReceiptSettleInfo)
        : null;
  if (!carried) return failedResult(options.path ?? "archival", "STREAM_TRAILER_MISSING");
  let receipt: DeliveryReceipt;
  const resource = options.expected?.resourceUrl;
  const issuers = [
    ...(resource ? [new URL(resource).origin] : []),
    ...(options.acceptedIssuers ?? []),
  ];
  try {
    receipt = await resolveDeliveryReceipt(
      carried,
      fetchImpl,
      issuers.length ? issuers : undefined,
    );
  } catch (error) {
    return failedResult(
      options.path ?? "archival",
      "RECEIPT_UNAVAILABLE",
      error instanceof Error ? error.message : String(error),
    );
  }
  return verifyDeliveryReceipt(receipt, {
    ...options,
    expected: {
      ...options.expected,
      frames,
      trailer: { frameCount: trailer.frameCount, digest: trailer.digest },
    },
  });
}

/**
 * A verdict for a receipt that could not be obtained.
 *
 * @param path - Verification path
 * @param code - Reason code
 * @param detail - Optional detail
 * @returns Failed verdict
 */
function failedResult(
  path: VerificationPath,
  code: string,
  detail?: string,
): ReceiptVerificationResult {
  return {
    valid: false,
    path,
    longTermEvidence: false,
    unverifiedAlgorithms: [],
    signaturesVerified: [],
    levels: { integrity: false, authentic: null, trusted: null, settlement: null, delivery: null },
    receiptId: null,
    trustBasis: "none",
    notes: [],
    directoryEpoch: null,
    latestDirectoryEpoch: null,
    reasons: [{ level: "integrity", code, ...(detail ? { detail } : {}) }],
  };
}

export interface DeliveryReceiptFetchOptions {
  /** Base64 governance keys trusted out of band (recommended). Without them trust is "tls". */
  pinnedGovernanceKeys?: string[];
  /** Extra accepted issuers (e.g. a notary origin). */
  acceptedIssuers?: string[];
  /**
   * Signature path checked in session. Default `session` (Ed25519, WebCrypto where available).
   * Use `archival` to verify the ML-DSA-65 signature as well when the runtime allows it.
   */
  path?: VerificationPath;
  /** Called with the verdict of every paid response that declared or carried a receipt. */
  onResult?: (
    result: ReceiptVerificationResult,
    context: { request: Request; response: Response },
  ) => void;
  /** Fail with an error if the server declared receipts but none verifies. Default false. */
  requireValidReceipt?: boolean;
  /** Overrides the directory URL per issuer origin. */
  keyDirectoryUrls?: Record<string, string>;
}

const results = new WeakMap<Response, ReceiptVerificationResult>();

/**
 * Returns the receipt verdict attached to a response by {@link withDeliveryReceipts}.
 *
 * @param response - The response returned by the wrapped fetch
 * @returns The verdict, if any
 */
export function getDeliveryReceiptResult(
  response: Response,
): ReceiptVerificationResult | undefined {
  return results.get(response);
}

/**
 * Reads the `offer-receipt` receipt payload from a SettleResponse, when present (§2.1). Only the
 * fields needed for the composition rule are returned; verifying the offer-receipt signature is
 * the job of the offer-receipt verifier.
 *
 * @param settle - Decoded SettleResponse
 * @returns `{ network, payer, transaction }` or null when no readable offer-receipt is present
 */
export function offerReceiptFacts(
  settle: SettleResponse | undefined | null,
): OfferReceiptFacts | null {
  const receipt = (
    settle?.extensions as Record<string, { info?: { receipt?: unknown } }> | undefined
  )?.[OFFER_RECEIPT]?.info?.receipt;
  if (!receipt || typeof receipt !== "object") return null;
  try {
    const p = extractReceiptPayload(receipt as SignedReceipt);
    if (typeof p?.network !== "string" || typeof p?.payer !== "string") return null;
    return {
      network: p.network,
      payer: p.payer,
      transaction: typeof p.transaction === "string" && p.transaction !== "" ? p.transaction : null,
    };
  } catch {
    return null;
  }
}

/**
 * Wraps the BASE fetch passed to `wrapFetchWithPayment` so that every paid response is checked
 * against the payment the client actually sent:
 *
 * ```ts
 * const fetchWithPay = wrapFetchWithPayment(withDeliveryReceipts(fetch, { pinnedGovernanceKeys }), client);
 * const res = await fetchWithPay(url);
 * getDeliveryReceiptResult(res); // { valid, path, levels, reasons, ... }
 * ```
 *
 * Sitting under the payment wrapper gives access to the PAYMENT-SIGNATURE request header (the
 * accepted requirements and the echoed declaration) and to the PAYMENT-RESPONSE header and body.
 * Streamed routes (`deliveryMode: "stream"`) are passed through untouched: their receipt arrives in
 * the terminal frame, so verify them with {@link verifySseDelivery} once the stream is consumed.
 *
 * @param baseFetch - The fetch that performs network I/O
 * @param options - Verification options
 * @returns A fetch-compatible function
 */
export function withDeliveryReceipts(
  baseFetch: typeof fetch,
  options: DeliveryReceiptFetchOptions = {},
): typeof fetch {
  const directoryCache = new Map<string, Promise<unknown[]>>();
  const path = options.path ?? "session";

  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    const response = await baseFetch(request.clone());

    const sigHeader = request.headers.get("PAYMENT-SIGNATURE");
    const respHeader =
      response.headers.get("PAYMENT-RESPONSE") ?? response.headers.get("X-PAYMENT-RESPONSE");
    if (!sigHeader || !respHeader) return response;

    let paymentPayload: PaymentPayload;
    let settle: SettleResponse;
    try {
      paymentPayload = decodePaymentSignatureHeader(sigHeader);
      settle = decodePaymentResponseHeader(respHeader);
    } catch {
      return response;
    }
    const declared = (
      paymentPayload.extensions as
        | Record<string, { info?: Partial<DeliveryReceiptDeclarationInfo> }>
        | undefined
    )?.[DELIVERY_RECEIPT];
    // The declaration is the server's word: only an actual event stream is passed through to be
    // verified with verifySseDelivery; anything else is verified (and fails) as a body.
    const isEventStream = /^text\/event-stream\b/i.test(response.headers.get("content-type") ?? "");
    if (declared?.info?.deliveryMode === "stream" && isEventStream) return response;
    const info = extractDeliveryReceipt(settle);
    if (!declared && !info) return response;

    let result: ReceiptVerificationResult;
    if (!info || !settle.success) {
      result = failedResult(path, "RECEIPT_MISSING");
    } else {
      try {
        const requestOrigin = new URL(request.url).origin;
        const receipt = await resolveDeliveryReceipt(info, baseFetch, [
          requestOrigin,
          ...(options.acceptedIssuers ?? []),
        ]);
        const issuer = receipt.payload.issuer;
        const dirUrl =
          options.keyDirectoryUrls?.[issuer] ??
          (declared?.info?.keyDirectory && new URL(declared.info.keyDirectory).origin === issuer
            ? declared.info.keyDirectory
            : new URL(KEY_DIRECTORY_WELL_KNOWN_PATH, issuer).toString());
        const cacheKey = `${dirUrl}#${receipt.payload.keyDirectoryEpoch}`;
        if (!directoryCache.has(cacheKey)) {
          const p = fetchKeyDirectoryChain(dirUrl, receipt.payload.keyDirectoryEpoch, baseFetch);
          p.catch(() => directoryCache.delete(cacheKey));
          directoryCache.set(cacheKey, p);
        }
        const body = new Uint8Array(await response.clone().arrayBuffer());
        const paymentId = (
          paymentPayload.extensions as Record<string, { info?: { id?: unknown } }> | undefined
        )?.["payment-identifier"]?.info?.id;
        result = await verifyDeliveryReceipt(receipt, {
          directories: await directoryCache.get(cacheKey),
          directoryTrust: options.pinnedGovernanceKeys
            ? { pinnedGovernanceKeys: options.pinnedGovernanceKeys }
            : undefined,
          path,
          acceptedIssuers: options.acceptedIssuers,
          expected: {
            settle,
            requirements: paymentPayload.accepted,
            resourceUrl: request.url,
            method: request.method,
            paymentId: typeof paymentId === "string" ? paymentId : null,
            responseBody: body,
            responseStatus: response.status,
            offerReceipt: offerReceiptFacts(settle) ?? undefined,
          },
        });
      } catch (error) {
        result = failedResult(
          path,
          "RECEIPT_UNAVAILABLE",
          error instanceof Error ? error.message : String(error),
        );
      }
    }
    results.set(response, result);
    options.onResult?.(result, { request, response });
    if (options.requireValidReceipt && !result.valid) {
      throw new Error(
        `delivery-receipt: invalid receipt (${result.reasons.map(r => r.code).join(", ")}); ` +
          `the payment was settled in ${settle.transaction}`,
      );
    }
    return response;
  }) as typeof fetch;
}
