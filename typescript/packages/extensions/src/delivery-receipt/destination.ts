/**
 * Accepted terms of a payment whose merchant is paid by a second transfer (§5.2.1).
 */

import type { PaymentRequirements } from "@x402/core/types";
import type { ReceiptDestination } from "./types";

/** `extra.assetDeliveryMethod` values whose `extra.destination` is a second transfer (§5.2.1). */
const DESTINATION_DELIVERY_METHODS = ["near-intents"];

/** `extra.destination` of the accepted terms, not yet checked. */
export type AcceptedDestination = Partial<
  Record<Exclude<keyof ReceiptDestination, "transaction" | "logIndex">, unknown>
>;

/**
 * Reads the second transfer from the accepted terms.
 *
 * @param requirements - Accepted (quoted) requirements
 * @returns Its terms (empty when declared but malformed), or null when the payment has none
 */
export function acceptedDestination(
  requirements: Partial<Pick<PaymentRequirements, "extra">>,
): AcceptedDestination | null {
  const extra = requirements.extra as Record<string, unknown> | undefined;
  if (!DESTINATION_DELIVERY_METHODS.includes(extra?.assetDeliveryMethod as string)) return null;
  const terms = extra!.destination;
  return terms && typeof terms === "object" && !Array.isArray(terms)
    ? (terms as AcceptedDestination)
    : {};
}
