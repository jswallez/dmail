import type { AddressRow, AddressState, Lifecycle } from "./config";
import { now } from "./util";

/**
 * Self-hosted default: an address lives for ever (expires_at NULL). One given an expiry date (by hand, or by a
 * product's own provisioning) is frozen past it: mail bounces, sending is refused, its mail stays readable.
 * Nothing is ever released or deleted automatically.
 */
export function foreverState(a: { expires_at: number | null }, at = now()): AddressState {
  return a.expires_at === null || a.expires_at > at ? "active" : "frozen";
}

export const defaultLifecycle: Lifecycle = {
  state: foreverState,
  describe: (a: AddressRow) => {
    const state = foreverState(a);
    return { expires: a.expires_at ? new Date(a.expires_at).toISOString() : null, active: state === "active", state };
  },
};
