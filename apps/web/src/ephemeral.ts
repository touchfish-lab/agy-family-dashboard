/**
 * Display window for one-time secrets (invite codes / join commands) rendered in the DOM.
 * The server issues 15-minute (900s) or 5-minute (300s) one-time codes; keeping them on
 * screen for that whole lifetime leaks them to shoulder surfers, DOM dumps and browser
 * extensions. Cap the display at one minute, but never outlive the server-side expiry.
 */
export const MAX_SECRET_DISPLAY_MS = 60_000;
const DEFAULT_EXPIRES_IN_SEC = 900;

/** Finite, non-negative millisecond TTL for a one-time secret's DOM lifetime. */
export function secretDisplayMs(expiresIn: unknown, maxMs = MAX_SECRET_DISPLAY_MS): number {
  const seconds =
    typeof expiresIn === 'number' && Number.isFinite(expiresIn) && expiresIn > 0
      ? expiresIn
      : DEFAULT_EXPIRES_IN_SEC;
  return Math.max(0, Math.min(Math.max(0, maxMs), Math.floor(seconds * 1000)));
}
