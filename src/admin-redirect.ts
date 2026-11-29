import { pcSignInPath } from "./pc-sign-in.js";

/** Where a signed-out /admin visit goes: PC sign-in, falling back to Microsoft, then back to
 *  the same admin URL (src/pc-sign-in.ts). */
export function adminLoginRedirectPath(requestURL: string): string {
  const url = new URL(requestURL);
  const callbackURL = `${url.pathname}${url.search}`;
  return pcSignInPath(callbackURL || "/admin");
}
