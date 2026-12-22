// Form POST hand-offs (docs/post-quantum-migration.md, D8).
//
// A post-quantum signed request or sealed token is several KB of base64.
// Many proxies limit a request line to 8 KB, and a URL goes into logs and
// browser history. So the browser carries these values in form bodies:
//
// - Entry: the application sends the browser with `POST` to the IDP route
//   `/auth/authorize` (form fields `signed_request` and an optional
//   `username`). The GET URL still works for small requests.
// - Return: the IDP sends the browser with `POST` to the signed callback URL
//   (with its `lk_state` query), form field `encrypted_token`. This is a
//   cross-site top-level POST, so the browser does not send `SameSite=Lax`
//   or `SameSite=Strict` cookies with it. The cookie that holds the
//   application session (the `sessionBinding` input) must be
//   `SameSite=None; Secure`, or the application must find the session in a
//   different way.
//
// This module has no Node-only dependency; `browser.ts` uses its types.

/** The form field of the sealed callback token. */
export const ENCRYPTED_TOKEN_FIELD = "encrypted_token";
/** The callback URL query parameter that carries the login state. */
export const STATE_PARAM = "lk_state";

export class FormPostError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FormPostError";
  }
}

/** A browser form POST: the target URL and the hidden fields. */
export interface BrowserFormPost {
  action: string;
  method: "POST";
  /** `application/x-www-form-urlencoded` fields, in order. */
  fields: Record<string, string>;
}

/** Check that `value` is a well-formed `BrowserFormPost` with an HTTPS action. Returns a copy. */
export function checkBrowserFormPost(value: unknown): BrowserFormPost {
  if (typeof value !== "object" || value === null) throw new FormPostError("the form is not an object");
  const { action, method, fields } = value as Record<string, unknown>;
  if (typeof action !== "string" || method !== "POST" || typeof fields !== "object" || fields === null) {
    throw new FormPostError("the form must have an action, method POST, and fields");
  }
  let url: URL;
  try {
    url = new URL(action);
  } catch {
    throw new FormPostError("the form action is not a URL");
  }
  if (url.protocol !== "https:" || url.username || url.password || url.hash) {
    throw new FormPostError("the form action must be a plain HTTPS URL");
  }
  const copy: Record<string, string> = {};
  for (const [name, field] of Object.entries(fields)) {
    if (typeof field !== "string") throw new FormPostError(`form field ${name} is not a string`);
    copy[name] = field;
  }
  return { action: url.href, method: "POST", fields: copy };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Text of the auto-submit page. The application supplies localized text; the defaults are English. */
export interface AutoSubmitPageOptions {
  /** A CSP nonce for the inline submit script. Set it when the page has a `script-src 'nonce-...'` policy. */
  scriptNonce?: string;
  lang?: string;
  title?: string;
  message?: string;
  continueLabel?: string;
}

/**
 * A complete HTML page that posts `form` at once. Without JavaScript, the
 * person selects the Continue button. Every value is HTML-escaped. Serve it
 * with `Cache-Control: no-store`. If the page has a CSP with `form-action`,
 * that directive must allow the IDP origin.
 */
export function renderAutoSubmitPage(form: BrowserFormPost, options: AutoSubmitPageOptions = {}): string {
  const checked = checkBrowserFormPost(form);
  const inputs = Object.entries(checked.fields)
    .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`)
    .join("");
  const nonce = options.scriptNonce === undefined ? "" : ` nonce="${escapeHtml(options.scriptNonce)}"`;
  return [
    "<!DOCTYPE html>\n",
    `<html lang="${escapeHtml(options.lang ?? "en")}"><head><meta charset="utf-8">`,
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(options.title ?? "Continue to sign in")}</title></head><body>`,
    `<form id="linkkeys-handoff" method="post" action="${escapeHtml(checked.action)}">`,
    inputs,
    `<p>${escapeHtml(options.message ?? "Select Continue if this page does not change.")}</p>`,
    `<button type="submit">${escapeHtml(options.continueLabel ?? "Continue")}</button></form>`,
    `<script${nonce}>document.getElementById("linkkeys-handoff").submit();</script>`,
    "</body></html>\n",
  ].join("");
}

/** The two values that `RegularRpClient.completeLogin` needs from a callback request. */
export interface LoginCallback {
  state: string;
  encryptedToken: string;
}

/**
 * Read a login callback request. `url` is the full URL the request arrived
 * at; it carries `lk_state`. A POST callback carries the sealed token in the
 * form body (`application/x-www-form-urlencoded`, field `encrypted_token`):
 * give the raw body text or the parsed form as `body`. For one release a
 * GET callback with `?encrypted_token=` also works. The body wins when both
 * carry a token. Throws `FormPostError` when the state or the token is
 * missing.
 */
export function readLoginCallback(input: { url: string; body?: string | URLSearchParams }): LoginCallback {
  let url: URL;
  try {
    url = new URL(input.url);
  } catch {
    throw new FormPostError("the callback URL is not a URL");
  }
  const state = url.searchParams.get(STATE_PARAM);
  if (!state) throw new FormPostError(`the callback carries no ${STATE_PARAM}`);
  let encryptedToken: string | null = null;
  if (input.body !== undefined) {
    const form = typeof input.body === "string" ? new URLSearchParams(input.body) : input.body;
    encryptedToken = form.get(ENCRYPTED_TOKEN_FIELD);
  }
  if (!encryptedToken) encryptedToken = url.searchParams.get(ENCRYPTED_TOKEN_FIELD);
  if (!encryptedToken) throw new FormPostError(`the callback carries no ${ENCRYPTED_TOKEN_FIELD}`);
  return { state, encryptedToken };
}
