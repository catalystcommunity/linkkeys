// Browser-side login helper. It runs in the application's own page and
// never contacts an IDP directly: it asks the application backend to begin
// a login, then sends the browser to the IDP.
//
// The backend answers with JSON `{ "form": BrowserFormPost }` (from
// `RegularRpClient.beginLogin`'s `form`). The helper then submits a POST
// form to the IDP. A post-quantum signed request can be too long for a URL,
// so the form is the primary path. A legacy answer `{ "redirectUrl": "..." }`
// still works; the helper then navigates with GET.

import { checkBrowserFormPost, FormPostError, type BrowserFormPost } from "./formPost.ts";

export type { BrowserFormPost } from "./formPost.ts";

export class BrowserLoginError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BrowserLoginError";
  }
}

export interface BrowserLoginOptions {
  /** An application endpoint that calls RegularRpClient.beginLogin. */
  backendUrl: string;
  identity: string;
  fetch?: typeof globalThis.fetch;
  /** Used only for a legacy `redirectUrl` answer. */
  navigate?: (url: string) => void;
  /** Submits the IDP form. The default builds a hidden form in `document` and submits it. */
  submitForm?: (form: BrowserFormPost) => void;
  signal?: AbortSignal;
}

/** What the application backend told the browser to do. */
export type LoginHandoff = { kind: "form"; form: BrowserFormPost } | { kind: "redirect"; url: string };

/** Ask the application backend to begin login. This function never contacts an IDP directly. */
export async function requestLoginHandoff(options: BrowserLoginOptions): Promise<LoginHandoff> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const response = await fetchImpl(options.backendUrl, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json", "accept": "application/json" },
    body: JSON.stringify({ identity: options.identity }),
    signal: options.signal,
  });
  if (!response.ok) throw new BrowserLoginError(`the application rejected login (${response.status})`);
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null) {
    throw new BrowserLoginError("the application returned an invalid login response");
  }
  if ("form" in body && body.form !== undefined) {
    try {
      return { kind: "form", form: checkBrowserFormPost(body.form) };
    } catch (error) {
      if (error instanceof FormPostError) throw new BrowserLoginError(`the LinkKeys form is invalid: ${error.message}`);
      throw error;
    }
  }
  if (!("redirectUrl" in body) || typeof body.redirectUrl !== "string") {
    throw new BrowserLoginError("the application returned an invalid login response");
  }
  let redirect: URL;
  try {
    redirect = new URL(body.redirectUrl);
  } catch {
    throw new BrowserLoginError("the LinkKeys redirect is not a URL");
  }
  if (redirect.protocol !== "https:") throw new BrowserLoginError("the LinkKeys redirect must use HTTPS");
  return { kind: "redirect", url: redirect.href };
}

/**
 * Ask the backend to begin login and return a GET redirect URL. Legacy: it
 * refuses a form answer. Use `requestLoginHandoff` or `startLinkKeysLogin`.
 */
export async function requestLoginRedirect(options: BrowserLoginOptions): Promise<string> {
  const handoff = await requestLoginHandoff(options);
  if (handoff.kind !== "redirect") {
    throw new BrowserLoginError("the application returned a form; use startLinkKeysLogin");
  }
  return handoff.url;
}

/** Build a hidden form in the current document and submit it. */
export function submitFormInDocument(form: BrowserFormPost): void {
  const checked = checkBrowserFormPost(form);
  const doc = globalThis.document;
  if (doc === undefined) throw new BrowserLoginError("no document to submit the LinkKeys form in");
  const element = doc.createElement("form");
  element.method = "post";
  element.action = checked.action;
  element.style.display = "none";
  for (const [name, value] of Object.entries(checked.fields)) {
    const input = doc.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    element.appendChild(input);
  }
  doc.body.appendChild(element);
  element.submit();
}

/** Begin login and move the current browser page to the LinkKeys IDP (form POST, or GET for a legacy answer). */
export async function startLinkKeysLogin(options: BrowserLoginOptions): Promise<void> {
  const handoff = await requestLoginHandoff(options);
  if (handoff.kind === "form") {
    (options.submitForm ?? submitFormInDocument)(handoff.form);
    return;
  }
  const navigate = options.navigate ?? ((url: string) => globalThis.location.assign(url));
  navigate(handoff.url);
}
