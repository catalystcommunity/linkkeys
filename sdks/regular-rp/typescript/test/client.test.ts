import assert from "node:assert/strict";
import test from "node:test";

import type { Claim, IdentityAssertion, RpSignRequest, UserInfo } from "../generated/types.gen.ts";
import { requestLoginHandoff, requestLoginRedirect, startLinkKeysLogin, type BrowserFormPost } from "../src/browser.ts";
import { FormPostError, readLoginCallback, renderAutoSubmitPage } from "../src/formPost.ts";
import { RegularRpClient, LoginError, type RegularRpOperations } from "../src/client.ts";
import type { DnsResolver } from "../src/dns.ts";
import { parseIdentityInput } from "../src/identityInput.ts";
import type { PendingLogin, PendingLoginStore } from "../src/pending.ts";

const NOW = new Date("2026-08-27T12:00:00Z");

class RecordingStore implements PendingLoginStore {
  login?: PendingLogin;
  latest?: PendingLogin;
  async save(login: PendingLogin): Promise<void> {
    this.login = structuredClone(login);
    this.latest = structuredClone(login);
  }
  async take(state: string): Promise<PendingLogin | undefined> {
    if (this.login?.state !== state) return undefined;
    const login = this.login;
    this.login = undefined;
    return structuredClone(login);
  }
}

class FakeDns implements DnsResolver {
  async txtLookup(name: string): Promise<string[]> {
    assert.equal(name, "_linkkeys_apis.id.example");
    return ["unrelated=record", "v=lk1 tcp=id.example:4987 https=login.id.example/linkkeys"];
  }
}

function claim(): Claim {
  return {
    claimId: "claim-1",
    userId: "user-1",
    claimType: "email",
    claimValue: new TextEncoder().encode("user@example.com"),
    signatures: [{ domain: "id.example", signedByKeyId: "key-1", signature: new Uint8Array(64) }],
    attestedAt: NOW,
    createdAt: NOW,
  };
}

function operations(store: RecordingStore, changes: Partial<IdentityAssertion> = {}, infoChanges: Partial<UserInfo> = {}): RegularRpOperations {
  return {
    async signRequest() { return { signedRequest: "signed-request" }; },
    async decryptToken() { return { signedAssertion: "signed-assertion" }; },
    async verifyAssertion() {
      const assertion: IdentityAssertion = {
        userId: "user-1",
        domain: "id.example",
        audience: "app.example",
        nonce: store.latest!.nonce,
        issuedAt: NOW,
        expiresAt: new Date(NOW.getTime() + 5 * 60_000),
        authorizedClaims: ["email"],
        displayName: "Alice",
        application: { subjectUserId: "app-account-1", subjectDomain: "app.example", applicationId: "grafana" },
        ...changes,
      };
      return { assertion, verified: true };
    },
    async userinfoFetch() {
      return {
        userId: "user-1",
        domain: "id.example",
        displayName: "Alice",
        claims: [claim()],
        ...infoChanges,
      };
    },
  };
}

function client(store: RecordingStore, changes: Partial<IdentityAssertion> = {}, infoChanges: Partial<UserInfo> = {}): RegularRpClient {
  return new RegularRpClient({
    rpDomain: "app.example",
    pendingStore: store,
    rpOperations: operations(store, changes, infoChanges),
    dnsResolver: new FakeDns(),
    now: () => new Date(NOW),
    stateFactory: () => "state-1",
    claimVerifier: async (claims) => claims.map((value) => ({ claim: value, signingDomains: ["id.example"] })),
  });
}

test("begin and complete a login through the high-level API", async () => {
  const store = new RecordingStore();
  const sdk = client(store);
  const begun = await sdk.beginLogin({
    identity: "Alice.Tag+dev@ID.Example",
    callbackUrl: "https://auth.app.example/callback?return=%2Faccount",
    sessionBinding: "browser-session-1",
    requestedClaims: {
      required: [{ claimType: "email", datatype: "text" }],
      optional: [],
    },
  });

  const redirect = new URL(begun.redirectUrl);
  assert.equal(redirect.origin, "https://login.id.example");
  assert.equal(redirect.pathname, "/linkkeys/auth/authorize");
  assert.equal(redirect.searchParams.get("username"), "Alice.Tag+dev");
  assert.equal(redirect.searchParams.get("relying_party"), "app.example");
  assert.equal(redirect.searchParams.get("signed_request"), "signed-request");
  assert.equal(new URL(redirect.searchParams.get("callback_url")!).searchParams.get("lk_state"), "state-1");

  // The form POST carries the same signed request, in the body.
  assert.equal(begun.form.method, "POST");
  assert.equal(begun.form.action, "https://login.id.example/linkkeys/auth/authorize");
  assert.deepEqual(begun.form.fields, { signed_request: "signed-request", username: "Alice.Tag+dev" });

  // The IDP posts the token to the signed callback URL (with lk_state).
  const callbackUrl = redirect.searchParams.get("callback_url")!;
  const callback = readLoginCallback({ url: callbackUrl, body: "encrypted_token=encrypted-token" });
  assert.deepEqual(callback, { state: "state-1", encryptedToken: "encrypted-token" });

  const completed = await sdk.completeLogin({ ...callback, sessionBinding: "browser-session-1" });
  assert.equal(completed.userId, "user-1");
  assert.equal(completed.domain, "id.example");
  assert.deepEqual(completed.claims[0]!.signingDomains, ["id.example"]);

  await assert.rejects(
    sdk.completeLogin({ state: begun.state, encryptedToken: "encrypted-token", sessionBinding: "browser-session-1" }),
    (error: unknown) => error instanceof LoginError && error.code === "missing-state",
  );
});

test("accepts an HTTPS callback on another domain and passes the application id", async () => {
  const sent: RpSignRequest[] = [];
  const store = new RecordingStore();
  const sdk = new RegularRpClient({
    rpDomain: "app.example",
    pendingStore: store,
    rpOperations: {
      ...operations(store),
      async signRequest(request: RpSignRequest) {
        sent.push(request);
        return { signedRequest: "signed-request" };
      },
    },
    dnsResolver: new FakeDns(),
    now: () => new Date(NOW),
    stateFactory: () => "state-1",
  });
  await sdk.beginLogin({
    identity: "id.example",
    callbackUrl: "https://grafana.other.test/callback",
    sessionBinding: "browser-session-1",
  });
  assert.equal(new URL(sent[0]!.callbackUrl).hostname, "grafana.other.test");
});

test("rejects a callback that is not HTTPS", async () => {
  const sdk = client(new RecordingStore());
  await assert.rejects(
    sdk.beginLogin({ identity: "id.example", callbackUrl: "http://app.example/callback", sessionBinding: "browser-session-1" }),
    (error: unknown) => error instanceof LoginError && error.code === "invalid-callback",
  );
});

test("rejects a callback from a different application session", async () => {
  const store = new RecordingStore();
  const sdk = client(store);
  const begun = await sdk.beginLogin({
    identity: "id.example",
    callbackUrl: "https://app.example/callback",
    sessionBinding: "browser-session-1",
  });
  await assert.rejects(
    sdk.completeLogin({ state: begun.state, encryptedToken: "token", sessionBinding: "browser-session-2" }),
    (error: unknown) => error instanceof LoginError && error.code === "session-mismatch",
  );
});

test("rejects missing required and over-released claims", async () => {
  const missingStore = new RecordingStore();
  const missingSdk = client(missingStore, { authorizedClaims: [] }, { claims: [] });
  const missing = await missingSdk.beginLogin({
    identity: "id.example",
    callbackUrl: "https://app.example/callback",
    sessionBinding: "browser-session-1",
    requestedClaims: { required: [{ claimType: "email", datatype: "text" }], optional: [] },
  });
  await assert.rejects(
    missingSdk.completeLogin({ state: missing.state, encryptedToken: "token", sessionBinding: "browser-session-1" }),
    (error: unknown) => error instanceof LoginError && error.code === "required-claim-missing",
  );

  const extraStore = new RecordingStore();
  const extraSdk = client(extraStore, { authorizedClaims: [] });
  const extra = await extraSdk.beginLogin({ identity: "id.example", callbackUrl: "https://app.example/callback", sessionBinding: "browser-session-1" });
  await assert.rejects(
    extraSdk.completeLogin({ state: extra.state, encryptedToken: "token", sessionBinding: "browser-session-1" }),
    (error: unknown) => error instanceof LoginError && error.code === "unauthorized-claim",
  );
});

test("parses full identities and development domains", () => {
  assert.deepEqual(parseIdentityInput(" Alice.Tag+dev@ID.Example "), { username: "Alice.Tag+dev", domain: "id.example" });
  assert.deepEqual(parseIdentityInput("localhost:8443"), { username: undefined, domain: "localhost:8443" });
  for (const value of ["alice", "alice@@example.com", "https://example.com", "example.com:0"]) {
    assert.throws(() => parseIdentityInput(value));
  }
});

test("browser helper asks only the application backend and redirects", async () => {
  const calls: string[] = [];
  const fakeFetch = (async (url: string | URL | Request) => {
    calls.push(String(url));
    return new Response(JSON.stringify({ redirectUrl: "https://id.example/auth/authorize?x=1" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
  assert.equal(
    await requestLoginRedirect({ backendUrl: "/api/linkkeys/login", identity: "id.example", fetch: fakeFetch }),
    "https://id.example/auth/authorize?x=1",
  );
  let destination = "";
  await startLinkKeysLogin({
    backendUrl: "/api/linkkeys/login",
    identity: "id.example",
    fetch: fakeFetch,
    navigate: (url) => { destination = url; },
  });
  assert.deepEqual(calls, ["/api/linkkeys/login", "/api/linkkeys/login"]);
  assert.equal(destination, "https://id.example/auth/authorize?x=1");
});

test("high-level calls pass cancellation to every backend operation", async () => {
  const store = new RecordingStore();
  const base = operations(store);
  const seen: Array<AbortSignal | undefined> = [];
  const wrapped: RegularRpOperations = {
    signRequest: (request, options) => {
      seen.push(options?.signal);
      return base.signRequest(request, options);
    },
    decryptToken: (request, options) => {
      seen.push(options?.signal);
      return base.decryptToken(request, options);
    },
    verifyAssertion: (request, options) => {
      seen.push(options?.signal);
      return base.verifyAssertion(request, options);
    },
    userinfoFetch: (request, options) => {
      seen.push(options?.signal);
      return base.userinfoFetch(request, options);
    },
  };
  const sdk = new RegularRpClient({
    rpDomain: "app.example",
    pendingStore: store,
    rpOperations: wrapped,
    dnsResolver: new FakeDns(),
    now: () => new Date(NOW),
    stateFactory: () => "state-with-signal",
    claimVerifier: async (claims, _domain, _now, signal) => {
      seen.push(signal);
      return claims.map((value) => ({ claim: value, signingDomains: ["id.example"] }));
    },
  });
  const controller = new AbortController();
  const begun = await sdk.beginLogin({
    identity: "id.example",
    callbackUrl: "https://app.example/callback",
    sessionBinding: "browser-session-1",
    signal: controller.signal,
  });
  await sdk.completeLogin({
    state: begun.state,
    encryptedToken: "encrypted-token",
    sessionBinding: "browser-session-1",
    signal: controller.signal,
  });
  assert.equal(seen.length, 5);
  assert.ok(seen.every((signal) => signal === controller.signal));
});

test("a callback canceled before work starts does not consume pending state", async () => {
  const store = new RecordingStore();
  const sdk = client(store);
  const begun = await sdk.beginLogin({
    identity: "id.example",
    callbackUrl: "https://app.example/callback",
    sessionBinding: "browser-session-1",
  });
  const controller = new AbortController();
  const reason = new Error("application request ended");
  controller.abort(reason);
  await assert.rejects(
    sdk.completeLogin({
      state: begun.state,
      encryptedToken: "encrypted-token",
      sessionBinding: "browser-session-1",
      signal: controller.signal,
    }),
    (error: unknown) => error === reason,
  );
  const completed = await sdk.completeLogin({
    state: begun.state,
    encryptedToken: "encrypted-token",
    sessionBinding: "browser-session-1",
  });
  assert.equal(completed.userId, "user-1");
});

test("readLoginCallback: POST body first, GET query for one release, refusals", () => {
  const url = "https://app.example/callback?return=%2F&lk_state=s-1";
  assert.deepEqual(readLoginCallback({ url, body: new URLSearchParams({ encrypted_token: "from-body" }) }), {
    state: "s-1",
    encryptedToken: "from-body",
  });
  assert.deepEqual(readLoginCallback({ url: `${url}&encrypted_token=from-query`, body: "encrypted_token=from-body" }).encryptedToken, "from-body");
  assert.deepEqual(readLoginCallback({ url: `${url}&encrypted_token=from-query` }).encryptedToken, "from-query");
  assert.throws(() => readLoginCallback({ url, body: "" }), FormPostError);
  assert.throws(() => readLoginCallback({ url: "https://app.example/callback", body: "encrypted_token=t" }), FormPostError);
  assert.throws(() => readLoginCallback({ url: "not a url" }), FormPostError);
});

test("renderAutoSubmitPage escapes values, sets the nonce, and refuses a non-HTTPS action", () => {
  const form: BrowserFormPost = {
    action: "https://id.example/auth/authorize",
    method: "POST",
    fields: { signed_request: "a\"><script>x</script>", username: "alice" },
  };
  const page = renderAutoSubmitPage(form, { scriptNonce: "n0nce", continueLabel: "Weiter" });
  assert.match(page, /<form id="linkkeys-handoff" method="post" action="https:\/\/id\.example\/auth\/authorize">/);
  assert.ok(page.includes('value="a&quot;&gt;&lt;script&gt;x&lt;/script&gt;"'));
  assert.ok(!page.includes("<script>x"));
  assert.ok(page.includes('<script nonce="n0nce">'));
  assert.ok(page.includes("<button type=\"submit\">Weiter</button>"));
  assert.throws(() => renderAutoSubmitPage({ ...form, action: "javascript:alert(1)" }), FormPostError);
  assert.throws(() => renderAutoSubmitPage({ ...form, action: "http://id.example/auth/authorize" }), FormPostError);
});

test("browser helper submits the IDP form that the backend returns", async () => {
  const form: BrowserFormPost = {
    action: "https://id.example/auth/authorize",
    method: "POST",
    fields: { signed_request: "x".repeat(12_000), username: "alice" },
  };
  const fakeFetch = (async () => new Response(JSON.stringify({ form }), {
    status: 200,
    headers: { "content-type": "application/json" },
  })) as typeof fetch;
  assert.deepEqual(await requestLoginHandoff({ backendUrl: "/api/login", identity: "alice@id.example", fetch: fakeFetch }), {
    kind: "form",
    form,
  });
  await assert.rejects(
    requestLoginRedirect({ backendUrl: "/api/login", identity: "alice@id.example", fetch: fakeFetch }),
    /use startLinkKeysLogin/,
  );
  let submitted: BrowserFormPost | undefined;
  let navigated = false;
  await startLinkKeysLogin({
    backendUrl: "/api/login",
    identity: "alice@id.example",
    fetch: fakeFetch,
    submitForm: (f) => { submitted = f; },
    navigate: () => { navigated = true; },
  });
  assert.deepEqual(submitted, form);
  assert.equal(navigated, false);

  const badFetch = (async () => new Response(JSON.stringify({ form: { ...form, action: "http://id.example/" } }), {
    status: 200,
  })) as typeof fetch;
  await assert.rejects(
    requestLoginHandoff({ backendUrl: "/api/login", identity: "alice@id.example", fetch: badFetch }),
    /form is invalid/,
  );
});
