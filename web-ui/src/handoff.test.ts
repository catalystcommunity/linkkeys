// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from "vitest";
import { actAsHandoff, entryRequest, returnToApplication, takePageHandoff } from "./ui-logic";

function addBlock(text: string): void {
  const block = document.createElement("script");
  block.type = "application/json";
  block.id = "linkkeys-handoff";
  block.textContent = text;
  document.head.append(block);
}

afterEach(() => {
  document.getElementById("linkkeys-handoff")?.remove();
  entryRequest("");
  vi.restoreAllMocks();
  document.body.replaceChildren();
});

describe("POST entry hand-off", () => {
  it("gives the path and keeps the request for one gateway page", () => {
    addBlock(JSON.stringify({ path: "/app/act-as", request: "from-page" }));
    expect(takePageHandoff(document)).toBe("/app/act-as");
    expect(actAsHandoff("#request=from-fragment", true)).toEqual({ signedRequest: "from-page", path: "/app/act-as/consent" });
    // Used one time: the next entry reads the fragment again.
    expect(entryRequest("#request=from-fragment")).toBe("from-fragment");
  });

  it("ignores a page with no block, a bad block, or a path outside the app", () => {
    expect(takePageHandoff(document)).toBeUndefined();
    for (const text of ["not json", JSON.stringify({ path: "https://evil.test/", request: "r" }), JSON.stringify({ path: "/app/x" })]) {
      addBlock(text);
      expect(takePageHandoff(document)).toBeUndefined();
      expect(document.getElementById("linkkeys-handoff")).toBeNull();
    }
    expect(entryRequest("")).toBeNull();
  });
});

describe("return to the application", () => {
  it("posts the callback URL and the token to /auth/return in a hidden form", () => {
    const submit = vi.spyOn(HTMLFormElement.prototype, "submit").mockImplementation(() => {});
    returnToApplication("https://app.test/cb?x=1", "sealed");
    expect(submit).toHaveBeenCalledTimes(1);
    const form = submit.mock.contexts[0] as HTMLFormElement;
    expect(form.isConnected).toBe(true);
    expect(form.hidden).toBe(true);
    expect(form.method).toBe("post");
    expect(new URL(form.action).pathname).toBe("/auth/return");
    const fields = [...form.querySelectorAll("input")].map((input) => [input.type, input.name, input.value]);
    expect(fields).toEqual([["hidden", "callback_url", "https://app.test/cb?x=1"], ["hidden", "encrypted_token", "sealed"]]);
  });
});
