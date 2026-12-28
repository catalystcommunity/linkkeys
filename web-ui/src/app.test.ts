// @vitest-environment happy-dom
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { defineControls } from "@catalystcommunity/controls";
import { LinkKeysApp } from "./app";
import type { BrowserSessionInfo, GetUiConfigurationResponse } from "./generated/types.gen";
import { t } from "./i18n";
import { api } from "./transport";

beforeAll(() => defineControls());
afterEach(() => {
  vi.restoreAllMocks();
  document.body.replaceChildren();
});

async function openTrust(role: "guest" | "member" | "admin", enabled = true) {
  history.replaceState({}, "", "/app/trust");
  const configuration = {
    domain: "example.test",
    display: { siteName: "LinkKeys" },
    capabilities: ["password_login", ...(enabled ? ["trust_administration"] : [])],
    extensions: [],
  } as unknown as GetUiConfigurationResponse;
  const session = { issuedAt: new Date(), user: { id: "user" } } as BrowserSessionInfo;
  vi.spyOn(api.session, "getCurrent").mockResolvedValue(role === "guest" ? {} : { session });
  vi.spyOn(api.admin, "checkPermission").mockResolvedValue({ allowed: role === "admin" });
  const graph = vi.spyOn(api.trustAdministration, "graph").mockResolvedValue({
    revision: 0, policy: { accounts: [], domains: [] }, seeds: [], edges: [], trusted: [], excluded: [], decisions: [],
  });
  const root = document.createElement("div");
  document.body.append(root);
  await new LinkKeysApp(configuration, root).start();
  expect(root.textContent).not.toContain(t("app.loading.body"));
  return { root, graph };
}

it("asks for sign-in on a direct trust link", async () => {
  const { root, graph } = await openTrust("guest");
  expect(root.querySelector("#login-form")).not.toBeNull();
  expect(graph).not.toHaveBeenCalled();
});

it("explains why a personal account cannot open the graph", async () => {
  const { root, graph } = await openTrust("member");
  expect(root.textContent).toContain(t("app.admin.unavailable_body"));
  expect(graph).not.toHaveBeenCalled();
});

it("opens the graph for an administrator", async () => {
  const { root, graph } = await openTrust("admin");
  expect(graph).toHaveBeenCalledOnce();
  expect(root.querySelector("linkkeys-graph-page")).not.toBeNull();
});

it("finishes routing when the domain disables the trust page", async () => {
  const { root, graph } = await openTrust("admin", false);
  expect(root.textContent).toContain(t("app.not_found.title"));
  expect(graph).not.toHaveBeenCalled();
});
