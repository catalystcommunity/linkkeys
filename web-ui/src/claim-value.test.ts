// @vitest-environment happy-dom
import { beforeAll, describe, expect, it } from "vitest";
import { defineControls } from "@catalystcommunity/controls";
import { defineElements } from "@catalystcommunity/base-components";
import { DateTimePicker } from "./date-picker";
import { AccountKind, ApplicationClaimSetter, ClaimValueType } from "./generated/types.gen";
import { CsilTransportError } from "./transport";
import { t, useCatalog } from "./i18n";
import { ClaimValueInput, claimValueText, encodeClaimValue } from "./claim-value";
import { activeHumanAccount, applicationClaimFailure, groupApplicationClaims, holdsApplicationClaims, humanAccountKind, ownerSettableTypes, shortKeyId } from "./ui-logic";

beforeAll(() => {
  defineControls();
  defineElements({ "date-time-picker": DateTimePicker });
});

describe("claim value bytes", () => {
  it("sends the UTF-8 text of the value, as for user claims", () => {
    expect(encodeClaimValue("true")).toEqual(new Uint8Array([0x74, 0x72, 0x75, 0x65]));
    expect(encodeClaimValue("2027-05-01")).toEqual(new TextEncoder().encode("2027-05-01"));
    expect(claimValueText(encodeClaimValue("Grüße"))).toBe("Grüße");
  });

  it("shows a note for bytes that are not UTF-8 text", () => {
    expect(claimValueText(new Uint8Array([0xff, 0xfe]))).toBe(t("app.account.binary_value"));
  });
});

describe("claim value control", () => {
  function mount(): { input: ClaimValueInput; form: HTMLFormElement } {
    const input = new ClaimValueInput("Value", "value");
    const form = document.createElement("form");
    form.append(input.anchor);
    document.body.append(form);
    return { input, form };
  }

  it("clears application claim controls without restoring a carried value", () => {
    const { input, form } = mount();
    input.setType(ClaimValueType.BOOL, 5, true);
    form.querySelector<ZestComboBox>("combo-box")!.value = "true";
    input.setType(ClaimValueType.TEXT, 10, false);
    const text = form.querySelector<ZestTextField>("text-field")!;
    expect(text.value).toBe("true");
    text.field.dispatchEvent(new Event("change"));
    input.clear();
    expect(text.touched).toBe(false);
    expect(input.value).toBe("");
    input.setType(ClaimValueType.DATE, 10, true);
    const date = form.querySelector<ZestDateTimePicker>("date-time-picker")!;
    expect(date.required).toBe(true);
    expect(date.input.hasAttribute("aria-invalid")).toBe(false);
    date.dispatchEvent(new Event("invalid"));
    expect(date.input.getAttribute("aria-invalid")).toBe("true");
    date.value = "2026-11-01";
    input.clear();
    expect(input.value).toBe("");
    expect(date.input.hasAttribute("aria-invalid")).toBe(false);
    form.remove();
    document.body.append(form);
    expect(date.input.isConnected).toBe(true);
    expect(date.input.hasAttribute("aria-invalid")).toBe(false);
    expect(date.validationProblem).toBe("value-missing");
    input.setType(ClaimValueType.BOOL, 5, true);
    form.querySelector<ZestComboBox>("combo-box")!.value = "false";
    input.clear();
    expect(input.value).toBe("");
  });

  it("uses a yes/no box for a bool, a date picker for a date, and number rules for an int", () => {
    const { input, form } = mount();
    input.setType(ClaimValueType.BOOL, 5, true);
    const box = form.querySelector<ZestComboBox>("combo-box")!;
    expect(box.options.map((option) => (option as { value: string }).value)).toEqual(["", "true", "false"]);
    box.value = "true";
    expect(input.value).toBe("true");
    input.setType(ClaimValueType.DATE, 10, true);
    expect(form.querySelector("combo-box")).toBeNull();
    expect(form.querySelector('date-time-picker[mode="date"]')).not.toBeNull();
    input.setType(ClaimValueType.INT, 8, true);
    const field = form.querySelector<ZestTextField>("text-field")!;
    expect(field.getAttribute("inputmode")).toBe("numeric");
    expect(field.getAttribute("pattern")).toBe("-?[0-9]+");
    expect(field.getAttribute("maxlength")).toBe("8");
  });

  it("keeps the typed text for the same kind of value unless told to clear", () => {
    const { input, form } = mount();
    input.setType(ClaimValueType.TEXT, 10, true);
    form.querySelector<ZestTextField>("text-field")!.value = "kept";
    input.setType(ClaimValueType.URL, 100, false);
    expect(input.value).toBe("kept");
    expect(form.querySelector<ZestTextField>("text-field")!.getAttribute("maxlength")).toBe("100");
    input.setType(ClaimValueType.URL, 100, true);
    expect(input.value).toBe("");
  });
});

describe("account kinds", () => {
  const human = { kind: AccountKind.HUMAN, isActive: true };
  const administrator = { ...human, isAdminAccount: true };

  it("gives devices and own application details only to a human account", () => {
    expect(activeHumanAccount(human)).toBe(true);
    expect(activeHumanAccount({ ...human, isAdminAccount: false })).toBe(true);
    expect(activeHumanAccount(administrator)).toBe(false);
    expect(activeHumanAccount({ kind: AccountKind.APPLICATION, applicationId: "app", isActive: true })).toBe(false);
    expect(activeHumanAccount({ ...human, isActive: false })).toBe(false);
    expect(activeHumanAccount(undefined)).toBe(false);
  });

  it("lets an application account with an id hold application claims", () => {
    expect(holdsApplicationClaims({ kind: AccountKind.APPLICATION, applicationId: "app", isActive: true })).toBe(true);
    expect(holdsApplicationClaims({ kind: AccountKind.APPLICATION, isActive: true })).toBe(false);
    expect(holdsApplicationClaims(administrator)).toBe(false);
    expect(holdsApplicationClaims(human)).toBe(true);
  });

  it("keeps the admin blocks of a disabled account, by its kind", () => {
    expect(humanAccountKind({ ...human, isActive: false })).toBe(true);
    expect(humanAccountKind(administrator)).toBe(false);
    expect(humanAccountKind({ kind: AccountKind.APPLICATION, applicationId: "app" })).toBe(false);
    expect(holdsApplicationClaims({ ...human, isActive: false })).toBe(true);
    expect(holdsApplicationClaims({ kind: AccountKind.APPLICATION, applicationId: "app", isActive: false })).toBe(true);
    expect(holdsApplicationClaims({ ...administrator, isActive: false })).toBe(false);
  });
});

describe("devices and application claims", () => {
  it("shortens a key fingerprint", () => {
    expect(shortKeyId("0123456789abcdef0123")).toBe("0123456789abcdef…");
    expect(shortKeyId("abc")).toBe("abc");
  });

  it("takes the shortened form from the catalog", () => {
    useCatalog({ locale: "en-XA", messages: { "app.common.shortened": "[{text}...]" } });
    try {
      expect(shortKeyId("0123456789abcdef0123")).toBe("[0123456789abcdef...]");
    } finally {
      useCatalog({ locale: "en-US", messages: {} });
    }
  });

  it("groups claims by application id in name order", () => {
    const claim = (applicationId: string, claimType: string) => ({ application: { applicationId }, claimType });
    const groups = groupApplicationClaims([claim("zeta", "b"), claim("alpha", "z"), claim("zeta", "a")]);
    expect(groups.map((group) => [group.applicationId, group.claims.map((entry) => entry.claimType)])).toEqual([["alpha", ["z"]], ["zeta", ["a", "b"]]]);
  });

  it("keeps only the types that the account sets itself", () => {
    const types = [{ claimType: "a", setBy: ApplicationClaimSetter.ADMINISTRATOR }, { claimType: "b", setBy: ApplicationClaimSetter.ACCOUNT_OWNER }];
    expect(ownerSettableTypes(types).map((type) => type.claimType)).toEqual(["b"]);
  });

  it("explains an application that the account did not enroll", () => {
    expect(applicationClaimFailure(new CsilTransportError(2, "no such application for this account"), "fallback")).toBe(t("app.app_claims.not_enrolled"));
    expect(applicationClaimFailure(new CsilTransportError(2, "other"), "fallback")).toBe("fallback");
  });
});
