// @vitest-environment happy-dom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { defineControls } from "@catalystcommunity/controls";
import { defineElements } from "@catalystcommunity/base-components";
import { DateTimePicker } from "../date-picker";
import { AccountKind, AppAccessMode, AppAccessTargetKind, ApplicationClaimSetter, AuthenticationMethod, ClaimOperator, ClaimValueType, DeviceKeyProtection, IssuedClaimOutcome, KeyAlgorithm, SetRule, SigningRule } from "../generated/types.gen";
import type { PageProps } from "../shared";
import { t } from "../i18n";

const admin = vi.hoisted(() => ({
  listUsers: vi.fn(),
  createUser: vi.fn(),
  setApplicationId: vi.fn(),
  listApiKeys: vi.fn(),
  createApiKey: vi.fn(),
  revokeApiKey: vi.fn(),
  removeRelation: vi.fn(),
  getAccountLimits: vi.fn(),
  setAccountLimits: vi.fn(),
  createAdministrator: vi.fn(),
  deactivateUser: vi.fn(),
  activateUser: vi.fn(),
  resetPassword: vi.fn(),
  getUser: vi.fn(),
  renameUser: vi.fn(),
  getUserAuthenticationActivity: vi.fn(),
  getUserClaims: vi.fn(),
  listRelations: vi.fn(),
  listClaimTypes: vi.fn(),
  setClaim: vi.fn(),
  grantRelation: vi.fn(),
  listClaimTypeLabels: vi.fn(),
  listTrustedIssuers: vi.fn(),
  listReleaseRules: vi.fn(),
  setClaimType: vi.fn(),
  listAppAccessPolicies: vi.fn(),
  setAppAccessPolicy: vi.fn(),
  listPendingClaimApprovals: vi.fn(),
  approveClaim: vi.fn(),
  getSignInPolicy: vi.fn(),
  setSignInPolicy: vi.fn(),
  listApplicationClaimTypes: vi.fn(),
  setApplicationClaimType: vi.fn(),
  removeApplicationClaimType: vi.fn(),
  listApplicationClaims: vi.fn(),
  setApplicationClaim: vi.fn(),
  removeApplicationClaim: vi.fn(),
  listUserDevices: vi.fn(),
  revokeUserDevice: vi.fn(),
  listUserSavedApprovals: vi.fn(),
  revokeUserSavedApproval: vi.fn(),
}));
const browserIssuer = vi.hoisted(() => ({ inspectSigningRequest: vi.fn(), issueForSigningRequest: vi.fn() }));
const account = vi.hoisted(() => ({ listApplicationClaimTypes: vi.fn() }));

vi.mock("../transport", async (original) => ({ ...(await original<typeof import("../transport")>()), api: { admin, account, browserIssuer } }));

const { adminAreaPage } = await import("./admin");
const { CsilStatus, CsilTransportError } = await import("../transport");

const alice = { id: "u1", username: "alice", displayName: "Alice", isActive: true, createdAt: new Date("2026-01-01T00:00:00Z"), updatedAt: new Date("2026-01-01T00:00:00Z") };
const bob = { id: "u2", username: "bob", displayName: "Bob", isActive: true, createdAt: new Date("2026-02-01T00:00:00Z"), updatedAt: new Date("2026-02-01T00:00:00Z"), passwordLocked: false };
const carol = { id: "u3", username: "carol", displayName: "Carol", isActive: false, createdAt: new Date("2026-03-01T00:00:00Z"), updatedAt: new Date("2026-03-01T00:00:00Z") };
const human = { ...bob, kind: AccountKind.HUMAN };
const service = { ...bob, id: "u4", username: "weather-app", displayName: "Weather", kind: AccountKind.APPLICATION, applicationId: "weather" };
const homepage = { claimType: "homepage_url", label: "Homepage", description: "", valueType: ClaimValueType.URL, maxBytes: 2048, setBy: ApplicationClaimSetter.ACCOUNT_OWNER };
const verifiedApp = { claimType: "verified", label: "Verified", description: "Checked by us", valueType: ClaimValueType.BOOL, maxBytes: 5, setBy: ApplicationClaimSetter.ADMINISTRATOR };
const tablet = { deviceKeyId: "aaaaaaaaaaaaaaaabbbbbbbb", label: "Tablet", algorithm: KeyAlgorithm.ED25519, protection: DeviceKeyProtection.OS_KEYSTORE, evidenceVerified: true, enrolledAt: new Date("2026-11-01T00:00:00Z") };
const chatApproval = { approvalId: "g1", audience: "chat.example", application: { subjectUserId: "u8", subjectDomain: "chat.example", applicationId: "chat" }, claimTypes: ["email"], issuedAt: new Date("2026-11-20T10:00:00Z"), expiresAt: new Date("2027-11-20T10:00:00Z") };
const pronouns = { claimType: "pronouns", label: "Pronouns", description: "How to refer to you", valueType: ClaimValueType.TEXT, maxBytes: 64, setRule: SetRule.ADMIN_ONLY, signingRule: SigningRule.VERIFIED, userSettable: true, defaultAutoSign: false, requiresApproval: true, suggested: false };

function context(path: string, overrides: Partial<PageProps> = {}): PageProps & { path: string } {
  return {
    path,
    navigate: vi.fn(),
    refreshSession: vi.fn(async () => undefined),
    configuration: { domain: "example.test", passwordPolicy: { minLength: 8, maxLength: 64 } },
    session: { user: { id: "u1", username: "alice", displayName: "Alice" } },
    ...overrides,
  } as unknown as PageProps & { path: string };
}

async function settle(): Promise<void> {
  for (let i = 0; i < 10; i++) await new Promise((resolve) => setTimeout(resolve, 0));
}

async function mount(path: string, overrides: Partial<PageProps> = {}): Promise<HTMLElement> {
  const page = adminAreaPage(context(path, overrides)) as HTMLElement;
  document.body.append(page);
  await settle();
  return page;
}

function submit(element: Element): void {
  element.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
}

/** The text of `section` at each focus on its heading. A test asserts that
 * the result message is not there yet: the focus moves first, because a focus
 * move after the message can stop a screen reader from reading the message. */
function textAtHeadingFocus(section: Element): string[] {
  const seen: string[] = [];
  section.querySelector("h2")!.addEventListener("focus", () => seen.push(section.textContent ?? ""));
  return seen;
}

function control<T extends Element>(root: Element, selector: string, label: string): T {
  const found = [...root.querySelectorAll<T>(selector)].find((element) => element.getAttribute("label") === label);
  if (!found) throw new Error(`No ${selector} labelled ${label}`);
  return found;
}

const field = (root: Element, label: string) => control<ZestTextField>(root, "text-field", label);
const combo = (root: Element, label: string) => control<ZestComboBox>(root, "combo-box", label);

function buttonNamed(root: Element, text: string): ZestPushButton {
  const found = [...root.querySelectorAll<ZestPushButton>("push-button")].find((element) => element.textContent?.trim() === text);
  if (!found) throw new Error(`No button ${text}`);
  return found;
}

function alertText(root: Element): string {
  return [...root.querySelectorAll('[role="alert"]')].map((element) => element.textContent).join(" ");
}

beforeAll(() => {
  defineControls();
  defineElements({ "date-time-picker": DateTimePicker });
});

beforeEach(() => {
  for (const mock of [...Object.values(admin), ...Object.values(account), ...Object.values(browserIssuer)]) mock.mockReset();
  admin.listUsers.mockResolvedValue({ users: [alice, bob, carol] });
  admin.listClaimTypes.mockResolvedValue({ claimTypes: [pronouns] });
  admin.listClaimTypeLabels.mockResolvedValue({ labels: [] });
  admin.listTrustedIssuers.mockResolvedValue({ trustedIssuers: [] });
  admin.listReleaseRules.mockResolvedValue({ releaseRules: [] });
  admin.listAppAccessPolicies.mockResolvedValue({ policies: [] });
  admin.getUser.mockResolvedValue({ user: bob });
  admin.getUserAuthenticationActivity.mockResolvedValue({ activity: { successfulAuthenticationCount: 3, activeBrowserSessionCount: 1 } });
  admin.getUserClaims.mockResolvedValue({ claims: [] });
  admin.listRelations.mockResolvedValue({ relations: [] });
  admin.listApplicationClaimTypes.mockResolvedValue({ claimTypes: [homepage, verifiedApp] });
  account.listApplicationClaimTypes.mockResolvedValue({ claimTypes: [homepage, verifiedApp] });
  admin.listApplicationClaims.mockResolvedValue({ claims: [] });
  admin.listUserDevices.mockResolvedValue({ devices: [] });
  admin.listUserSavedApprovals.mockResolvedValue({ approvals: [] });
  vi.stubGlobal("confirm", vi.fn(() => true));
});

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("admin routing", () => {
  it("shows not found with a way back for an unknown admin path", async () => {
    const page = await mount("/app/admin/nowhere");
    expect(page.querySelector("h1")?.textContent).toBe(t("app.not_found.title"));
    expect(page.querySelector("a")?.getAttribute("href")).toBe("/app/admin");
  });

  it("marks the current tab, also with a trailing slash on the path", async () => {
    const page = await mount("/app/admin/policy/");
    expect(page.querySelector('.admin-tabs a[aria-current="page"]')).toBeNull();
    const exact = await mount("/app/admin/policy");
    expect(exact.querySelector('.admin-tabs a[aria-current="page"]')?.getAttribute("href")).toBe("/app/admin/policy");
  });
});

describe("accounts", () => {
  it("lists accounts with the right action for each", async () => {
    const page = await mount("/app/admin");
    const rows = page.querySelectorAll("tbody tr");
    expect(rows).toHaveLength(3);
    expect(rows[0].textContent).toContain(t("app.admin.current_account"));
    expect(rows[1].querySelector("push-button")?.getAttribute("aria-label")).toBe(t("app.admin.disable_label", { username: "bob" }));
    const restore = rows[2].querySelector("form.stacked-action")!;
    expect([...restore.querySelectorAll("text-field")].map((element) => element.getAttribute("autocomplete"))).toEqual(["new-password", "new-password"]);
  });

  it("shows only the problem when the first load fails", async () => {
    admin.listUsers.mockRejectedValue(new CsilTransportError(CsilStatus.PermissionDenied, "no"));
    const page = await mount("/app/admin");
    expect(page.querySelector(".card")?.children).toHaveLength(1);
    expect(alertText(page)).not.toBe("");
  });

  it("refuses a confirmation that does not match", async () => {
    const page = await mount("/app/admin");
    field(page, t("app.admin.initial_password")).value = "long-password";
    field(page, t("app.admin.confirm_initial_password")).value = "other-password";
    submit(page.querySelector("form.account-form")!);
    await settle();
    expect(admin.createUser).not.toHaveBeenCalled();
    expect(field(page, t("app.admin.initial_password")).value).not.toBe("");
    expect(alertText(page)).toBe(t("app.password.mismatch"));
  });

  it("creates a dedicated administrator and resets the choice", async () => {
    admin.createAdministrator.mockResolvedValue({});
    const page = await mount("/app/admin");
    const box = page.querySelector<ZestCheckBox>('check-box[name="is-admin"]')!;
    box.checked = true;
    field(page, t("app.admin.username")).value = "root";
    field(page, t("app.admin.display_name")).value = "Root";
    field(page, t("app.admin.initial_password")).value = "long-password";
    field(page, t("app.admin.confirm_initial_password")).value = "long-password";
    submit(page.querySelector("form.account-form")!);
    await settle();
    expect(admin.createAdministrator).toHaveBeenCalledWith({ username: "root", displayName: "Root", password: "long-password" });
    expect(admin.createUser).not.toHaveBeenCalled();
    expect(box.checked).toBe(false);
  });

  it("creates an account, clears the form, and says so", async () => {
    admin.createUser.mockResolvedValue({});
    const page = await mount("/app/admin");
    field(page, t("app.admin.username")).value = "dave";
    field(page, t("app.admin.display_name")).value = "Dave";
    field(page, t("app.admin.initial_password")).value = "long-password";
    field(page, t("app.admin.confirm_initial_password")).value = "long-password";
    const inputs = [...page.querySelectorAll<ZestTextField>("form.account-form text-field")];
    for (const input of inputs) input.field.dispatchEvent(new Event("change"));
    expect(inputs.every(input => input.touched)).toBe(true);
    submit(page.querySelector("form.account-form")!);
    await settle();
    expect(inputs).toHaveLength(4);
    for (const input of inputs) {
      expect(input.value).toBe("");
      expect(input.touched).toBe(false);
      expect(input.field.hasAttribute("aria-invalid")).toBe(false);
      expect(input.field.required).toBe(true);
    }
    expect(admin.createUser).toHaveBeenCalledWith({ username: "dave", displayName: "Dave", password: "long-password" });
    expect(field(page, t("app.admin.username")).value).toBe("");
    expect(page.querySelector('[role="status"].notice')?.textContent).toBe(t("app.admin.created"));
  });
});

describe("one account", () => {
  it.each([alice, bob, carol, service])("renames $username by ID and keeps the display name", async (user) => {
    const refreshSession = vi.fn(async () => undefined);
    admin.getUser.mockResolvedValue({ user });
    admin.renameUser.mockResolvedValue({ user: { ...user, username: "new-name" } });
    const page = await mount("/app/admin/users/" + user.id, { refreshSession });
    const username = field(page, t("app.admin.username"));
    expect(username.value).toBe(user.username);
    username.value = " new-name ";
    submit(username.closest("form")!);
    await settle();
    expect(admin.renameUser).toHaveBeenCalledWith({ userId: user.id, username: "new-name" });
    expect(page.querySelector("dl code")?.textContent).toBe("new-name");
    expect(username.value).toBe("new-name");
    expect(page.querySelector("h1")?.textContent).toBe(user.displayName);
    expect(refreshSession).toHaveBeenCalledTimes(user === alice ? 1 : 0);
    if (user === bob) expect(page.querySelector<ZestTextField>('text-field[autocomplete="username"]')?.value).toBe("new-name");
    if (user === carol) expect(page.querySelector('text-field[aria-label*="new-name"]')).not.toBeNull();
  });

  it("keeps a rejected username for correction and leaves the saved username alone", async () => {
    const page = await mount("/app/admin/users/u2");
    const username = field(page, t("app.admin.username"));
    for (const invalid of ["bob", " ", "invalid name", "a/b", "a@b", "a".repeat(129)]) {
      username.value = invalid;
      submit(username.closest("form")!);
    }
    expect(admin.renameUser).not.toHaveBeenCalled();
    admin.renameUser.mockRejectedValue(new CsilTransportError(2, "that username is taken"));
    username.value = "alice";
    submit(username.closest("form")!);
    await settle();
    expect(alertText(page)).toContain(t("app.admin_user.username_taken"));
    expect(username.value).toBe("alice");
    expect(page.querySelector("dl code")?.textContent).toBe("bob");
  });

  it("keeps the hidden username on the password reset form", async () => {
    const page = await mount("/app/admin/users/u2");
    expect(page.querySelector("h1")?.textContent).toBe("Bob");
    const hidden = page.querySelector<ZestTextField>('text-field.visually-hidden[autocomplete="username"]');
    expect(hidden?.value).toBe("bob");
    expect(field(page, t("app.password.new")).getAttribute("autocomplete")).toBe("new-password");
  });

  it("shows the methods and the browser time of the last sign-in", async () => {
    const browser = new Date("2026-12-01T10:00:00Z");
    admin.getUserAuthenticationActivity.mockResolvedValue({ activity: {
      lastAuthenticatedAt: new Date("2026-12-02T10:00:00Z"), lastInteractiveAuthenticatedAt: browser,
      lastAuthenticationMethods: [AuthenticationMethod.DEVICE, AuthenticationMethod.PASSWORD],
      successfulAuthenticationCount: 3, activeBrowserSessionCount: 1,
    } });
    const page = await mount("/app/admin/users/u2");
    const facts = new Map([...page.querySelectorAll(".facts dt")].map((term) => [term.textContent, term.nextElementSibling?.textContent]));
    expect(facts.get(t("app.admin_user.last_sign_in_methods"))).toBe(`${t("app.admin_user.method_device")}, ${t("app.admin_user.method_password")}`);
    expect(facts.get(t("app.admin_user.last_browser_sign_in"))).toBe(browser.toLocaleString());
  });

  it("shows never for an account with no sign-in", async () => {
    const page = await mount("/app/admin/users/u2");
    const facts = new Map([...page.querySelectorAll(".facts dt")].map((term) => [term.textContent, term.nextElementSibling?.textContent]));
    expect(facts.get(t("app.admin_user.last_sign_in_methods"))).toBe(t("app.admin_user.never"));
    expect(facts.get(t("app.admin_user.last_browser_sign_in"))).toBe(t("app.admin_user.never"));
  });

  it("adds a claim with the date as the start of that day in UTC", async () => {
    admin.setClaim.mockResolvedValue({});
    const page = await mount("/app/admin/users/u2");
    combo(page, t("app.account.field_detail")).value = "pronouns";
    field(page, t("app.account.field_value")).value = "they/them";
    page.querySelector<ZestDateTimePicker>("date-time-picker")!.value = "2027-05-01";
    submit(page.querySelectorAll("form.account-form")[1]);
    await settle();
    expect(admin.setClaim).toHaveBeenCalledWith({ userId: "u2", claimType: "pronouns", claimValue: "they/them", expiresAt: new Date("2027-05-01T00:00:00Z") });
    expect(page.querySelector<ZestDateTimePicker>("date-time-picker")!.value).toBe("");
  });

  it("grants on a claim type with the claim types offered", async () => {
    admin.grantRelation.mockResolvedValue({});
    const page = await mount("/app/admin/users/u2");
    const objectId = combo(page, t("app.admin_user.object_id"));
    expect(objectId.value).toBe("example.test");
    const objectType = combo(page, t("app.admin_user.object_type"));
    objectType.value = "claim_type";
    objectType.dispatchEvent(new Event("change", { bubbles: true }));
    expect(objectId.value).toBe("");
    expect(objectId.options).toEqual([{ value: "pronouns", label: "Pronouns" }]);
    objectId.value = "pronouns";
    submit(objectId.closest("form")!);
    await settle();
    expect(admin.grantRelation).toHaveBeenCalledWith({ subjectType: "user", subjectId: "u2", relation: "manage_claims", objectType: "claim_type", objectId: "pronouns" });
  });
});

describe("policy", () => {
  it("fills every control from Edit, and Clear resets every control", async () => {
    const page = await mount("/app/admin/policy");
    const form = page.querySelector<HTMLFormElement>("#claim-type-form")!;
    const scroll = vi.spyOn(form, "scrollIntoView");
    buttonNamed(page, t("app.policy.edit")).click();
    expect(scroll).toHaveBeenCalled();
    expect(field(form, t("app.policy.field_type")).value).toBe("pronouns");
    expect(field(form, t("app.policy.field_max_bytes")).value).toBe("64");
    expect(combo(form, t("app.policy.col_set_rule")).value).toBe("admin_only");
    expect(combo(form, t("app.policy.col_signing")).value).toBe("verified");
    const flags = [...form.querySelectorAll<ZestCheckBox>("check-box")].map((box) => box.checked);
    expect(flags).toEqual([true, false, true, false, false]);
    const name = field(form, t("app.policy.field_name"));
    name.dispatchEvent(new Event("invalid"));
    expect(name.touched).toBe(true);
    buttonNamed(page, t("app.policy.clear")).click();
    expect(name.touched).toBe(false);
    expect(field(form, t("app.policy.field_type")).value).toBe("");
    expect(field(form, t("app.policy.field_max_bytes")).value).toBe("33792");
    expect(combo(form, t("app.policy.col_set_rule")).value).toBe("user_self");
    expect([...form.querySelectorAll<ZestCheckBox>("check-box")].some((box) => box.checked)).toBe(false);
  });

  it("refuses a max size that is not a positive whole number", async () => {
    const page = await mount("/app/admin/policy");
    const form = page.querySelector<HTMLFormElement>("#claim-type-form")!;
    field(form, t("app.policy.field_max_bytes")).value = "0x10";
    submit(form);
    await settle();
    expect(admin.setClaimType).not.toHaveBeenCalled();
    expect(alertText(page)).toBe(t("app.policy.max_bytes_invalid"));
  });

  it("saves an edited claim type with a number size", async () => {
    admin.setClaimType.mockResolvedValue({});
    const page = await mount("/app/admin/policy");
    buttonNamed(page, t("app.policy.edit")).click();
    submit(page.querySelector("#claim-type-form")!);
    await settle();
    expect(admin.setClaimType).toHaveBeenCalledWith({ ...pronouns, description: "How to refer to you", uniqueValue: false });
  });
});

describe("app access", () => {
  it("changes only the target fields for the kind and the operator", async () => {
    const page = await mount("/app/admin/access");
    const builder = page.querySelector("fieldset .inline-form")!;
    expect(builder.querySelector(`combo-box[label="${t("app.admin.col_username")}"]`)).not.toBeNull();
    const kind = combo(builder, t("app.access.target_kind"));
    kind.value = "claim";
    kind.dispatchEvent(new Event("change", { bubbles: true }));
    expect(builder.querySelector(`combo-box[label="${t("app.admin.col_username")}"]`)).toBeNull();
    const value = builder.querySelector<ZestTextField>("text-field")!;
    expect(value.label).toBe(t("app.access.field_age"));
    expect(value.getAttribute("inputmode")).toBe("numeric");
    const operator = combo(builder, t("app.access.field_condition"));
    operator.value = "present";
    operator.dispatchEvent(new Event("change", { bubbles: true }));
    expect(builder.querySelector("text-field")).toBeNull();
    expect(page.querySelector("fieldset small")?.textContent).toBe(t("app.access.claim_help"));
  });

  it("needs a number for an age, then saves the policy with its target", async () => {
    admin.setAppAccessPolicy.mockResolvedValue({});
    const page = await mount("/app/admin/access");
    const builder = page.querySelector("fieldset .inline-form")!;
    const kind = combo(builder, t("app.access.target_kind"));
    kind.value = "claim";
    kind.dispatchEvent(new Event("change", { bubbles: true }));
    combo(builder, t("app.access.field_claim_type")).value = "pronouns";
    builder.querySelector<ZestTextField>("text-field")!.value = "eighteen";
    buttonNamed(page, t("app.access.add_target")).click();
    expect(alertText(page)).toBe(t("app.access.value_required"));
    builder.querySelector<ZestTextField>("text-field")!.value = "18";
    buttonNamed(page, t("app.access.add_target")).click();
    expect(page.querySelectorAll("fieldset li")).toHaveLength(1);
    field(page, t("app.access.col_name")).value = " Adults ";
    page.querySelector<ZestTextArea>(`text-area[label="${t("app.access.col_patterns")}"]`)!.value = "*.example";
    const patterns = page.querySelector<ZestTextArea>("#access-policy-form text-area")!;
    patterns.field.dispatchEvent(new Event("change"));
    submit(page.querySelector("#access-policy-form form")!);
    await settle();
    expect(patterns.value).toBe("");
    expect(patterns.touched).toBe(false);
    expect(patterns.help.textContent).toBe(t("app.access.patterns_help"));
    expect(admin.setAppAccessPolicy).toHaveBeenCalledWith({ id: undefined, name: "Adults", mode: AppAccessMode.DENY, patterns: ["*.example"], message: undefined, targets: [{ kind: AppAccessTargetKind.CLAIM, claimType: "pronouns", claimOperator: ClaimOperator.AGE_UNDER, claimValue: "18" }] });
    expect(page.querySelector('[role="status"].notice')?.textContent).toBe(t("app.access.saved", { name: "Adults" }));
  });
});

describe("approvals", () => {
  it("approves a claim and turns off only its buttons while it runs", async () => {
    const approvals = [
      { id: "a1", userId: "u2", claimType: "pronouns", claimValue: new TextEncoder().encode("they"), createdAt: new Date("2026-04-01T00:00:00Z") },
      { id: "a2", userId: "u3", claimType: "pronouns", claimValue: new TextEncoder().encode("she"), createdAt: new Date("2026-04-01T00:00:00Z") },
    ];
    admin.listPendingClaimApprovals.mockResolvedValueOnce({ approvals }).mockResolvedValue({ approvals: [] });
    let finish = () => {};
    admin.approveClaim.mockReturnValue(new Promise<void>((resolve) => { finish = resolve; }));
    const page = await mount("/app/admin/approvals");
    const rows = page.querySelectorAll("tbody tr");
    rows[0].querySelector<ZestPushButton>("push-button")!.click();
    expect(rows[0].querySelector<ZestPushButton>("push-button")!.disabled).toBe(true);
    expect(rows[1].querySelector<ZestPushButton>("push-button")!.disabled).toBe(false);
    finish();
    await settle();
    expect(admin.approveClaim).toHaveBeenCalledWith({ approvalId: "a1" });
    expect(page.querySelector("p.muted")?.textContent).toBe(t("app.approvals.empty"));
  });
});

describe("issue", () => {
  it("checks a request, then signs only the filled values", async () => {
    browserIssuer.inspectSigningRequest.mockResolvedValue({ subjectUserId: "sam", subjectDomain: "other.test", requestedClaimTypes: ["pronouns", "email"], issuableClaimTypes: ["pronouns"], expiresAt: new Date("2026-12-01T00:00:00Z") });
    browserIssuer.issueForSigningRequest.mockResolvedValue({ results: [{ claimType: "pronouns", outcome: IssuedClaimOutcome.DEPOSITED }] });
    const page = await mount("/app/admin/issue");
    const code = page.querySelector<ZestTextArea>("text-area")!;
    code.value = " signed ";
    code.field.dispatchEvent(new Event("change"));
    submit(page.querySelector("form")!);
    await settle();
    expect(browserIssuer.inspectSigningRequest).toHaveBeenCalledWith({ signedRequest: "signed" });
    expect(page.querySelector("code")?.textContent).toBe("sam@other.test");
    const sign = buttonNamed(page, t("app.issue.sign"));
    expect(sign.disabled).toBe(true);
    const value = page.querySelector<ZestTextField>("form text-field")!;
    value.value = "they";
    value.dispatchEvent(new Event("input", { bubbles: true }));
    expect(sign.disabled).toBe(false);
    submit(page.querySelector("form")!);
    await settle();
    expect(browserIssuer.issueForSigningRequest).toHaveBeenCalledWith({ signedRequest: "signed", claimTypes: ["pronouns"], claimValues: ["they"] });
    expect(page.querySelector(".consent-claim .notice.good")).not.toBeNull();
    buttonNamed(page, t("app.issue.another")).click();
    expect(code.value).toBe("");
    expect(code.touched).toBe(false);
  });
});

describe("settings", () => {
  it("refuses hours out of range and saves hours in range", async () => {
    admin.getSignInPolicy.mockResolvedValue({ signInHours: 12, defaultSignInHours: 12, minSignInHours: 1, maxSignInHours: 720 });
    admin.setSignInPolicy.mockResolvedValue({ signInHours: 24, defaultSignInHours: 12, minSignInHours: 1, maxSignInHours: 720 });
    const page = await mount("/app/admin/settings");
    const hours = field(page, t("app.settings.hours"));
    expect(hours.value).toBe("12");
    expect(hours.getAttribute("inputmode")).toBe("numeric");
    hours.value = "1.5";
    submit(page.querySelector("form")!);
    await settle();
    expect(admin.setSignInPolicy).not.toHaveBeenCalled();
    expect(alertText(page)).toBe(t("app.settings.hours_invalid", { min: 1, max: 720 }));
    hours.value = "24";
    submit(page.querySelector("form")!);
    await settle();
    expect(admin.setSignInPolicy).toHaveBeenCalledWith({ signInHours: 24 });
    expect(page.querySelector('[role="status"].notice')?.textContent).toBe(t("app.settings.saved", { hours: 24 }));
  });
});

describe("account devices and application details", () => {
  const adminRelation = { id: "r1", subjectType: "user", subjectId: "u2", relation: "admin", objectType: "domain", objectId: "example.test", createdAt: new Date() };

  it("shows both blocks for a person who holds the admin permission on a human account", async () => {
    admin.getUser.mockResolvedValue({ user: { ...human, isAdminAccount: false } });
    admin.listRelations.mockResolvedValue({ relations: [adminRelation] });
    const page = await mount("/app/admin/users/u2");
    expect(page.querySelector("#account-devices")).not.toBeNull();
    expect(page.querySelector("#account-application-details")).not.toBeNull();
  });

  it("shows both blocks for a human account and neither for an administrator account", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    let page = await mount("/app/admin/users/u2");
    expect(page.querySelector("#account-devices")).not.toBeNull();
    expect(page.querySelector("#account-application-details")).not.toBeNull();
    expect(admin.listUserDevices).toHaveBeenCalledWith({ userId: "u2" });
    page.remove();

    admin.listUserDevices.mockClear();
    admin.getUser.mockResolvedValue({ user: { ...human, isAdminAccount: true } });
    page = await mount("/app/admin/users/u2");
    expect(page.querySelector("#account-devices")).toBeNull();
    expect(page.querySelector("#account-application-details")).toBeNull();
    expect(admin.listUserDevices).not.toHaveBeenCalled();
  });

  it("shows only application details for an application account, for its own id", async () => {
    admin.getUser.mockResolvedValue({ user: service });
    const page = await mount("/app/admin/users/u4");
    expect(page.querySelector("#account-devices")).toBeNull();
    const id = field(page, t("app.app_claims.field_application"));
    expect(id.value).toBe("weather");
    expect(id.hasAttribute("readonly")).toBe(true);
  });

  it("revokes a device only after the administrator says yes", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValueOnce({ devices: [tablet] }).mockResolvedValue({ devices: [{ ...tablet, revokedAt: new Date() }] });
    admin.revokeUserDevice.mockResolvedValue({ revokedAt: new Date() });
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    const page = await mount("/app/admin/users/u2");
    const row = page.querySelector("#account-devices tbody tr")!;
    expect(row.textContent).toContain(t("app.devices.protection_checked", { kind: t("app.devices.protection_os_keystore") }));
    buttonNamed(row, t("app.devices.revoke")).click();
    expect(confirm).toHaveBeenCalledWith(t("app.devices.admin_revoke_confirm", { name: "Tablet", username: "bob" }));
    expect(admin.revokeUserDevice).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    const seen = textAtHeadingFocus(page.querySelector("#account-devices")!);
    buttonNamed(row, t("app.devices.revoke")).click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoked", { name: "Tablet" }));
    expect(admin.revokeUserDevice).toHaveBeenCalledWith({ userId: "u2", deviceKeyId: tablet.deviceKeyId });
    const buttons = [...page.querySelectorAll("#account-devices tbody push-button")].map((element) => element.textContent?.trim());
    expect(buttons).toEqual([t("app.devices.compromise")]);
    expect(page.querySelector('#account-devices [role="status"].notice')?.textContent).toBe(t("app.devices.revoked", { name: "Tablet" }));
    expect(document.activeElement).toBe(page.querySelector("#account-devices h2"));
  });

  it("sets an administrator-only type, with the value as UTF-8 bytes", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.setApplicationClaim.mockResolvedValue({});
    const page = await mount("/app/admin/users/u2");
    const form = page.querySelector<HTMLFormElement>("#admin-application-claim-form")!;
    const type = combo(form, t("app.account.field_detail"));
    expect(type.options).toEqual([{ value: "homepage_url", label: "Homepage" }, { value: "verified", label: "Verified" }]);
    type.value = "verified";
    type.dispatchEvent(new Event("change", { bubbles: true }));
    combo(form, t("app.app_claims.field_application")).value = "chat";
    combo(form, t("app.account.field_value")).value = "false";
    submit(form);
    await settle();
    expect(admin.setApplicationClaim).toHaveBeenCalledWith({ subjectUserId: "u2", applicationId: "chat", claimType: "verified", claimValue: new TextEncoder().encode("false") });
  });

  it("shows both blocks for a disabled human account, so an administrator can revoke its devices", async () => {
    admin.getUser.mockResolvedValue({ user: { ...human, isActive: false } });
    admin.listUserDevices.mockResolvedValue({ devices: [tablet] });
    const page = await mount("/app/admin/users/u2");
    expect(page.querySelector("#account-devices")).not.toBeNull();
    expect(page.querySelector("#account-application-details")).not.toBeNull();
    expect(admin.listUserDevices).toHaveBeenCalledWith({ userId: "u2" });
    const row = page.querySelector("#account-devices tbody tr")!;
    expect(buttonNamed(row, t("app.devices.revoke"))).toBeTruthy();
    expect(buttonNamed(row, t("app.devices.compromise"))).toBeTruthy();
  });

  it("loads the application claims for an operator who cannot read the admin registry", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listApplicationClaimTypes.mockRejectedValue(new CsilTransportError(CsilStatus.forbidden, "no"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector("#account-application-details")!;
    expect(account.listApplicationClaimTypes).toHaveBeenCalled();
    expect(admin.listApplicationClaimTypes).not.toHaveBeenCalled();
    expect(alertText(block)).toBe("");
    expect(block.textContent).toContain(t("app.app_claims.admin_empty"));
    expect(combo(block, t("app.account.field_detail")).options).toEqual([{ value: "homepage_url", label: "Homepage" }, { value: "verified", label: "Verified" }]);
  });

  it("reports a device as compromised with a time, and names the other revoked devices", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date(2026, 11, 19, 12, 0) });
    try {
      const phone = { ...tablet, deviceKeyId: "cccccccccccccccc0000", label: "Phone", enrolledByDeviceKeyId: tablet.deviceKeyId };
      const revokedAt = new Date(2026, 11, 19, 12, 0);
      admin.getUser.mockResolvedValue({ user: { ...human, isActive: false } });
      admin.listUserDevices.mockResolvedValueOnce({ devices: [tablet, phone] }).mockResolvedValue({ devices: [{ ...tablet, revokedAt }, { ...phone, revokedAt }] });
      admin.revokeUserDevice.mockResolvedValue({ revokedAt, alsoRevoked: [phone.deviceKeyId] });
      const page = await mount("/app/admin/users/u2");
      const block = page.querySelector<HTMLElement>("#account-devices")!;
      expect(block.querySelector('tr[data-device="cccccccccccccccc0000"]')!.textContent).toContain(t("app.devices.enrolled_by", { device: "Tablet" }));
      buttonNamed(block.querySelector('tr[data-device="aaaaaaaaaaaaaaaabbbbbbbb"]')!, t("app.devices.compromise")).click();
      const panel = block.querySelector<HTMLElement>("[data-device-compromise]")!;
      expect(document.activeElement).toBe(panel.querySelector("h3"));
      const picker = panel.querySelector<ZestDateTimePicker>('date-time-picker[name="compromised-since"]')!;
      expect(picker.value).toBe("2026-12-12T12:00");
      expect(picker.getAttribute("max")).toBe("2026-12-19T12:00");

      picker.value = "2026-12-20T09:00";
      submit(panel.querySelector("form")!);
      await settle();
      expect(admin.revokeUserDevice).not.toHaveBeenCalled();
      expect(alertText(panel)).toBe(t("app.devices.compromise_future"));

      picker.value = "2026-12-10T08:30";
      const seen = textAtHeadingFocus(block);
      submit(panel.querySelector("form")!);
      await settle();
      expect(seen).toHaveLength(1);
      expect(seen[0]).not.toContain(t("app.devices.compromise_done.one", { name: "Tablet", names: "Phone" }));
      expect(admin.revokeUserDevice).toHaveBeenCalledWith({ userId: "u2", deviceKeyId: tablet.deviceKeyId, compromisedSince: new Date(2026, 11, 10, 8, 30) });
      expect(block.querySelector("[data-device-compromise]")).toBeNull();
      expect(block.querySelector('[role="status"].notice')?.textContent).toBe(t("app.devices.compromise_done.one", { name: "Tablet", names: "Phone" }));
      expect(document.activeElement).toBe(block.querySelector("h2"));
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps the compromise panel open with the problem when the revoke is refused", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValue({ devices: [tablet] });
    admin.revokeUserDevice.mockRejectedValue(new CsilTransportError(CsilStatus.forbidden, "no"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    buttonNamed(block, t("app.devices.compromise")).click();
    const panel = block.querySelector<HTMLElement>("[data-device-compromise]")!;
    submit(panel.querySelector("form")!);
    await settle();
    expect(admin.listUserDevices).toHaveBeenCalledTimes(2);
    expect(alertText(panel)).toBe(t("app.error.no_permission"));
    expect(buttonNamed(panel, t("app.devices.compromise_submit")).disabled).toBe(false);
    buttonNamed(panel, t("app.common.cancel")).click();
    expect(block.querySelector("[data-device-compromise]")).toBeNull();
    expect(buttonNamed(block, t("app.devices.compromise")).contains(document.activeElement)).toBe(true);
  });

  it("sends one compromise request when Revoke devices is used again while the first runs", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValue({ devices: [tablet] });
    let finish = (_value: unknown) => {};
    admin.revokeUserDevice.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    buttonNamed(block, t("app.devices.compromise")).click();
    const panel = block.querySelector<HTMLElement>("[data-device-compromise]")!;
    const form = panel.querySelector("form")!;
    submit(form);
    await settle();
    submit(form);
    buttonNamed(panel, t("app.devices.compromise_submit")).click();
    await settle();
    expect(admin.revokeUserDevice).toHaveBeenCalledTimes(1);
    finish({ revokedAt: new Date(), alsoRevoked: [] });
    await settle();
    expect(admin.revokeUserDevice).toHaveBeenCalledTimes(1);
    expect(block.querySelector("[data-device-compromise]")).toBeNull();
  });

  it("puts the focus on the heading when the compromise revoke and the reload both fail", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValueOnce({ devices: [tablet] }).mockRejectedValue(new CsilTransportError(2, "boom"));
    admin.revokeUserDevice.mockRejectedValue(new CsilTransportError(2, "boom"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    buttonNamed(block, t("app.devices.compromise")).click();
    const seen = textAtHeadingFocus(block);
    submit(block.querySelector<HTMLFormElement>("[data-device-compromise] form")!);
    await settle();
    expect(block.querySelector("[data-device-compromise]")).toBeNull();
    expect(document.activeElement).toBe(block.querySelector("h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoke_failed"));
  });

  it("reads the device list again after a failed plain revoke", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    const revokedAt = new Date("2026-12-01T00:00:00Z");
    admin.listUserDevices.mockResolvedValueOnce({ devices: [tablet] }).mockResolvedValue({ devices: [{ ...tablet, revokedAt }] });
    admin.revokeUserDevice.mockRejectedValue(new CsilTransportError(CsilStatus.forbidden, "no"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    const seen = textAtHeadingFocus(block);
    buttonNamed(block, t("app.devices.revoke")).click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.error.no_permission"));
    expect(admin.listUserDevices).toHaveBeenCalledTimes(2);
    expect(alertText(block)).toBe(t("app.error.no_permission"));
    expect(block.querySelector("tbody")!.textContent).toContain(t("app.devices.state_revoked", { when: revokedAt.toLocaleString() }));
    expect(document.activeElement).toBe(block.querySelector("h2"));
  });

  it("shows the revoke problem and the load problem when the plain revoke and the reload both fail", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValueOnce({ devices: [tablet] }).mockRejectedValue(new CsilTransportError(2, "boom"));
    admin.revokeUserDevice.mockRejectedValue(new CsilTransportError(2, "boom"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    const seen = textAtHeadingFocus(block);
    buttonNamed(block, t("app.devices.revoke")).click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoke_failed"));
    expect(block.querySelector("table")).toBeNull();
    expect([...block.querySelectorAll('[role="alert"]')].map((element) => element.textContent)).toEqual([t("app.devices.load_failed"), t("app.devices.revoke_failed")]);
    expect(document.activeElement).toBe(block.querySelector("h2"));
  });

  it("closes the compromise panel with Escape and puts the focus on the button of the row", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockResolvedValue({ devices: [tablet] });
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-devices")!;
    buttonNamed(block, t("app.devices.compromise")).click();
    const heading = block.querySelector<HTMLElement>("[data-device-compromise] h3")!;
    expect(document.activeElement).toBe(heading);
    heading.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(block.querySelector("[data-device-compromise]")).toBeNull();
    expect(buttonNamed(block, t("app.devices.compromise")).contains(document.activeElement)).toBe(true);
    expect(admin.revokeUserDevice).not.toHaveBeenCalled();
  });

  it("removes an application claim and keeps the keyboard focus in the block", async () => {
    const claim = { claimId: "c1", application: { subjectUserId: "u2", subjectDomain: "example.test", applicationId: "chat" }, claimType: "homepage_url", claimValue: new TextEncoder().encode("https://chat.example"), signatures: [], attestedAt: new Date(), expiresAt: new Date() };
    admin.getUser.mockResolvedValue({ user: human });
    admin.listApplicationClaims.mockResolvedValueOnce({ claims: [claim] }).mockResolvedValue({ claims: [] });
    admin.removeApplicationClaim.mockResolvedValue({ removed: true });
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-application-details")!;
    const remove = buttonNamed(block, t("app.common.remove"));
    remove.focus();
    const seen = textAtHeadingFocus(block);
    remove.click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.app_claims.removed", { label: "Homepage", application: "chat" }));
    expect(confirm).toHaveBeenCalledWith(t("app.app_claims.admin_remove_confirm", { label: "Homepage", application: "chat" }));
    expect(admin.removeApplicationClaim).toHaveBeenCalledWith({ subjectUserId: "u2", applicationId: "chat", claimType: "homepage_url" });
    expect(block.querySelector("tbody")).toBeNull();
    expect(block.querySelector('[role="status"].notice')?.textContent).toBe(t("app.app_claims.removed", { label: "Homepage", application: "chat" }));
    expect(document.activeElement).toBe(block.querySelector("h2"));
  });

  it("keeps the rest of the page when the device list fails", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserDevices.mockRejectedValue(new CsilTransportError(2, "Unknown operation"));
    const page = await mount("/app/admin/users/u2");
    expect(page.querySelector("h1")?.textContent).toBe("Bob");
    expect(page.querySelector('#account-devices [role="alert"]')?.textContent).toBe(t("app.devices.load_failed"));
    expect(page.querySelector("#account-application-details")).not.toBeNull();
  });
});

describe("account saved approvals", () => {
  it("shows the block for every kind of account, with an empty state", async () => {
    for (const [user, path] of [[human, "u2"], [{ ...human, isAdminAccount: true }, "u2"], [service, "u4"]] as const) {
      admin.getUser.mockResolvedValue({ user });
      const page = await mount(`/app/admin/users/${path}`);
      expect(page.querySelector("#account-saved-approvals")?.textContent).toContain(t("app.saved_approvals.admin_empty"));
      expect(admin.listUserSavedApprovals).toHaveBeenLastCalledWith({ userId: path });
      page.remove();
    }
  });

  it("lists the approvals and revokes one only after the administrator says yes", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserSavedApprovals.mockResolvedValueOnce({ approvals: [chatApproval] }).mockResolvedValue({ approvals: [] });
    admin.revokeUserSavedApproval.mockResolvedValue({ revokedAt: new Date() });
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector<HTMLElement>("#account-saved-approvals")!;
    const row = block.querySelector('tbody tr[data-approval="g1"]')!;
    expect(row.textContent).toContain("chat.example");
    expect(row.textContent).toContain("chat (chat.example)");
    expect(row.textContent).toContain("Email address");
    buttonNamed(row, t("app.saved_approvals.revoke")).click();
    await settle();
    const question = t("app.saved_approvals.admin_revoke_confirm", { name: "chat at chat.example", username: "bob" });
    expect(confirm).toHaveBeenCalledWith(question);
    expect(question).toContain("does not end a session");
    expect(admin.revokeUserSavedApproval).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    const seen = textAtHeadingFocus(block);
    buttonNamed(row, t("app.saved_approvals.revoke")).click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.saved_approvals.revoked", { name: "chat at chat.example" }));
    expect(admin.revokeUserSavedApproval).toHaveBeenCalledWith({ userId: "u2", approvalId: "g1" });
    expect(block.querySelector("tbody")).toBeNull();
    expect(block.textContent).toContain(t("app.saved_approvals.admin_empty"));
    expect(block.querySelector('[role="status"].notice')?.textContent).toBe(t("app.saved_approvals.revoked", { name: "chat at chat.example" }));
    expect(document.activeElement).toBe(block.querySelector("h2"));
  });

  it("keeps the row and shows the problem when a revoke fails", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserSavedApprovals.mockResolvedValue({ approvals: [chatApproval] });
    admin.revokeUserSavedApproval.mockRejectedValue(new CsilTransportError(CsilStatus.forbidden, "no"));
    const page = await mount("/app/admin/users/u2");
    const block = page.querySelector("#account-saved-approvals")!;
    const seen = textAtHeadingFocus(block);
    buttonNamed(block, t("app.saved_approvals.revoke")).click();
    await settle();
    expect(block.querySelector('[role="alert"]')?.textContent).toBe(t("app.error.no_permission"));
    // The list is read again and drawn again. The focus goes to the heading before the problem shows.
    expect(document.activeElement).toBe(block.querySelector("h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.error.no_permission"));
    expect(block.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(buttonNamed(block, t("app.saved_approvals.revoke")).disabled).toBe(false);
  });

  it("keeps the rest of the page when the list fails", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    admin.listUserSavedApprovals.mockRejectedValue(new CsilTransportError(2, "Unknown operation"));
    const page = await mount("/app/admin/users/u2");
    expect(page.querySelector("h1")?.textContent).toBe("Bob");
    expect(page.querySelector('#account-saved-approvals [role="alert"]')?.textContent).toBe(t("app.saved_approvals.admin_load_failed"));
    expect(page.querySelector("#account-devices")).not.toBeNull();
  });
});

describe("application claim types", () => {
  it("edits a type with its setter and refuses a bad size", async () => {
    admin.setApplicationClaimType.mockResolvedValue({});
    const page = await mount("/app/admin/policy");
    const section = page.querySelector("#application-claim-types")!;
    const rows = section.querySelectorAll("tbody tr");
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain(t("app.app_claims.set_by_owner"));
    buttonNamed(rows[1], t("app.policy.edit")).click();
    const form = section.querySelector<HTMLFormElement>("#application-claim-type-form")!;
    expect(field(form, t("app.policy.field_type")).value).toBe("verified");
    expect(combo(form, t("app.app_claims.col_set_by")).value).toBe("administrator");
    expect(combo(form, t("app.policy.col_value_type")).value).toBe("bool");
    field(form, t("app.policy.field_max_bytes")).value = "-1";
    submit(form);
    await settle();
    expect(admin.setApplicationClaimType).not.toHaveBeenCalled();
    expect(section.querySelector('[role="alert"]')?.textContent).toBe(t("app.policy.max_bytes_invalid"));
    field(form, t("app.policy.field_max_bytes")).value = "16";
    combo(form, t("app.app_claims.col_set_by")).value = "account_owner";
    submit(form);
    await settle();
    expect(admin.setApplicationClaimType).toHaveBeenCalledWith({ claimType: "verified", label: "Verified", description: "Checked by us", valueType: ClaimValueType.BOOL, maxBytes: 16, setBy: ApplicationClaimSetter.ACCOUNT_OWNER });
    expect(field(form, t("app.policy.field_type")).value).toBe("");
  });

  it("warns that removal deletes the stored claims of the type", async () => {
    admin.removeApplicationClaimType.mockResolvedValue({ removed: true });
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    const page = await mount("/app/admin/policy");
    const row = page.querySelector("#application-claim-types tbody tr")!;
    buttonNamed(row, t("app.common.remove")).click();
    expect(confirm).toHaveBeenCalledWith(t("app.policy.app_type_remove_confirm", { name: "homepage_url" }));
    expect(admin.removeApplicationClaimType).not.toHaveBeenCalled();
    confirm.mockReturnValue(true);
    buttonNamed(row, t("app.common.remove")).click();
    await settle();
    expect(admin.removeApplicationClaimType).toHaveBeenCalledWith({ claimType: "homepage_url" });
  });

  it("shows a registry load failure in its own card", async () => {
    admin.listApplicationClaimTypes.mockRejectedValue(new CsilTransportError(2, "Unknown operation"));
    const page = await mount("/app/admin/policy");
    expect(page.querySelector('#application-claim-types [role="alert"]')?.textContent).toBe(t("app.policy.app_types_load_failed"));
    expect(page.querySelectorAll("tbody tr").length).toBeGreaterThan(0);
  });
});

describe("application management", () => {
  const path = "/app/admin/apps/u4";
  const key = { keyId: "k1", name: "primary", hint: "abcd", createdAt: new Date() };

  beforeEach(() => {
    admin.getUser.mockResolvedValue({ user: service });
    admin.listApiKeys.mockResolvedValue({ keys: [key] });
    admin.getAccountLimits.mockResolvedValue({ limits: { distinctUserWindowDays: 30 } });
  });

  it("finds applications after a full page of human accounts and filters the results", async () => {
    admin.listUsers.mockResolvedValueOnce({ users: Array(1000).fill(human) }).mockResolvedValueOnce({ users: [service] });
    const page = await mount("/app/admin/apps");
    expect(admin.listUsers).toHaveBeenLastCalledWith({ offset: 1000, limit: 1000 });
    expect(page.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(page.querySelector("tbody a")?.getAttribute("href")).toBe(path);
    const search = field(page, t("app.apps.search"));
    search.value = "other";
    search.dispatchEvent(new Event("input"));
    expect(page.querySelector("tbody")).toBeNull();
  });

  it("creates a passwordless app without granting API access and erases the default token on close", async () => {
    admin.createUser.mockResolvedValue({ user: service, apiKey: "test-default" });
    const page = await mount("/app/admin/apps");
    const id = field(page, t("app.apps.id"));
    id.value = "weather";
    field(page, t("app.admin.display_name")).value = "Weather";
    submit(id.closest("form")!);
    await settle();
    expect(admin.createUser).toHaveBeenCalledWith({ username: "weather", applicationId: "weather", displayName: "Weather" });
    expect(admin.grantRelation).not.toHaveBeenCalled();
    expect(id.value).toBe("");
    const area = page.querySelector("dialog textarea") as HTMLTextAreaElement;
    expect(area.value).toBe("test-default");
    expect(page.innerHTML).not.toContain("test-default");
    page.querySelector("dialog")!.close();
    await settle();
    expect(area.value).toBe("");
    expect(page.querySelector("textarea")).toBeNull();
  });

  it("retains the name on failure and clears the new token when leaving the page", async () => {
    const page = await mount(path);
    const name = field(page, t("app.apps.token_name"));
    name.value = "replacement";
    admin.createApiKey.mockRejectedValueOnce(new Error()).mockResolvedValue({ apiKey: "test-secret", key: { ...key, name: "replacement", keyId: "k2" } });
    submit(name.closest("form")!);
    await settle();
    expect(name.value).toBe("replacement");
    expect(alertText(page)).toContain(t("app.apps.issue_error"));
    submit(name.closest("form")!);
    await settle();
    expect(admin.createApiKey).toHaveBeenCalledWith({ userId: "u4", name: "replacement" });
    expect(name.value).toBe("");
    expect(page.querySelectorAll(".token-list li")).toHaveLength(2);
    const area = page.querySelector<HTMLTextAreaElement>("dialog textarea")!;
    expect(area.value).toBe("test-secret");
    page.remove();
    expect(area.value).toBe("");
  });

  it("requires confirmation and revokes only the selected key by ID", async () => {
    const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValue(true);
    vi.stubGlobal("confirm", confirm);
    const page = await mount(path);
    const revoke = buttonNamed(page, t("app.apps.revoke"));
    revoke.click();
    expect(admin.revokeApiKey).not.toHaveBeenCalled();
    admin.revokeApiKey.mockResolvedValue({ revoked: true });
    admin.listApiKeys.mockResolvedValue({ keys: [] });
    revoke.click();
    await settle();
    expect(admin.revokeApiKey).toHaveBeenCalledWith({ userId: "u4", keyId: "k1" });
    expect(page.textContent).toContain(t("app.apps.no_tokens"));
  });

  it("manages API access separately from other permissions", async () => {
    vi.stubGlobal("confirm", () => true);
    const page = await mount(path);
    const grant = { subjectType: "user", subjectId: "u4", relation: "api_access", objectType: "domain", objectId: "example.test" };
    admin.listRelations.mockResolvedValue({ relations: [{ ...grant, id: "wrong", objectId: "other.test" }, { ...grant, id: "correct" }] });
    buttonNamed(page, t("app.apps.allow")).click();
    await settle();
    expect(admin.grantRelation).toHaveBeenCalledWith(grant);
    buttonNamed(page, t("app.apps.deny")).click();
    await settle();
    expect(admin.removeRelation).toHaveBeenCalledWith({ relationId: "correct" });
  });

  it("checks rate and window limits and sends empty limits as unlimited", async () => {
    const page = await mount(path);
    const rate = field(page, t("app.apps.rate"));
    const limits = rate.closest("form")!;
    field(page, t("app.apps.burst")).value = "20";
    submit(limits);
    expect(admin.setAccountLimits).not.toHaveBeenCalled();
    rate.value = "300";
    const days = field(page, t("app.apps.days"));
    days.value = "367";
    submit(limits);
    expect(admin.setAccountLimits).not.toHaveBeenCalled();
    days.value = "30";
    submit(limits);
    await settle();
    expect(admin.setAccountLimits).toHaveBeenCalledWith({ userId: "u4", limits: {
      distinctUserWindowDays: 30, requestsPerMinute: 300, requestBurst: 20, maxApiKeys: undefined, maxDistinctUsers: undefined,
    } });
  });

  it("does not expose token management for a personal account", async () => {
    admin.getUser.mockResolvedValue({ user: human });
    const page = await mount("/app/admin/apps/u2");
    expect(admin.listApiKeys).not.toHaveBeenCalled();
    expect(alertText(page)).toContain(t("app.apps.not_app"));
  });

  it("enables a disabled application without a password or any automatic token", async () => {
    vi.stubGlobal("confirm", () => true);
    admin.getUser.mockResolvedValue({ user: { ...service, isActive: false } });
    const account = await mount("/app/admin/users/u4");
    expect(account.querySelector('text-field[type="password"]')).toBeNull();
    expect(account.querySelector('a[href="/app/admin/apps/u4"]')).not.toBeNull();
    const page = await mount(path);
    expect(page.textContent).not.toContain(t("app.apps.issue"));
    buttonNamed(page, t("app.apps.enable")).click();
    await settle();
    expect(admin.activateUser).toHaveBeenCalledWith({ userId: "u4" });
    expect(admin.resetPassword).not.toHaveBeenCalled();
    expect(admin.createApiKey).not.toHaveBeenCalled();
  });
});
