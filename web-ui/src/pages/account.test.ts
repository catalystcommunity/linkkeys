// @vitest-environment happy-dom
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { defineControls } from "@catalystcommunity/controls";
import { defineElements } from "@catalystcommunity/base-components";
import { DateTimePicker } from "@catalystcommunity/date-time-picker";
import { AccountKind, ApplicationClaimSetter, ClaimValueType, DeviceKeyProtection, KeyAlgorithm, SetClaimOutcome, SigningRule } from "../generated/types.gen";
import type { PageProps } from "../shared";
import { t } from "../i18n";

const account = vi.hoisted(() => ({
  getMyInfo: vi.fn(),
  listVerifiedContactMethods: vi.fn(),
  listSettablePolicies: vi.fn(),
  getMyClaimSettings: vi.fn(),
  listActAsGrants: vi.fn(),
  setMyClaim: vi.fn(),
  removeMyClaim: vi.fn(),
  requestContactVerification: vi.fn(),
  revokeVerifiedContactMethod: vi.fn(),
  changePassword: vi.fn(),
  setMyClaimSharing: vi.fn(),
  setMyClaimKeepVerified: vi.fn(),
  createProfile: vi.fn(),
  revokeActAsGrant: vi.fn(),
  requestVerification: vi.fn(),
  listDevices: vi.fn(),
  createDeviceEnrollmentToken: vi.fn(),
  revokeDevice: vi.fn(),
  listApplicationClaimTypes: vi.fn(),
  listMyApplicationClaims: vi.fn(),
  setMyApplicationClaim: vi.fn(),
  removeMyApplicationClaim: vi.fn(),
  listSavedApprovals: vi.fn(),
  revokeSavedApproval: vi.fn(),
}));

vi.mock("../transport", async (original) => ({ ...(await original<typeof import("../transport")>()), api: { account } }));

const { accountPage } = await import("./account");
const { CsilStatus, CsilTransportError } = await import("../transport");

const policies = [
  { claimType: "nickname", label: "Nickname", datatype: ClaimValueType.TEXT, maxBytes: 32, signingRule: SigningRule.SELF_SIGNED, description: "What friends call you" },
  { claimType: "adult", label: "Adult", datatype: ClaimValueType.BOOL, maxBytes: 5, signingRule: SigningRule.UNSIGNED },
  { claimType: "age", label: "Age", datatype: ClaimValueType.INT, maxBytes: 3, signingRule: SigningRule.UNSIGNED },
  { claimType: "born", label: "Born", datatype: ClaimValueType.DATE, maxBytes: 10, signingRule: SigningRule.UNSIGNED },
  { claimType: "passport", label: "Passport", datatype: ClaimValueType.TEXT, maxBytes: 32, signingRule: SigningRule.VERIFIED },
];

const person = { id: "u1", username: "alice", displayName: "Alice", kind: AccountKind.HUMAN, isActive: true };
const appTypes = [
  { claimType: "homepage_url", label: "Homepage", description: "The web page of the application.", valueType: ClaimValueType.URL, maxBytes: 2048, setBy: ApplicationClaimSetter.ACCOUNT_OWNER },
  { claimType: "open_source", label: "Open source", description: "", valueType: ClaimValueType.BOOL, maxBytes: 5, setBy: ApplicationClaimSetter.ACCOUNT_OWNER },
  { claimType: "publisher", label: "Publisher", description: "", valueType: ClaimValueType.TEXT, maxBytes: 256, setBy: ApplicationClaimSetter.ADMINISTRATOR },
];
const laptop = { deviceKeyId: "0123456789abcdef0123456789abcdef", label: "Laptop", algorithm: KeyAlgorithm.ED25519, protection: DeviceKeyProtection.HARDWARE, evidenceVerified: false, enrolledAt: new Date("2026-11-01T00:00:00Z") };
const oldPhone = { deviceKeyId: "fedcba9876543210fedcba9876543210", algorithm: KeyAlgorithm.ED25519, protection: DeviceKeyProtection.SOFTWARE, evidenceVerified: false, enrolledAt: new Date("2026-10-01T00:00:00Z"), revokedAt: new Date("2026-10-15T00:00:00Z") };

const notesApproval = { approvalId: "g1", audience: "drive.example", application: { subjectUserId: "u7", subjectDomain: "drive.example", applicationId: "notes" }, claimTypes: ["email", "favorite_color"], issuedAt: new Date("2026-11-20T10:00:00Z"), expiresAt: new Date("2027-11-20T10:00:00Z") };
const shopApproval = { approvalId: "g2", audience: "shop.example", claimTypes: [], issuedAt: new Date("2026-12-01T10:00:00Z"), expiresAt: new Date("2027-06-01T10:00:00Z") };

function appClaim(applicationId: string, claimType: string, value: string) {
  return { claimId: `${applicationId}-${claimType}`, application: { subjectUserId: "u1", subjectDomain: "example.test", applicationId }, claimType, claimValue: new TextEncoder().encode(value), signatures: [], attestedAt: new Date(), expiresAt: new Date() };
}

/** Use a human account in `get-my-info`. */
function asPerson(overrides: Record<string, unknown> = {}, relations: unknown[] = []): void {
  account.getMyInfo.mockResolvedValue({ user: { ...person, ...overrides }, relations, claims: [] });
}

function buttonNamed(root: Element, text: string): ZestPushButton {
  const found = [...root.querySelectorAll<ZestPushButton>("push-button")].find((element) => element.textContent?.trim() === text);
  if (!found) throw new Error(`No button ${text}`);
  return found;
}

function context(overrides: Partial<PageProps> = {}): PageProps {
  return {
    navigate: vi.fn(),
    refreshSession: vi.fn(async () => undefined),
    configuration: { domain: "example.test", capabilities: ["password_login", "verify_contact"], passwordPolicy: { minLength: 8, maxLength: 64 } },
    session: { user: { id: "u1", username: "alice", displayName: "Alice", passwordLocked: false } },
    ...overrides,
  } as unknown as PageProps;
}

async function settle(): Promise<void> {
  for (let i = 0; i < 10; i++) await new Promise((resolve) => setTimeout(resolve, 0));
}

async function mount(props = context()): Promise<HTMLElement> {
  const page = accountPage(props) as HTMLElement;
  document.body.append(page);
  await settle();
  return page;
}

function submit(element: HTMLFormElement): void {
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

function field(page: HTMLElement, name: string): ZestTextField {
  return page.querySelector<ZestTextField>(`text-field[name="${name}"]`)!;
}

beforeAll(() => {
  defineControls();
  defineElements({ "date-time-picker": DateTimePicker });
});

beforeEach(() => {
  for (const mock of Object.values(account)) mock.mockReset();
  account.getMyInfo.mockResolvedValue({ claims: [{ claimId: "c1", claimType: "nickname", claimValue: new TextEncoder().encode("Al"), signatures: [] }] });
  account.listVerifiedContactMethods.mockResolvedValue({ contactMethods: [{ id: "m1", destination: "a@example.test" }] });
  account.listSettablePolicies.mockResolvedValue({ policies });
  account.getMyClaimSettings.mockResolvedValue({ settings: [{ claimType: "nickname", sharedWithEveryApp: true, keepVerified: false }], profiles: [], maxProfiles: 1 });
  account.listActAsGrants.mockResolvedValue({ grants: [] });
  account.listDevices.mockResolvedValue({ devices: [] });
  account.listApplicationClaimTypes.mockResolvedValue({ claimTypes: appTypes });
  account.listMyApplicationClaims.mockResolvedValue({ claims: [] });
  account.listSavedApprovals.mockResolvedValue({ approvals: [] });
});

afterEach(() => {
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

describe("account page", () => {
  it("shows the details, contacts, choices, and password form", async () => {
    const page = await mount();
    expect(page.querySelector("h1")!.textContent).toBe("Alice");
    expect(page.querySelector("tbody")!.textContent).toContain("Al");
    expect(page.querySelector(".row")!.textContent).toContain("a@example.test");
    expect(page.querySelectorAll("fieldset.consent-claim")).toHaveLength(4);
    const share = page.querySelector<ZestCheckBox>("fieldset.consent-claim check-box")!;
    expect(share.checked).toBe(true);
    expect(page.querySelector("#change-password-form")).not.toBeNull();
    expect(field(page, "new-password").getAttribute("aria-describedby")).toBe("change-password-rule");
    expect(page.querySelectorAll('text-field[autocomplete="username"][readonly]')).toHaveLength(2);
  });

  it("hides the profile list for one profile and shows it for more", async () => {
    let page = await mount();
    expect(page.querySelector('text-field[name="profile-label"]')).toBeNull();
    page.remove();
    account.getMyClaimSettings.mockResolvedValue({ settings: [], profiles: [{ id: "p1", domain: "example.test", label: "Work" }], maxProfiles: 3 });
    page = await mount();
    expect(page.querySelector('text-field[name="profile-label"]')).not.toBeNull();
    expect(page.textContent).toContain("p1@example.test");
  });

  it("hides the sharing choices when no policy is settable", async () => {
    account.listSettablePolicies.mockResolvedValue({ policies: [] });
    const page = await mount();
    expect(page.querySelector("fieldset.consent-claim")).toBeNull();
    expect(page.querySelector("form.inline-form combo-box")).toBeNull();
  });

  it("changes the value control with the detail type and clears the value", async () => {
    const page = await mount();
    const select = page.querySelector<ZestComboBox>("form.inline-form > div > combo-box")!;
    let value = page.querySelector<ZestTextField>("form.inline-form > text-field")!;
    expect(value.getAttribute("maxlength")).toBe("32");
    value.value = "typed";
    const form = select.closest("form")!;
    for (const [type, check] of [
      ["adult", () => { const boxes = form.querySelectorAll<ZestComboBox>("combo-box"); expect(boxes).toHaveLength(2); expect(boxes[1].required).toBe(true); expect(form.querySelector(":scope > text-field")).toBeNull(); }],
      ["age", () => { const age = form.querySelector<ZestTextField>(":scope > text-field")!; expect(age.getAttribute("inputmode")).toBe("numeric"); expect(age.type).toBe("text"); expect(age.value).toBe(""); }],
      ["born", () => expect(form.querySelector('date-time-picker[mode="date"]')).not.toBeNull()],
    ] as const) {
      select.value = type;
      select.dispatchEvent(new Event("change", { bubbles: true }));
      check();
    }
    select.value = "nickname";
    select.dispatchEvent(new Event("change", { bubbles: true }));
    value = form.querySelector<ZestTextField>(":scope > text-field")!;
    expect(value.value).toBe("");
    expect(page.textContent).toContain("What friends call you");
  });

  it("saves a detail and shows the status under the details", async () => {
    account.setMyClaim.mockResolvedValue({ outcome: SetClaimOutcome.SIGNED });
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("form.inline-form")!;
    form.querySelector<ZestTextField>(":scope > text-field")!.value = "Ally";
    submit(form);
    await settle();
    expect(account.setMyClaim).toHaveBeenCalledWith({ claimType: "nickname", claimValue: "Ally" });
    const status = form.closest("section")!.querySelector('[role="status"]');
    expect(status?.textContent).toBeTruthy();
    expect(page.querySelector("#change-password-form")!.closest("section")!.querySelector('[role="alert"]')).toBeNull();
  });

  it("preserves a failed verification attempt and resets both fields after success", async () => {
    account.requestContactVerification.mockRejectedValueOnce(new Error("Delivery failed")).mockResolvedValueOnce({});
    const page = await mount();
    const email = field(page, "email");
    const form = email.closest("form")!;
    const password = form.querySelector<ZestTextField>('text-field[name="current-password"]')!;
    email.value = "person@example.test";
    password.value = "secret";
    for (const input of [email, password]) input.field.dispatchEvent(new Event("change"));
    submit(form);
    await settle();
    expect(email.value).toBe("person@example.test");
    expect(password.value).toBe("secret");
    expect(email.touched).toBe(true);
    submit(form);
    await settle();
    expect(account.requestContactVerification).toHaveBeenCalledTimes(2);
    for (const input of [email, password]) {
      expect(input.value).toBe("");
      expect(input.touched).toBe(false);
      expect(input.field.hasAttribute("aria-invalid")).toBe(false);
    }
  });

  it("asks for the password before it removes a contact, under the contacts", async () => {
    const page = await mount();
    const remove = page.querySelector<HTMLElement>(".row push-button")!;
    remove.click();
    const contacts = remove.closest("section")!;
    expect(contacts.querySelector('[role="alert"]')).not.toBeNull();
    expect(account.revokeVerifiedContactMethod).not.toHaveBeenCalled();

    account.revokeVerifiedContactMethod.mockResolvedValue({});
    const confirm = vi.fn(() => true);
    Object.assign(window, { confirm });
    const password = contacts.querySelector<ZestTextField>('text-field[name="current-password"]')!;
    password.value = "secret";
    password.field.dispatchEvent(new Event("change"));
    remove.click();
    await settle();
    expect(confirm).toHaveBeenCalled();
    expect(password.value).toBe("");
    expect(password.touched).toBe(false);
    expect(account.revokeVerifiedContactMethod).toHaveBeenCalledWith({ contactMethodId: "m1", currentPassword: "secret" });
  });

  it("checks that the new passwords match before it calls the server", async () => {
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#change-password-form")!;
    field(page, "new-password").value = "abcdefghij";
    form.querySelector<ZestTextField>('text-field[name="new-password-confirmation"]')!.value = "different";
    submit(form);
    expect(account.changePassword).not.toHaveBeenCalled();
    expect(form.closest("section")!.querySelector('[role="alert"]')).not.toBeNull();
  });

  it("changes the password, then goes to the login page", async () => {
    account.changePassword.mockResolvedValue({});
    const props = context();
    const page = await mount(props);
    const form = page.querySelector<HTMLFormElement>("#change-password-form")!;
    form.querySelector<ZestTextField>('text-field[name="current-password"]')!.value = "oldpassword";
    field(page, "new-password").value = "newpassword";
    form.querySelector<ZestTextField>('text-field[name="new-password-confirmation"]')!.value = "newpassword";
    submit(form);
    await settle();
    expect(account.changePassword).toHaveBeenCalledWith({ currentPassword: "oldpassword", newPassword: "newpassword" });
    expect(props.refreshSession).toHaveBeenCalled();
    expect(props.navigate).toHaveBeenCalledWith("/app/login");
  });

  it("shows a load failure with try again, and goes to login when signed out", async () => {
    account.getMyInfo.mockRejectedValueOnce(new Error("down"));
    let page = await mount();
    const alert = page.querySelector('[role="alert"]')!;
    expect(alert).not.toBeNull();
    page.querySelector<HTMLElement>("main section.card push-button")!.click();
    await settle();
    expect(page.querySelector("tbody")).not.toBeNull();
    expect(page.querySelector('main > [role="alert"]')).toBeNull();
    page.remove();

    account.getMyInfo.mockRejectedValueOnce(new CsilTransportError(CsilStatus.unauthenticated, "no"));
    const props = context();
    page = await mount(props);
    expect(props.navigate).toHaveBeenCalledWith("/app/login");
  });

  it("checks the confirmation site, then shows a code", async () => {
    account.requestVerification.mockRejectedValue(new Error("down"));
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#confirmation-request-form")!;
    submit(form);
    expect(account.requestVerification).not.toHaveBeenCalled();
    expect(form.closest("section")!.querySelector('[role="alert"]')).not.toBeNull();
    field(page, "confirmation-site").value = "https://shop.example";
    field(page, "confirmation-details").value = "email";
    submit(form);
    await settle();
    expect(account.requestVerification).toHaveBeenCalledWith({ issuerDomain: "shop.example", requestedClaimTypes: ["email"] });
  });
});

describe("devices", () => {
  it("shows the devices and application sections only for a human account", async () => {
    let page = await mount();
    expect(page.querySelector("#devices")).toBeNull();
    expect(page.querySelector("#application-details")).toBeNull();
    page.remove();

    for (const [overrides, relations] of [
      [{ isAdminAccount: true }, []],
      [{ kind: AccountKind.APPLICATION, applicationId: "app" }, []],
    ] as const) {
      asPerson(overrides, [...relations]);
      page = await mount();
      expect(page.querySelector("#devices")).toBeNull();
      expect(page.querySelector("#application-details")).toBeNull();
      page.remove();
    }
    expect(account.listDevices).not.toHaveBeenCalled();

    asPerson();
    page = await mount();
    expect(page.querySelector("#devices")).not.toBeNull();
    expect(page.querySelector("#application-details")).not.toBeNull();
  });

  it("lists devices, and a revoked device stays in the list with no revoke button", async () => {
    asPerson();
    account.listDevices.mockResolvedValue({ devices: [laptop, oldPhone] });
    const page = await mount();
    const rows = page.querySelectorAll("#devices tbody tr");
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain("Laptop");
    expect(rows[0].textContent).toContain(t("app.devices.protection_hardware"));
    expect(rows[0].querySelector("code")?.textContent).toBe("0123456789abcdef…");
    expect(rows[0].querySelector("code")?.getAttribute("title")).toBe(laptop.deviceKeyId);
    expect(rows[1].textContent).toContain(t("app.devices.unnamed"));
    expect(rows[1].textContent).toContain(t("app.devices.state_revoked", { when: oldPhone.revokedAt.toLocaleString() }));
    const buttons = [...rows[1].querySelectorAll("push-button")].map((element) => element.textContent?.trim());
    expect(buttons).toEqual([t("app.devices.compromise")]);
    expect(rows[1].querySelector("td.cell-action")).not.toBeNull();
  });

  it("names the device that enrolled each device", async () => {
    asPerson();
    const phone = { ...laptop, deviceKeyId: "1111111111111111aaaa", label: "Phone", enrolledByDeviceKeyId: laptop.deviceKeyId };
    const server = { ...laptop, deviceKeyId: "2222222222222222bbbb", label: "Server", enrolledByDeviceKeyId: "9999999999999999ffffffff" };
    account.listDevices.mockResolvedValue({ devices: [laptop, phone, server] });
    const page = await mount();
    const row = (id: string) => page.querySelector(`#devices tr[data-device="${id}"]`)!;
    expect(row(laptop.deviceKeyId).querySelector(".enrolled-by")).toBeNull();
    expect(row(phone.deviceKeyId).querySelector(".enrolled-by")?.textContent?.trim()).toBe(t("app.devices.enrolled_by", { device: "Laptop" }));
    const unknown = row(server.deviceKeyId).querySelector(".enrolled-by code")!;
    expect(unknown.textContent).toBe("9999999999999999…");
    expect(unknown.getAttribute("title")).toBe("9999999999999999ffffffff");
  });

  it("reads the list again after a failed revoke", async () => {
    asPerson();
    const revokedAt = new Date("2026-12-01T00:00:00Z");
    account.listDevices.mockResolvedValueOnce({ devices: [laptop] }).mockResolvedValue({ devices: [{ ...laptop, revokedAt }] });
    account.revokeDevice.mockRejectedValue(new CsilTransportError(2, "boom"));
    vi.stubGlobal("confirm", vi.fn(() => true));
    const page = await mount();
    const seen = textAtHeadingFocus(page.querySelector("#devices")!);
    buttonNamed(page.querySelector("#devices tbody")!, t("app.devices.revoke")).click();
    await settle();
    expect(account.listDevices).toHaveBeenCalledTimes(2);
    expect(page.querySelector('#devices [role="alert"]')?.textContent).toBe(t("app.devices.revoke_failed"));
    // The redraw removed the revoke button. The focus goes to the heading before the problem shows.
    expect(document.activeElement).toBe(page.querySelector("#devices h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoke_failed"));
    expect(page.querySelector("#devices tbody")!.textContent).toContain(t("app.devices.state_revoked", { when: revokedAt.toLocaleString() }));
    vi.unstubAllGlobals();
  });

  it("removes the old buttons when the list does not load again", async () => {
    asPerson();
    account.listDevices.mockResolvedValueOnce({ devices: [laptop] }).mockRejectedValue(new CsilTransportError(2, "boom"));
    account.revokeDevice.mockRejectedValue(new CsilTransportError(2, "boom"));
    vi.stubGlobal("confirm", vi.fn(() => true));
    const page = await mount();
    buttonNamed(page.querySelector("#devices tbody")!, t("app.devices.revoke")).click();
    await settle();
    const section = page.querySelector("#devices")!;
    expect(section.querySelector("table")).toBeNull();
    expect([...section.querySelectorAll('[role="alert"]')].map((element) => element.textContent)).toEqual([t("app.devices.load_failed"), t("app.devices.revoke_failed")]);
    expect(section.querySelector<ZestPushButton>('#device-token-form push-button')!.disabled).toBe(false);
    vi.unstubAllGlobals();
  });

  it("reports a lost device with a time, refuses a future time, and names the other revoked devices", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date(2026, 11, 19, 12, 0) });
    try {
      asPerson();
      const phone = { ...laptop, deviceKeyId: "1111111111111111aaaa", label: "Phone", enrolledByDeviceKeyId: laptop.deviceKeyId };
      const tablet = { ...laptop, deviceKeyId: "3333333333333333cccc", label: undefined, enrolledByDeviceKeyId: phone.deviceKeyId };
      const revokedAt = new Date(2026, 11, 19, 12, 0);
      account.listDevices.mockResolvedValueOnce({ devices: [{ ...laptop, revokedAt: new Date(2026, 11, 18) }, phone, tablet] })
        .mockResolvedValue({ devices: [laptop, phone, tablet].map((device) => ({ ...device, revokedAt })) });
      account.revokeDevice.mockResolvedValue({ revokedAt, alsoRevoked: [phone.deviceKeyId, tablet.deviceKeyId] });
      const page = await mount();
      const section = page.querySelector<HTMLElement>("#devices")!;
      // The laptop is already revoked. The owner can still report it.
      const report = buttonNamed(section.querySelector(`tr[data-device="${laptop.deviceKeyId}"]`)!, t("app.devices.compromise"));
      expect(report.getAttribute("aria-label")).toBe(t("app.devices.compromise_label", { name: "Laptop" }));
      report.click();
      const panel = section.querySelector<HTMLElement>("[data-device-compromise]")!;
      expect(panel.getAttribute("role")).toBe("group");
      expect(document.getElementById(panel.getAttribute("aria-labelledby")!)).toBe(panel.querySelector("h3"));
      expect(document.activeElement).toBe(panel.querySelector("h3"));
      expect(panel.textContent).toContain(t("app.devices.compromise_effect", { name: "Laptop" }));
      const picker = panel.querySelector<ZestDateTimePicker>('date-time-picker[mode="datetime"]')!;
      expect(picker.closest("label")?.textContent).toContain(t("app.devices.compromise_since"));
      // The screen reader is on the input inside the picker. It gets the name and the effect.
      expect(picker.input.getAttribute("aria-label")).toBe(t("app.devices.compromise_since"));
      expect(document.getElementById(picker.input.getAttribute("aria-describedby")!)?.textContent).toBe(t("app.devices.compromise_effect", { name: "Laptop" }));
      expect(picker.value).toBe("2026-12-12T12:00");

      picker.value = "2026-12-19T12:01";
      submit(panel.querySelector("form")!);
      await settle();
      expect(account.revokeDevice).not.toHaveBeenCalled();
      expect(panel.querySelector('[role="alert"]')?.textContent).toBe(t("app.devices.compromise_future"));

      picker.value = "2026-12-05T07:15";
      const seen = textAtHeadingFocus(section);
      submit(panel.querySelector("form")!);
      await settle();
      expect(seen).toHaveLength(1);
      expect(seen[0]).not.toContain(t("app.devices.compromise_done.other", { name: "Laptop", count: 2, names: "Phone, 3333333333333333…" }));
      expect(account.revokeDevice).toHaveBeenCalledWith({ deviceKeyId: laptop.deviceKeyId, compromisedSince: new Date(2026, 11, 5, 7, 15) });
      expect(section.querySelector("[data-device-compromise]")).toBeNull();
      expect(section.querySelector('[role="status"].notice')?.textContent).toBe(t("app.devices.compromise_done.other", { name: "Laptop", count: 2, names: "Phone, 3333333333333333…" }));
      expect(document.activeElement).toBe(section.querySelector("h2"));
    } finally {
      vi.useRealTimers();
    }
  });

  it("sends one request when Revoke devices is used again while the first runs", async () => {
    asPerson();
    account.listDevices.mockResolvedValue({ devices: [laptop] });
    let finish = (_value: unknown) => {};
    account.revokeDevice.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#devices")!;
    buttonNamed(section, t("app.devices.compromise")).click();
    const panel = section.querySelector<HTMLElement>("[data-device-compromise]")!;
    const form = panel.querySelector("form")!;
    submit(form);
    await settle();
    expect(buttonNamed(panel, t("app.devices.compromise_submit")).disabled).toBe(true);
    submit(form);
    buttonNamed(panel, t("app.devices.compromise_submit")).click();
    await settle();
    expect(account.revokeDevice).toHaveBeenCalledTimes(1);
    finish({ revokedAt: new Date(), alsoRevoked: [] });
    await settle();
    expect(account.revokeDevice).toHaveBeenCalledTimes(1);
    expect(section.querySelector("[data-device-compromise]")).toBeNull();
  });

  it("closes the panel with Escape and puts the focus on the button of the row", async () => {
    asPerson();
    account.listDevices.mockResolvedValue({ devices: [laptop] });
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#devices")!;
    buttonNamed(section, t("app.devices.compromise")).click();
    const heading = section.querySelector<HTMLElement>("[data-device-compromise] h3")!;
    expect(document.activeElement).toBe(heading);
    heading.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(section.querySelector("[data-device-compromise]")).toBeNull();
    expect(buttonNamed(section, t("app.devices.compromise")).contains(document.activeElement)).toBe(true);
    expect(account.revokeDevice).not.toHaveBeenCalled();
  });

  it("puts the focus on the heading when the revoke and the reload both fail", async () => {
    asPerson();
    account.listDevices.mockResolvedValueOnce({ devices: [laptop] }).mockRejectedValue(new CsilTransportError(2, "boom"));
    account.revokeDevice.mockRejectedValue(new CsilTransportError(2, "boom"));
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#devices")!;
    buttonNamed(section, t("app.devices.compromise")).click();
    const seen = textAtHeadingFocus(section);
    submit(section.querySelector<HTMLFormElement>("[data-device-compromise] form")!);
    await settle();
    expect(section.querySelector("[data-device-compromise]")).toBeNull();
    expect(document.activeElement).toBe(section.querySelector("h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoke_failed"));
    expect([...section.querySelectorAll('[role="alert"]')].map((element) => element.textContent)).toEqual([t("app.devices.load_failed"), t("app.devices.revoke_failed")]);
  });

  it("says when no other device was revoked, and Cancel puts the focus back", async () => {
    asPerson();
    account.listDevices.mockResolvedValue({ devices: [laptop] });
    account.revokeDevice.mockResolvedValue({ revokedAt: new Date(), alsoRevoked: [] });
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#devices")!;
    buttonNamed(section, t("app.devices.compromise")).click();
    buttonNamed(section.querySelector("[data-device-compromise]")!, t("app.common.cancel")).click();
    expect(section.querySelector("[data-device-compromise]")).toBeNull();
    expect(buttonNamed(section, t("app.devices.compromise")).contains(document.activeElement)).toBe(true);
    expect(account.revokeDevice).not.toHaveBeenCalled();

    buttonNamed(section, t("app.devices.compromise")).click();
    submit(section.querySelector<HTMLFormElement>("[data-device-compromise] form")!);
    await settle();
    expect(account.revokeDevice).toHaveBeenCalledWith({ deviceKeyId: laptop.deviceKeyId, compromisedSince: expect.any(Date) });
    expect(section.querySelector('[role="status"].notice')?.textContent).toBe(t("app.devices.compromise_none", { name: "Laptop" }));
  });

  it("asks before it revokes a device, and does nothing when the person says no", async () => {
    asPerson();
    account.listDevices.mockResolvedValueOnce({ devices: [laptop] }).mockResolvedValue({ devices: [{ ...laptop, revokedAt: new Date("2026-12-01T00:00:00Z") }] });
    account.revokeDevice.mockResolvedValue({ revokedAt: new Date() });
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    const page = await mount();
    const revoke = page.querySelector<ZestPushButton>("#devices tbody push-button")!;
    revoke.click();
    await settle();
    expect(confirm).toHaveBeenCalledWith(t("app.devices.revoke_confirm", { name: "Laptop" }));
    expect(account.revokeDevice).not.toHaveBeenCalled();

    confirm.mockReturnValue(true);
    const seen = textAtHeadingFocus(page.querySelector("#devices")!);
    revoke.click();
    await settle();
    expect(account.revokeDevice).toHaveBeenCalledWith({ deviceKeyId: laptop.deviceKeyId });
    expect([...page.querySelectorAll("#devices tbody push-button")].map((element) => element.textContent?.trim())).toEqual([t("app.devices.compromise")]);
    expect(page.querySelector('#devices [role="status"].notice')?.textContent).toBe(t("app.devices.revoked", { name: "Laptop" }));
    expect(document.activeElement).toBe(page.querySelector("#devices h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.devices.revoked", { name: "Laptop" }));
    vi.unstubAllGlobals();
  });

  it("shows the enrollment token one time and removes it when the panel closes", async () => {
    asPerson();
    const token = "lk-device-token-SECRET-123";
    const expiresAt = new Date("2026-12-06T12:10:00Z");
    account.createDeviceEnrollmentToken.mockResolvedValue({ token, expiresAt });
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    const page = await mount();
    const section = page.querySelector("#devices")!;
    section.querySelector<ZestTextField>('text-field[name="device-label"]')!.value = " Build server ";
    submit(section.querySelector<HTMLFormElement>("#device-token-form")!);
    await settle();
    expect(account.createDeviceEnrollmentToken).toHaveBeenCalledWith({ label: "Build server" });
    const panel = section.querySelector("[data-device-token]")!;
    expect(panel.querySelector<ZestTextArea>("text-area")!.value).toBe(token);
    expect(panel.textContent).toContain(t("app.devices.token_expires", { until: expiresAt.toLocaleString() }));
    expect(panel.textContent).toContain(t("app.devices.token_once"));
    expect(panel.textContent).toContain(t("app.devices.token_warning"));
    expect(section.querySelector<ZestTextField>('text-field[name="device-label"]')!.value).toBe("");

    buttonNamed(panel, t("app.devices.token_copy")).click();
    await settle();
    expect(writeText).toHaveBeenCalledWith(token);

    const area = panel.querySelector<ZestTextArea>("text-area")!;
    buttonNamed(panel, t("app.devices.token_close")).click();
    expect(section.querySelector("[data-device-token]")).toBeNull();
    expect(area.value).toBe("");
    expect(page.innerHTML).not.toContain(token);
    expect(page.textContent).not.toContain(token);
    vi.unstubAllGlobals();
  });

  it("makes a new token in place of an open one", async () => {
    asPerson();
    account.createDeviceEnrollmentToken.mockResolvedValueOnce({ token: "first-token", expiresAt: new Date() }).mockResolvedValueOnce({ token: "second-token", expiresAt: new Date() });
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#device-token-form")!;
    submit(form);
    await settle();
    submit(form);
    await settle();
    expect(page.querySelectorAll("[data-device-token]")).toHaveLength(1);
    expect(page.innerHTML).not.toContain("first-token");
    expect(page.querySelector<ZestTextArea>("[data-device-token] text-area")!.value).toBe("second-token");
  });
});

describe("saved approvals", () => {
  it("shows the section for every kind of account, with an empty state", async () => {
    for (const overrides of [{}, { isAdminAccount: true }, { kind: AccountKind.APPLICATION, applicationId: "app" }]) {
      asPerson(overrides);
      const page = await mount();
      const section = page.querySelector("#saved-approvals")!;
      expect(section.querySelector("h2")?.textContent).toBe(t("app.saved_approvals.title"));
      expect(section.textContent).toContain(t("app.saved_approvals.empty"));
      expect(section.querySelector("table")).toBeNull();
      page.remove();
    }
    expect(account.listSavedApprovals).toHaveBeenCalledTimes(3);
  });

  it("lists each approval: site first, the application, the details, and the dates", async () => {
    account.listSavedApprovals.mockResolvedValue({ approvals: [shopApproval, notesApproval] });
    const page = await mount();
    const rows = page.querySelectorAll("#saved-approvals tbody tr");
    expect(rows).toHaveLength(2);
    const cells = (row: Element) => [...row.querySelectorAll("td")].map((cell) => cell.textContent);
    expect(cells(rows[0]).slice(0, 5)).toEqual(["drive.example", "notes (drive.example)", "Email address, Favorite Color", notesApproval.issuedAt.toLocaleString(), notesApproval.expiresAt.toLocaleString()]);
    expect(cells(rows[1]).slice(0, 3)).toEqual(["shop.example", t("app.saved_approvals.site_only"), t("app.saved_approvals.no_details")]);
    expect(rows[0].querySelector("push-button")?.getAttribute("aria-label")).toBe(t("app.saved_approvals.revoke_label", { name: "notes at drive.example" }));
    expect(rows[1].querySelector("push-button")?.getAttribute("aria-label")).toBe(t("app.saved_approvals.revoke_label", { name: "shop.example" }));
  });

  it("asks before it revokes, says what a revoke does, and removes the row", async () => {
    account.listSavedApprovals.mockResolvedValueOnce({ approvals: [notesApproval, shopApproval] }).mockResolvedValue({ approvals: [shopApproval] });
    account.revokeSavedApproval.mockResolvedValue({ revokedAt: new Date() });
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#saved-approvals")!;
    const revoke = section.querySelector<ZestPushButton>('tr[data-approval="g1"] push-button')!;
    revoke.click();
    await settle();
    const question = t("app.saved_approvals.revoke_confirm", { name: "notes at drive.example" });
    expect(confirm).toHaveBeenCalledWith(question);
    expect(question).toContain("asks you again");
    expect(question).toContain("does not end a session");
    expect(account.revokeSavedApproval).not.toHaveBeenCalled();

    confirm.mockReturnValue(true);
    const seen = textAtHeadingFocus(section);
    revoke.click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.saved_approvals.revoked", { name: "notes at drive.example" }));
    expect(account.revokeSavedApproval).toHaveBeenCalledWith({ approvalId: "g1" });
    expect(section.querySelector('tr[data-approval="g1"]')).toBeNull();
    expect(section.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(section.querySelector('[role="status"].notice')?.textContent).toBe(t("app.saved_approvals.revoked", { name: "notes at drive.example" }));
    expect(document.activeElement).toBe(section.querySelector("h2"));
    expect(section.querySelector<ZestPushButton>("tbody push-button")!.disabled).toBe(false);
    vi.unstubAllGlobals();
  });

  it("keeps the row and tells the person when a revoke fails", async () => {
    account.listSavedApprovals.mockResolvedValue({ approvals: [notesApproval] });
    account.revokeSavedApproval.mockRejectedValue(new CsilTransportError(2, "boom"));
    vi.stubGlobal("confirm", vi.fn(() => true));
    const page = await mount();
    const section = page.querySelector("#saved-approvals")!;
    const seen = textAtHeadingFocus(section);
    section.querySelector<ZestPushButton>("tbody push-button")!.click();
    await settle();
    expect(section.querySelector('[role="alert"]')?.textContent).toBe(t("app.saved_approvals.revoke_failed"));
    // The list is read again and drawn again. The focus goes to the heading before the problem shows.
    expect(document.activeElement).toBe(section.querySelector("h2"));
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.saved_approvals.revoke_failed"));
    expect(section.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(section.querySelector<ZestPushButton>("tbody push-button")!.disabled).toBe(false);
    vi.unstubAllGlobals();
  });

  it("shows a problem in the section when the list does not load, and keeps the rest of the page", async () => {
    account.listSavedApprovals.mockRejectedValue(new CsilTransportError(2, "Unknown operation"));
    const page = await mount();
    expect(page.querySelector('#saved-approvals [role="alert"]')?.textContent).toBe(t("app.saved_approvals.load_failed"));
    expect(page.querySelector("h1")?.textContent).toBe("Alice");
  });
});

describe("application details", () => {
  it("groups the claims by application and lets the person change only owner types", async () => {
    asPerson();
    account.listMyApplicationClaims.mockResolvedValue({ claims: [appClaim("weather", "publisher", "Acme"), appClaim("chat", "homepage_url", "https://chat.example")] });
    const page = await mount();
    const section = page.querySelector("#application-details")!;
    expect([...section.querySelectorAll("h3")].map((heading) => heading.textContent)).toEqual([
      t("app.app_claims.group_title", { application: "chat" }),
      t("app.app_claims.group_title", { application: "weather" }),
      t("app.app_claims.form_title"),
    ]);
    const rows = section.querySelectorAll("tbody tr");
    expect(rows[0].querySelector("push-button")).not.toBeNull();
    expect(rows[1].querySelector("push-button")).toBeNull();
    expect(rows[1].textContent).toContain(t("app.app_claims.read_only"));
    const types = section.querySelector<ZestComboBox>('combo-box[name="application-claim-type"]')!;
    expect(types.options.map((option) => (option as { value: string }).value)).toEqual(["homepage_url", "open_source"]);
    const applications = section.querySelector<ZestComboBox>('combo-box[name="application-id"]')!;
    expect(applications.options.map((option) => (option as { value: string }).value)).toEqual(["chat", "weather"]);
  });

  it("does not show the card before the data, nor when the registry is empty", async () => {
    asPerson();
    let finish = (_value: unknown) => {};
    account.listApplicationClaimTypes.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    const page = await mount();
    expect(page.querySelector("#devices")).not.toBeNull();
    expect(page.querySelector("#application-details")).toBeNull();
    finish({ claimTypes: [] });
    await settle();
    expect(page.querySelector("#application-details")).toBeNull();
  });

  it("shows the card with the problem when the data does not load", async () => {
    asPerson();
    account.listApplicationClaimTypes.mockRejectedValue(new CsilTransportError(2, "boom"));
    const page = await mount();
    expect(page.querySelector('#application-details [role="alert"]')?.textContent).toBe(t("app.app_claims.load_failed"));
  });

  it("shows only a note when no type is for the account to set", async () => {
    asPerson();
    account.listApplicationClaimTypes.mockResolvedValue({ claimTypes: [appTypes[2]] });
    const page = await mount();
    const section = page.querySelector("#application-details")!;
    expect(section.querySelector("#application-claim-form")).toBeNull();
    expect(section.textContent).toContain(t("app.app_claims.admin_only"));
  });

  it("sends a typed application id and the value as UTF-8 bytes", async () => {
    asPerson();
    account.setMyApplicationClaim.mockResolvedValue({});
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#application-claim-form")!;
    const types = form.querySelector<ZestComboBox>('combo-box[name="application-claim-type"]')!;
    types.value = "open_source";
    types.dispatchEvent(new Event("change", { bubbles: true }));
    form.querySelector<ZestComboBox>('combo-box[name="application-id"]')!.value = " weather ";
    const value = form.querySelector<ZestComboBox>('combo-box[name="application-claim-value"]')!;
    expect(value.options.map((option) => (option as { value: string }).value)).toEqual(["", "true", "false"]);
    value.value = "true";
    submit(form);
    await settle();
    expect(account.setMyApplicationClaim).toHaveBeenCalledWith({ applicationId: "weather", claimType: "open_source", claimValue: new TextEncoder().encode("true") });
    expect(page.querySelector('#application-details [role="status"].notice')?.textContent).toBe(t("app.app_claims.saved", { label: "Open source", application: "weather" }));
  });

  it("says clearly when the account did not enroll the application", async () => {
    asPerson();
    const { CsilTransportError: TransportError } = await import("../transport");
    account.setMyApplicationClaim.mockRejectedValue(new TransportError(2, "no such application for this account"));
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#application-claim-form")!;
    form.querySelector<ZestComboBox>('combo-box[name="application-id"]')!.value = "someone-else";
    form.querySelector<ZestTextField>('text-field[name="application-claim-value"]')!.value = "https://x.example";
    submit(form);
    await settle();
    expect(page.querySelector('#application-details [role="alert"]')?.textContent).toBe(t("app.app_claims.not_enrolled"));
  });

  it("refuses a value longer than the type allows before it calls the server", async () => {
    asPerson();
    account.listApplicationClaimTypes.mockResolvedValue({ claimTypes: [{ ...appTypes[0], maxBytes: 4 }] });
    const page = await mount();
    const form = page.querySelector<HTMLFormElement>("#application-claim-form")!;
    form.querySelector<ZestComboBox>('combo-box[name="application-id"]')!.value = "chat";
    form.querySelector<ZestTextField>('text-field[name="application-claim-value"]')!.value = "https://long.example";
    submit(form);
    await settle();
    expect(account.setMyApplicationClaim).not.toHaveBeenCalled();
    expect(page.querySelector('#application-details [role="alert"]')?.textContent).toBe(t("app.claim.too_long", { label: "Homepage", max: 4 }));
  });

  it("asks before it removes a detail", async () => {
    asPerson();
    account.listMyApplicationClaims.mockResolvedValue({ claims: [appClaim("chat", "homepage_url", "https://chat.example")] });
    account.removeMyApplicationClaim.mockResolvedValue({ removed: true });
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    const page = await mount();
    page.querySelector<ZestPushButton>("#application-details tbody push-button")!.click();
    await settle();
    expect(confirm).toHaveBeenCalledWith(t("app.app_claims.remove_confirm", { label: "Homepage", application: "chat" }));
    expect(account.removeMyApplicationClaim).toHaveBeenCalledWith({ applicationId: "chat", claimType: "homepage_url" });
    vi.unstubAllGlobals();
  });

  it("removes the row and keeps the keyboard focus in the section", async () => {
    asPerson();
    account.listMyApplicationClaims.mockResolvedValueOnce({ claims: [appClaim("chat", "homepage_url", "https://chat.example")] }).mockResolvedValue({ claims: [] });
    account.removeMyApplicationClaim.mockResolvedValue({ removed: true });
    vi.stubGlobal("confirm", vi.fn(() => true));
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#application-details")!;
    const remove = section.querySelector<ZestPushButton>("tbody push-button")!;
    remove.focus();
    const seen = textAtHeadingFocus(section);
    remove.click();
    await settle();
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain(t("app.app_claims.removed", { label: "Homepage", application: "chat" }));
    expect(section.querySelector("tbody")).toBeNull();
    expect(section.querySelector('[role="status"].notice')?.textContent).toBe(t("app.app_claims.removed", { label: "Homepage", application: "chat" }));
    expect(document.activeElement).toBe(section.querySelector("h2"));
    vi.unstubAllGlobals();
  });

  it("keeps the row and the focus where it is when a remove fails", async () => {
    asPerson();
    account.listMyApplicationClaims.mockResolvedValue({ claims: [appClaim("chat", "homepage_url", "https://chat.example")] });
    account.removeMyApplicationClaim.mockRejectedValue(new CsilTransportError(2, "boom"));
    vi.stubGlobal("confirm", vi.fn(() => true));
    const page = await mount();
    const section = page.querySelector<HTMLElement>("#application-details")!;
    const remove = section.querySelector<ZestPushButton>("tbody push-button")!;
    remove.focus();
    remove.click();
    await settle();
    expect(section.querySelector('[role="alert"]')?.textContent).toBe(t("app.app_claims.remove_failed"));
    expect(section.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(remove.contains(document.activeElement)).toBe(true);
    vi.unstubAllGlobals();
  });
});
