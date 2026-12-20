// Tables that the account page and the admin account page share: the
// enrolled devices of an account, and the application claims of an account.
import { listText, plural, t } from "../i18n";
import { button, Feedback, form, formatted, h, setBusy, type Child } from "../dom";
import { claimValueText } from "../claim-value";
import { ApplicationClaimSetter, DeviceKeyProtection, type ApplicationClaim, type ApplicationClaimTypePolicy, type DeviceSummary } from "../generated/types.gen";
import { compromisedSince, groupApplicationClaims, shortKeyId, wallClock } from "../ui-logic";
import { Slot, when } from "./admin/common";

function table(headings: string[], rows: HTMLTableRowElement[]): HTMLElement {
  return h("div", { class: "table-wrap" }, h("table", null,
    h("thead", null, h("tr", null, ...headings.map((text) => h("th", null, text)))),
    h("tbody", null, ...rows)));
}

/** The name of a device for a person. */
export function deviceName(device: DeviceSummary): string {
  return device.label || t("app.devices.unnamed");
}

/** How the device keeps its key. The device states it; the note tells if
 * this site checked the statement. */
export function protectionText(device: DeviceSummary): string {
  const kind = device.protection === DeviceKeyProtection.HARDWARE
    ? t("app.devices.protection_hardware")
    : device.protection === DeviceKeyProtection.OS_KEYSTORE
      ? t("app.devices.protection_os_keystore")
      : t("app.devices.protection_software");
  return device.evidenceVerified ? t("app.devices.protection_checked", { kind }) : t("app.devices.protection_stated", { kind });
}

/** A device id as a person sees it: the label of the device when `devices`
 * has one, otherwise a short form of the id with the full id as the title. */
function deviceReference(deviceKeyId: string, devices: DeviceSummary[]): HTMLElement {
  const label = devices.find((device) => device.deviceKeyId === deviceKeyId)?.label;
  return label ? h("strong", null, label) : h("code", { title: deviceKeyId }, shortKeyId(deviceKeyId));
}

/** The enrolled devices, with an action cell for each device. A revoked
 * device also gets the action cell: its owner can still report it as
 * compromised. */
export function deviceTable(devices: DeviceSummary[], action: (device: DeviceSummary) => Child): HTMLElement {
  const headings = [t("app.devices.col_name"), t("app.devices.col_protection"), t("app.devices.col_enrolled"), t("app.devices.col_last_used"), t("app.devices.col_state"), t("app.devices.col_key"), t("app.account.col_action")];
  return table(headings, devices.map((device) => h("tr", { "data-device": device.deviceKeyId },
    h("td", null, deviceName(device), device.enrolledByDeviceKeyId && h("small", { class: "muted enrolled-by" }, " ", formatted("app.devices.enrolled_by", { device: deviceReference(device.enrolledByDeviceKeyId, devices) }))),
    h("td", null, protectionText(device)),
    h("td", null, when(device.enrolledAt)),
    h("td", null, when(device.lastUsedAt)),
    h("td", null, device.revokedAt
      ? h("span", { class: "pill" }, t("app.devices.state_revoked", { when: device.revokedAt.toLocaleString() }))
      : h("span", { class: "pill new" }, t("app.devices.state_active"))),
    h("td", null, h("code", { title: device.deviceKeyId }, shortKeyId(device.deviceKeyId))),
    h("td", { class: "cell-action" }, action(device)))));
}

/** The result of a compromised-device revoke: the device, and the other
 * devices that the server also revoked, by label where `devices` has one. */
export function compromiseDoneText(device: DeviceSummary, alsoRevoked: string[], devices: DeviceSummary[]): string {
  const name = deviceName(device);
  if (!alsoRevoked.length) return t("app.devices.compromise_none", { name });
  const names = listText(alsoRevoked.map((id) => devices.find((entry) => entry.deviceKeyId === id)?.label || shortKeyId(id)));
  return plural("app.devices.compromise_done", alsoRevoked.length, { name, names });
}

/** The inline panel that reports a lost or stolen device. It asks since when
 * the device was possibly out of the owner's control, says what the revoke
 * does, and calls `submit` with that time. `submit` returns null when the
 * revoke worked, or the problem to show in the panel. The owner of the panel
 * puts `slot.anchor` in its card. */
export class CompromisePanel {
  readonly slot = new Slot();
  private device?: DeviceSummary;
  private busy = false;
  private controls: { disabled: boolean }[] = [];
  private formElement?: HTMLFormElement;
  private feedback = new Feedback();

  constructor(private props: {
    /** Revoke the device and the devices that it enrolled since `since`. */
    submit(device: DeviceSummary, since: Date): Promise<string | null>;
    /** The panel closed with no revoke. Put the focus back. */
    cancelled(device: DeviceSummary): void;
  }) {}

  /** The device that the panel is open for. */
  get deviceKeyId(): string | undefined {
    return this.device?.deviceKeyId;
  }

  /** Open the panel for `device`, in place of an open panel, and move the
   * focus to its heading. The default time is 7 days before `now`. */
  open(device: DeviceSummary, now = new Date()): void {
    this.device = device;
    const name = deviceName(device);
    const headingId = `device-compromise-title-${device.deviceKeyId}`;
    const effectId = `device-compromise-effect-${device.deviceKeyId}`;
    const heading = h("h3", { id: headingId, tabindex: "-1" }, t("app.devices.compromise_label", { name }));
    const picker = h("date-time-picker", {
      mode: "datetime", name: "compromised-since", required: true, label: t("app.devices.compromise_since"),
      value: wallClock(new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)),
      max: wallClock(now),
    }) as ZestDateTimePicker;
    // A screen reader is on the text input inside the picker, not on the
    // picker element. Thus the description goes on that input.
    picker.input.setAttribute("aria-describedby", effectId);
    const submit = button(t("app.devices.compromise_submit"), { type: "submit", variant: "danger" });
    const cancel = button(t("app.common.cancel"), { onClick: () => this.cancel() });
    this.controls = [submit, cancel];
    this.feedback.clear();
    this.formElement = form({ onSubmit: () => void this.confirm(picker) },
      h("label", null, h("span", null, t("app.devices.compromise_since")), picker),
      h("p", { id: effectId }, t("app.devices.compromise_effect", { name })),
      h("div", { class: "button-row" }, submit, cancel));
    this.slot.set(h("div", {
      class: "notice device-compromise", role: "group", "aria-labelledby": headingId, "data-device-compromise": device.deviceKeyId,
      on: { keydown: (event: KeyboardEvent) => {
        // The picker uses Escape to close its own panel.
        if (event.key === "Escape" && !(event.target as Element | null)?.closest?.("date-time-picker")) this.cancel();
      } },
    }, heading, h("p", null, t("app.devices.compromise_intro", { name })), this.formElement, this.feedback.element));
    heading.focus();
  }

  /** Remove the panel. */
  close(): void {
    this.device = undefined;
    this.formElement = undefined;
    this.controls = [];
    this.busy = false;
    this.slot.set();
  }

  private cancel(): void {
    const device = this.device;
    if (!device || this.busy) return;
    this.close();
    this.props.cancelled(device);
  }

  private async confirm(picker: ZestDateTimePicker): Promise<void> {
    const device = this.device;
    if (!device || this.busy) return;
    this.feedback.clear();
    const read = compromisedSince(picker.value ?? "", new Date());
    if ("problem" in read) {
      const problem = read.problem === "future" ? t("app.devices.compromise_future") : read.problem === "invalid" ? t("app.devices.compromise_invalid") : t("app.devices.compromise_missing");
      return this.feedback.error(problem);
    }
    this.setBusyState(true);
    const problem = await this.props.submit(device, read.since);
    // The owner can close the panel, or open it for another device, while the revoke runs.
    if (this.device !== device) return;
    this.setBusyState(false);
    if (problem === null) this.close();
    else this.feedback.error(problem);
  }

  private setBusyState(busy: boolean): void {
    this.busy = busy;
    if (this.formElement) setBusy(this.formElement, busy, this.controls);
  }
}

/** Who sets a claim of this type. */
export function setterText(setBy: ApplicationClaimSetter | undefined): string {
  return setBy === ApplicationClaimSetter.ACCOUNT_OWNER ? t("app.app_claims.set_by_owner") : t("app.app_claims.set_by_admin");
}

/** The application claims in one table for each application id. */
export function applicationClaimTables(claims: ApplicationClaim[], types: ApplicationClaimTypePolicy[], action: (claim: ApplicationClaim, type: ApplicationClaimTypePolicy | undefined) => Child): Node[] {
  const headings = [t("app.account.col_detail"), t("app.account.col_value"), t("app.app_claims.col_set_by"), t("app.account.col_action")];
  return groupApplicationClaims(claims).flatMap((group) => {
    const rows = group.claims.map((claim) => {
      const type = types.find((entry) => entry.claimType === claim.claimType);
      return h("tr", null,
        h("td", null, type?.label ?? claim.claimType, " ", h("small", null, h("code", null, claim.claimType))),
        h("td", null, claimValueText(claim.claimValue)),
        h("td", null, setterText(type?.setBy)),
        h("td", null, action(claim, type)));
    });
    return [h("h3", null, t("app.app_claims.group_title", { application: group.applicationId })), table(headings, rows)];
  });
}
