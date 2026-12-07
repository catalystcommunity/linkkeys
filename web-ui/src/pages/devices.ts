// Tables that the account page and the admin account page share: the
// enrolled devices of an account, and the application claims of an account.
import { t } from "../i18n";
import { h, type Child } from "../dom";
import { claimValueText } from "../claim-value";
import { ApplicationClaimSetter, DeviceKeyProtection, type ApplicationClaim, type ApplicationClaimTypePolicy, type DeviceSummary } from "../generated/types.gen";
import { groupApplicationClaims, shortKeyId } from "../ui-logic";
import { when } from "./admin/common";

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

/** The enrolled devices, with an action cell for each device. */
export function deviceTable(devices: DeviceSummary[], action: (device: DeviceSummary) => Child): HTMLElement {
  const headings = [t("app.devices.col_name"), t("app.devices.col_protection"), t("app.devices.col_enrolled"), t("app.devices.col_last_used"), t("app.devices.col_state"), t("app.devices.col_key"), t("app.account.col_action")];
  return table(headings, devices.map((device) => h("tr", { "data-device": device.deviceKeyId },
    h("td", null, deviceName(device)),
    h("td", null, protectionText(device)),
    h("td", null, when(device.enrolledAt)),
    h("td", null, when(device.lastUsedAt)),
    h("td", null, device.revokedAt
      ? h("span", { class: "pill" }, t("app.devices.state_revoked", { when: device.revokedAt.toLocaleString() }))
      : h("span", { class: "pill new" }, t("app.devices.state_active"))),
    h("td", null, h("code", { title: device.deviceKeyId }, shortKeyId(device.deviceKeyId))),
    h("td", null, device.revokedAt ? null : action(device)))));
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
