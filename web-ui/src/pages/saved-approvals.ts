// The table of saved approvals that the account page and the admin account
// page share. A saved approval is the standing consent of an account for one
// relying party, and one application of it when the approval names one.
import { listText, t } from "../i18n";
import { h, type Child } from "../dom";
import type { SavedApproval } from "../generated/types.gen";
import { applicationLabel, isLocalApplicationAudience, savedApprovalDetails, savedApprovalName, sortSavedApprovals } from "../ui-logic";

/** The saved approvals, site first, with an action cell for each approval. */
export function savedApprovalTable(approvals: SavedApproval[], action: (approval: SavedApproval) => Child): HTMLElement {
  const headings = [t("app.saved_approvals.col_site"), t("app.saved_approvals.col_application"), t("app.saved_approvals.col_details"), t("app.saved_approvals.col_approved"), t("app.saved_approvals.col_expires"), t("app.account.col_action")];
  return h("div", { class: "table-wrap" }, h("table", null,
    h("thead", null, h("tr", null, ...headings.map((text) => h("th", null, text)))),
    h("tbody", null, ...sortSavedApprovals(approvals).map((approval) => h("tr", { "data-approval": approval.approvalId },
      // A local application has a key fingerprint and no domain. Show a short form; the full fingerprint is the title.
      h("td", null, isLocalApplicationAudience(approval.audience)
        ? h("strong", { title: approval.audience }, savedApprovalName(approval))
        : h("strong", null, approval.audience)),
      h("td", null, approval.application
        ? applicationLabel(approval.application)
        : isLocalApplicationAudience(approval.audience) ? "" : h("span", { class: "muted" }, t("app.saved_approvals.site_only"))),
      h("td", null, approval.claimTypes.length
        ? h("span", { title: listText(approval.claimTypes) }, savedApprovalDetails(approval.claimTypes))
        : h("span", { class: "muted" }, savedApprovalDetails(approval.claimTypes))),
      h("td", null, approval.issuedAt.toLocaleString()),
      h("td", null, approval.expiresAt.toLocaleString()),
      h("td", { class: "cell-action" }, action(approval)))))));
}
