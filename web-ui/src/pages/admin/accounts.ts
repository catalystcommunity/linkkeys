// The account list, and the page for one account.
import { api, CsilTransportError } from "../../transport";
import { claimTypeLabel, listText, t } from "../../i18n";
import { button, checkBox, comboBox, fill, form, resetFields, h, hiddenUsername, keepFocusIn, link, nodes, textButton, textField, type Child } from "../../dom";
import { checkPassword, claimText, passwordRule, type PageProps } from "../../shared";
import { AccountKind, AuthenticationMethod, type AdminUser, type ApplicationClaim, type ApplicationClaimTypePolicy, type Claim, type ClaimTypePolicy, type DeviceSummary, type Relation, type SavedApproval, type UserAuthenticationActivity } from "../../generated/types.gen";
import { applicationClaimFailure, claimValueTooLong, holdsApplicationClaims, humanAccountKind, savedApprovalName, serviceMessage as message } from "../../ui-logic";
import { ClaimValueInput, encodeClaimValue } from "../../claim-value";
import { applicationClaimTables, CompromisePanel, compromiseDoneText, deviceName, deviceTable } from "../devices";
import { savedApprovalTable } from "../saved-approvals";
import { AdminPage, Messages, Slot, adminHeader, choices, claimTypeOptions, setOptions, suggestField, when } from "./common";

const RELATIONS = ["admin", "manage_users", "manage_claims", "api_access", "issue_claims", "ui_extension"];
const OBJECT_TYPES = ["domain", "claim_type"];

/** The name of each sign-in method. */
const METHOD_LABELS: Record<AuthenticationMethod, () => string> = {
  [AuthenticationMethod.PASSWORD]: () => t("app.admin_user.method_password"),
  [AuthenticationMethod.DEVICE]: () => t("app.admin_user.method_device"),
};

/** The methods of one sign-in, in words, or "Never" when there is none. */
function methodText(methods: AuthenticationMethod[] | undefined): string {
  if (!methods?.length) return t("app.admin_user.never");
  return listText(methods.map((method) => METHOD_LABELS[method]()));
}

/** The form that gives a disabled account a new password and turns it on. */
function reactivateForm(props: { userId: string; username: string; configuration: PageProps["configuration"]; complete(): Promise<void>; fail(text: string): void }): HTMLFormElement {
  const password = textField("", { type: "password", autocomplete: "new-password", required: true, "aria-label": t("app.admin.new_password_for", { username: props.username }) });
  const confirmation = textField("", { type: "password", autocomplete: "new-password", required: true, "aria-label": t("app.admin.confirm_password_for", { username: props.username }) });
  const submit = button(t("app.admin.restore_submit"), { type: "submit" });
  const setBusy = (busy: boolean) => { element.setAttribute("aria-busy", String(busy)); submit.disabled = busy; };
  const element = form({ class: "stacked-action", onSubmit: async () => {
    if (password.value !== confirmation.value) return props.fail(t("app.password.mismatch_new"));
    const lengthError = checkPassword(password.value, props.configuration);
    if (lengthError) return props.fail(lengthError);
    setBusy(true);
    try {
      await api.admin.resetPassword({ userId: props.userId, newPassword: password.value });
      await api.admin.activateUser({ userId: props.userId });
      resetFields(password, confirmation);
      await props.complete();
    } catch {
      props.fail(t("app.admin.restore_failed", { username: props.username }));
    } finally {
      setBusy(false);
    }
  } }, h("small", null, passwordRule(props.configuration)), password, confirmation, submit);
  return element;
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

const PAGE_SIZE = 50;

export class AdminAccountsPage extends AdminPage {
  private users: AdminUser[] = [];
  private hasMore = false;
  private failureShown = false;
  private readonly card = h("section", { class: "card" });
  private readonly rows = h("tbody");
  private readonly moreSlot = new Slot();
  private rowControl = this.busy.region("rows");
  private readonly administrator = checkBox(t("app.admin.is_admin"), { name: "is-admin" });
  private readonly username = textField(t("app.admin.username"), { autocomplete: "off", maxlength: 254, required: true });
  private readonly displayName = textField(t("app.admin.display_name"), { maxlength: 254, required: true });
  private readonly password = textField(t("app.admin.initial_password"), { type: "password", autocomplete: "new-password", "aria-describedby": "admin-password-rule", required: true });
  private readonly confirmation = textField(t("app.admin.confirm_initial_password"), { type: "password", autocomplete: "new-password", required: true });
  private readonly moreButton = this.busy.control(button(t("app.admin.load_more"), { onClick: () => void this.loadMore() }));
  private content: Node[] = [];

  protected build(): Child {
    const context = this.context;
    const failures = context.extensionFailures ?? [];
    const createForm = this.busy.form(form({ class: "account-form", onSubmit: () => void this.createUser() },
      h("p", { id: "admin-password-rule" }, passwordRule(context.configuration)),
      this.username, this.displayName, this.password, this.confirmation, this.administrator,
      this.busy.control(button(t("app.admin.create"), { type: "submit" }))));
    const headings = [t("app.admin.col_username"), t("app.admin.col_display_name"), t("app.admin.col_status"), t("app.admin.col_created"), t("app.admin.col_action")].map((text) => h("th", null, text));
    this.content = nodes([
      failures.length > 0 && h("p", { class: "operator-warning", role: "status" }, t("app.admin.extension_failures", { names: listText(failures) })),
      createForm,
      h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ...headings)), this.rows)),
      this.moreSlot.anchor,
      this.messages.element,
    ]);
    this.card.append(...this.content);
    return [...adminHeader(context.path, t("app.admin.title"), t("app.admin.intro", { domain: context.configuration.domain })).nodes, this.card];
  }

  protected async start(): Promise<void> {
    await this.load(() => this.refresh(), () => t("app.admin.no_access"));
  }

  protected showLoadError(text: string): void {
    this.messages.fail(text);
    this.renderCard();
  }

  protected async refresh(): Promise<void> {
    const result = (await api.admin.listUsers({ limit: PAGE_SIZE + 1 })).users;
    if (!this.isActive()) return;
    this.users = result.slice(0, PAGE_SIZE);
    this.hasMore = result.length > PAGE_SIZE;
    this.rowControl = this.busy.region("rows");
    fill(this.rows, ...this.users.map((user) => this.row(user)));
    this.renderCard();
    this.renderMore();
  }

  /** With a problem and no accounts, the card shows only the problem. */
  private renderCard(): void {
    const failure = Boolean(this.messages.error) && this.users.length === 0;
    if (failure === this.failureShown) return;
    this.failureShown = failure;
    if (failure) this.card.replaceChildren(h("p", { class: "notice bad", role: "alert" }, this.messages.error));
    else this.card.replaceChildren(...this.content);
  }

  private renderMore(): void {
    fill(this.moreButton, this.busy.active ? t("app.admin.loading") : t("app.admin.load_more"));
    if (this.hasMore && this.moreSlot.empty) this.moreSlot.set(this.moreButton);
    if (!this.hasMore) this.moreSlot.set();
  }

  private setBusy(busy: boolean): void {
    this.busy.set(busy);
    this.renderMore();
  }

  private row(user: AdminUser): HTMLTableRowElement {
    let action: Child;
    if (user.id === this.context.session?.user.id) action = h("span", { class: "muted" }, t("app.admin.current_account"));
    else if (user.kind === AccountKind.APPLICATION) action = link(`/app/admin/apps/${encodeURIComponent(user.id)}`, t("app.apps.manage"));
    else if (user.isActive) action = this.rowControl(textButton(t("app.admin.disable"), () => void this.deactivate(user.id, user.username), { "aria-label": t("app.admin.disable_label", { username: user.username }) }));
    else action = reactivateForm({
      userId: user.id, username: user.username, configuration: this.context.configuration,
      fail: (text) => { this.messages.fail(text); this.renderCard(); },
      complete: async () => { await this.refresh(); if (this.isActive()) this.messages.status(t("app.admin.restored", { username: user.username })); },
    });
    return h("tr", null,
      h("td", null, link(`/app/admin/users/${encodeURIComponent(user.id)}`, h("code", null, user.username))),
      h("td", null, user.displayName),
      h("td", null, h("span", { class: "pill" }, user.isActive ? t("app.admin.status_active") : t("app.admin.status_disabled"))),
      h("td", null, user.createdAt.toLocaleDateString()),
      h("td", null, action));
  }

  private async loadMore(): Promise<void> {
    this.setBusy(true);
    this.messages.fail("");
    try {
      const result = (await api.admin.listUsers({ offset: this.users.length, limit: PAGE_SIZE + 1 })).users;
      if (!this.isActive()) return;
      const added = result.slice(0, PAGE_SIZE);
      this.users = [...this.users, ...added];
      this.hasMore = result.length > PAGE_SIZE;
      this.rows.append(...added.map((user) => this.row(user)));
    } catch (cause) {
      if (this.isActive()) this.messages.fail(message(cause, t("app.admin.load_more_failed")));
    } finally {
      if (this.isActive()) this.setBusy(false);
    }
  }

  private async createUser(): Promise<void> {
    this.messages.clear();
    if (this.password.value !== this.confirmation.value) return this.messages.fail(t("app.password.mismatch"));
    const lengthError = checkPassword(this.password.value, this.context.configuration);
    if (lengthError) return this.messages.fail(lengthError);
    this.setBusy(true);
    try {
      const request = { username: this.username.value, displayName: this.displayName.value, password: this.password.value };
      if (this.administrator.checked) await api.admin.createAdministrator(request);
      else await api.admin.createUser(request);
      if (!this.isActive()) return;
      resetFields(this.username, this.displayName, this.password, this.confirmation, this.administrator);
      await this.refresh();
      if (this.isActive()) this.messages.status(t("app.admin.created"));
    } catch (cause) {
      if (this.isActive()) this.messages.fail(message(cause, t("app.admin.create_failed")));
    } finally {
      if (this.isActive()) this.setBusy(false);
    }
  }

  private async deactivate(userId: string, username: string): Promise<void> {
    if (!window.confirm(t("app.admin.disable_confirm", { username }))) return;
    this.setBusy(true);
    this.messages.clear();
    try {
      await api.admin.deactivateUser({ userId });
      if (!this.isActive()) return;
      await this.refresh();
      if (this.isActive()) this.messages.status(t("app.admin.disabled", { username }));
    } catch (cause) {
      if (this.isActive()) this.messages.fail(message(cause, t("app.admin.disable_failed")));
    } finally {
      if (this.isActive()) this.setBusy(false);
    }
  }
}

// ---------------------------------------------------------------------------
// One account
// ---------------------------------------------------------------------------

export class AdminUserPage extends AdminPage {
  userId = "";
  private user?: AdminUser;
  private activity?: UserAuthenticationActivity;
  private claims: Claim[] = [];
  private relations: Relation[] = [];
  private claimTypes: ClaimTypePolicy[] = [];
  private heading!: HTMLHeadingElement;
  private readonly body = new Slot();
  private readonly placeholder = h("p", { role: "status" }, t("app.admin_user.loading"));
  private sectionsBuilt = false;

  // The parts that change after a load.
  private readonly facts = h("dl", { class: "facts" });
  private readonly statusSlot = new Slot();
  private statusActive?: boolean;
  private readonly passwordSlot = new Slot();
  private passwordUsername?: string;
  private readonly claimTable = new Slot();
  private readonly relationTable = new Slot();

  // Devices and application details. Each block loads on its own and shows
  // its own messages, so a failure in one block does not stop the page.
  private devices: DeviceSummary[] = [];
  private readonly devicesSlot = new Slot();
  private readonly deviceTableSlot = new Slot();
  private readonly deviceMessages = new Messages();
  private devicesCard?: HTMLElement;
  private deviceLoads = 0;
  private readonly devicesHeading = h("h2", { tabindex: "-1" }, t("app.devices.admin_title"));
  private readonly compromiseButtons = new Map<string, ZestPushButton>();
  private readonly compromise = new CompromisePanel({
    submit: (device, since) => this.reportCompromised(device, since),
    cancelled: (device) => this.focusAfterPanel(device),
  });
  private appClaims: ApplicationClaim[] = [];
  private appTypes: ApplicationClaimTypePolicy[] = [];
  private appType = "";
  private readonly appSlot = new Slot();
  private readonly appTableSlot = new Slot();
  private readonly appMessages = new Messages();
  private appCard?: HTMLElement;
  private appLoads = 0;
  private readonly appHeading = h("h2", { tabindex: "-1" }, t("app.app_claims.admin_title"));
  private approvals: SavedApproval[] = [];
  private readonly approvalsSlot = new Slot();
  private readonly approvalTableSlot = new Slot();
  private readonly approvalMessages = new Messages();
  private readonly approvalsHeading = h("h2", { tabindex: "-1" }, t("app.saved_approvals.title"));
  private approvalsCard?: HTMLElement;
  private approvalLoads = 0;
  private appApplication?: ZestTextField | ZestComboBox;
  private readonly appTypeSelect = comboBox(t("app.account.field_detail"), [], { required: true, on: { change: () => this.chooseAppType(this.appTypeSelect.value, true) } });
  private readonly appValue = new ClaimValueInput(t("app.account.field_value"), "application-claim-value");

  private readonly username = textField(t("app.admin.username"), { autocomplete: "off", required: true, "aria-describedby": "username-rule" });
  private readonly displayName = textField(t("app.admin.display_name"), { maxlength: 254, required: true });
  private readonly claimType = suggestField(t("app.account.field_detail"), [], { required: true });
  private readonly claimValue = textField(t("app.account.field_value"), { required: true });
  private readonly expires = h("date-time-picker", { mode: "date" });
  private readonly relation = comboBox(t("app.admin_user.col_relation"), choices(RELATIONS), { value: "manage_claims" });
  private readonly objectType = comboBox(t("app.admin_user.object_type"), choices(OBJECT_TYPES), { value: "domain", on: { change: () => this.objectTypeChanged() } });
  private readonly objectId = suggestField(t("app.admin_user.object_id"), [], { required: true });
  private lock?: ZestCheckBox;

  private get self(): boolean {
    return this.userId === this.context.session?.user.id;
  }

  protected build(): Child {
    const header = adminHeader(this.context.path, t("app.admin_user.title"));
    this.heading = header.heading;
    this.objectId.setAttribute("value", this.context.configuration.domain);
    return [...header.nodes, this.body.anchor];
  }

  protected async start(): Promise<void> {
    this.body.set(h("section", { class: "card" }, this.placeholder));
    await this.load(async () => {
      await this.refresh();
      const registry = await api.admin.listClaimTypes({});
      if (!this.isActive()) return;
      this.claimTypes = registry.claimTypes;
      setOptions(this.claimType, claimTypeOptions(this.claimTypes));
      this.objectTypeOptions();
    }, () => t("app.admin_user.load_failed"));
  }

  protected showLoadError(text: string): void {
    this.messages.fail(text);
    if (!this.user) {
      this.placeholder.setAttribute("role", "alert");
      fill(this.placeholder, text);
    }
  }

  protected async refresh(): Promise<void> {
    const userId = this.userId;
    const [found, seen, held, granted] = await Promise.all([
      api.admin.getUser({ userId }),
      api.admin.getUserAuthenticationActivity({ userId }),
      api.admin.getUserClaims({ userId }),
      api.admin.listRelations({ subjectType: "user", subjectId: userId }),
    ]);
    if (!this.isActive()) return;
    this.setUser(found.user);
    this.activity = seen.activity;
    this.claims = held.claims;
    this.relations = granted.relations.filter((entry) => !entry.removedAt);
    this.displayName.value = found.user.displayName;
    this.renderSections();
  }

  private setUser(user: AdminUser): void {
    if (this.user?.username !== user.username) {
      this.username.value = user.username;
      // The restore form includes the username in its field labels.
      this.statusActive = undefined;
    }
    this.user = user;
  }

  private renderSections(): void {
    const user = this.user!;
    if (!this.sectionsBuilt) this.buildSections();
    fill(this.heading, user.displayName);
    this.renderFacts(user);
    this.renderStatusAction(user);
    this.renderPassword(user);
    this.renderClaims();
    this.renderRelations();
    this.renderDeviceBlock(user);
    this.renderApplicationBlock(user);
    this.renderApprovalBlock();
  }

  private buildSections(): void {
    this.sectionsBuilt = true;
    const usernameForm = this.busy.form(form({ class: "inline-form", onSubmit: () => void this.renameUser() },
      this.username, this.busy.control(button(t("app.admin_user.rename"), { type: "submit" }))));
    const nameForm = this.busy.form(form({ class: "inline-form", onSubmit: () => void this.saveName() },
      this.displayName, this.busy.control(button(t("app.admin_user.save_name"), { type: "submit" }))));
    const summary = h("section", { class: "card" }, h("h2", null, t("app.admin_user.summary")), this.facts, h("p", { id: "username-rule" }, t("app.admin_user.username_rule")), usernameForm, nameForm, this.statusSlot.anchor, this.messages.element);
    const claimForm = this.busy.form(form({ class: "account-form", onSubmit: () => void this.addClaim() },
      this.claimType, this.claimValue,
      h("label", null, h("span", null, t("app.admin_user.expires_optional")), this.expires),
      this.busy.control(button(t("app.admin_user.add_claim"), { type: "submit" }))));
    const claims = h("section", { class: "card" }, h("h2", null, t("app.admin_user.claims_title")), this.claimTable.anchor, claimForm);
    const grantForm = this.busy.form(form({ class: "account-form", onSubmit: () => void this.grant() },
      this.relation, this.objectType, this.objectId,
      this.busy.control(button(t("app.admin_user.grant"), { type: "submit" }))));
    const relations = h("section", { class: "card" }, h("h2", null, t("app.admin_user.relations_title")), h("p", null, t("app.admin_user.relations_intro")), this.relationTable.anchor, grantForm);
    this.body.set(summary, this.passwordSlot.anchor, claims, this.devicesSlot.anchor, this.appSlot.anchor, this.approvalsSlot.anchor, relations);
  }

  private renderFacts(user: AdminUser): void {
    const activity = this.activity;
    const fact = (label: string, value: Child) => [h("dt", null, label), h("dd", null, value)];
    fill(this.facts,
      fact(t("app.admin.col_username"), h("code", null, user.username)),
      fact(t("app.party.field.account_id"), h("code", null, user.id)),
      fact(t("app.admin.col_status"), user.isActive ? t("app.admin.status_active") : t("app.admin.status_disabled")),
      fact(t("app.admin.col_created"), when(user.createdAt)),
      fact(t("app.admin_user.last_sign_in"), when(activity?.lastAuthenticatedAt)),
      fact(t("app.admin_user.last_sign_in_methods"), methodText(activity?.lastAuthenticationMethods)),
      fact(t("app.admin_user.last_browser_sign_in"), when(activity?.lastInteractiveAuthenticatedAt)),
      fact(t("app.admin_user.last_seen"), when(activity?.lastSeenAt)),
      fact(t("app.admin_user.sign_in_count"), activity?.successfulAuthenticationCount ?? 0),
      fact(t("app.admin_user.active_sessions"), activity?.activeBrowserSessionCount ?? 0));
  }

  /** The disable button, or the restore form for a disabled account. It is
   * made again when the username or active state changes. */
  private renderStatusAction(user: AdminUser): void {
    if (this.self || this.statusActive === user.isActive) return;
    this.statusActive = user.isActive;
    if (user.kind === AccountKind.APPLICATION) {
      this.statusSlot.set(link(`/app/admin/apps/${encodeURIComponent(user.id)}`, t("app.apps.manage")));
      return;
    }
    if (user.isActive) {
      this.statusSlot.set(h("div", { class: "button-row" }, this.busy.region("status")(textButton(t("app.admin.disable"), () => this.deactivate()))));
      return;
    }
    this.busy.region("status");
    this.statusSlot.set(reactivateForm({
      userId: this.userId, username: user.username, configuration: this.context.configuration,
      fail: (text) => this.messages.fail(text),
      complete: async () => { await this.refresh(); if (this.isActive()) this.messages.status(t("app.admin.restored", { username: user.username })); },
    }));
  }

  private renderPassword(user: AdminUser): void {
    const shown = user.kind !== AccountKind.APPLICATION && user.isActive && !this.self;
    if (shown && this.passwordUsername !== user.username) this.passwordSlot.set(this.passwordCard(user));
    if (!shown && this.passwordUsername) { this.passwordSlot.set(); this.busy.region("password"); this.lock = undefined; }
    this.passwordUsername = shown ? user.username : undefined;
    if (this.lock) this.lock.checked = user.passwordLocked === true;
  }

  private passwordCard(user: AdminUser): HTMLElement {
    const control = this.busy.region("password");
    const password = textField(t("app.password.new"), { type: "password", autocomplete: "new-password", "aria-describedby": "admin-reset-rule", required: true });
    const confirmation = textField(t("app.password.confirm_new"), { type: "password", autocomplete: "new-password", required: true });
    const resetForm = control(form({ class: "account-form", onSubmit: () => void this.resetPassword(password, confirmation) },
      hiddenUsername(user.username), password, confirmation, control(button(t("app.admin_user.password_submit"), { type: "submit" }))));
    this.lock = control(h("check-box", { class: "checkbox-label", "aria-describedby": "admin-lock-help", on: { change: () => this.setLock(this.lock!.checked) } }, t("app.admin_user.lock_label")));
    return h("section", { class: "card" },
      h("h2", null, t("app.admin_user.password_title")),
      h("p", { id: "admin-reset-rule" }, `${passwordRule(this.context.configuration)} ${t("app.admin_user.password_intro")}`),
      resetForm,
      h("h3", null, t("app.admin_user.lock_title")),
      h("p", { id: "admin-lock-help" }, t("app.admin_user.lock_intro")),
      this.lock);
  }

  private renderClaims(): void {
    const control = this.busy.region("claims");
    if (!this.claims.length) { this.claimTable.set(h("p", { class: "muted" }, t("app.account.details_empty"))); return; }
    const headings = [t("app.account.col_detail"), t("app.account.col_value"), t("app.admin_user.col_confirmed"), t("app.admin_user.col_expires"), t("app.account.col_action")];
    this.claimTable.set(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, ...headings.map((text) => h("th", null, text)))),
      h("tbody", null, ...this.claims.map((claim) => h("tr", null,
        h("td", null, claimTypeLabel(claim.claimType), " ", h("small", null, h("code", null, claim.claimType))),
        h("td", null, claimText(claim)),
        h("td", null, claim.signatures.length ? t("app.common.yes") : t("app.common.no")),
        h("td", null, when(claim.expiresAt)),
        h("td", null, control(textButton(t("app.common.remove"), () => this.removeClaim(claim))))))))));
  }

  private renderRelations(): void {
    const control = this.busy.region("relations");
    if (!this.relations.length) { this.relationTable.set(h("p", { class: "muted" }, t("app.admin_user.relations_empty"))); return; }
    const headings = [t("app.admin_user.col_relation"), t("app.admin_user.col_object"), t("app.admin_user.col_since"), t("app.account.col_action")];
    this.relationTable.set(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, ...headings.map((text) => h("th", null, text)))),
      h("tbody", null, ...this.relations.map((entry) => h("tr", null,
        h("td", null, h("code", null, entry.relation)),
        h("td", null, entry.objectType, " ", h("code", null, entry.objectId)),
        h("td", null, when(entry.createdAt)),
        h("td", null, control(textButton(t("app.common.remove"), () => this.revoke(entry))))))))));
  }

  /** A claim type object takes a claim type from the list; a domain takes this domain. */
  private objectTypeChanged(): void {
    this.objectId.value = this.objectType.value === "domain" ? this.context.configuration.domain : "";
    this.objectTypeOptions();
  }

  private objectTypeOptions(): void {
    setOptions(this.objectId, this.objectType.value === "claim_type" ? claimTypeOptions(this.claimTypes) : []);
  }

  // -- Devices ---------------------------------------------------------------

  /** Show the block only for an account kind that can enroll devices. A
   * disabled account keeps the block: an administrator who disables a
   * compromised account must still see and revoke its devices. */
  private renderDeviceBlock(user: AdminUser): void {
    if (!humanAccountKind(user)) {
      if (this.devicesCard) { this.compromise.close(); this.devicesSlot.set(); this.devicesCard = undefined; this.busy.region("devices"); }
      return;
    }
    if (!this.devicesCard) {
      this.devicesCard = h("section", { class: "card", id: "account-devices" },
        this.devicesHeading,
        h("p", null, t("app.devices.admin_intro")),
        this.deviceTableSlot.anchor,
        this.compromise.slot.anchor,
        this.deviceMessages.element);
      this.devicesSlot.set(this.devicesCard);
      this.deviceTableSlot.set(h("p", { role: "status" }, t("app.devices.loading")));
    }
    void this.loadDevices();
  }

  private async loadDevices(): Promise<void> {
    const count = ++this.deviceLoads;
    try {
      const { devices } = await api.admin.listUserDevices({ userId: this.userId });
      if (!this.isActive() || count !== this.deviceLoads) return;
      this.devices = devices;
      this.deviceMessages.fail("");
      this.renderDevices();
    } catch (cause) {
      if (!this.isActive() || count !== this.deviceLoads) return;
      this.busy.region("devices");
      this.compromiseButtons.clear();
      this.compromise.close();
      // The load problem goes in place of the table, so that it stays when an
      // action shows its own problem in the block messages.
      this.deviceTableSlot.set(h("p", { class: "notice bad", role: "alert" }, message(cause, t("app.devices.load_failed"))));
    }
  }

  private renderDevices(): void {
    const control = this.busy.region("devices");
    this.compromiseButtons.clear();
    const open = this.compromise.deviceKeyId;
    if (open && !this.devices.some((device) => device.deviceKeyId === open)) this.compromise.close();
    if (!this.devices.length) { this.deviceTableSlot.set(h("p", { class: "muted" }, t("app.devices.admin_empty"))); return; }
    this.deviceTableSlot.set(deviceTable(this.devices, (device) => {
      const name = deviceName(device);
      const report = control(textButton(t("app.devices.compromise"), () => this.openCompromise(device), { "aria-label": t("app.devices.compromise_label", { name }) }));
      this.compromiseButtons.set(device.deviceKeyId, report);
      if (device.revokedAt) return report;
      return [control(textButton(t("app.devices.revoke"), () => void this.revokeDevice(device), { "aria-label": t("app.devices.revoke_label", { name }) })), " ", report];
    }));
  }

  private async revokeDevice(device: DeviceSummary): Promise<void> {
    const name = deviceName(device);
    if (!window.confirm(t("app.devices.admin_revoke_confirm", { name, username: this.user?.username ?? "" }))) return;
    // The table is drawn again and its buttons are gone. Keep the keyboard focus in this block.
    await this.blockAct(this.deviceMessages, () => this.revokeDeviceById(device.deviceKeyId), () => this.loadDevices(), t("app.devices.revoked", { name }), (cause) => message(cause, t("app.devices.revoke_failed")), () => keepFocusIn(this.devicesCard, this.devicesHeading));
  }

  /** After a failure, read the list again, so that it shows the state on the server. */
  private async revokeDeviceById(deviceKeyId: string): Promise<void> {
    try {
      await api.admin.revokeUserDevice({ userId: this.userId, deviceKeyId });
    } catch (cause) {
      if (this.isActive()) await this.loadDevices();
      throw cause;
    }
  }

  private openCompromise(device: DeviceSummary): void {
    if (this.busy.active) return;
    this.deviceMessages.clear();
    this.compromise.open(device);
  }

  /** After the panel closes, put the focus on the report button of the
   * device, or on the block heading when the row is gone. */
  private focusAfterPanel(device: DeviceSummary): void {
    const report = this.compromiseButtons.get(device.deviceKeyId);
    if (report?.isConnected) report.focus();
    else this.devicesHeading.focus();
  }

  /** Revoke a lost or stolen device and the devices that it enrolled since
   * `since`. Returns null when it worked, or the problem for the panel. The
   * server asks for the same permission as a plain device revoke. */
  private async reportCompromised(device: DeviceSummary, since: Date): Promise<string | null> {
    this.busy.set(true);
    this.deviceMessages.clear();
    const before = this.devices;
    try {
      const { alsoRevoked } = await api.admin.revokeUserDevice({ userId: this.userId, deviceKeyId: device.deviceKeyId, compromisedSince: since });
      if (!this.isActive()) return null;
      await this.loadDevices();
      if (!this.isActive()) return null;
      // Move the focus first. A screen reader then reads the status after the
      // heading. A focus move after the status can stop that announcement.
      this.devicesHeading.focus();
      this.deviceMessages.status(compromiseDoneText(device, alsoRevoked, [...this.devices, ...before]));
      return null;
    } catch (cause) {
      if (!this.isActive()) return null;
      // Read the list again, so that it shows the state on the server.
      await this.loadDevices();
      const problem = message(cause, t("app.devices.revoke_failed"));
      // A failed load closes the panel, and the focus with it. Then show the
      // problem in the section and put the focus on the section heading.
      if (this.isActive() && this.compromise.deviceKeyId !== device.deviceKeyId) {
        this.devicesHeading.focus();
        this.deviceMessages.fail(problem);
      }
      return problem;
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }

  // -- Saved approvals -------------------------------------------------------

  /** Every account can hold saved approvals, so the block always shows. */
  private renderApprovalBlock(): void {
    if (!this.approvalsCard) {
      this.approvalsCard = h("section", { class: "card", id: "account-saved-approvals" },
        this.approvalsHeading,
        h("p", null, t("app.saved_approvals.admin_intro")),
        this.approvalTableSlot.anchor,
        this.approvalMessages.element);
      this.approvalsSlot.set(this.approvalsCard);
      this.approvalTableSlot.set(h("p", { role: "status" }, t("app.saved_approvals.loading")));
    }
    void this.loadApprovals();
  }

  private async loadApprovals(): Promise<void> {
    const count = ++this.approvalLoads;
    try {
      const { approvals } = await api.admin.listUserSavedApprovals({ userId: this.userId });
      if (!this.isActive() || count !== this.approvalLoads) return;
      this.approvals = approvals;
      this.approvalMessages.fail("");
      this.renderApprovals();
    } catch (cause) {
      if (!this.isActive() || count !== this.approvalLoads) return;
      this.busy.region("approvals");
      this.approvalTableSlot.set();
      this.approvalMessages.fail(message(cause, t("app.saved_approvals.admin_load_failed")));
    }
  }

  private renderApprovals(): void {
    const control = this.busy.region("approvals");
    if (!this.approvals.length) { this.approvalTableSlot.set(h("p", { class: "muted" }, t("app.saved_approvals.admin_empty"))); return; }
    this.approvalTableSlot.set(savedApprovalTable(this.approvals, (approval) => control(textButton(t("app.saved_approvals.revoke"), () => this.revokeApproval(approval), { "aria-label": t("app.saved_approvals.revoke_label", { name: savedApprovalName(approval) }) }))));
  }

  private async revokeApproval(approval: SavedApproval): Promise<void> {
    const name = savedApprovalName(approval);
    if (!window.confirm(t("app.saved_approvals.admin_revoke_confirm", { name, username: this.user?.username ?? "" }))) return;
    // The row and its button are gone. Keep the keyboard focus in this block.
    await this.blockAct(this.approvalMessages, () => this.revokeApprovalById(approval.approvalId), () => this.loadApprovals(), t("app.saved_approvals.revoked", { name }), (cause) => message(cause, t("app.saved_approvals.revoke_failed")), () => keepFocusIn(this.approvalsCard, this.approvalsHeading));
  }

  /** The id of an approval changes at each sign-in. After a failure, read the list again, so the next try uses the current id. */
  private async revokeApprovalById(approvalId: string): Promise<void> {
    try {
      await api.admin.revokeUserSavedApproval({ userId: this.userId, approvalId });
    } catch (cause) {
      if (this.isActive()) await this.loadApprovals();
      throw cause;
    }
  }

  // -- Application details ---------------------------------------------------

  /** Show the block only for an account that can have application claims. */
  private renderApplicationBlock(user: AdminUser): void {
    if (!holdsApplicationClaims(user)) {
      if (this.appCard) { this.appSlot.set(); this.appCard = undefined; this.busy.region("applications"); }
      return;
    }
    if (!this.appCard) {
      // An application account has claims only for its own application id.
      this.appApplication = user.kind === AccountKind.APPLICATION
        ? textField(t("app.app_claims.field_application"), { value: user.applicationId, readonly: true, autocomplete: "off" })
        : suggestField(t("app.app_claims.field_application"), [], { required: true });
      const setForm = this.busy.form(form({ id: "admin-application-claim-form", class: "account-form", onSubmit: () => void this.saveAppClaim() },
        this.appApplication, this.appTypeSelect, this.appValue.anchor,
        this.busy.control(button(t("app.app_claims.save"), { type: "submit" }))));
      this.appCard = h("section", { class: "card", id: "account-application-details" },
        this.appHeading,
        h("p", null, user.kind === AccountKind.APPLICATION ? t("app.app_claims.admin_intro_application") : t("app.app_claims.admin_intro_person")),
        this.appTableSlot.anchor,
        h("h3", null, t("app.app_claims.form_title")),
        setForm,
        this.appMessages.element);
      this.appSlot.set(this.appCard);
      this.appTableSlot.set(h("p", { role: "status" }, t("app.app_claims.loading")));
      this.appValue.setType(undefined, undefined, true);
    }
    void this.loadAppClaims();
  }

  private async loadAppClaims(): Promise<void> {
    const count = ++this.appLoads;
    try {
      // The Account registry call needs no relation, so an operator with only
      // `manage_claims` can read the types. `Admin/list-application-claim-types` needs `admin`.
      const [registry, held] = await Promise.all([api.account.listApplicationClaimTypes({}), api.admin.listApplicationClaims({ subjectUserId: this.userId })]);
      if (!this.isActive() || count !== this.appLoads) return;
      this.appTypes = registry.claimTypes;
      this.appClaims = held.claims;
      this.appMessages.fail("");
      this.renderAppClaims();
    } catch (cause) {
      if (!this.isActive() || count !== this.appLoads) return;
      this.appTableSlot.set();
      this.appMessages.fail(message(cause, t("app.app_claims.load_failed")));
    }
  }

  private renderAppClaims(): void {
    const control = this.busy.region("applications");
    this.appTableSlot.set(this.appClaims.length
      ? applicationClaimTables(this.appClaims, this.appTypes, (claim, type) => control(textButton(t("app.common.remove"), () => void this.removeAppClaim(claim, type?.label ?? claim.claimType), { "aria-label": t("app.app_claims.remove_label", { label: type?.label ?? claim.claimType, application: claim.application.applicationId }) })))
      : h("p", { class: "muted" }, t("app.app_claims.admin_empty")));
    if (this.appApplication && this.appApplication.tagName === "COMBO-BOX") {
      setOptions(this.appApplication as ZestComboBox, [...new Set(this.appClaims.map((claim) => claim.application.applicationId))].sort().map((id) => ({ value: id, label: id })));
    }
    this.appTypeSelect.options = this.appTypes.map((type) => ({ value: type.claimType, label: type.label }));
    const keep = this.appTypes.some((type) => type.claimType === this.appType);
    this.chooseAppType(keep ? this.appType : this.appTypes[0]?.claimType ?? "", false);
  }

  private chooseAppType(claimType: string, clear: boolean): void {
    this.appType = claimType;
    this.appTypeSelect.value = claimType;
    const type = this.appTypes.find((entry) => entry.claimType === claimType);
    this.appValue.setType(type?.valueType, type?.maxBytes, clear);
  }

  private async saveAppClaim(): Promise<void> {
    this.appMessages.clear();
    const type = this.appTypes.find((entry) => entry.claimType === this.appType);
    const applicationId = this.appApplication?.value.trim() ?? "";
    const value = this.appValue.value;
    if (!type) return this.appMessages.fail(t("app.app_claims.choose_detail"));
    if (!applicationId) return this.appMessages.fail(t("app.app_claims.application_missing"));
    if (claimValueTooLong(value, type.maxBytes)) return this.appMessages.fail(t("app.claim.too_long", { label: type.label, max: type.maxBytes }));
    const request = { subjectUserId: this.userId, applicationId, claimType: type.claimType, claimValue: encodeClaimValue(value) };
    if (await this.blockAct(this.appMessages, () => api.admin.setApplicationClaim(request), () => this.loadAppClaims(), t("app.app_claims.saved", { label: type.label, application: applicationId }), (cause) => applicationClaimFailure(cause, t("app.app_claims.save_failed")))) this.appValue.clear();
  }

  private async removeAppClaim(claim: ApplicationClaim, label: string): Promise<void> {
    const application = claim.application.applicationId;
    if (!window.confirm(t("app.app_claims.admin_remove_confirm", { label, application }))) return;
    // The row and its button are gone. Keep the keyboard focus in this block.
    await this.blockAct(this.appMessages, () => api.admin.removeApplicationClaim({ subjectUserId: this.userId, applicationId: application, claimType: claim.claimType }), () => this.loadAppClaims(), t("app.app_claims.removed", { label, application }), (cause) => applicationClaimFailure(cause, t("app.app_claims.remove_failed")), () => keepFocusIn(this.appCard, this.appHeading));
  }

  /** Run one change of a block, load that block again, and tell the result
   * in the block. The load shows its own problem, so it does not throw.
   * `keepFocus` runs before the result is shown: a focus move after the
   * message can stop a screen reader from reading the message. */
  private async blockAct(messages: Messages, work: () => Promise<unknown>, reload: () => Promise<void>, done: string, failed: (cause: unknown) => string, keepFocus?: () => void): Promise<boolean> {
    this.busy.set(true);
    messages.clear();
    try {
      await work();
      if (!this.isActive()) return false;
      await reload();
      if (!this.isActive()) return false;
      keepFocus?.();
      messages.status(done);
      return true;
    } catch (cause) {
      if (this.isActive()) {
        keepFocus?.();
        messages.fail(failed(cause));
      }
      return false;
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }

  private async renameUser(): Promise<void> {
    if (this.busy.active) return;
    const username = this.username.value.trim();
    this.messages.clear();
    if (!username || [...username].length > 128 || /[\s@/\p{Cc}]/u.test(username)) {
      this.messages.fail(t("app.admin_user.username_rule"));
      return;
    }
    if (username === this.user?.username) {
      this.username.value = username;
      return;
    }
    this.busy.set(true);
    try {
      const { user } = await api.admin.renameUser({ userId: this.userId, username });
      if (!this.isActive()) return;
      this.setUser(user);
      this.renderFacts(user);
      this.renderStatusAction(user);
      this.renderPassword(user);
      this.messages.status(t("app.admin_user.renamed", { username: user.username }));
      if (this.self) await this.context.refreshSession();
    } catch (cause) {
      if (!this.isActive()) return;
      this.messages.fail(cause instanceof CsilTransportError && cause.message === "that username is taken"
        ? t("app.admin_user.username_taken") : message(cause, t("app.admin_user.rename_failed")));
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }

  private saveName(): void {
    void this.act(() => api.admin.updateUser({ userId: this.userId, displayName: this.displayName.value.trim() }), t("app.admin_user.name_saved"), t("app.admin_user.name_failed"));
  }

  private async resetPassword(password: ZestTextField, confirmation: ZestTextField): Promise<void> {
    this.messages.clear();
    if (password.value !== confirmation.value) return this.messages.fail(t("app.password.mismatch_new"));
    const lengthError = checkPassword(password.value, this.context.configuration);
    if (lengthError) return this.messages.fail(lengthError);
    if (await this.act(() => api.admin.resetPassword({ userId: this.userId, newPassword: password.value }), t("app.admin_user.password_reset"), t("app.admin_user.password_reset_failed"))) {
      resetFields(password, confirmation);
    }
  }

  private setLock(locked: boolean): void {
    void this.act(() => api.admin.setUserPasswordLock({ userId: this.userId, locked }), locked ? t("app.admin_user.lock_saved") : t("app.admin_user.unlock_saved"), t("app.admin_user.lock_failed"));
  }

  private deactivate(): void {
    const username = this.user?.username ?? "";
    if (window.confirm(t("app.admin.disable_confirm", { username }))) void this.act(() => api.admin.deactivateUser({ userId: this.userId }), t("app.admin.disabled", { username }), t("app.admin.disable_failed"));
  }

  private async addClaim(): Promise<void> {
    const expires = this.expires.value;
    const request = { userId: this.userId, claimType: this.claimType.value.trim(), claimValue: this.claimValue.value, expiresAt: expires ? new Date(`${expires}T00:00:00Z`) : undefined };
    if (await this.act(() => api.admin.setClaim(request), t("app.admin_user.claim_added"), t("app.admin_user.claim_add_failed"))) {
      resetFields(this.claimValue);
      this.expires.formResetCallback();
    }
  }

  private removeClaim(claim: Claim): void {
    if (window.confirm(t("app.admin_user.claim_remove_confirm", { label: claimTypeLabel(claim.claimType) }))) void this.act(() => api.admin.removeClaim({ claimId: claim.claimId }), t("app.admin_user.claim_removed"), t("app.admin_user.claim_remove_failed"));
  }

  private grant(): void {
    const request = { subjectType: "user", subjectId: this.userId, relation: this.relation.value, objectType: this.objectType.value, objectId: this.objectId.value.trim() };
    void this.act(() => api.admin.grantRelation(request), t("app.admin_user.relation_granted"), t("app.admin_user.relation_grant_failed"));
  }

  private revoke(entry: Relation): void {
    if (window.confirm(t("app.admin_user.relation_remove_confirm", { relation: entry.relation, object: entry.objectId }))) void this.act(() => api.admin.removeRelation({ relationId: entry.id }), t("app.admin_user.relation_removed"), t("app.admin_user.relation_remove_failed"));
  }
}
