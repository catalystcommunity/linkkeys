// Application accounts authenticate with named API keys. Only a create
// response contains the token. Never put it in a URL or a default value.
import { api } from "../../transport";
import { AccountKind, type AdminUser, type ApiKeyInfo, type AccountLimits } from "../../generated/types.gen";
import { button, fill, form, h, link, resetFields, textField, type Child } from "../../dom";
import { t } from "../../i18n";
import { AdminPage, Messages, adminHeader, when } from "./common";

const apps = "/app/admin/apps";
const pathFor = (id: string) => apps + "/" + encodeURIComponent(id);
const status = (user: AdminUser) => user.isActive ? t("app.admin.status_active") : t("app.admin.status_disabled");

function idField(): ZestTextField {
  const field = textField(t("app.apps.id"), { required: true, maxlength: 128, autocomplete: "off", spellcheck: false, helper: t("app.apps.id_rule") });
  field.setAttribute("pattern", "[A-Za-z0-9._\\-]{1,128}");
  return field;
}

function table(labels: string[], rows: Child): HTMLElement {
  return h("div", { class: "table-wrap" }, h("table", null,
    h("thead", null, h("tr", null, labels.map(label => h("th", { scope: "col" }, label)))),
    h("tbody", null, rows)));
}

abstract class TokenPage extends AdminPage {
  private readonly dialog = h("dialog", { class: "app-token", "aria-labelledby": "token-heading" });

  protected showToken(token: string, title: string, next?: Child): void {
    const area = h("textarea", { readonly: true, autocomplete: "off", spellcheck: "false", rows: 4, "aria-label": t("app.apps.token") });
    area.value = token;
    const result = h("p", { role: "status" });
    const copy = button(t("app.devices.token_copy"), { onClick: async () => {
      try {
        await navigator.clipboard.writeText(area.value);
        result.textContent = t("app.devices.token_copied");
      } catch {
        area.focus();
        area.select();
        result.textContent = t("app.devices.token_copy_failed");
      }
    } });
    fill(this.dialog, h("h2", { id: "token-heading" }, title), h("p", null, t("app.apps.once")), area,
      h("div", { class: "button-row" }, copy, button(t("app.devices.token_close"), { onClick: () => this.dialog.close() })),
      result, next);
    this.dialog.onclose = () => this.clearToken();
    this.append(this.dialog);
    this.dialog.showModal();
    area.select();
  }

  private clearToken(): void {
    const area = this.dialog.querySelector("textarea");
    if (area) area.value = "";
    this.dialog.replaceChildren();
  }

  override disconnectedCallback(): void {
    this.clearToken();
    super.disconnectedCallback();
  }
}

export class ApplicationsPage extends TokenPage {
  private readonly idField = idField();
  private readonly username = textField(t("app.admin.username"), { autocomplete: "off", helper: t("app.apps.username_hint") });
  private readonly display = textField(t("app.admin.display_name"), { required: true, autocomplete: "off" });
  private readonly search = textField(t("app.apps.search"), { autocomplete: "off", on: { input: () => this.renderList() } });
  private readonly list = h("div", { "aria-live": "polite" });
  private users: AdminUser[] = [];

  protected build(): Child {
    return [...adminHeader(this.context.path, t("app.apps.title"), t("app.apps.intro")).nodes,
      h("section", { class: "card" }, h("h2", null, t("app.apps.create")),
        this.busy.form(form({ class: "account-form", onSubmit: () => void this.create() },
          this.idField, this.display, this.username, this.busy.control(button(t("app.apps.create"), { type: "submit" })))),
        this.messages.element),
      h("section", { class: "card" }, this.search, this.list)];
  }

  protected async start(): Promise<void> {
    this.busy.set(true);
    await this.load(() => this.refresh(), () => t("app.apps.load_error"));
    this.busy.set(false);
  }

  protected async refresh(): Promise<void> {
    const accounts: AdminUser[] = [];
    // list-users pages all account kinds. A page with no apps can precede one with apps.
    const limit = 1000;
    for (let offset = 0; ; offset += limit) {
      const { users } = await api.admin.listUsers({ offset, limit });
      if (!this.isActive()) return;
      accounts.push(...users.filter(user => user.kind === AccountKind.APPLICATION));
      if (users.length < limit) break;
    }
    this.users = accounts;
    this.renderList();
  }

  private renderList(): void {
    const query = this.search.value.trim().toLowerCase();
    const shown = this.users.filter(u => [u.applicationId, u.username, u.displayName].some(v => v?.toLowerCase().includes(query)));
    fill(this.list, shown.length ? table([t("app.apps.id"), t("app.admin.display_name"), t("app.admin.username"), t("app.admin.col_status")],
      shown.map(u => h("tr", null, h("td", null, link(pathFor(u.id), u.applicationId || u.username)),
        h("td", null, u.displayName), h("td", null, u.username), h("td", null, status(u)))))
      : h("p", { class: "muted" }, t("app.apps.empty")));
  }

  private async create(): Promise<void> {
    if (this.busy.active) return;
    const applicationId = this.idField.value.trim();
    const username = this.username.value.trim() || applicationId;
    this.busy.set(true);
    this.messages.clear();
    try {
      const { user, apiKey } = await api.admin.createUser({ applicationId, username, displayName: this.display.value.trim() });
      if (!this.isActive()) return;
      resetFields(this.idField, this.username, this.display, this.search);
      this.users.unshift(user);
      this.renderList();
      const manage = link(pathFor(user.id), t("app.apps.manage"));
      if (apiKey) this.showToken(apiKey, t("app.apps.new_token", { name: user.username }), manage);
      else this.messages.fail(t("app.apps.no_token"));
    } catch {
      if (this.isActive()) this.messages.fail(t("app.apps.create_error"));
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }
}

export class ApplicationPage extends TokenPage {
  userId!: string;
  private readonly body = h("div", { class: "application-sections" });
  private readonly tokenFeedback = new Messages();
  private readonly limitsFeedback = new Messages();
  private heading!: HTMLHeadingElement;
  private readonly nameField = textField(t("app.apps.token_name"), { autocomplete: "off", required: true, maxlength: 64 });
  private readonly tokens = h("div");
  private keys: ApiKeyInfo[] = [];

  protected build(): Child {
    const header = adminHeader(this.context.path, t("app.apps.title"));
    this.heading = header.heading;
    return [...header.nodes, link(apps, t("app.apps.back")), this.messages.element, this.body];
  }

  protected async start(): Promise<void> {
    await this.load(() => this.refresh(), () => t("app.apps.load_error"));
  }

  protected async refresh(): Promise<void> {
    const userId = this.userId;
    const { user } = await api.admin.getUser({ userId });
    if (!this.isActive()) return;
    if (user.kind !== AccountKind.APPLICATION || user.purgedAt) {
      fill(this.body);
      this.messages.fail(t("app.apps.not_app"));
      return;
    }
    const [tokens, grants, limits] = await Promise.all([
      api.admin.listApiKeys({ userId }),
      api.admin.listRelations({ subjectType: "user", subjectId: userId }),
      api.admin.getAccountLimits({ userId }),
    ]);
    if (!this.isActive()) return;
    const access = grants.relations.find(r => !r.removedAt && r.objectType === "domain" &&
      r.objectId === this.context.configuration.domain && r.relation === "api_access");
    this.keys = tokens.keys;
    this.heading.textContent = user.displayName || user.username;
    const control = this.busy.region("app");
    const id = idField();
    id.value = user.applicationId ?? "";
    const summary = h("section", { class: "card" },
      h("div", { class: "row" }, h("h2", null, user.username), h("span", { class: "pill" }, status(user)),
        link("/app/admin/users/" + encodeURIComponent(userId), t("app.apps.account"))),
      control(form({ class: "inline-form", onSubmit: () => {
        if (id.value === user.applicationId || !window.confirm(t("app.apps.change_confirm", { id: id.value }))) return;
        void this.change(() => api.admin.setApplicationId({ userId, applicationId: id.value }));
      } }, id, control(button(t("app.apps.change"), { type: "submit" })))),
      h("p", null, access ? t("app.apps.access_on") : t("app.apps.access_off")),
      h("div", { class: "button-row" },
        control(button(access ? t("app.apps.deny") : t("app.apps.allow"), { onClick: () => {
          if (!window.confirm(access ? t("app.apps.deny_confirm", { name: user.username }) : t("app.apps.allow_confirm", { name: user.username }))) return;
          void this.change(() => access ? api.admin.removeRelation({ relationId: access.id }) :
            api.admin.grantRelation({ subjectType: "user", subjectId: userId, objectType: "domain", objectId: this.context.configuration.domain, relation: "api_access" }));
        } })),
        control(button(user.isActive ? t("app.apps.disable") : t("app.apps.enable"), { variant: user.isActive ? "danger" : "default", onClick: () => {
          if (!window.confirm(user.isActive ? t("app.apps.disable_confirm", { name: user.username }) : t("app.apps.enable_confirm", { name: user.username }))) return;
          void this.change(() => user.isActive ? api.admin.deactivateUser({ userId }) : api.admin.activateUser({ userId }));
        } }))));
    const credentials = h("section", { class: "card" }, h("h2", null, t("app.apps.tokens")),
      h("p", null, user.isActive ? t("app.apps.rotate") : t("app.apps.disabled")),
      user.isActive && control(form({ class: "inline-form", onSubmit: () => void this.issue() },
        this.nameField, control(button(t("app.apps.issue"), { type: "submit" })))), this.tokenFeedback.element, this.tokens);
    this.renderTokens();
    fill(this.body, summary, credentials, this.limitsForm(limits.limits));
  }

  private renderTokens(): void {
    const control = this.busy.region("keys");
    const rows = this.keys.map(key => {
      const hint = key.hint ? "…" + key.hint : key.keyId;
      const revoke = control(button(t("app.apps.revoke"), {
        variant: "danger", "aria-label": t("app.apps.revoke_label", { name: key.name, hint }),
        onClick: () => {
          if (!window.confirm(t("app.apps.revoke_confirm", { name: key.name, hint }))) return;
          void this.change(async () => {
            const result = await api.admin.revokeApiKey({ userId: this.userId, keyId: key.keyId });
            if (!result.revoked) throw new Error("Token revocation failed");
          }, this.tokenFeedback);
        },
      }));
      return h("li", { class: "row" },
        h("div", null, h("strong", null, key.name), " ", h("code", null, hint),
          h("small", null, t("app.apps.created", { date: when(key.createdAt) })),
          h("small", null, t("app.apps.used", { date: when(key.lastUsedAt) }))), revoke);
    });
    fill(this.tokens, rows.length ? h("ul", { class: "token-list" }, rows) : h("p", { class: "muted" }, t("app.apps.no_tokens")));
  }

  private clearFeedback(): void {
    this.messages.clear();
    this.tokenFeedback.clear();
    this.limitsFeedback.clear();
  }

  private async issue(): Promise<void> {
    if (this.busy.active) return;
    const name = this.nameField.value.trim();
    this.clearFeedback();
    if (!name) return this.tokenFeedback.fail(t("app.apps.name_required"));
    this.busy.set(true);
    try {
      const { key, apiKey } = await api.admin.createApiKey({ userId: this.userId, name });
      if (!this.isActive()) return;
      this.showToken(apiKey, t("app.apps.new_token", { name: key.name }));
      resetFields(this.nameField);
      this.keys.unshift(key);
      this.renderTokens();
    } catch {
      if (this.isActive()) this.tokenFeedback.fail(t("app.apps.issue_error"));
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }

  private async change(work: () => Promise<unknown>, feedback = this.messages): Promise<void> {
    if (this.busy.active) return;
    this.busy.set(true);
    this.clearFeedback();
    try {
      await work();
      if (!this.isActive()) return;
      feedback.status(t("app.apps.saved"));
      await this.load(() => this.refresh(), () => t("app.apps.load_error"));
    } catch {
      if (this.isActive()) feedback.fail(t("app.apps.change_error"));
    } finally {
      if (this.isActive()) this.busy.set(false);
    }
  }

  private limitsForm(limits: AccountLimits): HTMLElement {
    const control = this.busy.region("limits");
    const input = (key: keyof AccountLimits, label: string) => {
      const field = textField(label, { inputmode: "numeric", required: key === "distinctUserWindowDays", autocomplete: "off" });
      field.value = limits[key]?.toString() ?? "";
      return field;
    };
    const keys = input("maxApiKeys", t("app.apps.max_keys"));
    const users = input("maxDistinctUsers", t("app.apps.max_users"));
    const days = input("distinctUserWindowDays", t("app.apps.days"));
    const rate = input("requestsPerMinute", t("app.apps.rate"));
    const burst = input("requestBurst", t("app.apps.burst"));
    const fields = [keys, users, days, rate, burst];
    const save = () => {
      this.clearFeedback();
      if (fields.some(f => f.value && (!/^[1-9][0-9]*$/.test(f.value) || Number(f.value) > 2147483647)) ||
          !days.value || Number(days.value) > 366 || (burst.value && !rate.value)) {
        this.limitsFeedback.fail(t("app.apps.invalid_limits"));
        return;
      }
      void this.change(() => api.admin.setAccountLimits({ userId: this.userId, limits: {
        maxApiKeys: Number(keys.value) || undefined, maxDistinctUsers: Number(users.value) || undefined,
        distinctUserWindowDays: Number(days.value), requestsPerMinute: Number(rate.value) || undefined,
        requestBurst: Number(burst.value) || undefined,
      } }), this.limitsFeedback);
    };
    return h("section", { class: "card" }, h("h2", null, t("app.apps.limits")), h("p", null, t("app.apps.limits_help")),
      control(form({ class: "account-form", onSubmit: save }, fields, control(button(t("app.apps.save_limits"), { type: "submit" })))), this.limitsFeedback.element);
  }
}
