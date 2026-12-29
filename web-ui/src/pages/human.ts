import { api, CsilTransportError } from "../transport";
import { button, checkBox, Feedback, fill, form, resetFields, h, link, textArea, textField, type Child } from "../dom";
import { Page, createPage } from "../page";
import type { PageProps } from "../shared";
import type { HumanRequest, HumanTicket, TrustChange, TrustGraph, TrustPreview } from "../generated/types.gen";

const ticketKey = "linkkeys-human-request";
export function rememberInvitation(): void {
  const fragment = new URLSearchParams(location.hash.slice(1));
  if (!fragment.has("ticket")) return;
  sessionStorage.setItem(ticketKey, fragment.toString());
  history.replaceState({}, "", location.pathname);
}

function ticketFor(r: HumanRequest): HumanTicket {
  return { domain: r.subject.split("@")[1], requestId: r.requestId };
}

function invitation(r: HumanRequest): string {
  const origin = new URL(r.signerOrigin);
  if (origin.protocol !== "https:" || origin.username || origin.password) throw new Error("Invalid address");
  const url = new URL("/app/vouch", origin);
  url.hash = new URLSearchParams({ domain: ticketFor(r).domain, ticket: r.requestId }).toString();
  return url.href;
}

abstract class TrustPage extends Page {
  protected feedback = new Feedback();
  protected body = h("div", { class: "trust-body" });
  private busy = false;
  protected async run(action: () => Promise<void>): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    this.feedback.clear();
    this.body.setAttribute("aria-busy", "true");
    try { await action(); }
    catch (e) {
      if (this.isActive()) this.feedback.error(e instanceof CsilTransportError ? e.message : "Could not complete the request. Try again.");
    } finally {
      this.busy = false;
      this.body.removeAttribute("aria-busy");
    }
  }
  protected shell(title: string): HTMLElement {
    return h("main", { class: "wrap trust" }, h("p", { class: "eyebrow" }, this.context.configuration.domain),
      h("h1", null, title), this.feedback.element, this.body);
  }
}

class VouchPage extends TrustPage {
  protected build() { return this.shell("Human verification"); }
  protected async start() {
    await this.run(async () => {
      const saved = new URLSearchParams(sessionStorage.getItem(ticketKey) ?? "");
      const requestId = saved.get("ticket");
      if (!requestId) return this.refresh();
      const clear = () => sessionStorage.removeItem(ticketKey);
      fill(this.body, button("Dismiss invitation", { onClick: () => { clear(); void this.run(() => this.refresh()); } }));
      const req = await api.browserHuman.inspect({ domain: saved.get("domain") ?? "", requestId });
      if (!this.isActive()) return;
      const portable = checkBox("Allow onward sharing of this signature and include my portable endorsements. Other domains can retain the signed path, including account IDs and names.");
      fill(this.body, h("section", { class: "card" },
        h("h2", null, "Do you know the person who controls this account?"),
        h("strong", null, req.subjectName), h("code", null, req.subject),
        h("p", null, "You are signing as ", h("strong", null, req.signerName), ". Your account identity and signature will be visible to the requester and their domain administrators."),
        h("p", null, "Only confirm if you know that a person controls this account. The request expires ", req.expiresAt.toLocaleString(), "."), portable,
        h("div", { class: "button-row" },
          button("Decline", { onClick: () => { clear(); void this.run(() => this.refresh()); } }),
          button("Vouch for this person", { variant: "primary", onClick: () => void this.run(async () => {
            if (portable.checked) await api.browserHuman.confirmPortable(req);
            else await api.browserHuman.confirm(req);
            clear();
            fill(this.body, h("p", { class: "notice good", role: "status" }, "You vouched for ", req.subjectName, "."), link("/app/account", "Back to account"));
          }) }))));
    });
  }
  private pending(req: HumanRequest): Child {
    const url = invitation(req);
    return h("article", { class: "trust-row" }, h("strong", null, req.signerName),
      h("small", null, "Expires ", req.expiresAt.toLocaleString()),
      textField("Private invitation link", { readonly: true, value: url }),
      h("div", { class: "button-row" },
        button("Copy link", { onClick: () => void this.run(async () => {
          await navigator.clipboard.writeText(url);
          this.feedback.status("Link copied. Send it to the named person.");
        }) }),
        button("Withdraw request", { onClick: () => void this.run(async () => {
          await api.browserHuman.withdraw(ticketFor(req));
          await this.refresh();
        }) })));
  }
  private async refresh() {
    const status = await api.browserHuman.status({});
    if (!this.isActive()) return;
    const name = textField("Signer’s LinkKeys username and domain", { required: true, placeholder: "person@example.com", autocomplete: "off" });
    fill(this.body, h("section", { class: "card" },
      h("h2", null, status.trusted ? "You have a trusted endorsement" : "You need a trusted endorsement"),
      h("p", null, "Ask someone who knows you to confirm that a person controls your account. Send the private link to that person. If they make the endorsement portable, other domains can store your account name, ID and signed path."),
      form({ class: "account-form", onSubmit: () => void this.run(async () => {
        await api.browserHuman.request({ signerName: name.value.trim() });
        await this.refresh();
      }) }, name, button("Create request", { type: "submit" }))),
      status.pending.length > 0 && h("section", { class: "card" }, h("h2", null, "Waiting for a response"), status.pending.map(r => this.pending(r))),
      h("section", { class: "card" }, h("h2", null, "People who vouched for you"),
        status.received.length === 0 && h("p", null, "No endorsements yet."),
        status.received.map(e => h("p", null, e.signerName, " · ", e.signedAt.toLocaleDateString()))));
  }
}

const entries = (value: string) => [...new Set(value.split(/[\s,]+/).filter(Boolean))];
const list = (items: string[]) => h("ul", null, items.map(id => h("li", null, id)));

class GraphPage extends TrustPage {
  private readonly preview = h("section", { class: "card", hidden: true, tabindex: "-1" });
  private readonly reason = textField("Reason for this change", { required: true, maxlength: 500 });
  private readonly selection = h("section", { class: "card" });
  private readonly results = h("div", { class: "trust-matches" });
  private graph!: TrustGraph;
  private names = new Map<string, string>();
  protected build() { return this.shell("Human trust"); }
  protected async start() { await this.run(() => this.refresh()); }
  private action(title: string, action: string, target: string): HTMLElement {
    return button(title, { onClick: () => void this.propose({ action, target, reason: this.reason.value.trim() }) });
  }
  private propose(change: TrustChange) {
    if (!change.reason) { this.reason.focus(); this.feedback.error("Enter a reason before you preview this change."); return; }
    return this.run(async () => this.showPreview(await api.trustAdministration.preview(change)));
  }
  private showPreview(p: TrustPreview) {
    this.preview.hidden = false;
    const what = ({ remove: "Remove trust in one account", exclude: "Exclude the entire branch", reinstate: "Reverse an exclusion", policy: "Change seed policy" } as Record<string, string>)[p.change.action];
    fill(this.preview, h("h2", null, what), h("p", null, p.change.target, " · ", p.change.reason),
      p.change.policy && h("pre", null, JSON.stringify(p.change.policy, null, 2)),
      h("h3", null, "Directly affected (", p.affected.length, ")"), list(p.affected),
      h("h3", null, "Lose trust (", p.lost.length, ")"), list(p.lost),
      h("h3", null, "Gain trust (", p.gained.length, ")"), list(p.gained),
      h("div", { class: "button-row" }, button("Cancel", { onClick: () => { this.preview.hidden = true; } }),
        button("Confirm change", { variant: "danger", onClick: () => void this.run(async () => {
          await api.trustAdministration.apply(p);
          resetFields(this.reason);
          await this.refresh();
          this.feedback.status("Trust rules updated.");
        }) })));
    this.preview.focus();
  }
  private person(id: string): HTMLElement {
    return button(this.names.get(id) ?? id, { onClick: () => this.select(id) });
  }
  private select(id: string) {
    const g = this.graph;
    const status = g.excluded.includes(id) ? "Excluded" : g.seeds.includes(id) ? "Seed" : g.trusted.includes(id) ? "Trusted" : "No trusted path";
    const side = (incoming: boolean) => {
      const edges = g.edges.filter(e => (incoming ? e.subject : e.signer) === id);
      return h("div", null, h("h3", null, incoming ? "Vouched for by" : "Vouched for"),
        !edges.length && h("p", null, "None"),
        edges.map(e => h("div", { class: "trust-row" }, this.person(incoming ? e.signer : e.subject),
          h("small", null, "Signed ", e.signedAt.toLocaleString(), " · expires ", e.expiresAt.toLocaleDateString()),
          button("Verify signatures", { onClick: () => void this.run(async () => {
            const proof = await api.trustAdministration.evidence({ domain: this.context.configuration.domain, requestId: e.requestId });
            const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(proof.answer.signerKey));
            const fp = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
            fill(this.preview, h("h2", null, "Verified personal and domain signatures · is_human = true"),
              h("p", null, proof.answer.signer, " → ", proof.answer.request.subject),
              h("p", null, "Signer key ", proof.answer.signerKeyId), h("code", null, fp),
              h("p", null, "Domain key ", proof.domainKeyId), button("Close", { onClick: () => { this.preview.hidden = true; } }));
            this.preview.hidden = false;
            this.preview.focus();
          }) }))));
    };
    fill(this.selection, h("h2", null, this.names.get(id) ?? id), h("code", null, id), h("p", { class: "notice" }, status),
      h("div", { class: "trust-sides" }, side(true), side(false)), h("p", null, "Removing one account preserves independent paths. Branch exclusion also blocks every downstream account, including anyone with another path."),
      h("div", { class: "button-row" }, this.action("Preview removal", "remove", id), this.action("Preview branch exclusion", "exclude", id)));
  }
  private policy() {
    const p = this.graph.policy;
    const accounts = textArea("Seed accounts · UUID@domain", { rows: 3, value: p.accounts.join("\n") });
    const domains = textArea("Domains that validate human signers", { rows: 3, value: p.domains.join("\n") });
    const custom = checkBox("Use a custom quorum", { checked: !!p.quorum });
    const number = (label: string, n: number) => textField(label, { inputmode: "numeric", value: String(n) });
    const n = number("N · Direct seeds", p.quorum?.directSeeds ?? 1);
    const m = number("M · Distinct seed origins", p.quorum?.distinctSeeds ?? 1);
    const x = number("X · Trusted people", p.quorum?.downstreamPeople ?? 2);
    const limits = h("div", { class: "trust-sides", hidden: !p.quorum }, n, m, x);
    custom.addEventListener("change", () => { limits.hidden = !custom.checked; });
    return h("section", { class: "card" }, h("h2", null, "Trust policy"),
      h("p", null, "A domain must confirm each person’s human status. An account seed uses its permanent ID. Enter one entry per line."),
      h("div", { class: "trust-sides" }, accounts, domains), custom, limits,
      h("small", null, "The default needs one trusted path. A custom policy needs N direct seeds or X trusted people from at least M seeds. X must exceed N."),
      button("Preview policy", { onClick: () => {
        const directSeeds = Number(n.value), distinctSeeds = Number(m.value), downstreamPeople = Number(x.value);
        if (custom.checked && (![directSeeds, distinctSeeds, downstreamPeople].every(v => Number.isSafeInteger(v) && v > 0) || downstreamPeople <= directSeeds))
          return this.feedback.error("Use positive integers with X greater than N.");
        void this.propose({ action: "policy", target: "", reason: this.reason.value.trim(), policy: {
          accounts: entries(accounts.value), domains: entries(domains.value.toLowerCase()), quorum: custom.checked ? { directSeeds, distinctSeeds, downstreamPeople } : undefined } });
      } }));
  }
  private async refresh() {
    const g = await api.trustAdministration.graph({});
    if (!this.isActive()) return;
    this.graph = g;
    this.preview.hidden = true;
    this.names.clear();
    for (const edge of g.edges) {
      this.names.set(edge.subject, edge.subjectName);
      this.names.set(edge.signer, edge.signerName);
    }
    const ids = [...new Set([...g.seeds, ...this.names.keys(), ...g.excluded])];
    const search = textField("Find an account by name, domain or UUID", { type: "search" });
    const filter = () => {
      const found = ids.filter(id => (id + " " + (this.names.get(id) ?? "")).toLowerCase().includes(search.value.toLowerCase()));
      fill(this.results, found.slice(0, 24).map(id => this.person(id)), found.length > 24 && h("small", null, "Refine the search to see more accounts."));
    };
    search.addEventListener("input", filter);
    filter();
    fill(this.selection, h("p", null, "Select an account to follow its signatures."));
    const reversed = new Set(g.decisions.filter(d => d.change.action === "reinstate").map(d => d.change.target));
    fill(this.body, h("p", { class: "notice" }, g.trusted.length, " trusted · ", g.seeds.length, " seeds · ", g.excluded.length, " excluded"),
      this.reason, this.preview, h("section", { class: "card" }, search, this.results), this.selection, this.policy(),
      h("section", { class: "card" }, h("h2", null, "Change history"),
        [...g.decisions].reverse().map(d => h("div", { class: "trust-row" },
          h("strong", null, d.change.action, " ", d.change.target), h("small", null, d.actor, " · ", d.changedAt.toLocaleString()),
          h("p", null, d.change.reason),
          ["remove", "exclude"].includes(d.change.action) && !reversed.has(String(d.revision)) && this.action("Preview reinstatement", "reinstate", String(d.revision))))));
  }
}

export const vouchPage = (ctx: PageProps) => createPage("linkkeys-vouch-page", VouchPage, ctx);
export const graphPage = (ctx: PageProps) => createPage("linkkeys-graph-page", GraphPage, ctx);
