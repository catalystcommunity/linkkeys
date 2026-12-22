import { AccountKind, ApplicationClaimSetter, ClaimValueType, ConsentRowPolicy, type BrowserAuthorizationInspectResponse, type BrowserConsentClaim } from "./generated/types.gen";
import { CsilStatus, CsilTransportError } from "./transport";
import { claimTypeLabel, has, listText, plural, t } from "./i18n";

export function authenticationFailed(error: unknown): boolean {
  return error instanceof CsilTransportError
    && (error.status === CsilStatus.unauthenticated || error.status === CsilStatus.forbidden);
}

export function serviceMessage(error: unknown, fallback: string): string {
  return error instanceof CsilTransportError && error.status === CsilStatus.forbidden
    ? t("app.error.no_permission")
    : fallback;
}

export function loginFailureMessage(error: unknown): string {
  if (error instanceof CsilTransportError && error.message.toLowerCase().includes("too many")) {
    return t("app.login.too_many");
  }
  return error instanceof CsilTransportError
    && (error.status === CsilStatus.unauthenticated || error.status === CsilStatus.forbidden)
    ? t("app.login.incorrect")
    : t("app.login.connection_failed");
}

export function authorizationLoginPath(username: string): string {
  const base = "/app/login?next=/app/consent";
  return username ? `${base}&username=${encodeURIComponent(username)}` : base;
}

// ---------------------------------------------------------------------------
// Hand-offs in POST bodies (docs/post-quantum-migration.md, D8)
// ---------------------------------------------------------------------------

/** The signed request that the page of a POST entry holds. */
let pageRequest: string | undefined;

/** Reads the hand-off block that the server puts in the page of a POST entry
 * (`/auth/authorize`, `/auth/act-as`, `/auth/local-rp`). Removes the block,
 * keeps the signed request for the gateway page, and returns the `/app/...`
 * path to show. The signed request never goes into a URL. */
export function takePageHandoff(doc: Document): string | undefined {
  const block = doc.getElementById("linkkeys-handoff");
  if (!block) return undefined;
  block.remove();
  try {
    const data = JSON.parse(block.textContent ?? "") as { path?: unknown; request?: unknown };
    if (typeof data.path !== "string" || typeof data.request !== "string" || !data.path.startsWith("/app/")) return undefined;
    pageRequest = data.request;
    return data.path;
  } catch {
    return undefined;
  }
}

/** The signed request of an entry: from the page of a POST entry, or else from
 * the URL fragment of a GET entry. A gateway page uses the page request one
 * time. */
export function entryRequest(fragment: string): string | null {
  const fromPage = pageRequest;
  pageRequest = undefined;
  return fromPage ?? new URLSearchParams(fragment.replace(/^#/, "")).get("request");
}

/** Sends the browser to the application with the sealed token in a form POST.
 * The CSP of the app allows forms to this origin only. So the form goes to
 * `/auth/return`, and that page posts the token to the callback URL. */
export function returnToApplication(callbackUrl: string, encryptedToken: string, doc: Document = document): void {
  const form = doc.createElement("form");
  form.method = "post";
  form.action = "/auth/return";
  form.hidden = true;
  for (const [name, value] of [["callback_url", callbackUrl], ["encrypted_token", encryptedToken]]) {
    const input = doc.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }
  doc.body.append(form);
  form.submit();
}

export function authorizationHandoff(
  search: string,
  fragment: string,
  hasSession: boolean,
): { signedRequest: string; path: string } | undefined {
  const signedRequest = entryRequest(fragment);
  if (!signedRequest) return undefined;
  const username = new URLSearchParams(search).get("username") ?? "";
  return {
    signedRequest,
    path: hasSession ? "/app/consent" : authorizationLoginPath(username),
  };
}

export function withLoginContext(path: string, next: string, username: string): string {
  const parameters: string[] = [];
  if (next) parameters.push(`next=${encodeURIComponent(next)}`);
  if (username) parameters.push(`username=${encodeURIComponent(username)}`);
  return parameters.length ? `${path}?${parameters.join("&")}` : path;
}

export function currentPasswordMessage(error: unknown, fallback: string): string {
  if (rateLimited(error)) return t("app.password.too_many");
  return error instanceof CsilTransportError && error.status === CsilStatus.forbidden
    ? t("app.password.current_incorrect")
    : fallback;
}

export function inputType(datatype: ClaimValueType | undefined): "text" | "email" | "url" | "date" | "number" {
  if (datatype === ClaimValueType.EMAIL) return "email";
  if (datatype === ClaimValueType.URL) return "url";
  if (datatype === ClaimValueType.DATE) return "date";
  if (datatype === ClaimValueType.INT) return "number";
  return "text";
}

/** True when the app requests a claim that was not in the user's last
 * approval for it. The consent screen then announces new information. */
export function hasNewlyRequestedClaim(claims: BrowserConsentClaim[]): boolean {
  return claims.some((claim) => claim.newlyRequested === true);
}

/** Domain patterns typed one per line or separated by commas or spaces. */
export function patternList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean);
}

export function hasBlockedRequiredClaim(claims: BrowserConsentClaim[]): boolean {
  return claims.some((claim) => claim.required
    && (claim.policy === ConsentRowPolicy.FORCED_DENY || (!claim.available && !claim.userSettable)));
}

export function standingAuthorization(context: BrowserAuthorizationInspectResponse): string[] | undefined {
  return context.alreadyConsented === true && context.authorizedClaims
    ? context.authorizedClaims
    : undefined;
}

export function verificationFailureMessage(error: unknown): string {
  if (rateLimited(error)) return t("app.verify_contact.too_many");
  return error instanceof CsilTransportError
    && (error.status === CsilStatus.malformedEnvelope || error.status === CsilStatus.forbidden)
    ? t("app.verify_contact.link_invalid")
    : t("app.verify_contact.connection_failed");
}

export function passwordManagerUsername(identifier: string, domain: string): string {
  const value = identifier.trim();
  const parts = value.split("@");
  if (parts.length === 1) return value;
  return parts.length === 2
    && parts[0] !== ""
    && parts[1].toLowerCase() === domain.toLowerCase()
    ? value
    : "";
}

export function transportFailed(error: unknown): boolean {
  if (rateLimited(error)) return true;
  return !(error instanceof CsilTransportError)
    || (error.status !== CsilStatus.malformedEnvelope && error.status !== CsilStatus.forbidden);
}

export function rateLimited(error: unknown): boolean {
  return error instanceof CsilTransportError
    && error.message.toLowerCase().includes("too many");
}

export function recoveryLinkExpired(error: unknown): boolean {
  if (!(error instanceof CsilTransportError) || error.status !== CsilStatus.malformedEnvelope) return false;
  const detail = error.message.toLowerCase();
  return detail.includes("recovery link") && (detail.includes("invalid") || detail.includes("expired"));
}

export function recoveryValidationFailureMessage(error: unknown): string {
  if (rateLimited(error)) return t("app.recovery.too_many");
  return transportFailed(error)
    ? t("app.recovery.connection_failed")
    : t("app.recovery.link_invalid");
}

export function recoveryCompletionFailureMessage(error: unknown): string {
  return rateLimited(error)
    ? t("app.recovery.too_many")
    : serviceMessage(error, t("app.recovery.reset_failed"));
}

export function authorizationRequestIsTerminal(error: unknown): boolean {
  if (!(error instanceof CsilTransportError) || error.status !== CsilStatus.malformedEnvelope) return false;
  const detail = error.message.toLowerCase();
  return detail.includes("login request")
    || detail.includes("callback url")
    || detail.includes("authentication assurance request");
}

export function passwordLengthError(value: string, minCharacters: number, maxBytes: number): string {
  if ([...value].length < minCharacters) return plural("app.password.min_length", minCharacters);
  if (new TextEncoder().encode(value).length > maxBytes) return t("app.password.too_long");
  return "";
}

export function claimValueTooLong(value: string, maxBytes: number): boolean {
  return new TextEncoder().encode(value).length > maxBytes;
}

export function cleanupOnce(): (cleanup: void | (() => void)) => void {
  let cleaned = false;
  return (cleanup) => {
    if (cleaned || !cleanup) return;
    cleaned = true;
    cleanup();
  };
}

// ---------------------------------------------------------------------------
// Act-as grants
// ---------------------------------------------------------------------------

export const actAsRequestKey = "linkkeys-act-as-request";

/** Takes the signed request from the act-as hand-off (the page of a POST
 * entry, or the `/app/act-as#request=` fragment). */
export function actAsHandoff(fragment: string, hasSession: boolean): { signedRequest: string; path: string } | undefined {
  const signedRequest = entryRequest(fragment);
  if (!signedRequest) return undefined;
  return { signedRequest, path: hasSession ? "/app/act-as/consent" : "/app/login?next=/app/act-as/consent" };
}

/** A whole-unit, human description of a number of seconds. */
export function describeDuration(seconds: number): string {
  if (seconds <= 0) return t("app.duration.none");
  const units: [number, string][] = [[86_400, "day"], [3_600, "hour"], [60, "minute"], [1, "second"]];
  for (const [size, name] of units) {
    if (seconds % size === 0) return plural(`app.duration.${name}`, seconds / size);
  }
  return plural("app.duration.second", seconds);
}

/** Choices for a duration field: common steps up to the maximum, plus the
 * default and the maximum themselves. Never above the maximum. */
export function durationChoices(defaultSeconds: number, maxSeconds: number, allowZero: boolean): number[] {
  const steps = [300, 900, 1_800, 3_600, 4 * 3_600, 8 * 3_600, 86_400, 7 * 86_400, 30 * 86_400];
  const values = new Set<number>(steps.filter((s) => s <= maxSeconds));
  if (allowZero) values.add(0);
  if (defaultSeconds >= 0 && defaultSeconds <= maxSeconds) values.add(defaultSeconds);
  if (maxSeconds > 0) values.add(maxSeconds);
  return [...values].filter((v) => allowZero || v > 0).sort((a, b) => a - b);
}

/** One line that names an application reference for a person. */
export function applicationLabel(reference: { applicationId: string; subjectDomain: string } | undefined, fallback = t("app.application.fallback")): string {
  return reference ? t("app.application.label", { application: reference.applicationId, domain: reference.subjectDomain }) : fallback;
}

/** The state of a grant in the user's list. The home domain cannot renew a
 * grant after its current expiry, so a renewal window that is still open
 * does not keep an expired grant active. */
export function actAsGrantState(grant: { expiresAt: Date; revokedAt?: Date }, now: Date): "revoked" | "expired" | "active" {
  if (grant.revokedAt) return "revoked";
  return grant.expiresAt.getTime() <= now.getTime() ? "expired" : "active";
}

/** The short name a person reads first for one consent-screen party. */
export function partyTitle(party: { domain?: string; localRpName?: string }): string {
  return party.domain ?? party.localRpName ?? t("app.party.unknown");
}

/** Plain sentences for a party's trust signals, strongest first. */
export function partyTrustNotes(party: { ownDomain: boolean; userHasHistory: boolean; domainKeyPinned: boolean; operatorTrusted: boolean; domain?: string }): string[] {
  const notes: string[] = [];
  if (party.ownDomain) notes.push(t("app.party.trust.own_domain"));
  if (party.userHasHistory) notes.push(t("app.party.trust.history"));
  if (party.domain && party.domainKeyPinned && !party.ownDomain) notes.push(t("app.party.trust.pinned"));
  if (party.operatorTrusted) notes.push(party.domain ? t("app.party.trust.operator_domain") : t("app.party.trust.operator_application"));
  if (notes.length === 0) notes.push(t("app.party.trust.new"));
  return notes;
}

/** The headline name of a party: the application and its domain, always in the
 * same shape, so two applications on one domain read differently. */
export function partyHeadline(party: { domain?: string; applicationId?: string; localRpName?: string }): string {
  if (party.applicationId && party.domain) return t("app.party.headline", { application: party.applicationId, domain: party.domain });
  return party.localRpName ?? party.domain ?? t("app.party.unknown");
}

/** The site address a user types, reduced to a bare domain. Accepts a pasted
 * web address ("https://Example.com/path") and returns "" when the text is not
 * a usable domain name. */
export function siteDomain(text: string): string {
  const host = text.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/, 1)[0].replace(/\.$/, "");
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const labels = host.split(".");
  return host.length <= 253 && labels.length > 1 && labels.every((part) => label.test(part)) ? host : "";
}

/** The details a user asks another site to confirm, from a comma- or
 * line-separated list. Empty entries and repeats are removed. */
export function confirmationDetails(text: string): string[] {
  return [...new Set(text.split(/[,\n]/).map((part) => part.trim()).filter(Boolean))];
}

/** Base64url without padding: the text form other sites accept for a
 * confirmation request. */
export function base64UrlUnpadded(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** What a consent screen sends: forced claims plus the person's selected
 * ones, and inline values for authorized claims the person has no value for.
 * `oversized` is the first inline value longer than its claim type allows. */
export function consentDecision(claims: BrowserConsentClaim[], selected: Record<string, boolean>, values: Record<string, string>): { authorizedClaims: string[]; claimTypesToSet: string[]; claimValuesToSet: string[]; oversized?: BrowserConsentClaim } {
  const authorizedClaims = claims.filter((claim) => claim.policy === ConsentRowPolicy.FORCED_ALLOW || (claim.policy === ConsentRowPolicy.USER && selected[claim.claimType])).map((claim) => claim.claimType);
  const entries = claims.filter((claim) => authorizedClaims.includes(claim.claimType) && !claim.available && values[claim.claimType]?.trim());
  return {
    authorizedClaims,
    claimTypesToSet: entries.map((claim) => claim.claimType),
    claimValuesToSet: entries.map((claim) => values[claim.claimType].trim()),
    oversized: entries.find((claim) => claimValueTooLong(values[claim.claimType].trim(), claim.maxBytes)),
  };
}

/** The person-facing text for a refusal reason code (`/app/error?reason=`
 * and the message of a refused local-app sign-in call). */
export function reasonText(code: string): string {
  const key = `app.error.reason.${code}`;
  return /^[a-z_]+$/.test(code) && has(key) ? t(key) : t("app.error.reason.unknown");
}

/** The text for a failed local-app sign-in call: its reason code when the
 * server sent one, otherwise a connection message. */
export function localRpFailureMessage(error: unknown): string {
  return error instanceof CsilTransportError && /^[a-z_]+$/.test(error.message)
    ? reasonText(error.message)
    : t("app.error.reason.connection");
}

// ---------------------------------------------------------------------------
// Devices and application claims
// ---------------------------------------------------------------------------

type AccountShape = { kind?: AccountKind; applicationId?: string; isActive?: boolean; isAdminAccount?: boolean };

/** A human account: kind human, with no application id, and not an
 * administrator account. It can be active or disabled. Only this kind of
 * account enrolls devices and sets the details of the applications that it
 * enrolled. The admin pages use this: an administrator must see and revoke
 * the devices of a disabled account. */
export function humanAccountKind(user: AccountShape | undefined): boolean {
  return user?.kind === AccountKind.HUMAN && !user.applicationId && user.isAdminAccount !== true;
}

/** An active human account. The account page uses this for the signed-in
 * account. */
export function activeHumanAccount(user: AccountShape | undefined): boolean {
  return humanAccountKind(user) && user?.isActive !== false;
}

/** True when the account kind can have application claims: an application
 * account with an application id, or a human account. An
 * administrator account has none. A disabled account keeps its claims, so
 * this does not look at `isActive`. */
export function holdsApplicationClaims(user: AccountShape | undefined): boolean {
  if (user?.isAdminAccount === true) return false;
  if (user?.kind === AccountKind.APPLICATION) return Boolean(user.applicationId);
  return humanAccountKind(user);
}

/** The first part of a device key id (a hex key fingerprint), enough to
 * tell two devices apart. */
export function shortKeyId(deviceKeyId: string): string {
  return deviceKeyId.length > 16 ? t("app.common.shortened", { text: deviceKeyId.slice(0, 16) }) : deviceKeyId;
}

/** Application claims in groups by application id, in name order, with the
 * claims of each group in claim type order. */
export function groupApplicationClaims<T extends { application: { applicationId: string }; claimType: string }>(claims: T[]): { applicationId: string; claims: T[] }[] {
  const groups = new Map<string, T[]>();
  for (const claim of claims) {
    const id = claim.application.applicationId;
    groups.set(id, [...(groups.get(id) ?? []), claim]);
  }
  return [...groups.keys()].sort().map((applicationId) => ({
    applicationId,
    claims: groups.get(applicationId)!.slice().sort((a, b) => a.claimType.localeCompare(b.claimType)),
  }));
}

/** The claim types that the account sets itself. */
export function ownerSettableTypes<T extends { setBy: ApplicationClaimSetter }>(types: T[]): T[] {
  return types.filter((type) => type.setBy === ApplicationClaimSetter.ACCOUNT_OWNER);
}

/** The server text for an application id that the account did not enroll.
 * It must stay equal to `NO_SUCH_APPLICATION` in
 * `crates/linkkeys/src/services/application_claims.rs`. The wire has no
 * separate status for this case, so the UI matches the text. A server test
 * keeps that text fixed. */
export const NO_SUCH_APPLICATION_TEXT = "no such application for this account";

/** The text for a failed application claim change. The server gives the
 * same answer for an unknown application id and for an application that the
 * account did not enroll. */
export function applicationClaimFailure(error: unknown, fallback: string): string {
  if (error instanceof CsilTransportError && error.message.toLowerCase().includes(NO_SUCH_APPLICATION_TEXT)) return t("app.app_claims.not_enrolled");
  return serviceMessage(error, fallback);
}

/** A time as the wall clock text of a `datetime` picker, in local time:
 * `2026-12-12T09:30`. */
export function wallClock(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Read the time since when a device was possibly out of the owner's
 * control: wall clock text in local time. A time in the future is not
 * allowed. */
export function compromisedSince(text: string, now: Date): { since: Date } | { problem: "missing" | "invalid" | "future" } {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(text.trim());
  if (!match) return { problem: "missing" };
  const [year, month, day, hour, minute, second] = match.slice(1).map((part) => Number(part ?? 0));
  const since = new Date(year, month - 1, day, hour, minute, second);
  // A day that does not exist rolls over, and a time in a daylight saving
  // gap moves by the gap. Refuse both: the window must be the one entered.
  // A time that occurs two times (the hour after the clocks go back) is
  // ambiguous. `Date` then takes the earlier instant. Keep that rule: an
  // earlier start makes the revoke window wider, so it never leaves out a
  // device that was enrolled in that hour.
  if (Number.isNaN(since.getTime()) || since.getMonth() !== month - 1 || since.getDate() !== day || since.getHours() !== hour || since.getMinutes() !== minute) return { problem: "invalid" };
  if (since.getTime() > now.getTime()) return { problem: "future" };
  return { since };
}

// ---------------------------------------------------------------------------
// Saved approvals
// ---------------------------------------------------------------------------

type SavedApprovalShape = { audience: string; application?: { applicationId: string }; issuedAt: Date };

/** Saved approvals in the order a person looks for them: by site, the
 * approval for the whole site before the approvals for its applications,
 * then by application id, then the newest first. */
export function sortSavedApprovals<T extends SavedApprovalShape>(approvals: T[]): T[] {
  return approvals.slice().sort((a, b) =>
    a.audience.localeCompare(b.audience)
    || (a.application?.applicationId ?? "").localeCompare(b.application?.applicationId ?? "")
    || b.issuedAt.getTime() - a.issuedAt.getTime());
}

/** True when the audience of a saved approval is a local application: an
 * application on a computer of the user, which has a key fingerprint (64 hex
 * characters) and no domain. */
export function isLocalApplicationAudience(audience: string): boolean {
  return /^[0-9a-f]{64}$/.test(audience);
}

/** The name of what a saved approval is for: the application at the site, or
 * the site when the approval has no application. Uses the same words as the
 * consent screen. */
export function savedApprovalName(approval: { audience: string; application?: { applicationId: string } }): string {
  if (isLocalApplicationAudience(approval.audience)) return t("app.saved_approvals.local_app", { fingerprint: approval.audience.slice(0, 16) });
  return partyHeadline({ domain: approval.audience, applicationId: approval.application?.applicationId });
}

/** The details that a saved approval sends, as their labels. An approval
 * with no claim types is for sign-in only. */
export function savedApprovalDetails(claimTypes: string[]): string {
  return claimTypes.length ? listText(claimTypes.map(claimTypeLabel)) : t("app.saved_approvals.no_details");
}
