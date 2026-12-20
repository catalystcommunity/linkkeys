import { describe, expect, it } from "vitest";
import { ClaimValueType, ConsentRowPolicy, type BrowserAuthorizationInspectResponse, type BrowserConsentClaim } from "./generated/types.gen";
import { CsilStatus, CsilTransportError } from "./transport";
import {
  authenticationFailed,
  consentDecision,
  localRpFailureMessage,
  reasonText,
  base64UrlUnpadded,
  confirmationDetails,
  siteDomain,
  authorizationHandoff,
  authorizationLoginPath,
  authorizationRequestIsTerminal,
  claimValueTooLong,
  cleanupOnce,
  currentPasswordMessage,
  hasBlockedRequiredClaim,
  hasNewlyRequestedClaim,
  patternList,
  inputType,
  loginFailureMessage,
  passwordLengthError,
  passwordManagerUsername,
  recoveryCompletionFailureMessage,
  recoveryLinkExpired,
  recoveryValidationFailureMessage,
  standingAuthorization,
  transportFailed,
  verificationFailureMessage,
  withLoginContext,
  NO_SUCH_APPLICATION_TEXT,
  applicationClaimFailure,
  compromisedSince,
  wallClock,
} from "./ui-logic";
import { t } from "./i18n";

const claim = (values: Partial<BrowserConsentClaim>): BrowserConsentClaim => ({
  claimType: "display_name",
  label: "Display name",
  datatype: ClaimValueType.TEXT,
  maxBytes: 254,
  requiresApproval: false,
  required: false,
  available: true,
  defaultGranted: false,
  policy: ConsentRowPolicy.USER,
  userSettable: true,
  ...values,
});

describe("browser UI decisions", () => {
  it("treats only authentication statuses as a lost session", () => {
    expect(authenticationFailed(new CsilTransportError(CsilStatus.unauthenticated, ""))).toBe(true);
    expect(authenticationFailed(new CsilTransportError(CsilStatus.forbidden, ""))).toBe(true);
    expect(authenticationFailed(new CsilTransportError(CsilStatus.malformedEnvelope, ""))).toBe(false);
  });

  it("blocks consent when a required detail cannot be supplied", () => {
    expect(hasBlockedRequiredClaim([claim({ required: true, available: false, userSettable: false })])).toBe(true);
    expect(hasBlockedRequiredClaim([claim({ required: true, policy: ConsentRowPolicy.FORCED_DENY })])).toBe(true);
    expect(hasBlockedRequiredClaim([claim({ required: true, available: false, userSettable: true })])).toBe(false);
  });

  it("announces new information only when a claim is newly requested", () => {
    expect(hasNewlyRequestedClaim([claim({}), claim({ newlyRequested: true })])).toBe(true);
    expect(hasNewlyRequestedClaim([claim({}), claim({ newlyRequested: false })])).toBe(false);
    expect(hasNewlyRequestedClaim([])).toBe(false);
  });

  it("reads domain patterns from lines, commas, and spaces", () => {
    expect(patternList(" *.ru,\nshop.example  demo.example\n\n")).toEqual(["*.ru", "shop.example", "demo.example"]);
    expect(patternList("  ")).toEqual([]);
  });

  it("uses a standing grant only after the first claim disclosure", () => {
    const firstDisclosure = {
      relyingParty: "app.example",
      claims: [claim({ defaultGranted: true, policy: ConsentRowPolicy.FORCED_ALLOW })],
    } as BrowserAuthorizationInspectResponse;
    expect(standingAuthorization(firstDisclosure)).toBeUndefined();

    expect(standingAuthorization({
      ...firstDisclosure,
      alreadyConsented: true,
      authorizedClaims: ["display_name"],
    })).toEqual(["display_name"]);
  });

  it("uses useful controls for common claim datatypes", () => {
    expect(inputType(ClaimValueType.EMAIL)).toBe("email");
    expect(inputType(ClaimValueType.URL)).toBe("url");
    expect(inputType(ClaimValueType.DATE)).toBe("date");
    expect(inputType(ClaimValueType.INT)).toBe("number");
    expect(inputType(ClaimValueType.TEXT)).toBe("text");
  });

  it("does not give an email recovery address to the password manager as a username", () => {
    expect(passwordManagerUsername("person@example.test", "id.example.test")).toBe("");
    expect(passwordManagerUsername("alice", "id.example.test")).toBe("alice");
    expect(passwordManagerUsername("alice@ID.EXAMPLE.TEST", "id.example.test"))
      .toBe("alice@ID.EXAMPLE.TEST");
  });

  it("distinguishes invalid links from connection failures", () => {
    expect(verificationFailureMessage(new CsilTransportError(CsilStatus.malformedEnvelope, ""))).toContain("invalid");
    expect(verificationFailureMessage(new TypeError("offline"))).toContain("connection");
  });

  it("uses a useful message when the current password is wrong", () => {
    expect(currentPasswordMessage(new CsilTransportError(CsilStatus.forbidden, ""), "fallback"))
      .toBe("The current password is incorrect.");
  });

  it("does not describe a wrong login as a permission problem", () => {
    expect(loginFailureMessage(new CsilTransportError(CsilStatus.forbidden, "")))
      .toBe("The username or password is incorrect.");
    expect(loginFailureMessage(new CsilTransportError(CsilStatus.forbidden, "Too many attempts")))
      .toContain("Wait");
  });

  it("preserves the username hint when authorization needs login", () => {
    expect(authorizationLoginPath("househansmann@catalystlinkkeys.com"))
      .toBe("/app/login?next=/app/consent&username=househansmann%40catalystlinkkeys.com");
    expect(authorizationLoginPath(""))
      .toBe("/app/login?next=/app/consent");
    expect(authorizationHandoff(
      "?username=househansmann%40catalystlinkkeys.com",
      "#request=signed%2Brequest",
      false,
    )).toEqual({
      signedRequest: "signed+request",
      path: "/app/login?next=/app/consent&username=househansmann%40catalystlinkkeys.com",
    });
  });

  it("preserves login context through password recovery", () => {
    expect(withLoginContext(
      "/app/password/request",
      "/app/consent",
      "househansmann@catalystlinkkeys.com",
    )).toBe(
      "/app/password/request?next=%2Fapp%2Fconsent&username=househansmann%40catalystlinkkeys.com",
    );
  });

  it("treats service outages as retryable link failures", () => {
    expect(transportFailed(new CsilTransportError(503, "Unavailable"))).toBe(true);
    expect(transportFailed(new CsilTransportError(CsilStatus.malformedEnvelope, "Invalid"))).toBe(false);
    expect(transportFailed(new CsilTransportError(CsilStatus.forbidden, "Too many attempts"))).toBe(true);
    expect(recoveryValidationFailureMessage(new CsilTransportError(CsilStatus.forbidden, "Too many attempts"))).toContain("Wait");
    expect(recoveryCompletionFailureMessage(new CsilTransportError(CsilStatus.forbidden, "Too many attempts"))).toContain("Wait");
    expect(currentPasswordMessage(new CsilTransportError(CsilStatus.malformedEnvelope, "Too many attempts"), "fallback")).toContain("Wait");
  });

  it("identifies terminal recovery and authorization requests", () => {
    expect(recoveryLinkExpired(new CsilTransportError(CsilStatus.malformedEnvelope, "The password recovery link is invalid or expired"))).toBe(true);
    expect(recoveryLinkExpired(new CsilTransportError(CsilStatus.malformedEnvelope, "Use a longer password"))).toBe(false);
    expect(authorizationRequestIsTerminal(new CsilTransportError(CsilStatus.malformedEnvelope, "The login request has expired"))).toBe(true);
    expect(authorizationRequestIsTerminal(new CsilTransportError(CsilStatus.malformedEnvelope, "A profile value is invalid"))).toBe(false);
  });

  it("uses characters for the password minimum and bytes for its safety limit", () => {
    expect(passwordLengthError("🔑🔑🔑", 3, 12)).toBe("");
    expect(passwordLengthError("🔑🔑🔑", 4, 12)).toContain("4 characters");
    expect(passwordLengthError("🔑🔑🔑", 3, 11)).toBe("The password is too long.");
  });

  it("checks the encoded size of claim values", () => {
    expect(claimValueTooLong("é", 1)).toBe(true);
    expect(claimValueTooLong("é", 2)).toBe(false);
  });

  it("runs extension cleanup only once", () => {
    let calls = 0;
    const cleanup = cleanupOnce();
    cleanup(() => { calls += 1; });
    cleanup(() => { calls += 1; });
    expect(calls).toBe(1);
  });
});

describe("act-as helpers", () => {
  it("takes the signed request from the hand-off fragment", async () => {
    const { actAsHandoff } = await import("./ui-logic");
    expect(actAsHandoff("#request=abc", true)).toEqual({ signedRequest: "abc", path: "/app/act-as/consent" });
    expect(actAsHandoff("#request=abc", false)?.path).toBe("/app/login?next=/app/act-as/consent");
    expect(actAsHandoff("", true)).toBeUndefined();
  });

  it("describes durations in whole units", async () => {
    const { describeDuration } = await import("./ui-logic");
    expect(describeDuration(0)).toBe("none");
    expect(describeDuration(3600)).toBe("1 hour");
    expect(describeDuration(7200)).toBe("2 hours");
    expect(describeDuration(90)).toBe("90 seconds");
    expect(describeDuration(2_592_000)).toBe("30 days");
  });

  it("never offers a duration above the maximum", async () => {
    const { durationChoices } = await import("./ui-logic");
    const choices = durationChoices(1800, 3600, false);
    expect(Math.max(...choices)).toBe(3600);
    expect(choices).toContain(1800);
    expect(choices).not.toContain(0);
    expect(durationChoices(0, 0, true)).toEqual([0]);
    expect(durationChoices(600, 600, false)).toEqual([300, 600]);
  });

  it("classifies grants for the account list", async () => {
    const { actAsGrantState } = await import("./ui-logic");
    const now = new Date("2026-10-06T12:00:00Z");
    expect(actAsGrantState({ expiresAt: new Date("2026-10-06T13:00:00Z"), renewableUntil: new Date("2026-10-06T13:00:00Z") }, now)).toBe("active");
    expect(actAsGrantState({ expiresAt: new Date("2026-10-06T11:00:00Z"), renewableUntil: new Date("2026-10-06T11:00:00Z") }, now)).toBe("expired");
    // An expired grant cannot be renewed, so an open renewal window does not keep it active.
    expect(actAsGrantState({ expiresAt: new Date("2026-10-06T11:00:00Z"), renewableUntil: new Date("2026-10-07T11:00:00Z") }, now)).toBe("expired");
    expect(actAsGrantState({ expiresAt: new Date("2026-10-06T13:00:00Z"), renewableUntil: new Date("2026-10-06T13:00:00Z"), revokedAt: new Date("2026-10-06T11:30:00Z") }, now)).toBe("revoked");
  });
});

describe("act-as parties", () => {
  it("names the domain first and warns about a new party", async () => {
    const { partyTitle, partyTrustNotes } = await import("./ui-logic");
    const base = { ownDomain: false, userHasHistory: false, domainKeyPinned: false, operatorTrusted: false };
    expect(partyTitle({ domain: "drive.example", localRpName: "x" })).toBe("drive.example");
    expect(partyTitle({ localRpName: "Desk App" })).toBe("Desk App");
    expect(partyTrustNotes({ ...base, domain: "drive.example" })).toEqual(["New to you and to this site. Check the name carefully."]);
    expect(partyTrustNotes({ ...base, domain: "drive.example", userHasHistory: true, domainKeyPinned: true })).toEqual(["You have used this before.", "This site has seen this domain before."]);
    expect(partyTrustNotes({ ...base, operatorTrusted: true })).toEqual(["This site's operator approved this application."]);
  });
});

describe("act-as headline", () => {
  it("always names the application and the domain", async () => {
    const { partyHeadline } = await import("./ui-logic");
    expect(partyHeadline({ domain: "squizzlezig.com", applicationId: "notes" })).toBe("notes at squizzlezig.com");
    expect(partyHeadline({ domain: "drive.example", applicationId: "sync" })).toBe("sync at drive.example");
    expect(partyHeadline({ localRpName: "Desk App" })).toBe("Desk App");
  });
});

describe("confirmation requests", () => {
  it("reduces a typed or pasted site address to its domain", () => {
    expect(siteDomain(" LinkIDSpec.com ")).toBe("linkidspec.com");
    expect(siteDomain("https://linkidspec.com/attest/linkidspec?x=1")).toBe("linkidspec.com");
    expect(siteDomain("dmv.example.")).toBe("dmv.example");
    expect(siteDomain("localhost")).toBe("");
    expect(siteDomain("not a site")).toBe("");
    expect(siteDomain("bad_name.example")).toBe("");
    expect(siteDomain("-bad.example")).toBe("");
    expect(siteDomain("")).toBe("");
  });

  it("splits the details on commas and lines and drops blanks and repeats", () => {
    expect(confirmationDetails("over_21, legal_name\nover_21,, ")).toEqual(["over_21", "legal_name"]);
    expect(confirmationDetails("  ")).toEqual([]);
  });

  it("encodes bytes as unpadded base64url", () => {
    expect(base64UrlUnpadded(new Uint8Array([]))).toBe("");
    expect(base64UrlUnpadded(new Uint8Array([0xfb, 0xff]))).toBe("-_8");
    expect(base64UrlUnpadded(new TextEncoder().encode("hello"))).toBe("aGVsbG8");
  });
});

describe("consent decision", () => {
  it("sends forced and selected claims, and inline values only for authorized claims without a value", () => {
    const claims = [
      claim({ claimType: "email", policy: ConsentRowPolicy.FORCED_ALLOW, available: true }),
      claim({ claimType: "handle", policy: ConsentRowPolicy.USER, available: false, maxBytes: 5 }),
      claim({ claimType: "phone", policy: ConsentRowPolicy.USER, available: false }),
      claim({ claimType: "ssn", policy: ConsentRowPolicy.FORCED_DENY, available: true }),
    ];
    const decision = consentDecision(claims, { handle: true, ssn: true }, { handle: " neo ", phone: "555" });
    expect(decision.authorizedClaims).toEqual(["email", "handle"]);
    expect(decision.claimTypesToSet).toEqual(["handle"]);
    expect(decision.claimValuesToSet).toEqual(["neo"]);
    expect(decision.oversized).toBeUndefined();
    expect(consentDecision(claims, { handle: true }, { handle: "toolong" }).oversized?.claimType).toBe("handle");
  });
});

describe("refusal reasons", () => {
  it("maps known reason codes and falls back for anything else", () => {
    expect(reasonText("rejected")).toBe("This app is not allowed to sign in here.");
    expect(reasonText("no_such_reason")).toBe(reasonText("unknown"));
    expect(reasonText("<script>")).toBe(reasonText("unknown"));
    expect(localRpFailureMessage(new CsilTransportError(CsilStatus.forbidden, "expired"))).toBe(reasonText("expired"));
    expect(localRpFailureMessage(new Error("network"))).toBe(reasonText("connection"));
  });
});

describe("saved approvals", () => {
  const at = (iso: string) => new Date(iso);
  const site = { approvalId: "a1", audience: "shop.example", claimTypes: [], issuedAt: at("2026-12-01T00:00:00Z"), expiresAt: at("2027-12-01T00:00:00Z") };
  const notes = { ...site, approvalId: "a2", audience: "drive.example", application: { subjectUserId: "u9", subjectDomain: "drive.example", applicationId: "notes" } };
  const sync = { ...notes, approvalId: "a3", application: { ...notes.application, applicationId: "sync" } };
  const drive = { ...site, approvalId: "a4", audience: "drive.example" };
  const newerSync = { ...sync, approvalId: "a5", issuedAt: at("2026-12-05T00:00:00Z") };

  it("sorts by site, the whole site first, then by application, then the newest first", async () => {
    const { sortSavedApprovals } = await import("./ui-logic");
    const input = [site, sync, notes, drive, newerSync];
    expect(sortSavedApprovals(input).map((approval) => approval.approvalId)).toEqual(["a4", "a2", "a5", "a3", "a1"]);
    expect(input.map((approval) => approval.approvalId)).toEqual(["a1", "a3", "a2", "a4", "a5"]);
  });

  it("names the application at the site, or the site alone", async () => {
    const { savedApprovalName } = await import("./ui-logic");
    expect(savedApprovalName(notes)).toBe("notes at drive.example");
    expect(savedApprovalName(site)).toBe("shop.example");
  });

  it("names a local application by a short form of its key fingerprint", async () => {
    const { isLocalApplicationAudience, savedApprovalName } = await import("./ui-logic");
    const fingerprint = "f9e4f0d16347014f519b6169451ade1ab07da948d15452587025d6d59ff1df26";
    expect(isLocalApplicationAudience(fingerprint)).toBe(true);
    expect(isLocalApplicationAudience("shop.example")).toBe(false);
    expect(isLocalApplicationAudience(fingerprint.slice(0, 63))).toBe(false);
    expect(savedApprovalName({ audience: fingerprint })).toBe("Local application f9e4f0d16347014f");
  });

  it("lists the claim labels, and says sign-in only for an empty list", async () => {
    const { savedApprovalDetails } = await import("./ui-logic");
    expect(savedApprovalDetails(["email", "favorite_color"])).toBe("Email address, Favorite Color");
    expect(savedApprovalDetails([])).toBe("Sign-in only. This site sends no details.");
  });

  it("uses the list separators of the served locale", async () => {
    const { savedApprovalDetails } = await import("./ui-logic");
    const { useCatalog } = await import("./i18n");
    useCatalog({ locale: "de-DE", messages: {} });
    try {
      expect(savedApprovalDetails(["email", "favorite_color", "display_name"])).toBe("Email address, Favorite Color und Display name");
    } finally {
      useCatalog({ locale: "en-US", messages: {} });
    }
  });
});

describe("application claim failures", () => {
  it("matches the server text for an application that the account did not enroll", () => {
    // The same text as NO_SUCH_APPLICATION in crates/linkkeys/src/services/application_claims.rs.
    expect(NO_SUCH_APPLICATION_TEXT).toBe("no such application for this account");
    expect(applicationClaimFailure(new CsilTransportError(2, NO_SUCH_APPLICATION_TEXT), "fallback")).toBe(t("app.app_claims.not_enrolled"));
    expect(applicationClaimFailure(new CsilTransportError(2, "No such application for this account"), "fallback")).toBe(t("app.app_claims.not_enrolled"));
  });

  it("uses the fallback for other problems, and the permission text for a refusal", () => {
    expect(applicationClaimFailure(new CsilTransportError(2, "no such claim type"), "fallback")).toBe("fallback");
    expect(applicationClaimFailure(new Error(NO_SUCH_APPLICATION_TEXT), "fallback")).toBe("fallback");
    expect(applicationClaimFailure(new CsilTransportError(CsilStatus.forbidden, "no"), "fallback")).toBe(t("app.error.no_permission"));
  });
});

describe("compromised device time", () => {
  const now = new Date(2026, 11, 19, 12, 0);

  it("writes a time as local wall clock text", () => {
    expect(wallClock(new Date(2026, 0, 2, 3, 4, 59))).toBe("2026-01-02T03:04");
  });

  it("reads a wall clock time in local time", () => {
    expect(compromisedSince("2026-12-12T09:30", now)).toEqual({ since: new Date(2026, 11, 12, 9, 30) });
    expect(compromisedSince("2026-12-19T12:00", now)).toEqual({ since: now });
    expect(compromisedSince("2026-12-12T09:30:15", now)).toEqual({ since: new Date(2026, 11, 12, 9, 30, 15) });
  });

  it("refuses a time in the future", () => {
    expect(compromisedSince("2026-12-19T12:01", now)).toEqual({ problem: "future" });
  });

  it("refuses an empty or unreadable value", () => {
    for (const text of ["", "2026-12-12", "yesterday"]) {
      expect(compromisedSince(text, now)).toEqual({ problem: "missing" });
    }
  });

  it("refuses a date that does not exist", () => {
    for (const text of ["2026-02-30T10:00", "2026-13-01T10:00"]) {
      expect(compromisedSince(text, now)).toEqual({ problem: "invalid" });
    }
  });

  // Node reads process.env.TZ again when it changes, so a test can use a time
  // zone with a daylight saving gap without a mock of Date. A mock would test
  // the mock, not the way the code builds the local time.
  it("refuses a local time inside a daylight saving gap", () => {
    const zone = process.env.TZ;
    process.env.TZ = "America/New_York";
    try {
      // On 2026-03-08 the clocks in New York go from 02:00 to 03:00.
      expect(new Date(2026, 2, 8, 2, 30).getHours()).toBe(3);
      expect(compromisedSince("2026-03-08T02:30", now)).toEqual({ problem: "invalid" });
      expect(compromisedSince("2026-03-08T03:30", now)).toEqual({ since: new Date(2026, 2, 8, 3, 30) });
    } finally {
      if (zone === undefined) delete process.env.TZ;
      else process.env.TZ = zone;
    }
  });

  it("takes the earlier instant for a local time that occurs two times", () => {
    const zone = process.env.TZ;
    process.env.TZ = "America/New_York";
    try {
      // On 2026-11-01 the clocks in New York go from 02:00 back to 01:00, so
      // 01:30 occurs at 05:30 UTC (daylight time) and at 06:30 UTC (standard time).
      expect(compromisedSince("2026-11-01T01:30", now)).toEqual({ since: new Date("2026-11-01T05:30:00Z") });
      expect(compromisedSince("2026-11-01T00:30", now)).toEqual({ since: new Date("2026-11-01T04:30:00Z") });
      expect(compromisedSince("2026-11-01T02:30", now)).toEqual({ since: new Date("2026-11-01T07:30:00Z") });
    } finally {
      if (zone === undefined) delete process.env.TZ;
      else process.env.TZ = zone;
    }
  });
});
