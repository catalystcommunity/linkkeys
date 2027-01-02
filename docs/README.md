# LinkKeys documentation

Start with the documents in this section if you want to evaluate or integrate
LinkKeys.

In these documents, an RP server is a LinkKeys server that has the RP function
enabled. It can be a dedicated RP server, or it can be an IDP server that also
has the RP function enabled. The combined IDP and RP configuration is the
common configuration.

## Start here

- [Authentication and claims flow](authentication-and-claims-flow.md) explains
  the components, API operations, web login sequences, claim release, and
  application responsibilities.
- [Deploy a relying party](DEPLOYING-RP.md) explains how to run the LinkKeys
  server that holds an application domain's keys.
- [Regular-RP SDKs](../sdks/regular-rp/README.md) lists the complete SDKs and
  the lower-level generated bindings.
- [Build a local-RP app](local-rp-app-developer-guide.md) is for an application
  that does not have public DNS.

## Protocol and trust

- [Protocol specification](spec/README.md) is the normative interoperability
  specification.
- [Design](DESIGN.md) explains the project goals and architecture.
- [Claim trust and verification](claim-trust-verification.md) explains how
  identities, subjects, profiles, and claim signatures relate.
- [Claim policy and consent](claim-policy-and-consent.md) explains claim types,
  signing rules, release policy, and user consent.
- [Application keys](application-keys.md) explains how an application holds its
  own keys, how the home domain attests them, and how a peer verifies them.
- [Application claims](application-claims.md) explains claims about an
  application: the registry, the lifetime and renewal, and how an audience
  verifies them.
- [Application sessions](application-sessions.md) explains how one
  application calls another as itself, with signed requests and no user.
- [Device enrollment](device-enrollment.md) explains how a device enrolls for
  an account and signs in at an application without a browser.
- [Device enrollment and attestation](device-enrollment-and-attestation.md) is
  the design for device keys. A first part is built; the page shows what.
- [Trust change control](trust-change-control.md) explains which pull requests
  are trust-critical and who must approve them.
- [Claim endorsements](claim-endorsements.md) is a design proposal for users
  who sign other users' claims, and for shareable signing-request links. Not
  implemented.

## Operations

- [Deploy a relying party](DEPLOYING-RP.md)
- [Configuration](configuration.md) lists each environment variable, its
  format, and its default.
- [Deploying at scale](deploying-at-scale.md) explains file-descriptor
  limits, the TCP listen backlog, connection tracking, and why the protocol
  port needs an L4 passthrough path, not an HTTP ingress.
- [Load testing the TCP server](load-testing.md) explains the connection,
  handshake, cache, and DDoS load-test harness, and records one measured run.
- [Local-RP operator guide](local-rp-operator-guide.md)
- [Local-RP administrator guide](local-rp-admin-guide.md)
- [Local-RP key lifecycle](local-rp-key-lifecycle.md)
- [Upgrade LinkKeys](UPGRADING.md)

## Development

- [Runtime web UI](developing/runtime-web-ui.md)
- [Outbound communications and account recovery](developing/outbound-communications-and-account-recovery.md)
- [Repository restructure](RESTRUCTURE.md)

Documents outside `docs/spec/` describe this implementation. If an
implementation document conflicts with the protocol specification, the
specification controls interoperability.
