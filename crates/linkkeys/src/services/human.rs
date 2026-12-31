// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Local trust policy and the admission gate for personal endorsements.
use super::{authorization, ratelimit::RateLimiter, warm_signer};
use crate::{
    conversions::get_domain_name,
    db::{
        models::{ClaimRow, ClaimSignatureRow, User},
        DbPool,
    },
    tcp::OutboundCtx,
    web::rp,
};
use liblinkkeys::{
    crypto,
    generated::{self as codec, services::ServiceError, types::*},
    social,
    timestamp::now_whole_seconds as now,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};
use time::Duration;

type Result<T> = std::result::Result<T, ServiceError>;
type Set = BTreeSet<String>;
static REQUESTS: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(10., 1. / 300., 4096, 100., 2.));
static ANSWERS: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(20., 1. / 60., 4096, 100., 2.));
fn err(code: i32, message: &str) -> ServiceError {
    ServiceError {
        code,
        message: message.into(),
    }
}
fn invalid<T>(_: T) -> ServiceError {
    err(400, "Invalid or expired human endorsement")
}
fn internal<T>(_: T) -> ServiceError {
    err(500, "Could not process the endorsement")
}
fn conflict<T>(_: T) -> ServiceError {
    err(409, "The graph changed. Refresh and try again")
}
pub fn enabled() -> bool {
    std::env::var("ENABLE_HUMAN_ENDORSEMENTS").as_deref() == Ok("true")
}
pub fn administration() -> bool {
    enabled() && std::env::var("ENABLE_TRUST_ADMIN").as_deref() == Ok("true")
}
/// `id@domain` for this domain. A name compares with `liblinkkeys::fold`:
/// a request addressed to `Tod@domain` is for the account `tod`.
fn local(id: &str) -> String {
    format!("{id}@{}", get_domain_name())
}
fn domain(name: &str) -> Result<&str> {
    let (who, d) = name.split_once('@').ok_or_else(|| invalid(()))?;
    if who.is_empty()
        || who.len() > 512
        || who.chars().any(|c| c.is_control() || c.is_whitespace())
        || !valid_domain(d)
    {
        return Err(invalid(()));
    }
    Ok(d)
}
fn valid_domain(d: &str) -> bool {
    d.contains('.')
        && !d.contains('*')
        && liblinkkeys::app_access::normalize_pattern(d).as_deref() == Ok(d)
        && d.split('.')
            .all(|s| s.len() <= 63 && !s.starts_with('-') && !s.ends_with('-'))
}
/// The address of a requested signer with its domain in lowercase. The name
/// before `@` stays as typed; the signer's domain compares it by fold.
fn signer_address(name: String) -> String {
    match name.split_once('@') {
        Some((who, d)) => format!("{who}@{}", d.to_ascii_lowercase()),
        None => name,
    }
}
fn account(name: &str) -> Result<&str> {
    let d = domain(name)?;
    let id = name.split_once('@').unwrap().0;
    if uuid::Uuid::parse_str(id).map_err(invalid)?.to_string() != id {
        return Err(invalid(()));
    }
    Ok(d)
}
fn person(pool: &DbPool, u: &User) -> bool {
    u.is_active
        && u.purged_at.is_none()
        && u.kind == "human"
        && !authorization::is_administrator(pool, u)
}

struct State {
    graph: TrustGraph,
    pending: BTreeMap<String, HumanRequest>,
    answered: Set,
    unavailable: Set,
}
impl State {
    fn load(pool: &DbPool) -> Result<Self> {
        let mut graph = TrustGraph {
            policy: HumanPolicy {
                accounts: vec![],
                domains: vec![],
                quorum: None,
            },
            revision: 0,
            seeds: vec![],
            trusted: vec![],
            excluded: vec![],
            edges: vec![],
            decisions: vec![],
        };
        let mut pending = BTreeMap::new();
        let mut answered = Set::new();
        let now = now();
        for event in pool.human_events().map_err(internal)? {
            if event.revision != graph.revision + 1 {
                return Err(internal(()));
            }
            graph.revision = event.revision;
            match event.kind.as_str() {
                "request" => {
                    let request = codec::decode_human_request(&event.details).map_err(internal)?;
                    if request.expires_at > now {
                        pending.insert(event.ticket, request);
                    }
                }
                "withdraw" => {
                    pending.remove(&event.ticket);
                }
                "answer" | "import" => {
                    if event.kind == "answer" {
                        pending.remove(&event.ticket);
                    }
                    answered.insert(event.ticket);
                    let edge = codec::decode_human_edge(&event.details).map_err(internal)?;
                    if edge.expires_at > now {
                        graph.edges.push(edge)
                    }
                }
                "decision" => {
                    let d = codec::decode_trust_decision(&event.details).map_err(internal)?;
                    if d.change.action == "policy" {
                        graph.policy = d.change.policy.clone().ok_or_else(|| internal(()))?;
                    }
                    graph.decisions.push(d);
                }
                _ => return Err(internal(())),
            }
        }
        let mut unavailable = Set::new();
        for u in pool.list_all_users().map_err(internal)? {
            if !u.is_active || u.purged_at.is_some() || u.is_admin_account || u.kind != "human" {
                unavailable.insert(local(&u.id));
            }
        }
        for r in pool
            .list_relations_for_object("domain", &get_domain_name())
            .map_err(internal)?
        {
            if r.relation != "admin" || r.removed_at.is_some() {
                continue;
            }
            match r.subject_type.as_str() {
                "user" => {
                    unavailable.insert(local(&r.subject_id));
                }
                "group" => {
                    for member in pool
                        .list_relations_for_object("group", &r.subject_id)
                        .map_err(internal)?
                    {
                        if member.removed_at.is_none()
                            && member.relation == "member"
                            && member.subject_type == "user"
                        {
                            unavailable.insert(local(&member.subject_id));
                        }
                    }
                }
                _ => {}
            }
        }
        social::evaluate(&mut graph, &unavailable);
        Ok(Self {
            graph,
            pending,
            answered,
            unavailable,
        })
    }
    fn trusted(&self, id: &str) -> bool {
        self.graph.trusted.binary_search(&local(id)).is_ok()
    }
    fn preview(&self, user: &User, change: TrustChange) -> Result<(TrustPreview, TrustDecision)> {
        if change.reason.trim().is_empty() || change.reason.len() > 500 || change.target.len() > 512
        {
            return Err(err(400, "Give a reason of up to 500 bytes"));
        }
        if let Some(policy) = &change.policy {
            if change.action != "policy"
                || !social::valid_policy(policy)
                || policy
                    .domains
                    .iter()
                    .any(|d| !valid_domain(d) || *d == get_domain_name())
                || policy.accounts.iter().any(|id| account(id).is_err())
            {
                return Err(err(
                    400,
                    "Check the seed UUIDs, domains and thresholds. X must exceed N.",
                ));
            }
        }
        social::preview(&self.graph, &self.unavailable, change, &user.id, now())
            .ok_or_else(|| invalid(()))
    }
}

// A short-lived statement of this domain's decision. Re-evaluate before each
// release. Stored profile values cannot override this computed claim.
pub(crate) fn current_claim(pool: &DbPool, id: &str) -> diesel::QueryResult<Option<ClaimRow>> {
    let failure = || diesel::result::Error::RollbackTransaction;
    let state = State::load(pool).map_err(|_| failure())?;
    let Some(claim) = decision(pool, &state, &local(id)).map_err(|_| failure())? else {
        return Ok(None);
    };
    let claim_id = claim.claim_id;
    let when = claim.attested_at;
    Ok(Some(ClaimRow {
        signatures: claim
            .signatures
            .into_iter()
            .map(|s| ClaimSignatureRow {
                id: uuid::Uuid::now_v7().to_string(),
                claim_id: claim_id.clone(),
                domain: s.domain,
                signed_by_key_id: s.signed_by_key_id,
                signature: s.signature,
                created_at: when,
            })
            .collect(),
        id: claim_id,
        user_id: id.into(),
        claim_type: claim.claim_type,
        claim_value: claim.claim_value,
        attested_at: when,
        created_at: when,
        updated_at: when,
        expires_at: claim.expires_at,
        revoked_at: None,
    }))
}

fn decision(pool: &DbPool, state: &State, subject: &str) -> Result<Option<Claim>> {
    let (id, subject_domain) = subject.split_once('@').ok_or_else(|| invalid(()))?;
    if !state.graph.trusted.iter().any(|s| s == subject) {
        return Ok(None);
    }
    let when = now();
    let domain = get_domain_name();
    let claim_id = uuid::Uuid::now_v7().to_string();
    let expiry = state
        .graph
        .edges
        .iter()
        .map(|e| e.expires_at)
        .min()
        .unwrap_or(when + Duration::minutes(5))
        .min(when + Duration::minutes(5));
    let claim = warm_signer::with_active_signers(pool, |keys| {
        let signers = keys
            .iter()
            .map(|s| liblinkkeys::claims::ClaimSigner {
                domain: &domain,
                key_id: s.key_id,
                algorithm: s.algorithm,
                private_key_bytes: s.private_key,
            })
            .collect::<Vec<_>>();
        liblinkkeys::claims::sign_claim(
            &liblinkkeys::claims::ClaimSpec {
                claim_id: &claim_id,
                user_id: id,
                subject_domain,
                claim_type: "is_human",
                claim_value: b"true",
                attested_at: when,
                expires_at: Some(expiry),
            },
            &signers,
        )
    })
    .map_err(internal)?
    .map_err(internal)?;
    Ok(Some(claim))
}

fn sign_domain(pool: &DbPool, bytes: &[u8]) -> Result<(String, Vec<u8>)> {
    warm_signer::with_active_signers(pool, |keys| {
        let k = keys.iter().next().ok_or_else(|| internal(()))?;
        Ok((
            k.key_id.to_owned(),
            crypto::sign_with_algorithm(k.algorithm, bytes, k.private_key).map_err(internal)?,
        ))
    })
    .map_err(internal)?
}
fn verify_domain(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    d: &str,
    key_id: &str,
    bytes: &[u8],
    sig: &[u8],
) -> Result<()> {
    let keys = out
        .rt
        .block_on(rp::fetch_domain_keys(pool, out.net, d))
        .map_err(|_| err(502, "Cannot verify the domain keys"))?;
    let key = keys
        .iter()
        .find(|k| {
            k.key_id == key_id
                && k.key_usage == KeyUsage::Sign
                && crypto::signing_key_validity(&k.expires_at, k.revoked_at.as_ref())
                    == crypto::KeyValidity::Valid
        })
        .ok_or_else(|| invalid(()))?;
    crypto::resolve_and_verify(&key.algorithm, bytes, sig, &key.public_key).map_err(invalid)
}
fn request_bytes(r: &HumanRequest) -> Result<Vec<u8>> {
    Ok([
        b"linkkeys-human-request-v1\0".as_slice(),
        &codec::encode_human_request(r).map_err(invalid)?,
    ]
    .concat())
}
fn answer_bytes(a: &HumanAnswer) -> Result<Vec<u8>> {
    Ok([
        b"linkkeys-is-human-true-v1\0".as_slice(),
        &codec::encode_human_answer(a).map_err(invalid)?,
    ]
    .concat())
}
fn vouch_bytes(a: &SignedHumanAnswer) -> Result<Vec<u8>> {
    Ok([
        b"linkkeys-human-key-vouch-v1\0".as_slice(),
        &answer_bytes(&a.answer)?,
        &a.user_signature,
    ]
    .concat())
}
fn peer(out: &OutboundCtx<'_>, d: &str, op: &str, bytes: Vec<u8>) -> Result<Vec<u8>> {
    let net = out.net;
    let failed = || {
        err(
            502,
            "Cannot reach the other LinkKeys domain. Check its version and try again",
        )
    };
    let pins = out
        .rt
        .block_on(rp::lookup_linkkeys_fingerprints(net, d))
        .map_err(|_| failed())?;
    let (addr, host) = out
        .rt
        .block_on(rp::lookup_tcp_target(net, d))
        .map_err(|_| failed())?;
    out.rt
        .block_on(net.rpc.call(
            &addr,
            &host,
            pins,
            None,
            "HumanEndorsement",
            op,
            bytes,
            None,
        ))
        .map_err(|_| failed())
}
fn invite(pool: &DbPool, t: &HumanTicket) -> Result<HumanInvitation> {
    if t.domain != get_domain_name() {
        return Err(invalid(()));
    }
    let request = State::load(pool)?
        .pending
        .remove(&t.request_id)
        .ok_or_else(|| invalid(()))?;
    let (domain_key_id, domain_signature) = sign_domain(pool, &request_bytes(&request)?)?;
    Ok(HumanInvitation {
        request,
        domain_key_id,
        domain_signature,
    })
}
fn inspect(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    user: &User,
    t: &HumanTicket,
) -> Result<HumanRequest> {
    if !valid_domain(&t.domain) || t.request_id.len() != 43 {
        return Err(invalid(()));
    }
    let v = if t.domain == get_domain_name() {
        invite(pool, t)?
    } else {
        codec::decode_human_invitation(&peer(
            out,
            &t.domain,
            "invitation",
            codec::encode_human_ticket(t).map_err(invalid)?,
        )?)
        .map_err(invalid)?
    };
    let r = v.request;
    if r.request_id != t.request_id
        || r.expires_at <= now()
        || r.issued_at > now() + Duration::minutes(5)
        || account(&r.subject)? != t.domain
        || domain(&r.subject_name)? != t.domain
        || !liblinkkeys::fold::same(&r.signer_name, &local(&user.username))
        || r.subject == local(&user.id)
    {
        return Err(err(
            403,
            "This request is expired or addressed to a different account",
        ));
    }
    verify_domain(
        pool,
        out,
        &t.domain,
        &v.domain_key_id,
        &request_bytes(&r)?,
        &v.domain_signature,
    )?;
    Ok(r)
}
fn confirm(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    user: &User,
    r: HumanRequest,
    portable: bool,
) -> Result<()> {
    let d = account(&r.subject)?.to_owned();
    let t = HumanTicket {
        domain: d.clone(),
        request_id: r.request_id.clone(),
    };
    if inspect(pool, out, user, &t)? != r {
        return Err(invalid(()));
    }
    let key = pool
        .list_active_user_keys(&user.id)
        .map_err(internal)?
        .into_iter()
        .find(|k| {
            k.key_usage == "sign"
                && k.algorithm == crypto::CURRENT_SIGNING_ALGORITHM.key_algorithm().as_str()
        })
        .ok_or_else(|| err(400, "No active signing key"))?;
    let pass = std::env::var("DOMAIN_KEY_PASSPHRASE").map_err(internal)?;
    let private = crypto::decrypt_private_key(&key.private_key_encrypted, pass.as_bytes())
        .map_err(internal)?;
    let signed_at = now();
    let answer = HumanAnswer {
        request: r,
        signer: local(&user.id),
        signer_key_id: key.id,
        signer_key: key.public_key,
        signed_at,
        expires_at: (signed_at + Duration::days(365)).min(key.expires_at),
        validated_human: State::load(pool)?.trusted(&user.id),
        portable: portable.then_some(true),
    };
    let user_signature = crypto::sign_with_algorithm(
        crypto::CURRENT_SIGNING_ALGORITHM,
        &answer_bytes(&answer)?,
        &private,
    )
    .map_err(internal)?;
    let mut signed = SignedHumanAnswer {
        answer,
        user_signature,
        domain_key_id: String::new(),
        domain_signature: vec![],
    };
    (signed.domain_key_id, signed.domain_signature) = sign_domain(pool, &vouch_bytes(&signed)?)?;
    if d == get_domain_name() {
        deposit(pool, out, signed, None)
    } else {
        let reply = if portable {
            let proof = export(pool, &local(&user.id))?;
            let body = codec::encode_human_deposit(&HumanDeposit {
                direct: signed,
                proof,
            })
            .map_err(internal)?;
            peer(out, &d, "deposit-path", body)?
        } else {
            peer(
                out,
                &d,
                "deposit",
                codec::encode_signed_human_answer(&signed).map_err(internal)?,
            )?
        };
        codec::decode_empty_request(&reply).map_err(invalid)?;
        Ok(())
    }
}

pub(crate) struct VerifiedAnswer {
    ticket: String,
    summary: Vec<u8>,
    evidence: Vec<u8>,
}
impl VerifiedAnswer {
    pub(crate) fn ticket(&self) -> &str {
        &self.ticket
    }
    pub(crate) fn summary(&self) -> &[u8] {
        &self.summary
    }
    pub(crate) fn evidence(&self) -> &[u8] {
        &self.evidence
    }
}
fn verify_answer(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    signed: &SignedHumanAnswer,
) -> Result<HumanEdge> {
    let a = &signed.answer;
    let r = &a.request;
    let d = account(&a.signer)?;
    let subject_domain = account(&r.subject)?;
    if domain(&r.subject_name)? != subject_domain
        || r.request_id.is_empty()
        || r.request_id.len() > 128
        || a.signed_at > r.expires_at.saturating_add(Duration::minutes(5))
        || domain(&r.signer_name)? != d
        || a.signer == r.subject
        || a.signed_at < r.issued_at.saturating_sub(Duration::minutes(5))
        || a.signed_at > now() + Duration::minutes(5)
        || a.expires_at <= now()
        || a.expires_at > a.signed_at.saturating_add(Duration::days(365))
    {
        return Err(invalid(()));
    }
    crypto::verify_with_algorithm(
        crypto::CURRENT_SIGNING_ALGORITHM,
        &answer_bytes(a)?,
        &signed.user_signature,
        &a.signer_key,
    )
    .map_err(invalid)?;
    verify_domain(
        pool,
        out,
        d,
        &signed.domain_key_id,
        &vouch_bytes(signed)?,
        &signed.domain_signature,
    )?;
    Ok(HumanEdge {
        request_id: r.request_id.clone(),
        subject: r.subject.clone(),
        subject_name: r.subject_name.clone(),
        signer: a.signer.clone(),
        signer_name: r.signer_name.clone(),
        signed_at: a.signed_at,
        expires_at: a.expires_at,
        validated_human: a.validated_human,
    })
}
fn deposit(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    signed: SignedHumanAnswer,
    proof: Option<HumanProof>,
) -> Result<()> {
    let a = &signed.answer;
    let r = &a.request;
    let state = State::load(pool)?;
    if account(&r.subject)? != get_domain_name() || state.pending.get(&r.request_id) != Some(r) {
        return Err(invalid(()));
    }
    let edge = verify_answer(pool, out, &signed)?;
    if r.expires_at <= now() {
        return Err(invalid(()));
    }
    let imported = match proof {
        Some(proof) if a.portable == Some(true) => {
            validate_path(pool, out, &state, &a.signer, proof)?
        }
        Some(_) => return Err(invalid(())),
        None => Vec::new(),
    };
    if r.expires_at <= now() {
        return Err(invalid(()));
    }
    let verified = verified_answer(&edge, &signed)?;
    pool.record_answers(state.graph.revision, &imported, Some(&verified))
        .map_err(conflict)
}

pub(crate) fn dispatch(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    browser: Option<&User>,
    service: &str,
    op: &str,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    if !enabled() {
        return Err(err(403, "Human endorsements are disabled"));
    }
    let empty = || codec::encode_empty_request(&EmptyRequest {}).map_err(internal);
    if service == "HumanEndorsement" {
        return match op {
            "invitation" => codec::encode_human_invitation(&invite(
                pool,
                &codec::decode_human_ticket(bytes).map_err(invalid)?,
            )?)
            .map_err(internal),
            "deposit-path" => {
                let bundle = codec::decode_human_deposit(bytes).map_err(invalid)?;
                deposit(pool, out, bundle.direct, Some(bundle.proof))?;
                empty()
            }
            "deposit" => {
                deposit(
                    pool,
                    out,
                    codec::decode_signed_human_answer(bytes).map_err(invalid)?,
                    None,
                )?;
                empty()
            }
            _ => Err(invalid(())),
        };
    }
    let user = browser.ok_or_else(|| err(403, "Sign in first"))?;
    if service == "TrustAdministration" {
        if !administration()
            || !authorization::user_has_permission(
                pool,
                &user.id,
                "admin",
                "domain",
                &get_domain_name(),
            )
        {
            return Err(err(403, "Administrator access required"));
        }
        let state = State::load(pool)?;
        return match op {
            "graph" => codec::encode_trust_graph(&state.graph).map_err(internal),
            "evidence" => {
                let ticket = codec::decode_human_ticket(bytes).map_err(invalid)?;
                if ticket.domain != get_domain_name() {
                    return Err(invalid(()));
                }
                let evidence = pool.human_evidence(&ticket.request_id).map_err(invalid)?;
                let signed = codec::decode_signed_human_answer(&evidence).map_err(invalid)?;
                let edge = verify_answer(pool, out, &signed)?;
                if edge.request_id != ticket.request_id || !state.graph.edges.contains(&edge) {
                    return Err(invalid(()));
                }
                Ok(evidence)
            }
            "preview" => codec::encode_trust_preview(
                &state
                    .preview(user, codec::decode_trust_change(bytes).map_err(invalid)?)?
                    .0,
            )
            .map_err(internal),
            "apply" => {
                let preview = codec::decode_trust_preview(bytes).map_err(invalid)?;
                let (expected, decision) = state.preview(user, preview.change.clone())?;
                if expected != preview {
                    return Err(conflict(()));
                }
                pool.record_decision(
                    state.graph.revision,
                    &codec::encode_trust_decision(&decision).map_err(internal)?,
                )
                .map_err(conflict)?;
                empty()
            }
            _ => Err(invalid(())),
        };
    }
    if !person(pool, user) {
        return Err(err(403, "Use a personal account"));
    }
    let me = local(&user.id);
    match op {
        "status" => {
            let state = State::load(pool)?;
            codec::encode_personal_trust(&PersonalTrust {
                trusted: state.trusted(&user.id),
                pending: state
                    .pending
                    .into_values()
                    .filter(|r| r.subject == me)
                    .collect(),
                received: state
                    .graph
                    .edges
                    .into_iter()
                    .filter(|e| e.subject == me)
                    .collect(),
            })
            .map_err(internal)
        }
        "request" => {
            if !REQUESTS.check(&user.id) {
                return Err(err(429, "Too many requests"));
            }
            let signer_name = signer_address(
                codec::decode_human_request_target(bytes)
                    .map_err(invalid)?
                    .signer_name,
            );
            let d = domain(&signer_name)?;
            let signer_origin = if d == get_domain_name() {
                super::verification::public_origin()
            } else {
                out.rt
                    .block_on(rp::lookup_linkkeys_apis(out.net, d))
                    .ok()
                    .and_then(|endpoints| endpoints.https_base)
                    .ok_or_else(|| err(400, "No LinkKeys browser address for this domain"))?
            };
            let subject_name = local(&user.username);
            if liblinkkeys::fold::same(&signer_name, &subject_name) {
                return Err(err(400, "Select another person"));
            }
            let state = State::load(pool)?;
            let issued_at = now();
            let request = HumanRequest {
                request_id: super::verification::new_token(),
                subject: me,
                subject_name,
                signer_name,
                signer_origin,
                issued_at,
                expires_at: issued_at + Duration::days(2),
            };
            let details = codec::encode_human_request(&request).map_err(internal)?;
            pool.record_request(state.graph.revision, &request.request_id, &details)
                .map_err(conflict)?;
            Ok(details)
        }
        "withdraw" => {
            let t = codec::decode_human_ticket(bytes).map_err(invalid)?;
            let state = State::load(pool)?;
            if !state
                .pending
                .get(&t.request_id)
                .is_some_and(|r| r.subject == me)
            {
                return Err(invalid(()));
            }
            pool.withdraw_request(state.graph.revision, &t.request_id)
                .map_err(conflict)?;
            empty()
        }
        "inspect" | "confirm" | "confirm-portable" if !ANSWERS.check(&user.id) => {
            Err(err(429, "Too many signing requests"))
        }
        "inspect" => codec::encode_human_request(&inspect(
            pool,
            out,
            user,
            &codec::decode_human_ticket(bytes).map_err(invalid)?,
        )?)
        .map_err(internal),
        "confirm" | "confirm-portable" => {
            confirm(
                pool,
                out,
                user,
                codec::decode_human_request(bytes).map_err(invalid)?,
                op == "confirm-portable",
            )?;
            empty()
        }
        _ => Err(invalid(())),
    }
}

// Keep proof transfers below the 1 MiB RPC frame and bound the number of
// domain lookups. These bounds apply to one transfer, not the stored graph.
const MAX_EDGES: usize = 48;
const MAX_DOMAINS: usize = 16;
pub(crate) const PATH_SCOPE: &str = "human_endorsement_path";

fn verified_answer(edge: &HumanEdge, signed: &SignedHumanAnswer) -> Result<VerifiedAnswer> {
    Ok(VerifiedAnswer {
        ticket: edge.request_id.clone(),
        summary: codec::encode_human_edge(edge).map_err(internal)?,
        evidence: codec::encode_signed_human_answer(signed).map_err(internal)?,
    })
}

fn export(pool: &DbPool, subject: &str) -> Result<HumanProof> {
    let state = State::load(pool)?;
    let mut incoming: BTreeMap<&str, Vec<&HumanEdge>> = BTreeMap::new();
    for edge in &state.graph.edges {
        incoming.entry(&edge.subject).or_default().push(edge);
    }
    let mut endorsements = Vec::new();
    let mut pending = vec![subject];
    let mut seen = Set::new();
    while let Some(who) = pending.pop() {
        if !seen.insert(who.to_owned()) {
            continue;
        }
        for edge in incoming.get(who).into_iter().flatten() {
            let bytes = pool.human_evidence(&edge.request_id).map_err(internal)?;
            let signed = codec::decode_signed_human_answer(&bytes).map_err(internal)?;
            if signed.answer.portable != Some(true) {
                continue;
            }
            if endorsements.len() == MAX_EDGES {
                return Err(err(413, "The endorsement path is too large"));
            }
            endorsements.push(signed);
            pending.push(&edge.signer);
        }
    }
    Ok(HumanProof { endorsements })
}

pub(crate) fn release_path(
    pool: &DbPool,
    assertion: &IdentityAssertion,
) -> Result<Option<HumanProof>> {
    if enabled()
        && assertion.authorized_claims.iter().any(|t| t == PATH_SCOPE)
        && assertion.audience != get_domain_name()
    {
        return export(pool, &local(&assertion.user_id)).map(Some);
    }
    Ok(None)
}

// Only accept edges on a reverse walk from the authenticated subject. A
// presenting domain cannot introduce a response for one of our own users:
// that requires the original open invitation and the local deposit gate.
fn validate_path(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    state: &State,
    subject: &str,
    proof: HumanProof,
) -> Result<Vec<VerifiedAnswer>> {
    account(subject)?;
    if proof.endorsements.len() > MAX_EDGES {
        return Err(invalid(()));
    }
    let mut by_subject: BTreeMap<&str, Vec<&SignedHumanAnswer>> = BTreeMap::new();
    let mut domains = Set::new();
    let mut ids = Set::new();
    for signed in &proof.endorsements {
        let a = &signed.answer;
        domains.insert(account(&a.signer)?.to_owned());
        if a.portable != Some(true)
            || domains.len() > MAX_DOMAINS
            || !ids.insert(a.request.request_id.clone())
            || state.pending.contains_key(&a.request.request_id)
        {
            return Err(invalid(()));
        }
        by_subject
            .entry(&a.request.subject)
            .or_default()
            .push(signed);
    }
    let mut pending = vec![subject];
    let mut imported = Vec::new();
    while let Some(who) = pending.pop() {
        for signed in by_subject.remove(who).into_iter().flatten() {
            let r = &signed.answer.request;
            if let Some(known) = state
                .graph
                .edges
                .iter()
                .find(|e| e.request_id == r.request_id)
            {
                if known.subject != who
                    || pool.human_evidence(&r.request_id).map_err(internal)?
                        != codec::encode_signed_human_answer(signed).map_err(invalid)?
                {
                    return Err(invalid(()));
                }
            } else {
                // Never reuse the evidence key of an expired answer.
                if account(who)? == get_domain_name() || state.answered.contains(&r.request_id) {
                    return Err(invalid(()));
                }
                let edge = verify_answer(pool, out, signed)?;
                imported.push(verified_answer(&edge, signed)?);
            }
            pending.push(&signed.answer.signer);
        }
    }
    if !by_subject.is_empty() {
        return Err(invalid(()));
    }
    Ok(imported)
}

fn grant_bytes(grant: &HumanRefreshGrant) -> Result<Vec<u8>> {
    Ok([
        b"linkkeys-rp-human-refresh-v1\0".as_slice(),
        &codec::encode_human_refresh_grant(grant).map_err(invalid)?,
    ]
    .concat())
}

// Only issue a ticket after a verified assertion, user consent and a positive
// local decision. No API accepts an arbitrary subject for refresh.
pub(crate) fn evaluate_login(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    assertion: &IdentityAssertion,
    proof: Option<HumanProof>,
) -> Result<Option<(Claim, HumanRefreshTicket)>> {
    if !enabled()
        || assertion.audience != get_domain_name()
        || !assertion.authorized_claims.iter().any(|t| t == PATH_SCOPE)
    {
        return Ok(None);
    }
    let subject = format!("{}@{}", assertion.user_id, assertion.domain);
    account(&subject)?;
    let mut state = State::load(pool)?;
    if let Some(proof) = proof {
        let path = validate_path(pool, out, &state, &subject, proof)?;
        if !path.is_empty() {
            pool.record_answers(state.graph.revision, &path, None)
                .map_err(conflict)?;
            state = State::load(pool)?;
        }
    }
    let Some(claim) = decision(pool, &state, &subject)? else {
        return Ok(None);
    };
    let grant = HumanRefreshGrant {
        subject,
        application: assertion.application.clone(),
        nonce: assertion.nonce.clone(),
        expires_at: now() + Duration::hours(24),
    };
    let (key_id, signature) = sign_domain(pool, &grant_bytes(&grant)?)?;
    Ok(Some((
        claim,
        HumanRefreshTicket {
            grant,
            key_id,
            signature,
        },
    )))
}

pub(crate) fn refresh(
    pool: &DbPool,
    out: &OutboundCtx<'_>,
    caller: &User,
    ticket: HumanRefreshTicket,
) -> std::result::Result<Claim, rp::CoreError> {
    let refused = || {
        rp::core_refused(
            RpErrorCode::RequiredClaimUnverified,
            "Human trust expired or unavailable",
        )
    };
    let grant = &ticket.grant;
    let application = rp::caller_application(caller)?;
    if !enabled() || grant.expires_at <= now() || application != grant.application {
        return Err(refused());
    }
    verify_domain(
        pool,
        out,
        &get_domain_name(),
        &ticket.key_id,
        &grant_bytes(grant).map_err(|_| refused())?,
        &ticket.signature,
    )
    .map_err(|_| refused())?;
    let state = State::load(pool).map_err(|_| refused())?;
    decision(pool, &state, &grant.subject)
        .map_err(|_| refused())?
        .ok_or_else(refused)
}
