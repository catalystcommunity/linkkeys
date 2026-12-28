// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Human trust is a least fixed point. Only proven paths can extend it.
use crate::generated::types::{
    HumanEdge, HumanPolicy, TrustChange, TrustDecision, TrustGraph, TrustPreview,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Set = BTreeSet<String>;

pub fn valid_policy(policy: &HumanPolicy) -> bool {
    policy.quorum.as_ref().is_none_or(|q| {
        q.direct_seeds > 0 && q.distinct_seeds > 0 && q.downstream_people > q.direct_seeds
    })
}

// Propagate newly discovered seed identities through trusted people only.
// Distinct incoming accounts and distinct origins are different counts.
fn reachable(seeds: &Set, links: &BTreeMap<String, Set>, policy: &HumanPolicy) -> Set {
    let mut trusted = seeds.clone();
    if !valid_policy(policy) {
        return Set::new();
    }
    let mut queue: VecDeque<_> = seeds.iter().map(|s| (s.clone(), s.clone())).collect();
    let mut voters: BTreeMap<String, Set> = BTreeMap::new();
    let mut indirect: BTreeMap<String, Set> = BTreeMap::new();
    let mut origins: BTreeMap<String, Set> = BTreeMap::new();
    while let Some((from, origin)) = queue.pop_front() {
        for to in links.get(&from).into_iter().flatten() {
            if seeds.contains(to) {
                continue;
            }
            let votes = voters.entry(to.clone()).or_default();
            votes.insert(from.clone());
            let roots = origins.entry(to.clone()).or_default();
            let downstream = indirect.entry(to.clone()).or_default();
            if !seeds.contains(&from) {
                downstream.insert(origin.clone());
            }
            let new = roots.insert(origin.clone());
            if trusted.contains(to) {
                if new && policy.quorum.is_some() {
                    queue.push_back((to.clone(), origin.clone()));
                }
            } else if policy.quorum.as_ref().is_none_or(|q| {
                votes.intersection(seeds).count() as i64 >= q.direct_seeds
                    || (votes.difference(seeds).count() as i64 >= q.downstream_people
                        && downstream.len() as i64 >= q.distinct_seeds)
            }) {
                trusted.insert(to.clone());
                for seed in roots.iter() {
                    queue.push_back((to.clone(), seed.clone()));
                }
            }
        }
    }
    trusted
}

fn branch(target: &str, edges: &[HumanEdge]) -> Set {
    let mut out = BTreeMap::<&str, Vec<&str>>::new();
    for edge in edges {
        out.entry(&edge.signer).or_default().push(&edge.subject)
    }
    let mut seen = Set::new();
    let mut pending = vec![target];
    while let Some(who) = pending.pop() {
        if seen.insert(who.to_owned()) {
            pending.extend(out.get(who).into_iter().flatten().copied());
        }
    }
    seen
}

pub fn evaluate(graph: &mut TrustGraph, unavailable: &Set) {
    let mut excluded = Set::new();
    let reversed: Set = graph
        .decisions
        .iter()
        .filter(|d| d.change.action == "reinstate")
        .map(|d| d.change.target.clone())
        .collect();
    for d in &graph.decisions {
        if matches!(d.change.action.as_str(), "exclude" | "remove")
            && !reversed.contains(&d.revision.to_string())
        {
            excluded.extend(d.affected.iter().cloned());
        }
    }
    graph.excluded = excluded.iter().cloned().collect();
    excluded.extend(unavailable.iter().cloned());
    let mut seeds: Set = graph.policy.accounts.iter().cloned().collect();
    let mut links = BTreeMap::<String, Set>::new();
    for edge in &graph.edges {
        if edge.validated_human
            && edge
                .signer
                .rsplit_once('@')
                .is_some_and(|(_, d)| graph.policy.domains.iter().any(|s| s == d))
        {
            seeds.insert(edge.signer.clone());
        }
        if excluded.contains(&edge.signer) || excluded.contains(&edge.subject) {
            continue;
        }
        links
            .entry(edge.signer.clone())
            .or_default()
            .insert(edge.subject.clone());
    }
    seeds.retain(|v| !excluded.contains(v));
    graph.trusted = reachable(&seeds, &links, &graph.policy)
        .into_iter()
        .collect();
    graph.seeds = seeds.into_iter().collect();
}

pub fn preview(
    graph: &TrustGraph,
    unavailable: &Set,
    change: TrustChange,
    actor: &str,
    now: time::OffsetDateTime,
) -> Option<(TrustPreview, TrustDecision)> {
    let mut next = graph.clone();
    let target = &change.target;
    let affected = match change.action.as_str() {
        "policy" => {
            next.policy = change.policy.clone()?;
            if !valid_policy(&next.policy) {
                return None;
            }
            vec![]
        }
        "remove" | "exclude" => {
            if !graph.seeds.contains(target)
                && !graph
                    .edges
                    .iter()
                    .any(|e| &e.subject == target || &e.signer == target)
            {
                return None;
            }
            if change.action == "exclude" {
                branch(target, &graph.edges).into_iter().collect()
            } else {
                vec![target.clone()]
            }
        }
        "reinstate" => {
            if graph
                .decisions
                .iter()
                .any(|d| d.change.action == "reinstate" && &d.change.target == target)
            {
                return None;
            }
            graph
                .decisions
                .iter()
                .find(|d| {
                    matches!(d.change.action.as_str(), "remove" | "exclude")
                        && &d.revision.to_string() == target
                })?
                .affected
                .clone()
        }
        _ => return None,
    };
    let decision = TrustDecision {
        change: change.clone(),
        affected: affected.clone(),
        actor: actor.into(),
        changed_at: now,
        revision: graph.revision + 1,
    };
    next.decisions.push(decision.clone());
    evaluate(&mut next, unavailable);
    let diff = |a: &[String], b: &[String]| {
        a.iter()
            .filter(|s| b.binary_search(s).is_err())
            .cloned()
            .collect()
    };
    Some((
        TrustPreview {
            change,
            revision: graph.revision,
            affected,
            lost: diff(&graph.trusted, &next.trusted),
            gained: diff(&next.trusted, &graph.trusted),
        },
        decision,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generated::types::HumanQuorum;
    fn policy() -> HumanPolicy {
        HumanPolicy {
            domains: vec![],
            accounts: vec![],
            quorum: None,
        }
    }
    fn evaluate_paths(p: &HumanPolicy, arcs: &[(&str, &str)]) -> Set {
        let seeds = Set::from(["s1".into(), "s2".into(), "s3".into()]);
        let mut links = BTreeMap::<String, Set>::new();
        for (a, b) in arcs {
            links
                .entry(a.to_string())
                .or_default()
                .insert(b.to_string());
        }
        reachable(&seeds, &links, p)
    }
    #[test]
    fn no_circular_bootstrap() {
        let paths = evaluate_paths(
            &policy(),
            &[("s1", "a"), ("a", "b"), ("b", "a"), ("c", "d"), ("d", "c")],
        );
        assert!(paths.contains("b") && !paths.contains("c") && !paths.contains("d"));
    }
    #[test]
    fn direct_or_distinct_downstream() {
        let mut p = policy();
        p.quorum = Some(HumanQuorum {
            direct_seeds: 2,
            distinct_seeds: 2,
            downstream_people: 2,
        });
        assert!(!valid_policy(&p));
        p.quorum.as_mut().unwrap().downstream_people = 3;
        let mut arcs = vec![
            ("s1", "a"),
            ("s2", "a"),
            ("s1", "b"),
            ("s3", "b"),
            ("s1", "c"),
            ("s3", "c"),
            ("a", "d"),
            ("b", "d"),
            ("a", "d"),
            ("d", "d"),
        ];
        assert!(!evaluate_paths(&p, &arcs).contains("d"));
        arcs.push(("c", "d"));
        assert!(evaluate_paths(&p, &arcs).contains("d"));
        p.quorum.as_mut().unwrap().distinct_seeds = 4;
        assert!(!evaluate_paths(&p, &arcs).contains("d"));
    }

    #[test]
    fn exclusions_override_other_paths_and_survive_overlapping_reversals() {
        let now = time::OffsetDateTime::UNIX_EPOCH;
        let mut graph = TrustGraph {
            policy: HumanPolicy {
                domains: vec!["trusted.test".into()],
                ..policy()
            },
            revision: 0,
            seeds: vec![],
            trusted: vec![],
            excluded: vec![],
            decisions: vec![],
            edges: [
                ("one@trusted.test", "a", true),
                ("two@trusted.test", "b", true),
                ("three@trusted.test", "c", false),
                ("a", "b", false),
                ("b", "a", false),
            ]
            .into_iter()
            .map(|(from, to, validated_human)| HumanEdge {
                request_id: format!("{from}-{to}"),
                signer: from.into(),
                subject: to.into(),
                signer_name: from.into(),
                subject_name: to.into(),
                signed_at: now,
                expires_at: now + time::Duration::days(1),
                validated_human,
            })
            .collect(),
        };
        let unavailable = Set::new();
        evaluate(&mut graph, &unavailable);
        assert_eq!(graph.seeds, ["one@trusted.test", "two@trusted.test"]);
        assert!(!graph.trusted.contains(&"c".to_string()));
        let propose = |g: &TrustGraph, action: &str, id: &str| {
            preview(
                g,
                &unavailable,
                TrustChange {
                    action: action.into(),
                    target: id.into(),
                    reason: "test".into(),
                    policy: None,
                },
                "admin",
                now,
            )
            .unwrap()
        };
        assert_eq!(propose(&graph, "remove", "a").0.lost, ["a"]);
        let (impact, decision) = propose(&graph, "exclude", "a");
        assert_eq!(impact.lost, ["a", "b"]);
        graph.decisions.push(decision);
        graph.revision += 1;
        evaluate(&mut graph, &unavailable);
        let (_, second) = propose(&graph, "remove", "b");
        graph.decisions.push(second);
        graph.revision += 1;
        evaluate(&mut graph, &unavailable);
        assert_eq!(propose(&graph, "reinstate", "1").0.gained, ["a"]);
    }
}
