//! Transitive provenance lineage DAG over deed `sources` and `supersedes`
//! links, with deep cryptographic evidence verification and Graphviz DOT output.

use std::collections::{BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use deed::{Deed, DeedId, Result, Source};

use crate::digest::deed_digest;
use crate::fs::FsStore;

/// One node in a deed's transitive provenance lineage DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNode {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub agent_id: String,
    pub digest: String,
    /// Hop distance from the queried root deed (`0` for the root itself).
    pub depth: usize,
    /// Whether `evidence()` succeeded (always `true` when `verify == false`).
    pub evidence_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_error: Option<String>,
}

/// Directed provenance edge (`from` depends on / supersedes `to`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
    /// `"derived-from"` for `Source::Deed`, `"supersedes"` for supersede sidecars.
    pub relation: String,
}

/// Complete transitive provenance graph rooted at one deed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageGraph {
    pub root: String,
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
    pub missing_ancestors: Vec<String>,
    pub verified: bool,
    pub all_verified: bool,
}

impl LineageGraph {
    /// Render as a deterministic Graphviz DOT digraph.
    #[must_use]
    pub fn render_dot(&self) -> String {
        let mut out = String::from("digraph deedar_lineage {\n  rankdir=RL;\n");
        for node in &self.nodes {
            let color = if !self.verified {
                "black"
            } else if node.evidence_ok {
                "darkgreen"
            } else {
                "crimson"
            };
            let label = format!(
                "{}\\n{} ({})",
                escape_dot(&node.id),
                escape_dot(&node.name),
                escape_dot(&node.agent_id)
            );
            out.push_str(&format!(
                "  \"{}\" [label=\"{label}\", color=\"{color}\"];\n",
                escape_dot(&node.id)
            ));
        }
        for missing in &self.missing_ancestors {
            out.push_str(&format!(
                "  \"{}\" [label=\"{}\\n(missing)\", style=dashed, color=\"gray\"];\n",
                escape_dot(missing),
                escape_dot(missing)
            ));
        }
        for edge in &self.edges {
            let style = if edge.relation == "supersedes" {
                "dashed"
            } else {
                "solid"
            };
            out.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\", style={style}];\n",
                escape_dot(&edge.from),
                escape_dot(&edge.to),
                escape_dot(&edge.relation)
            ));
        }
        out.push_str("}\n");
        out
    }

    /// Render a compact human-readable provenance summary.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "root={} nodes={} edges={} missing={} verified={}\n",
            self.root,
            self.nodes.len(),
            self.edges.len(),
            self.missing_ancestors.len(),
            if !self.verified {
                "unchecked"
            } else if self.all_verified {
                "ok"
            } else {
                "FAILED"
            }
        );
        for node in &self.nodes {
            let status = if !self.verified {
                "-"
            } else if node.evidence_ok {
                "ok"
            } else {
                "FAIL"
            };
            out.push_str(&format!(
                "  d={}\t{}\t{}\t{}\t{}\t{}\n",
                node.depth, node.id, node.kind, node.agent_id, status, node.name
            ));
            if let Some(err) = &node.evidence_error {
                out.push_str(&format!("    error: {err}\n"));
            }
        }
        for edge in &self.edges {
            out.push_str(&format!(
                "  {} --{}--> {}\n",
                edge.from, edge.relation, edge.to
            ));
        }
        for missing in &self.missing_ancestors {
            out.push_str(&format!("  missing: {missing}\n"));
        }
        out
    }
}

fn escape_dot(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

impl FsStore {
    /// Walk transitive provenance ancestors (`Source::Deed` and `.supersedes`
    /// sidecars) starting from `root`, optionally verifying cryptographic
    /// evidence on every reachable deed.
    ///
    /// # Errors
    ///
    /// Fails if `root` itself cannot be loaded from the store.
    pub fn build_lineage(&self, root: &DeedId, verify_evidence: bool) -> Result<LineageGraph> {
        let mut root_deed = Some(self.get(root)?);
        let mut queue: VecDeque<(DeedId, usize)> = VecDeque::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut missing: BTreeSet<String> = BTreeSet::new();
        let mut load_errors: HashMap<String, String> = HashMap::new();
        let mut raw_nodes: Vec<(Deed, usize)> = Vec::new();
        let mut edges: Vec<LineageEdge> = Vec::new();
        let mut edge_seen: BTreeSet<(String, String, String)> = BTreeSet::new();

        seen.insert(root.to_string());
        queue.push_back((root.clone(), 0));

        while let Some((id, depth)) = queue.pop_front() {
            let deed = match root_deed.take() {
                Some(d) => d,
                None => match self.get(&id) {
                    Ok(d) => d,
                    Err(e) => {
                        let id_str = id.to_string();
                        load_errors.insert(id_str.clone(), e.to_string());
                        missing.insert(id_str);
                        continue;
                    }
                },
            };

            let id_str = deed.id.to_string();

            // 1. Source::Deed edges
            for src in &deed.sources {
                if let Source::Deed(parent) = src {
                    let parent_str = parent.to_string();
                    if edge_seen.insert((id_str.clone(), parent_str.clone(), "derived-from".into()))
                    {
                        edges.push(LineageEdge {
                            from: id_str.clone(),
                            to: parent_str.clone(),
                            relation: "derived-from".into(),
                        });
                    }
                    if seen.insert(parent_str) {
                        queue.push_back((parent.clone(), depth + 1));
                    }
                }
            }

            // 2. Supersedes sidecar edge
            let sup_path = self.supersedes_path(&id);
            if let Ok(Some(link)) = crate::fs::read_supersedes(&sup_path) {
                let prior = link.id;
                let prior_str = prior.to_string();
                if edge_seen.insert((id_str.clone(), prior_str.clone(), "supersedes".into())) {
                    edges.push(LineageEdge {
                        from: id_str.clone(),
                        to: prior_str.clone(),
                        relation: "supersedes".into(),
                    });
                }
                if seen.insert(prior_str) {
                    queue.push_back((prior, depth + 1));
                }
            }

            raw_nodes.push((deed, depth));
        }

        let verdicts = if verify_evidence {
            self.verify_lineage_nodes(&raw_nodes, &load_errors)
        } else {
            vec![(true, None); raw_nodes.len()]
        };

        let mut nodes: Vec<LineageNode> = Vec::with_capacity(raw_nodes.len());
        for ((deed, depth), (evidence_ok, evidence_error)) in raw_nodes.into_iter().zip(verdicts) {
            let digest = deed_digest(&deed);
            nodes.push(LineageNode {
                id: deed.id.to_string(),
                kind: deed.kind.token().to_string(),
                name: deed.name,
                agent_id: deed.produced_by.agent_id,
                digest,
                depth,
                evidence_ok,
                evidence_error,
            });
        }

        let all_verified =
            verify_evidence && missing.is_empty() && nodes.iter().all(|n| n.evidence_ok);

        Ok(LineageGraph {
            root: root.to_string(),
            nodes,
            edges,
            missing_ancestors: missing.into_iter().collect(),
            verified: verify_evidence,
            all_verified,
        })
    }

    /// Verify every unique product blob and deed at most once, then propagate
    /// transitive `Source::Deed` results over the SCC condensation DAG in
    /// O(V + E) time instead of re-walking shared ancestors quadratically.
    fn verify_lineage_nodes(
        &self,
        raw_nodes: &[(Deed, usize)],
        load_errors: &HashMap<String, String>,
    ) -> Vec<(bool, Option<String>)> {
        let mut hex_set: BTreeSet<&str> = BTreeSet::new();
        for (deed, _) in raw_nodes {
            for path in &deed.paths {
                if let Some(hex) = crate::fs::write_once_hex(path) {
                    hex_set.insert(hex);
                }
            }
        }
        let unique_hexes: Vec<&str> = hex_set.into_iter().collect();
        let blob_outcomes = parallel_map(&unique_hexes, |&hex| self.verify_blob(hex));
        let verified_blobs: HashMap<&str, Result<()>> =
            unique_hexes.into_iter().zip(blob_outcomes).collect();

        let local_outcomes = parallel_map(raw_nodes, |(deed, _)| {
            self.evidence_local_with_blobs(deed, &verified_blobs)
                .map(|_| ())
        });

        let (adj, direct_load_err) = build_source_graph(raw_nodes, load_errors);
        let (comp_of, sccs) = kosaraju_sccs(&adj);
        propagate_scc_errors(&adj, &comp_of, &sccs, &direct_load_err, &local_outcomes)
    }
}

fn build_source_graph(
    raw_nodes: &[(Deed, usize)],
    load_errors: &HashMap<String, String>,
) -> (Vec<Vec<usize>>, Vec<Option<String>>) {
    let n = raw_nodes.len();
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(n);
    for (idx, (deed, _)) in raw_nodes.iter().enumerate() {
        id_to_idx.insert(deed.id.as_str(), idx);
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut direct_load_err: Vec<Option<String>> = vec![None; n];
    for (idx, (deed, _)) in raw_nodes.iter().enumerate() {
        // Reverse order mirrors `walk_trail`'s stack pop order so a node with
        // multiple missing sources reports the same first error as `evidence`.
        for src in deed.sources.iter().rev() {
            if let Source::Deed(parent) = src {
                if let Some(&p_idx) = id_to_idx.get(parent.as_str()) {
                    adj[idx].push(p_idx);
                } else if direct_load_err[idx].is_none() {
                    direct_load_err[idx] = load_errors.get(parent.as_str()).cloned();
                }
            }
        }
    }
    (adj, direct_load_err)
}

fn parallel_map<T: Sync, R: Send, F: Fn(&T) -> R + Sync>(items: &[T], f: F) -> Vec<R> {
    const PARALLEL_THRESHOLD: usize = 16;
    const MAX_THREADS: usize = 8;
    if items.len() <= PARALLEL_THRESHOLD {
        return items.iter().map(f).collect();
    }
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(items.len())
        .min(MAX_THREADS);
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    let chunk_size = items.len().div_ceil(threads);
    let f_ref = &f;
    let results: Vec<Vec<R>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for chunk in items.chunks(chunk_size) {
            handles.push(scope.spawn(move || chunk.iter().map(f_ref).collect::<Vec<R>>()));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
            })
            .collect()
    });
    let mut out = Vec::with_capacity(items.len());
    for part in results {
        out.extend(part);
    }
    out
}

/// Iterative Kosaraju SCC decomposition. For every inter-SCC edge `u -> v`,
/// `comp_of[u] < comp_of[v]`, so iterating SCC ids in reverse visits every
/// ancestor component before its dependents.
fn kosaraju_sccs(adj: &[Vec<usize>]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let order = postorder_dfs(adj);
    let mut rev = vec![Vec::new(); adj.len()];
    for (u, nbrs) in adj.iter().enumerate() {
        for &v in nbrs {
            rev[v].push(u);
        }
    }
    reverse_scc_dfs(&rev, &order)
}

fn postorder_dfs(adj: &[Vec<usize>]) -> Vec<usize> {
    let n = adj.len();
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    for start in 0..n {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut stack = vec![(start, 0usize)];
        while let Some((u, next)) = stack.pop() {
            if next < adj[u].len() {
                let v = adj[u][next];
                stack.push((u, next + 1));
                if !visited[v] {
                    visited[v] = true;
                    stack.push((v, 0));
                }
            } else {
                order.push(u);
            }
        }
    }
    order
}

fn reverse_scc_dfs(rev: &[Vec<usize>], order: &[usize]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let mut comp_of = vec![usize::MAX; rev.len()];
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    for &start in order.iter().rev() {
        if comp_of[start] != usize::MAX {
            continue;
        }
        let cid = sccs.len();
        let mut members = Vec::new();
        comp_of[start] = cid;
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            members.push(u);
            for &v in &rev[u] {
                if comp_of[v] == usize::MAX {
                    comp_of[v] = cid;
                    stack.push(v);
                }
            }
        }
        sccs.push(members);
    }
    (comp_of, sccs)
}

fn propagate_scc_errors(
    adj: &[Vec<usize>],
    comp_of: &[usize],
    sccs: &[Vec<usize>],
    direct_load_err: &[Option<String>],
    local_outcomes: &[Result<()>],
) -> Vec<(bool, Option<String>)> {
    let mut scc_load_err: Vec<Option<String>> = vec![None; sccs.len()];
    let mut scc_local_err: Vec<Option<String>> = vec![None; sccs.len()];

    for cid in (0..sccs.len()).rev() {
        let mut load_err: Option<String> = None;
        let mut local_err: Option<String> = None;
        for &u in &sccs[cid] {
            if load_err.is_none() {
                load_err = direct_load_err[u].clone();
            }
            if local_err.is_none() {
                local_err = local_outcomes[u].as_ref().err().map(ToString::to_string);
            }
            for &v in &adj[u] {
                let child_cid = comp_of[v];
                if child_cid == cid {
                    continue;
                }
                if load_err.is_none() {
                    load_err = scc_load_err[child_cid].clone();
                }
                if local_err.is_none() {
                    local_err = scc_local_err[child_cid].clone();
                }
            }
        }
        scc_load_err[cid] = load_err;
        scc_local_err[cid] = local_err;
    }

    (0..adj.len())
        .map(|u| {
            let cid = comp_of[u];
            if let Some(err) = &scc_load_err[cid] {
                (false, Some(err.clone()))
            } else if let Err(err) = &local_outcomes[u] {
                (false, Some(err.to_string()))
            } else if let Some(err) = &scc_local_err[cid] {
                (false, Some(err.clone()))
            } else {
                (true, None)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CreateRequest;
    use deed::Body;

    #[test]
    fn lineage_walks_both_sources_and_supersedes_and_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FsStore::open(dir.path()).unwrap();

        let (v1, _) = store
            .create(CreateRequest {
                id: None,
                name: "base-v1".into(),
                sources: vec![],
                agent_id: "seat-a".into(),
                activity_id: None,
                grants: vec![],
                body: Body::Quote {
                    excerpt: "initial".into(),
                    edition: "v1".into(),
                    start: 0,
                    end: 7,
                    urls: vec!["https://example.org/1".into()],
                },
                supersedes: None,
            })
            .unwrap();

        let (v2, _) = store
            .create(CreateRequest {
                id: None,
                name: "base-v2".into(),
                sources: vec![],
                agent_id: "seat-a".into(),
                activity_id: None,
                grants: vec![],
                body: Body::Quote {
                    excerpt: "revised".into(),
                    edition: "v2".into(),
                    start: 0,
                    end: 7,
                    urls: vec!["https://example.org/2".into()],
                },
                supersedes: Some(v1.id.clone()),
            })
            .unwrap();

        let (derived, _) = store
            .create(CreateRequest {
                id: None,
                name: "summary".into(),
                sources: vec![Source::deed(v2.id.clone())],
                agent_id: "seat-b".into(),
                activity_id: None,
                grants: vec![],
                body: Body::Quote {
                    excerpt: "summary of v2".into(),
                    edition: "v2".into(),
                    start: 0,
                    end: 13,
                    urls: vec!["https://example.org/3".into()],
                },
                supersedes: None,
            })
            .unwrap();

        let graph = store.build_lineage(&derived.id, true).unwrap();
        assert_eq!(graph.nodes.len(), 3);
        assert_eq!(graph.edges.len(), 2);
        assert!(graph.missing_ancestors.is_empty());
        assert!(graph.all_verified);
        let dot = graph.render_dot();
        assert!(dot.contains("derived-from"));
        assert!(dot.contains("supersedes"));
    }

    fn quote_req(name: &str, sources: Vec<Source>, supersedes: Option<DeedId>) -> CreateRequest {
        CreateRequest {
            id: None,
            name: name.into(),
            sources,
            agent_id: "seat-a".into(),
            activity_id: None,
            grants: vec![],
            body: Body::Quote {
                excerpt: name.into(),
                edition: "v1".into(),
                start: 0,
                end: name.len() as u64,
                urls: vec!["https://example.org/q".into()],
            },
            supersedes,
        }
    }

    #[test]
    fn lineage_memoizes_diamond_dag_and_propagates_ancestor_failure() {
        let dir = tempfile::tempdir().unwrap();
        let blob_path = dir.path().join("leaf.txt");
        std::fs::write(&blob_path, b"shared leaf payload\n").unwrap();
        let mut store = FsStore::open(dir.path().join("store")).unwrap();

        let (leaf, _) = store
            .create(CreateRequest {
                id: None,
                name: "leaf".into(),
                sources: vec![],
                agent_id: "seat-a".into(),
                activity_id: None,
                grants: vec![],
                body: Body::File {
                    path: blob_path,
                    media_type: Some("text/plain".into()),
                },
                supersedes: None,
            })
            .unwrap();
        let (prior, _) = store.create(quote_req("prior", vec![], None)).unwrap();
        let (left, _) = store
            .create(quote_req(
                "left",
                vec![Source::deed(leaf.id.clone())],
                Some(prior.id.clone()),
            ))
            .unwrap();
        let (right, _) = store
            .create(quote_req(
                "right",
                vec![Source::deed(leaf.id.clone())],
                None,
            ))
            .unwrap();
        let (tip, _) = store
            .create(quote_req(
                "tip",
                vec![
                    Source::deed(left.id.clone()),
                    Source::deed(right.id.clone()),
                ],
                None,
            ))
            .unwrap();

        let clean = store.build_lineage(&tip.id, true).unwrap();
        assert_eq!(clean.nodes.len(), 5);
        assert!(clean.all_verified);

        let hex = leaf.paths[0]
            .to_str()
            .and_then(|s| s.strip_prefix("sha256:"))
            .unwrap();
        std::fs::write(store.dir().join("bytes").join(hex), b"corrupted").unwrap();

        let broken = store.build_lineage(&tip.id, true).unwrap();
        assert!(!broken.all_verified);
        let by_id: HashMap<&str, &LineageNode> =
            broken.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        for affected in [
            leaf.id.as_str(),
            left.id.as_str(),
            right.id.as_str(),
            tip.id.as_str(),
        ] {
            assert!(!by_id[affected].evidence_ok, "{affected} must fail");
            assert!(by_id[affected].evidence_error.is_some());
        }
        assert!(
            by_id[prior.id.as_str()].evidence_ok,
            "superseded node without source edge to leaf stays valid"
        );
    }

    #[test]
    fn lineage_handles_source_cycle_and_propagates_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FsStore::open(dir.path()).unwrap();

        let (a, _) = store.create(quote_req("cycle-a", vec![], None)).unwrap();
        let (b, _) = store
            .create(quote_req("cycle-b", vec![Source::deed(a.id.clone())], None))
            .unwrap();

        // Inject a hostile cycle a -> b (also invalidating a's evidence HMAC).
        let mut tampered = store.get(&a.id).unwrap();
        tampered.sources.push(Source::deed(b.id.clone()));
        let frame = crate::wire::encode_response(&crate::wire::Response::Deed(tampered)).unwrap();
        std::fs::write(store.deed_path(&a.id), frame).unwrap();

        let graph = store.build_lineage(&b.id, true).unwrap();
        assert_eq!(graph.nodes.len(), 2);
        assert!(!graph.all_verified);
        assert!(graph.nodes.iter().all(|n| !n.evidence_ok));
    }

    #[test]
    fn lineage_parallel_batch_verifies_deep_chain() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FsStore::open(dir.path()).unwrap();

        let mut prev: Option<DeedId> = None;
        let mut first_id: Option<DeedId> = None;
        for i in 0..20usize {
            let sources = prev.iter().cloned().map(Source::deed).collect();
            let (deed, _) = store
                .create(quote_req(&format!("chain-{i:02}"), sources, None))
                .unwrap();
            if first_id.is_none() {
                first_id = Some(deed.id.clone());
            }
            prev = Some(deed.id);
        }
        let tip = prev.unwrap();
        let leaf = first_id.unwrap();

        let ok = store.build_lineage(&tip, true).unwrap();
        assert_eq!(ok.nodes.len(), 20);
        assert_eq!(ok.edges.len(), 19);
        assert!(ok.all_verified);

        // Tamper the deepest leaf and confirm all 20 nodes fail verification.
        std::fs::remove_file(store.evidence_path(&leaf)).unwrap();
        let bad = store.build_lineage(&tip, true).unwrap();
        assert!(!bad.all_verified);
        assert!(bad.nodes.iter().all(|n| !n.evidence_ok));
    }

    #[test]
    fn lineage_propagates_missing_ancestor_only_along_source_edges() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FsStore::open(dir.path()).unwrap();

        let ghost = DeedId::parse("deed-quote-ghost").unwrap();
        let (prior, _) = store
            .create(quote_req("clean-prior", vec![], None))
            .unwrap();
        let (mid, _) = store
            .create(quote_req("mid", vec![Source::deed(ghost.clone())], None))
            .unwrap();
        let (tip, _) = store
            .create(quote_req(
                "tip",
                vec![Source::deed(mid.id.clone())],
                Some(prior.id.clone()),
            ))
            .unwrap();

        let graph = store.build_lineage(&tip.id, true).unwrap();
        assert!(!graph.all_verified);
        assert_eq!(graph.missing_ancestors, vec![ghost.to_string()]);
        let by_id: HashMap<&str, &LineageNode> =
            graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        assert!(!by_id[tip.id.as_str()].evidence_ok);
        assert!(!by_id[mid.id.as_str()].evidence_ok);
        assert!(by_id[prior.id.as_str()].evidence_ok);
    }
}
