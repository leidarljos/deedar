//! Transitive provenance lineage DAG over deed `sources` and `supersedes`
//! links, with deep cryptographic evidence verification and Graphviz DOT output.

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use deed::{DeedId, Result, Source};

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
        let _ = self.get(root)?;
        let mut queue: VecDeque<(DeedId, usize)> = VecDeque::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut missing: BTreeSet<String> = BTreeSet::new();
        let mut nodes: Vec<LineageNode> = Vec::new();
        let mut edges: Vec<LineageEdge> = Vec::new();
        let mut edge_seen: BTreeSet<(String, String, String)> = BTreeSet::new();

        seen.insert(root.to_string());
        queue.push_back((root.clone(), 0));

        while let Some((id, depth)) = queue.pop_front() {
            let deed = match self.get(&id) {
                Ok(d) => d,
                Err(_) => {
                    missing.insert(id.to_string());
                    continue;
                }
            };
            let (evidence_ok, evidence_error) = if verify_evidence {
                match self.evidence(&id) {
                    Ok(_) => (true, None),
                    Err(e) => (false, Some(e.to_string())),
                }
            } else {
                (true, None)
            };

            let id_str = deed.id.to_string();
            let digest = deed_digest(&deed);
            nodes.push(LineageNode {
                id: id_str.clone(),
                kind: deed.kind.token().to_string(),
                name: deed.name.clone(),
                agent_id: deed.produced_by.agent_id.clone(),
                digest,
                depth,
                evidence_ok,
                evidence_error,
            });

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
}
