/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

// Author: Shivani Bhardwaj <shivani@oisf.net>

use petgraph::algo::tarjan_scc;
use petgraph::graph::{GraphError, NodeIndex};
use petgraph::stable_graph::StableDiGraph;
use petgraph::Direction;
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum SCGNodeKind {
    /// Signature: reachable once all its predecessors are
    Rule,
    /// Flowbit: reachable once any signature setting it is
    Flowbit,
    /// ORed isset,a|b: reachable once any of its flowbits is
    AnyOf,
}

/// Special Graph Node storing flowbit or signature
#[derive(Debug, Copy, Clone)]
struct SCGNode {
    sid: u32,
    kind: SCGNodeKind,
}

#[derive(Debug)]
pub struct FlowbitSidStore {
    graph: StableDiGraph<SCGNode, ()>,
    iid_map: HashMap<u32, NodeIndex>,
    flowbit_map: HashMap<u32, NodeIndex>,
}

/// Create an empty flowbit dependency graph
#[no_mangle]
pub unsafe extern "C" fn SCFlowbitGraphNew() -> *mut FlowbitSidStore {
    // StableDiGraph is the ideal choice here for there is removal of
    // nodes in the line later and this type of graph guarantees to
    // not re-use any existing node indices
    let fb_sid_store = FlowbitSidStore {
        graph: StableDiGraph::new(),
        iid_map: HashMap::new(),
        flowbit_map: HashMap::new(),
    };

    Box::into_raw(Box::new(fb_sid_store))
}

/// Free a flowbit dependency graph
#[no_mangle]
pub unsafe extern "C" fn SCFlowbitGraphFree(fss: *mut FlowbitSidStore) {
    if !fss.is_null() {
        drop(Box::from_raw(fss));
    }
}

/// Add an edge from a signature to a flowbit it sets
#[no_mangle]
pub unsafe extern "C" fn SCFlowbitGraphAddSetter(
    fss: *mut FlowbitSidStore, iid: u32, sid: u32, fb_id: u32,
) -> i64 {
    let fss = &mut *fss;

    let Some(rule_idx) = get_or_create_node(fss, iid, sid) else {
        SCLogDebug!("Error adding node; Graph is at full capacity");
        return -2;
    };
    let Some(flowbit_idx) = get_or_create_flowbit_node(fss, fb_id) else {
        SCLogDebug!("Error adding node; Graph is at full capacity");
        return -2;
    };
    add_edge_once(fss, rule_idx, flowbit_idx)
}

/// Add edges from the flowbits of an isset to the signature; an ORed
/// isset,a|b goes through an any-of node
#[no_mangle]
pub unsafe extern "C" fn SCFlowbitGraphAddRequirement(
    fss: *mut FlowbitSidStore, iid: u32, sid: u32, flowbits: *const u32, len: u32,
) -> i64 {
    let fss = &mut *fss;
    if flowbits.is_null() || len == 0 {
        return 0;
    }
    let flowbits = std::slice::from_raw_parts(flowbits, len as usize);

    let Some(rule_idx) = get_or_create_node(fss, iid, sid) else {
        SCLogDebug!("Error adding node; Graph is at full capacity");
        return -2;
    };
    let to_idx = if flowbits.len() == 1 {
        rule_idx
    } else {
        let nd = SCGNode {
            sid,
            kind: SCGNodeKind::AnyOf,
        };
        let Ok(any_idx) = fss.graph.try_add_node(nd) else {
            SCLogDebug!("Error adding node; Graph is at full capacity");
            return -2;
        };
        let r = add_edge_once(fss, any_idx, rule_idx);
        if r < 0 {
            return r;
        }
        any_idx
    };
    for &fb_id in flowbits {
        let Some(flowbit_idx) = get_or_create_flowbit_node(fss, fb_id) else {
            SCLogDebug!("Error adding node; Graph is at full capacity");
            return -2;
        };
        let r = add_edge_once(fss, flowbit_idx, to_idx);
        if r < 0 {
            return r;
        }
    }
    0
}

/// Add an edge unless it exists, so the graph has no parallel edges
fn add_edge_once(fss: &mut FlowbitSidStore, from_idx: NodeIndex, to_idx: NodeIndex) -> i64 {
    if fss.graph.find_edge(from_idx, to_idx).is_some() {
        return 0;
    }
    add_edge(fss, from_idx, to_idx)
}

fn add_edge(fss: &mut FlowbitSidStore, from_idx: NodeIndex, to_idx: NodeIndex) -> i64 {
    match fss.graph.try_add_edge(from_idx, to_idx, ()) {
        /* edge from a node to a node it helps satisfy */
        Ok(_) => {
            SCLogDebug!("Created an edge from {:?} -> {:?}", from_idx, to_idx);
        }
        Err(GraphError::EdgeIxLimit) => {
            SCLogDebug!("Error adding edge; Graph is at full capacity");
            return -2;
        }
        Err(GraphError::NodeMissed(_)) => {
            SCLogDebug!("Error adding edge; node does not exist");
            return -2;
        }
        Err(_) => {
            SCLogDebug!("Error adding edge to the Graph");
            return -2;
        }
    }

    return 0;
}

fn check_cycle_update_graph(graph: &mut StableDiGraph<SCGNode, ()>, strict: bool) -> i8 {
    /* Signatures that can match are those reachable from the ones that
     * check no flowbit */
    let mut pending: HashMap<NodeIndex, usize> = HashMap::new();
    let mut reached: HashSet<NodeIndex> = HashSet::new();
    let mut queue: VecDeque<NodeIndex> = VecDeque::new();
    for n in graph.node_indices() {
        let need = match graph[n].kind {
            SCGNodeKind::Rule => graph.neighbors_directed(n, Direction::Incoming).count(),
            SCGNodeKind::Flowbit | SCGNodeKind::AnyOf => 1,
        };
        if need == 0 {
            reached.insert(n);
            queue.push_back(n);
        }
        pending.insert(n, need);
    }
    while let Some(n) = queue.pop_front() {
        for succ in graph.neighbors_directed(n, Direction::Outgoing) {
            if reached.contains(&succ) {
                continue;
            }
            if let Some(p) = pending.get_mut(&succ) {
                *p -= 1;
                if *p == 0 {
                    reached.insert(succ);
                    queue.push_back(succ);
                }
            }
        }
    }

    /* Unreachable signatures in an SCC of more than one node are in a cycle */
    graph.retain_nodes(|_, n| !reached.contains(&n));
    let mut cyclic = Vec::new();
    let mut dependent = Vec::new();
    for scc in tarjan_scc(&*graph) {
        for n in &scc {
            if graph[*n].kind != SCGNodeKind::Rule {
                continue;
            }
            if scc.len() > 1 {
                cyclic.push(graph[*n].sid);
            } else {
                dependent.push(graph[*n].sid);
            }
        }
    }
    for v in [&mut cyclic, &mut dependent] {
        v.sort_unstable();
        v.dedup();
    }

    for sid in &cyclic {
        if strict {
            SCLogError!(
                "rule sid:{} will never match: unsatisfiable cyclic flowbit dependency",
                sid
            );
        } else {
            SCLogWarning!(
                "rule sid:{} will never match: unsatisfiable cyclic flowbit dependency",
                sid
            );
        }
    }
    for sid in &dependent {
        if strict {
            SCLogError!(
                "rule sid:{} will never match: depends on flowbits that are never set at runtime",
                sid
            );
        } else {
            SCLogWarning!(
                "rule sid:{} will never match: depends on flowbits that are never set at runtime",
                sid
            );
        }
    }

    if cyclic.is_empty() && (!strict || dependent.is_empty()) {
        0
    } else {
        -1
    }
}

/// Check the graph for flowbit dependencies that cannot be met at runtime
#[no_mangle]
pub unsafe extern "C" fn SCFlowbitGraphCheckDependencies(
    fss: *mut FlowbitSidStore, strict: bool,
) -> i8 {
    SCLogDebug!("Checking flowbit dependencies");
    let fss = &mut *fss;

    if check_cycle_update_graph(&mut fss.graph, strict) == -1 {
        SCLogDebug!("Found flowbit dependencies that cannot be met at runtime");
        return -1;
    }

    return 0;
}

fn get_or_create_node(fss: &mut FlowbitSidStore, iid: u32, sid: u32) -> Option<NodeIndex> {
    if let Some(&nidx) = fss.iid_map.get(&iid) {
        return Some(nidx); /* O(1) */
    }
    let nd = SCGNode {
        sid,
        kind: SCGNodeKind::Rule,
    };
    if let Ok(idx) = fss.graph.try_add_node(nd) {
        /* O(1) */
        fss.iid_map.insert(iid, idx);
        SCLogDebug!("Created node: {:?}", fss.graph[idx]);
        return Some(idx);
    }

    None
}

fn get_or_create_flowbit_node(fss: &mut FlowbitSidStore, fb_id: u32) -> Option<NodeIndex> {
    if let Some(&nidx) = fss.flowbit_map.get(&fb_id) {
        return Some(nidx); /* O(1) */
    }
    let nd = SCGNode {
        sid: 0,
        kind: SCGNodeKind::Flowbit,
    };
    if let Ok(idx) = fss.graph.try_add_node(nd) {
        /* O(1) */
        fss.flowbit_map.insert(fb_id, idx);
        SCLogDebug!("Created flowbit node {}: {:?}", fb_id, fss.graph[idx]);
        return Some(idx);
    }

    None
}
