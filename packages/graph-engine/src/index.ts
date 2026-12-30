import type { Repo } from '@aegis/db';
import type { RelationType, EntityType } from '@aegis/types';

export interface GraphNode {
  id: string;
  type: EntityType | string;
  value: string;
  displayName?: string;
  riskScore: number;
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  relation: RelationType | string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/**
 * Builds an explorable neighborhood graph around an entity
 * using the persisted security knowledge graph.
 */
export function neighborhoodGraph(repo: Repo, entityId: string, depth = 2): GraphData {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();

  const start = repo.entityById(entityId);
  if (!start) return { nodes: [], edges: [] };

  nodes.set(start.id, {
    id: start.id,
    type: start.type,
    value: start.value,
    displayName: start.displayName,
    riskScore: start.riskScore,
  });

  const frontier = [entityId];
  for (let d = 0; d < depth && frontier.length; d++) {
    const next: string[] = [];
    for (const id of frontier) {
      const rels = repo.entityRelations(id, 1);
      for (const r of rels) {
        const otherId = r.fromId === id ? r.toId : r.fromId;
        const other = repo.entityById(otherId);
        if (other && !nodes.has(other.id)) {
          nodes.set(other.id, {
            id: other.id,
            type: other.type,
            value: other.value,
            displayName: other.displayName,
            riskScore: other.riskScore,
          });
          next.push(other.id);
        }
        const edgeKey = `${r.fromId}|${r.relation}|${r.toId}`;
        if (!edges.has(edgeKey)) {
          edges.set(edgeKey, {
            id: r.id,
            from: r.fromId,
            to: r.toId,
            relation: r.relation,
            count: r.count,
            firstSeen: r.firstSeen,
            lastSeen: r.lastSeen,
          });
        }
      }
    }
    frontier.length = 0;
    frontier.push(...next);
  }

  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

export interface GraphPath {
  nodes: string[];
  edges: string[];
}

/** BFS shortest path between two entities in the knowledge graph. */
export function shortestPath(repo: Repo, fromId: string, toId: string, maxDepth = 5): GraphPath | null {
  const visited = new Set<string>([fromId]);
  const queue: Array<{ id: string; path: string[]; edgePath: string[] }> = [{ id: fromId, path: [fromId], edgePath: [] }];
  while (queue.length) {
    const cur = queue.shift()!;
    if (cur.path.length > maxDepth) continue;
    for (const rel of repo.entityRelations(cur.id, 1)) {
      const otherId = rel.fromId === cur.id ? rel.toId : rel.fromId;
      if (visited.has(otherId)) continue;
      const path = [...cur.path, otherId];
      const edgePath = [...cur.edgePath, rel.id];
      if (otherId === toId) return { nodes: path, edges: edgePath };
      visited.add(otherId);
      queue.push({ id: otherId, path, edgePath });
    }
  }
  return null;
}

/** Derive entity graph nodes from a set of events (for incident graph rendering). */
export function graphFromEvents(events: Array<{ id: string; user?: { name?: string }; network?: { srcIp?: string; dstIp?: string; dnsQuery?: string }; process?: { name?: string }; device?: { hostname?: string } }>): GraphData {
  const nodes = new Map<string, GraphNode>();
  const edges = new Map<string, GraphEdge>();
  const addNode = (id: string, type: string, value: string, risk = 0) => {
    if (!value || nodes.has(id)) return id;
    nodes.set(id, { id, type, value, riskScore: risk });
    return id;
  };
  const addEdge = (from: string, to: string, relation: string) => {
    if (!from || !to || from === to) return;
    const key = `${from}|${to}`;
    const existing = edges.get(key);
    if (existing) {
      existing.count += 1;
      return;
    }
    edges.set(key, { id: `${from}-${to}-${relation}`, from, to, relation, count: 1, firstSeen: '', lastSeen: '' });
  };

  for (const e of events) {
    const user = addNode(`u:${e.user?.name}`, 'USER', e.user?.name ?? '');
    const device = addNode(`d:${e.device?.hostname}`, 'DEVICE', e.device?.hostname ?? '');
    const proc = addNode(`p:${e.process?.name}`, 'PROCESS', e.process?.name ?? '');
    const srcIp = addNode(`ip:${e.network?.srcIp}`, 'IP', e.network?.srcIp ?? '');
    const dstIp = addNode(`ip:${e.network?.dstIp}`, 'IP', e.network?.dstIp ?? '');
    const domain = addNode(`dom:${e.network?.dnsQuery}`, 'DOMAIN', e.network?.dnsQuery ?? '');
    if (user && device) addEdge(user, device, 'AUTHENTICATED');
    if (device && proc) addEdge(device, proc, 'EXECUTED');
    if (proc && dstIp) addEdge(proc, dstIp, 'CONNECTED_TO');
    if (domain) addEdge(proc || device, domain, 'RESOLVED');
    if (srcIp && dstIp) addEdge(srcIp, dstIp, 'CONNECTED_TO');
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}
