import Fastify from 'fastify';
import { WebSocketServer, WebSocket } from 'ws';
import { randomBytes } from 'node:crypto';
import { openDb, type Db } from '@aegis/db';
import { Repo } from '@aegis/db';
import { getConfig, assertSafeConfig, loadConfig } from '@aegis/config';
import { createLogger } from '@aegis/logging';
import { buildAiProvider } from '@aegis/ai-engine';
import { createAudit } from './audit.js';
import { bus } from './bus.js';
import { ensureBootstrap } from './bootstrap.js';

import { registerAuth } from './routes/auth.js';
import { registerIngest } from './routes/ingest.js';
import { registerIncidents } from './routes/incidents.js';
import { registerDetections } from './routes/detections.js';
import { registerThreatIntel } from './routes/threatintel.js';
import { registerEntities } from './routes/entities.js';
import { registerCases } from './routes/cases.js';
import { registerPlaybooks } from './routes/playbooks.js';
import { registerAssets } from './routes/assets.js';
import { registerObservability } from './routes/observability.js';

const log = createLogger('api');

export async function startApi(opts: { db?: Db; port?: number; host?: string } = {}): Promise<{ app: ReturnType<typeof Fastify>; repo: Repo; db: Db; stop: () => Promise<void> }> {
  const cfg = getConfig();
  assertSafeConfig(cfg);

  const db = opts.db ?? openDb(cfg.db.path);
  const repo = new Repo(db);

  // First-run bootstrap: org, admin, baseline detections/playbooks/indicators.
  const boot = ensureBootstrap(repo);
  log.info(`bootstrap complete for org ${boot.orgId}`);

  const audit = createAudit(repo);
  const ai = buildAiProvider({
    provider: cfg.ai.provider,
    model: cfg.ai.model,
    openaiApiKey: cfg.ai.openaiApiKey,
    openaiBaseUrl: cfg.ai.openaiBaseUrl,
    maxEvidencePerCall: cfg.ai.maxEvidencePerCall,
  });

  const app = Fastify({
    logger: false,
    bodyLimit: 10 * 1024 * 1024,
    trustProxy: true,
  });

  // Security headers + CORS.
  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('X-AEGIS', 'soc');
    return payload;
  });

  app.register(async (fastify) => {
    fastify.addHook('onRequest', async (req, reply) => {
      const origin = req.headers.origin;
      if (origin && cfg.api.corsOrigin !== '') {
        reply.header('Access-Control-Allow-Origin', cfg.api.corsOrigin);
        reply.header('Vary', 'Origin');
        reply.header('Access-Control-Allow-Credentials', 'true');
        reply.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
        reply.header('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
      }
      if (req.method === 'OPTIONS') {
        reply.status(204).send();
      }
    });
  });

  // ------------------------------------------------------------------ routes
  const deps = { repo, audit, ai };
  registerAuth(app, deps);
  registerIngest(app, deps);
  registerIncidents(app, deps);
  registerDetections(app, deps);
  registerThreatIntel(app, deps);
  registerEntities(app, deps);
  registerCases(app, deps);
  registerPlaybooks(app, deps);
  registerAssets(app, deps);
  registerObservability(app, deps);

  // ------------------------------------------------------------------ system
  app.get('/api/health', async (_req, reply) => {
    reply.send({
      ok: true,
      service: 'aegis-api',
      version: process.env.npm_package_version ?? 'dev',
      time: new Date().toISOString(),
      uptimeSec: Math.round(process.uptime()),
    });
  });

  app.get('/api/system/health', async (_req, reply) => {
    reply.send({ components: repo.getSystemHealth(), bus: { driver: cfg.busDriver, clients: bus.clientCount(), topics: bus.topicsList() }, ai: ai.health() });
  });

  app.get('/api/system/config', async (_req, reply) => {
    reply.send({
      nodeEnv: cfg.nodeEnv,
      ai: { provider: cfg.ai.provider, model: cfg.ai.model, baseUrl: cfg.ai.openaiBaseUrl },
      db: { driver: cfg.db.driver, path: cfg.db.path },
      simulation: { enabled: cfg.simulation.enabled },
      busDriver: cfg.busDriver,
    });
  });

  app.get('/api/meta', async (_req, reply) => {
    reply.send({
      name: 'AEGIS SOC',
      version: process.env.npm_package_version ?? 'dev',
      capabilities: ['ingest', 'detection', 'correlation', 'risk', 'incident', 'ai-analysis', 'response', 'playbooks', 'case-management', 'threat-intel', 'entity-graph', 'audit'],
      docs: '/api/openapi.json',
    });
  });

  // OpenAPI-lite listing of registered routes.
  app.get('/api/openapi.json', async (_req, reply) => {
    const routes = app.printRoutes().split('\n').filter(Boolean).map((s) => s.trim());
    reply.send({ openapi: '3.0.0', info: { title: 'AEGIS SOC API', version: '1.0.0' }, routes });
  });

  // ------------------------------------------------------------------ error handling
  app.setErrorHandler((err, req, reply) => {
    const e = err as Error & { statusCode?: number };
    log.error(`unhandled error on ${req.method} ${req.url}: ${e.message}`);
    reply.status(e.statusCode ?? 500).send({ error: e.message, stack: cfg.nodeEnv === 'development' ? e.stack : undefined });
  });

  // ------------------------------------------------------------------ websocket
  const wss = new WebSocketServer({ noServer: true });
  wss.on('connection', (ws: WebSocket, req: import('node:http').IncomingMessage) => {
    const detach = bus.attachClient(ws as never);
    log.info(`ws client connected from ${req.socket.remoteAddress} (total ${bus.clientCount()})`);
    ws.on('close', () => {
      detach();
      log.info(`ws client disconnected (total ${bus.clientCount()})`);
    });
    ws.on('error', () => detach());
    // Inbound publish channel (used by worker/collector services to fan out realtime
    // events to browser clients). Requires the collector token (internal service auth).
    ws.on('message', (raw: Buffer) => {
      try {
        const msg = JSON.parse(String(raw)) as { type?: string; topic?: string; payload?: unknown; token?: string };
        if (msg.type === 'publish' && typeof msg.topic === 'string' && msg.token === cfg.collectorToken) {
          bus.publish(msg.topic, msg.payload);
        }
      } catch {
        /* malformed frame */
      }
    });
    // Send a hello frame so clients can confirm the realtime channel is live.
    try {
      ws.send(JSON.stringify({ topic: 'system.hello', payload: { service: 'aegis-api' }, ts: new Date().toISOString() }));
    } catch {
      /* ignore */
    }
  });

  app.server.on('upgrade', (request, socket, head) => {
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request);
    });
  });

  const port = opts.port ?? cfg.api.port;
  const host = opts.host ?? cfg.api.host;
  await app.listen({ port, host });
  log.info(`AEGIS SOC API listening on http://${host}:${port}`);

  return {
    app,
    repo,
    db,
    stop: async () => {
      await app.close();
      db.close();
    },
  };
}

export { randomBytes };

// ------------------------------------------------------------------ main entry
// Running directly: `node dist/index.js`
const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1]?.split(/[\\/]/).pop() ?? '');
if (isMain) {
  loadConfig();
  startApi().catch((err) => {
    log.error(`failed to start API: ${err.message}`);
    process.exit(1);
  });
}
