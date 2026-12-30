import { EventEmitter } from 'node:events';

/**
 * In-process realtime bus.
 * - `publish(topic, payload)`: broadcast to subscribers + WebSocket clients.
 * - `subscribe(topic, fn)`: internal subscribers (e.g., worker services in the same process).
 *
 * Production deployments replace this with Redis/Kafka (see packages/bus-adapters),
 * but the SOC keeps working with the in-process bus.
 */

type Listener = (payload: unknown) => void;

export class Bus {
  private readonly ee = new EventEmitter();
  private readonly wsClients = new Set<WsClient>();
  private readonly topics = new Set<string>();

  constructor() {
    this.ee.setMaxListeners(0);
  }

  publish(topic: string, payload: unknown): void {
    this.ee.emit(topic, payload);
    const msg = JSON.stringify({ topic, payload, ts: new Date().toISOString() });
    for (const client of this.wsClients) {
      if (client.readyState === client.OPEN) {
        try {
          client.send(msg);
        } catch {
          /* connection may be closing */
        }
      }
    }
  }

  subscribe(topic: string, fn: Listener): () => void {
    this.topics.add(topic);
    this.ee.on(topic, fn);
    return () => {
      this.ee.off(topic, fn);
    };
  }

  attachClient(client: WsClient): () => void {
    this.wsClients.add(client);
    return () => this.wsClients.delete(client);
  }

  topicsList(): string[] {
    return [...this.topics];
  }

  clientCount(): number {
    return this.wsClients.size;
  }
}

export interface WsClient {
  readyState: number;
  OPEN: number;
  send(data: string): void;
  on(event: string, cb: (data: unknown) => void): unknown;
  close(): void;
}

export const bus = new Bus();
