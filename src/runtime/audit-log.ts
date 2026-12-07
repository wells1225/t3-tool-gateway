/**
 * Bounded, metadata-only audit trail. Events never carry tool arguments or output.
 */
import { randomUUID } from 'node:crypto';
import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { MAX_AUDIT_RETAINED_EVENTS } from '../contracts/limits.ts';
import type { AuditEvent } from '../contracts/types.ts';

export type AuditInput = Omit<AuditEvent, 'id' | 'timestamp'>;

export interface AuditLogOptions {
  /** When set, events are also appended as NDJSON to `<stateDir>/logs/audit.ndjson`. */
  readonly stateDir?: string;
  readonly maxEvents?: number;
  readonly appendLine?: (path: string, line: string) => void;
}

const MAX_NOTE_CHARS = 300;
const MAX_ID_CHARS = 160;

function defaultAppendLine(path: string, line: string): void {
  appendFileSync(path, line, { encoding: 'utf8', mode: 0o600 });
}

function clip(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 3)}...`;
}

/** Copies only the known metadata fields, so a caller cannot smuggle arguments into the log. */
function toEvent(input: AuditInput): AuditEvent {
  return {
    id: randomUUID(),
    timestamp: new Date().toISOString(),
    eventType: input.eventType,
    status: input.status,
    ...(input.toolId === undefined ? {} : { toolId: clip(input.toolId, MAX_ID_CHARS) }),
    ...(input.packId === undefined ? {} : { packId: clip(input.packId, MAX_ID_CHARS) }),
    ...(input.risk === undefined ? {} : { risk: input.risk }),
    ...(input.verdict === undefined ? {} : { verdict: input.verdict }),
    ...(input.denyCode === undefined ? {} : { denyCode: input.denyCode }),
    ...(input.durationMs === undefined ? {} : { durationMs: input.durationMs }),
    ...(input.note === undefined ? {} : { note: clip(input.note, MAX_NOTE_CHARS) }),
  };
}

export class AuditLog {
  readonly #events: AuditEvent[] = [];
  readonly #listeners = new Set<(event: AuditEvent) => void>();
  readonly #maxEvents: number;
  readonly #filePath: string | undefined;
  readonly #logsDir: string | undefined;
  readonly #appendLine: (path: string, line: string) => void;
  #dirReady = false;

  constructor(options: AuditLogOptions = {}) {
    this.#maxEvents = Math.max(1, Math.floor(options.maxEvents ?? MAX_AUDIT_RETAINED_EVENTS));
    this.#logsDir = options.stateDir === undefined ? undefined : join(options.stateDir, 'logs');
    this.#filePath = this.#logsDir === undefined ? undefined : join(this.#logsDir, 'audit.ndjson');
    this.#appendLine = options.appendLine ?? defaultAppendLine;
  }

  record(input: AuditInput): AuditEvent {
    const event = toEvent(input);
    this.#events.push(event);
    if (this.#events.length > this.#maxEvents) this.#events.splice(0, this.#events.length - this.#maxEvents);
    this.#persist(event);
    for (const listener of this.#listeners) {
      try {
        listener(event);
      } catch {
        // A broken subscriber must not break auditing.
      }
    }
    return event;
  }

  /** The most recent `limit` events, oldest first. */
  list(limit: number = this.#maxEvents): readonly AuditEvent[] {
    const count = Math.max(0, Math.floor(limit));
    return count === 0 ? [] : this.#events.slice(-count);
  }

  subscribe(listener: (event: AuditEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => {
      this.#listeners.delete(listener);
    };
  }

  #persist(event: AuditEvent): void {
    if (this.#filePath === undefined || this.#logsDir === undefined) return;
    try {
      if (!this.#dirReady) {
        mkdirSync(this.#logsDir, { recursive: true, mode: 0o700 });
        this.#dirReady = true;
      }
      this.#appendLine(this.#filePath, `${JSON.stringify(event)}\n`);
    } catch {
      // The in-memory ring still holds the event; disk trouble must not fail the tool call.
    }
  }
}
