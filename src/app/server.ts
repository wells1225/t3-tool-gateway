/**
 * The loopback daemon: binds 127.0.0.1 only, owns the per-boot CSRF token,
 * records itself in `<stateDir>/run/daemon.json`, and shuts down cleanly.
 */
import { randomBytes } from 'node:crypto';
import { unlinkSync } from 'node:fs';
import { createServer } from 'node:http';
import type { ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { DEFAULT_DAEMON_HOST, DEFAULT_DAEMON_PORT, GATEWAY_VERSION } from '../contracts/index.ts';
import type { DaemonRuntimeInfo } from '../contracts/index.ts';
import { GatewayEngine } from '../gateway/engine.ts';
import type { GatewayAppHandle, GatewayAppOptions } from '../gateway/engine.ts';
import { ensurePrivateDir, loadOrCreateToken, resolveStateDir, safeReadFile, safeWriteFile } from '../security/index.ts';
import { handleGatewayRequest } from './api.ts';
import type { ApiContext } from './api.ts';

function daemonInfoPath(stateDir: string): string {
  return join(stateDir, 'run', 'daemon.json');
}

/** Remove `daemon.json` only when it still describes this process, so a newer daemon's file survives. */
function removeOwnDaemonInfo(path: string, pid: number, port: number): void {
  try {
    const raw = safeReadFile(path, 64 * 1024);
    if (raw === null) return;
    const info = JSON.parse(raw) as Partial<DaemonRuntimeInfo>;
    if (info.pid === pid && info.port === port) unlinkSync(path);
  } catch {
    // A refused or unreadable file is left for the next daemon to replace.
  }
}

export async function startGatewayAppServer(options: GatewayAppOptions = {}): Promise<GatewayAppHandle> {
  const host = options.host ?? DEFAULT_DAEMON_HOST;
  if (host !== DEFAULT_DAEMON_HOST) {
    throw new Error(`Refusing to bind "${host}": the gateway daemon listens on ${DEFAULT_DAEMON_HOST} only.`);
  }
  const requestedPort = options.port ?? DEFAULT_DAEMON_PORT;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new Error(`Invalid port ${String(requestedPort)}`);
  }

  const ownsEngine = options.engine === undefined;
  const engine =
    options.engine ??
    new GatewayEngine({ stateDir: resolveStateDir(options.stateDir), interactiveApprovals: true });

  let boundPort = 0;
  const sseClients = new Set<ServerResponse>();
  let ctx: ApiContext;
  try {
    ctx = {
      engine,
      port: () => boundPort,
      csrfToken: randomBytes(32).toString('hex'),
      apiToken: loadOrCreateToken(join(engine.stateDir, 'auth.token')),
      sseClients,
    };
  } catch (error) {
    if (ownsEngine) await engine.dispose();
    throw error;
  }

  const server = createServer((req, res) => {
    void handleGatewayRequest(ctx, req, res);
  });

  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(requestedPort, host, () => {
        server.off('error', reject);
        resolve();
      });
    });
  } catch (error) {
    if (ownsEngine) await engine.dispose();
    throw error;
  }
  boundPort = (server.address() as AddressInfo).port;
  engine.setGatewayPort(boundPort);

  const infoPath = daemonInfoPath(engine.stateDir);
  const info: DaemonRuntimeInfo = {
    pid: process.pid,
    host,
    port: boundPort,
    startedAt: new Date().toISOString(),
    version: GATEWAY_VERSION,
  };
  try {
    ensurePrivateDir(join(engine.stateDir, 'run'));
    safeWriteFile(infoPath, `${JSON.stringify(info, null, 2)}\n`, 0o600);
  } catch (error) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (ownsEngine) await engine.dispose();
    throw error;
  }

  let closing: Promise<void> | null = null;
  const close = (): Promise<void> => {
    closing ??= (async () => {
      for (const res of sseClients) res.end();
      sseClients.clear();
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections();
      await closed;
      removeOwnDaemonInfo(infoPath, info.pid, info.port);
      engine.setGatewayPort(undefined);
      if (ownsEngine) await engine.dispose();
    })();
    return closing;
  };

  return {
    host,
    port: boundPort,
    url: `http://${host}:${boundPort}`,
    apiToken: ctx.apiToken,
    csrfToken: ctx.csrfToken,
    engine,
    close,
  };
}
