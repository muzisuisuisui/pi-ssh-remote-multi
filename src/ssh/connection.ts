import { existsSync } from "node:fs";
import { Client, createAgent, type ClientChannel, type ConnectConfig } from "ssh2";
import type { ParsedSsh } from "./config.ts";

export type SshClient = Client;

export interface SshAuthentication {
  password?: string;
  privateKey?: Buffer;
  passphrase?: string;
  agent?: string;
}

const SSH_HANDSHAKE_TIMEOUT_MS = 30_000;
const SSH_AGENT_PROBE_TIMEOUT_MS = 2_000;
const clientLastErrors = new WeakMap<Client, Error>();

export function getClientLastError(client: Client): Error | undefined {
  return clientLastErrors.get(client);
}

export function probeSshAgent(socketPath: string, timeoutMs = SSH_AGENT_PROBE_TIMEOUT_MS): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (usable: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(usable);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    timer.unref?.();
    try {
      const agent = createAgent(socketPath);
      agent.getIdentities((error, identities) => {
        finish(!error && Array.isArray(identities) && identities.length > 0);
      });
    } catch {
      finish(false);
    }
  });
}

/**
 * Probe an SSH agent socket before handing it to ssh2.
 *
 * A stale or unreachable `SSH_AUTH_SOCK` (for example an orphaned Windows/Cygwin
 * socket) can stall or fail `ssh2` auth instead of falling back cleanly.
 */
export async function usableSshAgentPath(socketPath = process.env.SSH_AUTH_SOCK): Promise<string | undefined> {
  const normalized = socketPath?.trim();
  if (!normalized || normalized === "none") return undefined;
  if (!normalized.startsWith("\\\\.\\pipe\\") && !existsSync(normalized)) return undefined;
  return await probeSshAgent(normalized) ? normalized : undefined;
}

export function probeFingerprint(config: ParsedSsh, sock?: ClientChannel): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; client.end(); reject(new Error("Connection timed out")); }
    }, SSH_HANDSHAKE_TIMEOUT_MS);
    timer.unref?.();
    client.on("error", (error) => {
      if (!settled) { settled = true; clearTimeout(timer); reject(error); }
    });
    client.connect({
      ...(sock ? { sock } : { host: config.host, port: config.port }),
      username: config.username,
      readyTimeout: SSH_HANDSHAKE_TIMEOUT_MS,
      hostHash: "sha256",
      hostVerifier: (hash: string) => {
        if (!settled) { settled = true; clearTimeout(timer); resolve(hash); }
        setImmediate(() => client.end());
        return false;
      },
    });
  });
}

export async function connect(
  config: ParsedSsh,
  authentication: SshAuthentication,
  fingerprint: string,
  sock?: ClientChannel,
): Promise<SshClient> {
  const agentPath = authentication.agent ? await usableSshAgentPath(authentication.agent) : undefined;
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const options: ConnectConfig = {
      ...(sock ? { sock } : { host: config.host, port: config.port }),
      username: config.username,
      ...(authentication.password ? { password: authentication.password } : {}),
      ...(authentication.privateKey ? { privateKey: authentication.privateKey } : {}),
      ...(authentication.passphrase ? { passphrase: authentication.passphrase } : {}),
      ...(agentPath ? { agent: agentPath } : {}),
      readyTimeout: SSH_HANDSHAKE_TIMEOUT_MS,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      hostHash: "sha256",
      hostVerifier: (hash: string) => hash === fingerprint,
    };
    client.on("error", (error: Error & { level?: string }) => {
      clientLastErrors.set(client, error);
      // ssh2 emits an intermediate `error` when an agent is unavailable and
      // then continues to the next authentication method. Consuming that
      // event is required: a one-shot listener would be removed here and the
      // later terminal authentication error would crash Node as an unhandled
      // EventEmitter `error` event.
      if (error.level === "agent") return;
      if (!settled) {
        settled = true;
        reject(error);
      }
    });
    client.once("ready", () => {
      if (settled) return;
      settled = true;
      resolve(client);
    });
    try { client.connect(options); }
    catch (error) {
      settled = true;
      reject(error);
    }
  });
}

export function jumpSocket(client: SshClient, target: ParsedSsh): Promise<ClientChannel> {
  return new Promise((resolve, reject) => {
    client.forwardOut("127.0.0.1", 0, target.host, target.port, (error, stream) =>
      error ? reject(error) : resolve(stream));
  });
}
