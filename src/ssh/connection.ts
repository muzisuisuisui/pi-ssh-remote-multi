import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { Duplex } from "node:stream";
import { Client, createAgent, type ClientChannel, type ConnectConfig } from "ssh2";
import { shellWords } from "../shell.ts";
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

export function probeFingerprint(config: ParsedSsh, sock?: Duplex): Promise<string> {
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; client.end(); sock?.destroy(); reject(new Error("Connection timed out")); }
    }, SSH_HANDSHAKE_TIMEOUT_MS);
    timer.unref?.();
    client.on("error", (error) => {
      if (!settled) { settled = true; clearTimeout(timer); sock?.destroy(); reject(error); }
    });
    client.connect({
      ...(sock ? { sock } : { host: config.host, port: config.port }),
      username: config.username,
      readyTimeout: SSH_HANDSHAKE_TIMEOUT_MS,
      hostHash: "sha256",
      hostVerifier: (hash: string) => {
        if (!settled) { settled = true; clearTimeout(timer); resolve(hash); }
        setImmediate(() => { client.end(); sock?.destroy(); });
        return false;
      },
    });
  });
}

export async function connect(
  config: ParsedSsh,
  authentication: SshAuthentication,
  fingerprint: string,
  sock?: Duplex,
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
        sock?.destroy();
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
      sock?.destroy();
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

function spawnProxyCommand(command: string): ChildProcess {
  if (!/[|&;<>()$`]/.test(command)) {
    const words = shellWords(command);
    if (!words.length) throw new Error("Empty SSH ProxyCommand");
    let exe = words[0]!;
    if (process.platform === "win32") {
      const msysPath = exe.match(/^\/([a-zA-Z])\/(.*)$/);
      if (msysPath) exe = `${msysPath[1]!.toUpperCase()}:/${msysPath[2]!}`;
    }
    return spawn(exe, words.slice(1), { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
  }
  return spawn(command, { shell: true, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
}

export function proxyCommandSocket(config: ParsedSsh): Promise<Duplex> {
  const command = config.proxyCommand;
  if (!command) return Promise.reject(new Error(`No ProxyCommand configured for ${config.label}`));
  return new Promise((resolve, reject) => {
    let child: ChildProcess;
    try { child = spawnProxyCommand(command); }
    catch (error) { reject(error); return; }

    let settled = false;
    let childEnded = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let stderrText = "";
    const killChild = () => {
      if (!childEnded && child.exitCode === null && child.signalCode === null) {
        try { child.kill(); } catch {}
      }
    };

    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderrText.length < 4096) stderrText += chunk.toString("utf8");
    });

    const duplex = new Duplex({
      read() {
        child.stdout?.resume();
      },
      write(chunk, encoding, callback) {
        if (!child.stdin || child.stdin.destroyed || child.stdin.writableEnded) {
          callback(new Error("ProxyCommand stdin is closed"));
          return;
        }
        const ok = child.stdin.write(chunk, encoding);
        if (ok) callback();
        else child.stdin.once("drain", () => callback());
      },
      final(callback) {
        if (child.stdin && !child.stdin.destroyed && !child.stdin.writableEnded) {
          child.stdin.end(() => {
            killTimer = setTimeout(killChild, 200);
            killTimer.unref?.();
            callback();
          });
        } else {
          killChild();
          callback();
        }
      },
      destroy(error, callback) {
        if (killTimer) clearTimeout(killTimer);
        try { child.stdin?.destroy(); } catch {}
        try { child.stdout?.destroy(); } catch {}
        try { child.stderr?.destroy(); } catch {}
        killChild();
        callback(error);
      },
    });

    child.stdout?.on("data", (chunk: Buffer) => {
      if (!duplex.push(chunk)) child.stdout?.pause();
    });
    child.stdout?.on("end", () => {
      duplex.push(null);
    });
    child.stdout?.on("error", (error) => {
      if (!duplex.destroyed) duplex.destroy(error);
    });
    child.stdin?.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "EPIPE" || error.code === "ERR_STREAM_DESTROYED") return;
      if (!duplex.destroyed) duplex.destroy(error);
    });

    child.once("error", (error) => {
      if (!settled) {
        settled = true;
        duplex.destroy();
        reject(new Error(`ProxyCommand failed (${command}): ${error.message}`));
        return;
      }
      if (!duplex.destroyed) duplex.destroy(error);
    });

    child.once("spawn", () => {
      if (settled) return;
      settled = true;
      resolve(duplex);
    });

    child.once("exit", (code, signal) => {
      childEnded = true;
      if (killTimer) clearTimeout(killTimer);
      const detail = stderrText.trim();
      const message = code && code !== 0
        ? (detail ? `ProxyCommand exited with code ${code}: ${detail}` : `ProxyCommand exited with code ${code}`)
        : signal
          ? (detail ? `ProxyCommand terminated by ${signal}: ${detail}` : `ProxyCommand terminated by ${signal}`)
          : (detail ? `ProxyCommand closed: ${detail}` : "ProxyCommand closed");
      if (!settled) {
        settled = true;
        duplex.destroy();
        reject(new Error(message));
        return;
      }
      if (!duplex.destroyed && (code !== 0 || (signal && !duplex.writableEnded))) {
        duplex.destroy(new Error(message));
      }
    });
  });
}
