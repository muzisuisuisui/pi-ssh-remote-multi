import { existsSync, readFileSync, statSync } from "node:fs";
import type { Duplex } from "node:stream";
import ssh2, { type ParsedKey } from "ssh2";
import { cacheId, type ParsedSsh } from "./config.ts";
import { connect, usableSshAgentPath, type SshAuthentication, type SshClient } from "./connection.ts";

const { utils: ssh2Utils } = ssh2;
const MAX_PRIVATE_KEY_BYTES = 1024 * 1024;

export class CancelledAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CancelledAuthError";
  }
}

class CancelledPassphraseError extends CancelledAuthError {
  constructor(message: string) {
    super(message);
    this.name = "CancelledPassphraseError";
  }
}

export function isAuthenticationFailure(error: unknown): boolean {
  const value = error as { message?: unknown; level?: unknown } | null;
  const message = typeof value?.message === "string" ? value.message : String(error);
  return value?.level === "client-authentication"
    || value?.level === "agent"
    || /authentication methods failed|authentication failure|permission denied|failed to connect to agent|failed to retrieve identities/i.test(message);
}

function readPrivateKeyFile(filePath: string): Buffer {
  const stat = statSync(filePath);
  if (!stat.isFile()) throw new Error(`SSH private key is not a regular file: ${filePath}`);
  if (stat.size > MAX_PRIVATE_KEY_BYTES) throw new Error(`SSH private key ${filePath} exceeds ${MAX_PRIVATE_KEY_BYTES} bytes`);
  return readFileSync(filePath);
}

function parsePrivateKey(keyData: Buffer, passphrase?: string): ParsedKey | Error {
  let parsed: ParsedKey | ParsedKey[] | Error;
  try { parsed = ssh2Utils.parseKey(keyData, passphrase); }
  catch (error) { return error as Error; }
  if (parsed instanceof Error) return parsed;
  const keys = Array.isArray(parsed) ? parsed : [parsed];
  const privateKeys = keys.filter((key) => key?.isPrivateKey?.());
  if (privateKeys.length !== 1) {
    return new Error(privateKeys.length ? "SSH identity files containing multiple private keys are not supported" : "SSH identity file does not contain a private key");
  }
  return privateKeys[0]!;
}

function isPassphraseError(error: Error): boolean {
  return /passphrase|encrypted private/i.test(error.message);
}

export interface HopPasswordStore {
  get(config: ParsedSsh): Promise<string | undefined>;
  set(config: ParsedSsh, password: string): Promise<{ persisted: boolean; backend?: string; error?: string }>;
  delete(config: ParsedSsh): void;
}

export interface AuthenticateHopOptions {
  hop: ParsedSsh;
  fingerprint: string;
  socket: () => Promise<Duplex | undefined>;
  keyPassphrases: Map<string, string>;
  passwordStore: HopPasswordStore;
  promptPassphrase?: (message: string) => Promise<string | null>;
  promptPassword?: (label: string, reason: string) => Promise<string | null>;
  onPersistenceWarning?: (error?: string) => void;
}

export function clearKeyPassphrases(keyPassphrases: Map<string, string>, config: ParsedSsh): void {
  const hops = [...(config.jumps ?? []), config];
  for (const hop of hops) {
    const paths = hop.identityFile ? [hop.identityFile] : hop.identityFiles ?? [];
    for (const filePath of paths) keyPassphrases.delete(`${cacheId(hop)}|${filePath}`);
  }
}

async function privateKeyAuthentication(
  hop: ParsedSsh,
  keyPath: string,
  keyPassphrases: Map<string, string>,
  promptPassphrase: ((message: string) => Promise<string | null>) | undefined,
  exclusive: boolean,
  beforePassphrasePrompt?: () => Promise<SshClient | undefined>,
): Promise<{ auth?: SshAuthentication; client?: SshClient }> {
  const passphraseKey = `${cacheId(hop)}|${keyPath}`;
  const keyData = readPrivateKeyFile(keyPath);
  let passphrase = keyPassphrases.get(passphraseKey);
  let privateKey = parsePrivateKey(keyData, passphrase);
  if (privateKey instanceof Error && isPassphraseError(privateKey)) {
    if (passphrase) keyPassphrases.delete(passphraseKey);
    const earlyClient = await beforePassphrasePrompt?.();
    if (earlyClient) return { client: earlyClient };
    if (!promptPassphrase) {
      throw new Error(`SSH private key ${keyPath} requires its passphrase again; reconnect interactively`);
    }
    passphrase = await promptPassphrase(
      `SSH key passphrase for ${keyPath} (Enter submits, Esc ${exclusive ? "cancels" : "skips"}):`,
    ) ?? undefined;
    if (!passphrase) throw new CancelledPassphraseError("No SSH private key passphrase was provided");
    privateKey = parsePrivateKey(keyData, passphrase);
    if (privateKey instanceof Error) {
      keyPassphrases.delete(passphraseKey);
      throw new Error(`Could not unlock SSH private key ${keyPath}: ${privateKey.message}`);
    }
    keyPassphrases.set(passphraseKey, passphrase);
  }
  if (privateKey instanceof Error) {
    throw new Error(`Invalid SSH private key ${keyPath}: ${privateKey.message}`);
  }
  return { auth: { privateKey: keyData, ...(passphrase ? { passphrase } : {}) } };
}

export async function authenticateHop(options: AuthenticateHopOptions): Promise<SshClient> {
  const { hop, fingerprint, socket, keyPassphrases, passwordStore, promptPassphrase, promptPassword, onPersistenceWarning } = options;

  let lastError: Error = new Error(`No usable SSH credentials for ${hop.label}`);
  let triedConnect = false;
  const attempt = async (authentication: SshAuthentication): Promise<SshClient | undefined> => {
    triedConnect = true;
    try {
      return await connect(hop, authentication, fingerprint, await socket());
    } catch (error) {
      const failure = error as Error & { level?: string };
      if (!isAuthenticationFailure(failure)) throw failure;
      lastError = failure;
      return undefined;
    }
  };

  // Explicit `-i` remains exclusive: never silently fall back to agent, default keys, or password.
  if (hop.identityFile) {
    const { auth } = await privateKeyAuthentication(hop, hop.identityFile, keyPassphrases, promptPassphrase, true);
    return connect(hop, auth!, fingerprint, await socket());
  }

  // 1. Probed SSH agent.
  if (hop.agent) {
    const agentPath = await usableSshAgentPath(hop.agent);
    if (agentPath) {
      const client = await attempt({ agent: agentPath });
      if (client) return client;
    }
  }

  // 2. Configured IdentityFile(s) or default keys (~/.ssh/id_ed25519, id_ecdsa, id_rsa).
  for (const keyPath of hop.identityFiles ?? []) {
    if (!existsSync(keyPath)) continue;
    let resolved: { auth?: SshAuthentication; client?: SshClient };
    try {
      resolved = await privateKeyAuthentication(
        hop,
        keyPath,
        keyPassphrases,
        promptPassphrase,
        false,
        () => (!triedConnect ? attempt({}) : Promise.resolve(undefined)),
      );
    } catch (error) {
      if (error instanceof CancelledPassphraseError) {
        lastError = error;
        continue;
      }
      const code = (error as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT" || code === "EACCES") continue;
      throw error;
    }
    if (resolved.client) return resolved.client;
    const client = await attempt(resolved.auth!);
    if (client) return client;
  }

  // 3. Cached / persisted password.
  const savedPassword = await passwordStore.get(hop);
  const hadSavedPassword = savedPassword !== undefined;
  if (savedPassword !== undefined) {
    const client = await attempt({ password: savedPassword });
    if (client) return client;
    passwordStore.delete(hop);
  }

  // 4. SSH "none" authentication (e.g., token-in-username jump hosts) when no earlier attempt ran.
  if (!triedConnect) {
    const client = await attempt({});
    if (client) return client;
  }

  // 5. Interactive password prompt.
  if (!promptPassword) throw lastError;
  const entered = await promptPassword(hop.label, hadSavedPassword ? "saved password rejected" : "no saved password");
  if (!entered) {
    throw new CancelledAuthError("SSH authentication failed and no password was provided");
  }
  const client = await connect(hop, { password: entered }, fingerprint, await socket());
  const persistence = await passwordStore.set(hop, entered);
  if (!persistence.persisted) onPersistenceWarning?.(persistence.error);
  return client;
}
