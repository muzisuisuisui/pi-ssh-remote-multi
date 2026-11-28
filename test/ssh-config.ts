/**
 * Offline unit tests for SSH config resolution, `-i` identity files, ProxyJump,
 * and endpoint selector compatibility with the new flags/aliases.
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { endpointSelectorMatches, normalizeEndpointSelector } from "../index.ts";
import { cacheId, parseSshCommand } from "../src/ssh/config.ts";

let failures = 0;
const check = (label: string, ok: boolean, detail = "") => {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures += 1;
};

const tempHome = mkdtempSync(join(tmpdir(), "pi-ssh-config-test-"));
try {
  const sshDir = join(tempHome, ".ssh");
  mkdirSync(sshDir, { recursive: true });
  writeFileSync(join(sshDir, "config"), [
    "Host bastion",
    "  HostName 10.0.0.10",
    "  User jumpuser",
    "  Port 2222",
    "  IdentityFile ~/.ssh/bastion_key",
    "",
    "Host app-box",
    "  HostName 192.168.10.50",
    "  User deploy",
    "  Port 2200",
    "  ProxyJump bastion",
    "  IdentitiesOnly yes",
    "",
    "Host proxy-box",
    "  HostName 203.0.113.10",
    "  Port 2234",
    "  ProxyCommand ncat --proxy proxy.example.com:8080 %h %p",
    "",
    "Host proxy-none",
    "  HostName 10.0.0.20",
    "  ProxyCommand none",
    "",
    "Host bad-canon",
    "  CanonicalizeHostname yes",
    "",
  ].join("\n"));

  const env = { USER: "localuser", SSH_AUTH_SOCK: "/tmp/agent.sock" } as NodeJS.ProcessEnv;

  // 1. Direct ssh command with default keys & agent
  const plain = parseSshCommand("ssh root@10.1.2.3 -p 222", { homeDir: tempHome, env });
  check("plain ssh resolves host/port/user", plain.host === "10.1.2.3" && plain.port === 222 && plain.username === "root");
  check("plain ssh populates default keys", plain.identityFiles?.length === 3 && plain.identityFiles[0] === join(tempHome, ".ssh", "id_ed25519"));
  check("plain ssh keeps agent when IdentitiesOnly is unset", plain.agent === "/tmp/agent.sock");
  check("plain ssh is not ephemeral", !plain.ephemeral);

  // 2. Explicit -i is exclusive and clears agent
  const withKey = parseSshCommand("ssh -i ~/.ssh/custom_ed25519 ubuntu@10.1.2.4", { homeDir: tempHome, env });
  check("-i sets exclusive identityFile", withKey.identityFile === join(tempHome, ".ssh", "custom_ed25519"));
  check("-i disables agent fallback", withKey.agent === undefined);

  // 3. Relative -i is rejected
  let relativeRejected = false;
  try { parseSshCommand("ssh -i id_rsa root@10.1.2.3", { homeDir: tempHome, env }); }
  catch { relativeRejected = true; }
  check("relative -i path is rejected", relativeRejected);

  // 4. ~/.ssh/config alias + ProxyJump + IdentitiesOnly
  const alias = parseSshCommand("ssh app-box", { homeDir: tempHome, env });
  check("alias resolves HostName, User, Port", alias.host === "192.168.10.50" && alias.username === "deploy" && alias.port === 2200);
  check("cacheId uses resolved user@host:port", cacheId(alias) === "deploy@192.168.10.50:2200");
  check("IdentitiesOnly disables agent", alias.agent === undefined);
  check("ProxyJump resolves jump hop from config", alias.jumps?.length === 1 && alias.jumps[0]!.host === "10.0.0.10" && alias.jumps[0]!.port === 2222 && alias.jumps[0]!.username === "jumpuser");
  check("static config ProxyJump stays persistent (not ephemeral)", !alias.ephemeral);
  check("jump hop resolves its own IdentityFile", alias.jumps?.[0]?.identityFiles?.[0] === join(tempHome, ".ssh", "bastion_key"));

  // 5. CLI -J and -o ProxyJump=
  const cliJump = parseSshCommand("ssh -J alice@1.2.3.4:2201,bob@5.6.7.8 root@9.9.9.9", { homeDir: tempHome, env });
  check("-J parses multi-hop jumps in order", cliJump.jumps?.length === 2 && cliJump.jumps[0]!.username === "alice" && cliJump.jumps[1]!.host === "5.6.7.8");
  check("-J marks command as ephemeral (session-only)", cliJump.ephemeral === true);

  const optJump = parseSshCommand("ssh -o ProxyJump=bastion deploy@10.20.30.40", { homeDir: tempHome, env });
  check("-o ProxyJump= resolves jump alias", optJump.jumps?.length === 1 && optJump.jumps[0]!.host === "10.0.0.10");
  check("-o ProxyJump= marks command as ephemeral (session-only)", optJump.ephemeral === true);

  const optJumpNone = parseSshCommand("ssh -o ProxyJump=none deploy@10.20.30.40", { homeDir: tempHome, env });
  check("-o ProxyJump=none is not ephemeral", !optJumpNone.ephemeral);

  // 6. Cyclic ProxyJump rejected
  let cyclicRejected = false;
  try { parseSshCommand("ssh -J app-box app-box", { homeDir: tempHome, env }); }
  catch (error) { cyclicRejected = /Cyclic SSH ProxyJump/i.test((error as Error).message); }
  check("cyclic ProxyJump is rejected", cyclicRejected);

  // 7. ProxyCommand config, CLI -o ProxyCommand=, and colon-in-username -J jump hop
  const proxyCfg = parseSshCommand("ssh jump_user:token123@proxy-box", { homeDir: tempHome, env });
  check(
    "ProxyCommand resolves and expands %h/%p from config",
    proxyCfg.proxyCommand === "ncat --proxy proxy.example.com:8080 203.0.113.10 2234",
    String(proxyCfg.proxyCommand),
  );
  const proxyNone = parseSshCommand("ssh proxy-none", { homeDir: tempHome, env });
  check("ProxyCommand none disables proxyCommand", proxyNone.proxyCommand === undefined);

  const cliProxyCmd = parseSshCommand(
    'ssh -o "ProxyCommand=nc --proxy 127.0.0.1:8080 %h %p" root@198.51.100.20',
    { homeDir: tempHome, env },
  );
  check(
    "-o ProxyCommand= expands %h and %p",
    cliProxyCmd.proxyCommand === "nc --proxy 127.0.0.1:8080 198.51.100.20 22",
    String(cliProxyCmd.proxyCommand),
  );

  const tokenJump = parseSshCommand(
    "ssh -J user_abc123:token_xyz789@203.0.113.10:2234 root@198.51.100.20",
    { homeDir: tempHome, env },
  );
  check(
    "-J preserves colon token username on jump hop",
    tokenJump.jumps?.length === 1 && tokenJump.jumps[0]!.username === "user_abc123:token_xyz789" && tokenJump.jumps[0]!.port === 2234,
  );

  const configJumpProxy = parseSshCommand(
    "ssh -J jump_user:token123@proxy-box root@198.51.100.20",
    { homeDir: tempHome, env },
  );
  check(
    "-J jump hop inherits ProxyCommand from ssh config",
    configJumpProxy.jumps?.[0]?.proxyCommand === "ncat --proxy proxy.example.com:8080 203.0.113.10 2234",
  );

  let canonRejected = false;
  try { parseSshCommand("ssh bad-canon", { homeDir: tempHome, env }); }
  catch (error) { canonRejected = /canonicalizehostname/i.test((error as Error).message); }
  check("unsupported CanonicalizeHostname is rejected", canonRejected);

  // 8. Endpoint selector normalization & alias matching
  check(
    "normalizeEndpointSelector strips -i / -J / -o flags",
    normalizeEndpointSelector('ssh -i ~/.ssh/k -J jump -o "ProxyCommand=nc %h %p" root@10.0.0.5') === "root@10.0.0.5",
  );
  const aliasMatched = endpointSelectorMatches(
    ["deploy@192.168.10.50:2200"],
    { "deploy@192.168.10.50:2200": { sshCommand: "ssh app-box" } },
    "app-box",
  );
  check("endpointSelectorMatches resolves sshCommand Host alias", aliasMatched.length === 1 && aliasMatched[0] === "deploy@192.168.10.50:2200");
} finally {
  rmSync(tempHome, { recursive: true, force: true });
}

console.log(failures ? `\n${failures} check(s) failed` : "\nall ssh-config checks passed");
process.exit(failures ? 1 : 0);
