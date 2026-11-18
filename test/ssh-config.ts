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
    "Host bad-match",
    "  ProxyCommand nc %h %p",
    "",
  ].join("\n"));

  const env = { USER: "localuser", SSH_AUTH_SOCK: "/tmp/agent.sock" } as NodeJS.ProcessEnv;

  // 1. Direct ssh command with default keys & agent
  const plain = parseSshCommand("ssh root@10.1.2.3 -p 222", { homeDir: tempHome, env });
  check("plain ssh resolves host/port/user", plain.host === "10.1.2.3" && plain.port === 222 && plain.username === "root");
  check("plain ssh populates default keys", plain.identityFiles?.length === 3 && plain.identityFiles[0] === join(tempHome, ".ssh", "id_ed25519"));
  check("plain ssh keeps agent when IdentitiesOnly is unset", plain.agent === "/tmp/agent.sock");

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
  check("jump hop resolves its own IdentityFile", alias.jumps?.[0]?.identityFiles?.[0] === join(tempHome, ".ssh", "bastion_key"));

  // 5. CLI -J and -o ProxyJump=
  const cliJump = parseSshCommand("ssh -J alice@1.2.3.4:2201,bob@5.6.7.8 root@9.9.9.9", { homeDir: tempHome, env });
  check("-J parses multi-hop jumps in order", cliJump.jumps?.length === 2 && cliJump.jumps[0]!.username === "alice" && cliJump.jumps[1]!.host === "5.6.7.8");

  const optJump = parseSshCommand("ssh -o ProxyJump=bastion deploy@10.20.30.40", { homeDir: tempHome, env });
  check("-o ProxyJump= resolves jump alias", optJump.jumps?.length === 1 && optJump.jumps[0]!.host === "10.0.0.10");

  // 6. Cyclic ProxyJump rejected
  let cyclicRejected = false;
  try { parseSshCommand("ssh -J app-box app-box", { homeDir: tempHome, env }); }
  catch (error) { cyclicRejected = /Cyclic SSH ProxyJump/i.test((error as Error).message); }
  check("cyclic ProxyJump is rejected", cyclicRejected);

  // 7. Unsupported ProxyCommand rejected
  let proxyCmdRejected = false;
  try { parseSshCommand("ssh bad-match", { homeDir: tempHome, env }); }
  catch (error) { proxyCmdRejected = /proxycommand/i.test((error as Error).message); }
  check("unsupported ProxyCommand is rejected", proxyCmdRejected);

  // 8. Endpoint selector normalization & alias matching
  check(
    "normalizeEndpointSelector strips -i / -J / -o flags",
    normalizeEndpointSelector("ssh -i ~/.ssh/k -J jump -o ProxyJump=b root@10.0.0.5") === "root@10.0.0.5",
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
