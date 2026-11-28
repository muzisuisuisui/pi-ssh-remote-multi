/**
 * Offline integration test for ProxyCommand transport + "none" jump-host auth + ProxyJump.
 */
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ssh2 from "ssh2";
import { parseSshCommand } from "../src/ssh/config.ts";
import { jumpSocket, probeFingerprint, proxyCommandSocket } from "../src/ssh/connection.ts";
import { authenticateHop, type HopPasswordStore } from "../src/ssh/auth.ts";

const { Server } = ssh2;

let failures = 0;
const check = (label: string, ok: boolean, detail = "") => {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures += 1;
};

const { privateKey: jumpHostKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
  publicKeyEncoding: { type: "pkcs1", format: "pem" },
});
const { privateKey: targetHostKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  privateKeyEncoding: { type: "pkcs1", format: "pem" },
  publicKeyEncoding: { type: "pkcs1", format: "pem" },
});

const tempDir = mkdtempSync(join(tmpdir(), "pi-ssh-proxy-none-"));
const sshDir = join(tempDir, ".ssh");
mkdirSync(sshDir, { recursive: true });

// Minimal stdio TCP tunnel script to act as ProxyCommand.
const proxyScript = join(tempDir, "stdio-proxy.mjs");
writeFileSync(proxyScript, [
  "import net from 'node:net';",
  "const [host, port] = process.argv.slice(2);",
  "const sock = net.connect(Number(port), host);",
  "process.stdin.pipe(sock);",
  "sock.pipe(process.stdout);",
  "sock.on('error', (err) => { process.stderr.write(err.message); process.exit(1); });",
  "sock.on('close', () => process.exit(0));",
  "process.stdin.on('end', () => sock.end());",
].join("\n"));

// Target SSH server requiring password auth ("secret-pw").
const targetServer = new Server({ hostKeys: [targetHostKey] }, (client) => {
  client.on("error", () => {});
  client.on("authentication", (ctx) => {
    if (ctx.method === "password" && ctx.username === "root" && ctx.password === "secret-pw") {
      ctx.accept();
    } else {
      ctx.reject(["password"]);
    }
  });
  client.on("ready", () => {
    client.on("session", (accept) => {
      const session = accept();
      session.on("exec", (acceptExec, _reject, info) => {
        const stream = acceptExec();
        stream.write(`exec:${info.command}`);
        stream.exit(0);
        stream.end();
      });
    });
  });
});

// Jump SSH server requiring "none" auth with token-in-username and supporting tcpip-forward/direct-tcpip.
let jumpPort = 0;
let targetPort = 0;
const jumpServer = new Server({ hostKeys: [jumpHostKey] }, (client) => {
  client.on("error", () => {});
  client.on("authentication", (ctx) => {
    if (ctx.method === "none" && ctx.username === "jump_user:token123") {
      ctx.accept();
    } else {
      ctx.reject(["none"]);
    }
  });
  client.on("ready", () => {
    client.on("tcpip", (accept, reject, info) => {
      const upstream = net.connect(info.destPort, info.destIP, () => {
        const channel = accept();
        channel.pipe(upstream);
        upstream.pipe(channel);
      });
      upstream.on("error", () => reject());
    });
  });
});

try {
  await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
  targetPort = (targetServer.address() as net.AddressInfo).port;

  await new Promise<void>((resolve) => jumpServer.listen(0, "127.0.0.1", resolve));
  jumpPort = (jumpServer.address() as net.AddressInfo).port;

  const nodeBin = process.execPath.replace(/\\/g, "/");
  const scriptPath = proxyScript.replace(/\\/g, "/");
  writeFileSync(join(sshDir, "config"), [
    "Host 127.0.0.1",
    `  ProxyCommand "${nodeBin}" "${scriptPath}" %h %p`,
    "",
  ].join("\n"));

  const parsed = parseSshCommand(
    `ssh -J jump_user:token123@127.0.0.1:${jumpPort} root@127.0.0.1 -p ${targetPort}`,
    { homeDir: tempDir, env: { USER: "local" } },
  );
  check("parsed jump hop has ProxyCommand", Boolean(parsed.jumps?.[0]?.proxyCommand));

  const passwordStore: HopPasswordStore = {
    async get(hop) {
      return hop.port === targetPort ? "secret-pw" : undefined;
    },
    async set() { return { persisted: false }; },
    delete() {},
  };

  let promptedForJump = false;
  const jumpHop = parsed.jumps![0]!;
  const jumpFp = await probeFingerprint(jumpHop, await proxyCommandSocket(jumpHop));
  check("probed jump host fingerprint through ProxyCommand", jumpFp.length > 0);

  const jumpClient = await authenticateHop({
    hop: jumpHop,
    fingerprint: jumpFp,
    socket: () => proxyCommandSocket(jumpHop),
    keyPassphrases: new Map(),
    passwordStore,
    promptPassword: async () => { promptedForJump = true; return "unexpected"; },
  });
  check("jump host authenticated with 'none' without prompting", !promptedForJump);

  const targetFp = await probeFingerprint(parsed, await jumpSocket(jumpClient, parsed));
  check("probed target fingerprint over ProxyJump", targetFp.length > 0);

  const targetClient = await authenticateHop({
    hop: parsed,
    fingerprint: targetFp,
    socket: () => jumpSocket(jumpClient, parsed),
    keyPassphrases: new Map(),
    passwordStore,
  });

  const output = await new Promise<string>((resolve, reject) => {
    targetClient.exec("uname", (err, stream) => {
      if (err) { reject(err); return; }
      let data = "";
      stream.on("data", (chunk: Buffer) => { data += chunk.toString("utf8"); });
      stream.on("close", () => resolve(data));
    });
  });
  check("executed command on target over ProxyCommand + none-auth ProxyJump", output === "exec:uname", output);

  targetClient.end();
  jumpClient.end();
} finally {
  jumpServer.close();
  targetServer.close();
  rmSync(tempDir, { recursive: true, force: true });
}

console.log(failures ? `\n${failures} check(s) failed` : "\nall proxy+none-auth checks passed");
process.exit(failures ? 1 : 0);
