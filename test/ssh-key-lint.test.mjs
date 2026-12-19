import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import {
  parsePublicKeyLine,
  parseAuthorizedKeyLine,
  parseAllowedSignerLine,
  inspectPrivateKeyHeader,
} from "../src/openssh-parser.mjs";
import { auditSshConfig } from "../src/config-parser.mjs";
import { auditDirectory, parseSshTimestamp } from "../src/auditor.mjs";

function writeSshString(buf) {
  const b = typeof buf === "string" ? Buffer.from(buf, "utf8") : buf;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

function makeFakeRsaLine(bits, seed = 0x21, comment = "test@example.invalid") {
  const e = Buffer.from([0x01, 0x00, 0x01]);
  const n = Buffer.alloc(Math.ceil(bits / 8) + 1, seed);
  n[0] = 0x00;
  n[1] = 0x80 | (seed & 0x7f);
  const blob = Buffer.concat([writeSshString("ssh-rsa"), writeSshString(e), writeSshString(n)]);
  return `ssh-rsa ${blob.toString("base64")} ${comment}`;
}

function makeFakeEd25519Line(seed = 0x10, comment = "ed@example.invalid") {
  const blob = Buffer.concat([writeSshString("ssh-ed25519"), writeSshString(Buffer.alloc(32, seed))]);
  return `ssh-ed25519 ${blob.toString("base64")} ${comment}`;
}

function makeFakeOpenSshHeader(cipher, kdf) {
  const magic = Buffer.from("openssh-key-v1\0", "ascii");
  const payload = Buffer.concat([
    magic,
    writeSshString(cipher),
    writeSshString(kdf),
    writeSshString(Buffer.alloc(0)),
    Buffer.from([0, 0, 0, 1]),
    writeSshString(Buffer.alloc(16, 0)),
  ]);
  const prefix = "-----BEGIN " + "OPENSSH PRIVATE KEY-----";
  const suffix = "-----END " + "OPENSSH PRIVATE KEY-----";
  return `${prefix}\n${payload.toString("base64")}\n${suffix}\n`;
}

test("parsePublicKeyLine extracts key type, exact RSA bit length, and SHA256 fingerprint", () => {
  const k1024 = parsePublicKeyLine(makeFakeRsaLine(1024, 0x12, "weak@example.invalid"));
  assert.equal(k1024.wireType, "ssh-rsa");
  assert.equal(k1024.bits, 1024);
  assert.equal(k1024.comment, "weak@example.invalid");
  assert.match(k1024.fingerprint, /^SHA256:[A-Za-z0-9+/]+$/);

  const k4096 = parsePublicKeyLine(makeFakeRsaLine(4096, 0x22));
  assert.equal(k4096.bits, 4096);

  const ed = parsePublicKeyLine(makeFakeEd25519Line(0x33));
  assert.equal(ed.wireType, "ssh-ed25519");
  assert.equal(ed.bits, 256);
});

test("parseAuthorizedKeyLine handles quoted options with spaces and commas", () => {
  const ed = makeFakeEd25519Line(0x44, "bot@example.invalid");
  const line = `command="/usr/bin/backup --tag a,b",from="10.0.0.0/8",restrict ${ed}`;
  const parsed = parseAuthorizedKeyLine(line);
  assert.ok(parsed);
  assert.equal(parsed.options.length, 3);
  assert.equal(parsed.options[0], 'command="/usr/bin/backup --tag a,b"');
  assert.equal(parsed.options[2], "restrict");
  assert.equal(parsed.key.wireType, "ssh-ed25519");
});

test("parseAllowedSignerLine parses principals, options, and key", () => {
  const ed = makeFakeEd25519Line(0x55);
  const parsed = parseAllowedSignerLine(`dev@example.invalid namespaces="git",valid-before="20260101" ${ed}`);
  assert.ok(parsed);
  assert.equal(parsed.principals, "dev@example.invalid");
  assert.equal(parsed.optionMap.namespaces, "git");
  assert.equal(parsed.optionMap["valid-before"], "20260101");
});

test("inspectPrivateKeyHeader detects unencrypted vs encrypted OpenSSH headers", () => {
  const unenc = inspectPrivateKeyHeader(makeFakeOpenSshHeader("none", "none"));
  assert.equal(unenc.format, "openssh");
  assert.equal(unenc.encrypted, false);
  assert.equal(unenc.cipher, "none");

  const enc = inspectPrivateKeyHeader(makeFakeOpenSshHeader("aes256-ctr", "bcrypt"));
  assert.equal(enc.format, "openssh");
  assert.equal(enc.encrypted, true);
  assert.equal(enc.cipher, "aes256-ctr");
  assert.equal(enc.kdf, "bcrypt");
});

test("auditSshConfig flags risky directives and PQ KEX omission", () => {
  const cfg = `
Host *
  ForwardAgent yes
  KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1
Host dev
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  Ciphers 3des-cbc
  MACs hmac-md5
  HostKeyAlgorithms ssh-dss
`;
  const findings = auditSshConfig(cfg, "config");
  const ids = new Set(findings.map((f) => f.ruleId));
  for (const expected of ["CFG001", "CFG002", "CFG003", "CFG005", "CFG006", "CFG007", "CFG008", "PQ001"]) {
    assert.ok(ids.has(expected), `Expected rule ${expected}`);
  }
});

test("auditSshConfig accepts post-quantum hybrid KEX without PQ001", () => {
  const cfg = `
Host *
  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
`;
  const findings = auditSshConfig(cfg, "config");
  assert.equal(findings.length, 0);
});

test("parseSshTimestamp parses YYYYMMDD and rejects invalid input", () => {
  const d1 = parseSshTimestamp("20250101");
  assert.equal(d1.getUTCFullYear(), 2025);
  assert.equal(d1.getUTCMonth(), 0);
  assert.equal(d1.getUTCDate(), 1);
  assert.equal(parseSshTimestamp("bad-date"), null);
});

test("auditDirectory inspects permissions, unencrypted private key header, duplicates, and expiry", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-key-lint-"));
  try {
    fs.chmodSync(tmp, 0o755);
    const privPath = path.join(tmp, "id_demo");
    fs.writeFileSync(privPath, makeFakeOpenSshHeader("none", "none"));
    fs.chmodSync(privPath, 0o644);

    const ed = makeFakeEd25519Line(0x77, "deploy-bot@example.invalid");
    fs.writeFileSync(path.join(tmp, "authorized_keys"), `${ed}\n${ed}\n`);
    fs.writeFileSync(
      path.join(tmp, "allowed_signers"),
      `alice@example.invalid valid-before="20240101" ${ed}\n`
    );

    const report = auditDirectory(tmp, { now: "2026-12-19T00:00:00Z" });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    assert.ok(ids.has("PERM001"));
    assert.ok(ids.has("PERM002"));
    assert.ok(ids.has("KEY005"));
    assert.ok(ids.has("AUTH001"));
    assert.ok(ids.has("AUTH002"));
    assert.ok(ids.has("SIGN001"));
    assert.ok(ids.has("SIGN002"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI runs end-to-end on examples/sample-ssh with JSON, Markdown, and exit codes", () => {
  const cli = path.resolve("bin/ssh-key-lint.mjs");
  const sampleDir = path.resolve("examples/sample-ssh");

  let exitCode = 0;
  try {
    execFileSync(process.execPath, [cli, "--dir", sampleDir, "--skip-dir-perm", "--format", "json", "--now", "2026-12-19T00:00:00Z"], {
      encoding: "utf8",
    });
  } catch (err) {
    exitCode = err.status;
    const parsed = JSON.parse(err.stdout);
    assert.ok(parsed.summary.bySeverity.high >= 1);
    assert.ok(parsed.summary.keysAudited >= 5);
  }
  assert.equal(exitCode, 1);

  const md = execFileSync(
    process.execPath,
    [cli, "--dir", sampleDir, "--skip-dir-perm", "--format", "markdown", "--fail-on", "none", "--now", "2026-12-19T00:00:00Z"],
    { encoding: "utf8" }
  );
  assert.match(md, /# ssh-key-lint 审计报告/);
  assert.match(md, /\| HIGH \|/);

  const singleOut = execFileSync(
    process.execPath,
    [cli, "--file", path.join(sampleDir, "id_ed25519.pub"), "--no-color"],
    { encoding: "utf8" }
  );
  assert.match(singleOut, /未发现安全风险或配置问题/);
});
