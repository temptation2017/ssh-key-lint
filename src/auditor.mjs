import fs from "node:fs";
import path from "node:path";
import {
  parsePublicKeyLine,
  parseAuthorizedKeyLine,
  parseAllowedSignerLine,
  inspectPrivateKeyHeader,
} from "./openssh-parser.mjs";
import { auditSshConfig } from "./config-parser.mjs";

const SEVERITY_RANK = { high: 3, medium: 2, low: 1, info: 0 };

export function severityRank(level) {
  return SEVERITY_RANK[level] ?? 0;
}

/**
 * Evaluate a single parsed public key and push findings.
 */
function evaluatePublicKey(key, file, line, findings) {
  if (key.wireType === "ssh-dss") {
    findings.push({
      ruleId: "KEY001",
      severity: "high",
      file,
      line,
      message: `检测到已废弃且不安全的 DSA 密钥（${key.fingerprint}）`,
      remediation: "改用 ssh-keygen -t ed25519 或硬件 FIDO2 密钥 ed25519-sk，并撤销旧 DSA 公钥",
    });
    return;
  }

  if (key.wireType === "ssh-rsa") {
    if (key.bits !== null && key.bits < 2048) {
      findings.push({
        ruleId: "KEY002",
        severity: "high",
        file,
        line,
        message: `RSA 密钥长度仅 ${key.bits} 位（${key.fingerprint}），低于最低安全基线 2048 位`,
        remediation: "立即轮换为 ssh-ed25519 或至少 3072/4096 位 RSA 密钥",
      });
    } else if (key.bits !== null && key.bits < 3072) {
      findings.push({
        ruleId: "KEY003",
        severity: "medium",
        file,
        line,
        message: `RSA 密钥长度为 ${key.bits} 位（${key.fingerprint}），长期使用建议升级`,
        remediation: "建议迁移至 ssh-ed25519（或硬件 sk-ssh-ed25519@openssh.com），或使用 4096 位 RSA",
      });
    }
    return;
  }

  if (key.wireType === "ecdsa-sha2-nistp256") {
    findings.push({
      ruleId: "KEY004",
      severity: "info",
      file,
      line,
      message: `使用传统 ECDSA nistp256 公钥（${key.fingerprint}）`,
      remediation: "新生成密钥建议优先采用 ssh-ed25519 或带硬件保护的 ed25519-sk",
    });
  }
}

/**
 * Parse OpenSSH valid-before / valid-after timestamps (YYYYMMDD or YYYYMMDDHHMM[SS][Z]).
 */
export function parseSshTimestamp(raw) {
  if (!raw || typeof raw !== "string") return null;
  const clean = raw.replace(/Z$/i, "");
  if (!/^\d{8}(\d{4}(\d{2})?)?$/.test(clean)) return null;
  const y = Number(clean.slice(0, 4));
  const m = Number(clean.slice(4, 6)) - 1;
  const d = Number(clean.slice(6, 8));
  const hh = clean.length >= 12 ? Number(clean.slice(8, 10)) : 23;
  const mm = clean.length >= 12 ? Number(clean.slice(10, 12)) : 59;
  const ss = clean.length === 14 ? Number(clean.slice(12, 14)) : 59;
  const dt = new Date(Date.UTC(y, m, d, hh, mm, ss));
  return Number.isNaN(dt.getTime()) ? null : dt;
}

function checkMode(stat, filePath, kind, findings) {
  if (process.platform === "win32") return;
  const perm = stat.mode & 0o777;
  const octal = "0" + perm.toString(8);

  if (kind === "ssh-dir" && (perm & 0o077) !== 0) {
    findings.push({
      ruleId: "PERM001",
      severity: "high",
      file: filePath,
      line: null,
      message: `SSH 目录权限过宽（当前 ${octal}，建议 0700）`,
      remediation: `执行 chmod 700 "${filePath}"`,
    });
  } else if (kind === "private-key" && (perm & 0o077) !== 0) {
    findings.push({
      ruleId: "PERM002",
      severity: "high",
      file: filePath,
      line: null,
      message: `私钥文件对同组或其他用户可访问（当前 ${octal}，建议 0600）`,
      remediation: `执行 chmod 600 "${filePath}"`,
    });
  } else if ((kind === "config" || kind === "authorized_keys" || kind === "allowed_signers") && (perm & 0o022) !== 0) {
    findings.push({
      ruleId: "PERM003",
      severity: "medium",
      file: filePath,
      line: null,
      message: `敏感 SSH 配置文件允许同组或其他用户写入（当前 ${octal}，建议 0600 或 0644）`,
      remediation: `执行 chmod 600 "${filePath}"`,
    });
  }
}

function readHeadUtf8(filePath, maxBytes = 1024) {
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.alloc(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

function auditPublicKeyFile(filePath, keys, findings) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const key = parsePublicKeyLine(lines[i]);
    if (!key) continue;
    keys.push({ file: filePath, line: i + 1, source: "public-key", ...key });
    evaluatePublicKey(key, filePath, i + 1, findings);
  }
}

function auditAuthorizedKeysFile(filePath, keys, findings) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);
  const seen = new Map();

  for (let i = 0; i < lines.length; i++) {
    const entry = parseAuthorizedKeyLine(lines[i]);
    if (!entry) continue;
    const lineNo = i + 1;
    keys.push({ file: filePath, line: lineNo, source: "authorized_keys", ...entry.key });
    evaluatePublicKey(entry.key, filePath, lineNo, findings);

    if (seen.has(entry.key.fingerprint)) {
      findings.push({
        ruleId: "AUTH001",
        severity: "medium",
        file: filePath,
        line: lineNo,
        message: `authorized_keys 中存在重复公钥（${entry.key.fingerprint}，首次出现在第 ${seen.get(entry.key.fingerprint)} 行）`,
        remediation: "删除重复条目，避免后续吊销公钥时遗漏",
      });
    } else {
      seen.set(entry.key.fingerprint, lineNo);
    }

    const lowerOpts = entry.options.map((o) => o.toLowerCase());
    const hasRestrict = lowerOpts.includes("restrict");
    const hasCommand = lowerOpts.some((o) => o.startsWith("command="));
    const looksAutomated = hasCommand || /\b(ci|cd|deploy|bot|runner|backup|automation)\b/i.test(entry.key.comment || "");
    const blocksForwarding =
      hasRestrict ||
      (lowerOpts.includes("no-agent-forwarding") && lowerOpts.includes("no-port-forwarding"));

    if (looksAutomated && !blocksForwarding) {
      findings.push({
        ruleId: "AUTH002",
        severity: "low",
        file: filePath,
        line: lineNo,
        message: `疑似自动化/受限用途公钥（${entry.key.comment || entry.key.fingerprint}）未加 restrict 或禁用转发选项`,
        remediation: "在行首添加 restrict（必要时再配合 pty/port-forwarding 白名单）和 from=\"IP/CIDR\"",
      });
    }
  }
}

function auditAllowedSignersFile(filePath, keys, findings, nowDate) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/);
  const seen = new Map();

  for (let i = 0; i < lines.length; i++) {
    const entry = parseAllowedSignerLine(lines[i]);
    if (!entry) continue;
    const lineNo = i + 1;
    keys.push({ file: filePath, line: lineNo, source: "allowed_signers", principals: entry.principals, ...entry.key });
    evaluatePublicKey(entry.key, filePath, lineNo, findings);

    const dupKey = `${entry.principals}|${entry.key.fingerprint}`;
    if (seen.has(dupKey)) {
      findings.push({
        ruleId: "AUTH001",
        severity: "medium",
        file: filePath,
        line: lineNo,
        message: `allowed_signers 中存在重复签名条目（${entry.principals} / ${entry.key.fingerprint}）`,
        remediation: "清理重复条目，保持签名信任列表精简",
      });
    } else {
      seen.set(dupKey, lineNo);
    }

    if (entry.optionMap["valid-before"]) {
      const expiresAt = parseSshTimestamp(entry.optionMap["valid-before"]);
      if (expiresAt && expiresAt.getTime() < nowDate.getTime()) {
        findings.push({
          ruleId: "SIGN001",
          severity: "medium",
          file: filePath,
          line: lineNo,
          message: `签名公钥 ${entry.principals} 已超过 valid-before=${entry.optionMap["valid-before"]}`,
          remediation: "轮换新签名密钥，旧密钥可按历史验签策略归档或移除",
        });
      }
    }

    if (!entry.optionMap["namespaces"]) {
      findings.push({
        ruleId: "SIGN002",
        severity: "low",
        file: filePath,
        line: lineNo,
        message: `allowed_signers 条目 ${entry.principals} 未限定 namespaces（如 namespaces="git"）`,
        remediation: '建议显式限定 namespaces="git" 以防跨用途签名重放',
      });
    }
  }
}

function auditPrivateKeyFile(filePath, stat, findings) {
  checkMode(stat, filePath, "private-key", findings);
  const head = readHeadUtf8(filePath, 1024);
  const meta = inspectPrivateKeyHeader(head);
  if (!meta) return false;

  if (meta.encrypted === false) {
    findings.push({
      ruleId: "KEY005",
      severity: "high",
      file: filePath,
      line: 1,
      message: `私钥文件未设置口令加密（format=${meta.format}, cipher=${meta.cipher}）`,
      remediation: `执行 ssh-keygen -p -o -f "${filePath}" 为私钥设置强口令，或改用硬件 FIDO2 密钥`,
    });
  } else if (meta.format.startsWith("pem-")) {
    findings.push({
      ruleId: "KEY006",
      severity: "low",
      file: filePath,
      line: 1,
      message: `私钥仍使用旧式 PEM 封装格式（${meta.format}），KDF 抗暴力破解能力较弱`,
      remediation: `执行 ssh-keygen -p -o -a 100 -f "${filePath}" 升级为 OpenSSH bcrypt 封装格式`,
    });
  }
  return true;
}

/**
 * Audit a single file by auto-detecting its type.
 */
export function auditFile(filePath, options = {}) {
  const absPath = path.resolve(filePath);
  const stat = fs.statSync(absPath);
  const nowDate = options.now ? new Date(options.now) : new Date();
  const base = path.basename(absPath);
  const findings = [];
  const keys = [];

  if (base.endsWith(".pub")) {
    auditPublicKeyFile(absPath, keys, findings);
  } else if (base === "authorized_keys" || base === "authorized_keys2") {
    checkMode(stat, absPath, "authorized_keys", findings);
    auditAuthorizedKeysFile(absPath, keys, findings);
  } else if (base === "allowed_signers") {
    checkMode(stat, absPath, "allowed_signers", findings);
    auditAllowedSignersFile(absPath, keys, findings, nowDate);
  } else if (base === "config" || base.endsWith("ssh_config") || base.endsWith(".sshconfig")) {
    checkMode(stat, absPath, "config", findings);
    findings.push(...auditSshConfig(fs.readFileSync(absPath, "utf8"), absPath));
  } else {
    const head = readHeadUtf8(absPath, 512);
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(head)) {
      auditPrivateKeyFile(absPath, stat, findings);
    } else if (/^\s*(Host|Match|KexAlgorithms|StrictHostKeyChecking)\s+/im.test(head)) {
      checkMode(stat, absPath, "config", findings);
      findings.push(...auditSshConfig(fs.readFileSync(absPath, "utf8"), absPath));
    } else {
      auditPublicKeyFile(absPath, keys, findings);
    }
  }

  return buildReport(absPath, 1, keys, findings);
}

/**
 * Audit an SSH directory (e.g. ~/.ssh or a fixture directory).
 */
export function auditDirectory(dirPath, options = {}) {
  const absDir = path.resolve(dirPath);
  const dirStat = fs.statSync(absDir);
  if (!dirStat.isDirectory()) {
    throw new Error(`Not a directory: ${absDir}`);
  }

  const nowDate = options.now ? new Date(options.now) : new Date();
  const findings = [];
  const keys = [];
  let filesScanned = 0;

  if (!options.skipDirPerm) {
    checkMode(dirStat, absDir, "ssh-dir", findings);
  }

  const entries = fs.readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (!ent.isFile()) continue;
    const fullPath = path.join(absDir, ent.name);
    const stat = fs.statSync(fullPath);

    if (ent.name === "known_hosts" || ent.name === "known_hosts.old" || ent.name.startsWith(".")) {
      continue;
    }

    if (ent.name.endsWith(".pub")) {
      filesScanned++;
      auditPublicKeyFile(fullPath, keys, findings);
    } else if (ent.name === "authorized_keys" || ent.name === "authorized_keys2") {
      filesScanned++;
      checkMode(stat, fullPath, "authorized_keys", findings);
      auditAuthorizedKeysFile(fullPath, keys, findings);
    } else if (ent.name === "allowed_signers") {
      filesScanned++;
      checkMode(stat, fullPath, "allowed_signers", findings);
      auditAllowedSignersFile(fullPath, keys, findings, nowDate);
    } else if (ent.name === "config") {
      filesScanned++;
      checkMode(stat, fullPath, "config", findings);
      findings.push(...auditSshConfig(fs.readFileSync(fullPath, "utf8"), fullPath));
    } else {
      const head = readHeadUtf8(fullPath, 256);
      if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(head)) {
        filesScanned++;
        auditPrivateKeyFile(fullPath, stat, findings);
      }
    }
  }

  return buildReport(absDir, filesScanned, keys, findings);
}

function buildReport(target, filesScanned, keys, findings) {
  findings.sort((a, b) => {
    const sevDiff = severityRank(b.severity) - severityRank(a.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });

  const bySeverity = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    if (f.severity in bySeverity) bySeverity[f.severity]++;
  }

  return {
    target,
    summary: {
      filesScanned,
      keysAudited: keys.length,
      totalFindings: findings.length,
      bySeverity,
    },
    keys,
    findings,
  };
}
