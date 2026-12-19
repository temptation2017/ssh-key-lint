const WEAK_KEX = new Set([
  "diffie-hellman-group1-sha1",
  "diffie-hellman-group14-sha1",
  "diffie-hellman-group-exchange-sha1",
  "gss-gex-sha1-",
  "gss-group1-sha1-",
  "gss-group14-sha1-",
]);

const PQ_KEX_PREFIXES = [
  "mlkem768x25519-sha256",
  "sntrup761x25519-sha512",
];

const WEAK_CIPHERS = new Set([
  "3des-cbc",
  "arcfour",
  "arcfour128",
  "arcfour256",
  "blowfish-cbc",
  "cast128-cbc",
  "aes128-cbc",
  "aes192-cbc",
  "aes256-cbc",
]);

const WEAK_MACS = new Set([
  "hmac-md5",
  "hmac-md5-96",
  "hmac-sha1",
  "hmac-sha1-96",
  "hmac-md5-etm@openssh.com",
  "hmac-sha1-etm@openssh.com",
]);

const WEAK_KEY_ALGOS = new Set([
  "ssh-dss",
  "ssh-rsa",
  "ssh-rsa-cert-v01@openssh.com",
  "ssh-dss-cert-v01@openssh.com",
]);

/**
 * Parse an ssh_config file and return security & PQ-readiness findings.
 */
export function auditSshConfig(content, filePath) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  let currentHost = "(global)";
  let explicitKexLine = null;
  let hasPqKex = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const raw = lines[idx].trim();
    if (!raw || raw.startsWith("#")) continue;

    // Strip inline comments only if not inside quotes (simple split)
    const clean = raw.replace(/\s+#.*$/, "").trim();
    const match = clean.match(/^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.+)$/);
    if (!match) continue;

    const directive = match[1].toLowerCase();
    const value = match[2].trim();

    if (directive === "host" || directive === "match") {
      currentHost = value;
      continue;
    }

    const isWildcard = currentHost.split(/\s+/).some((h) => h === "*" || h.includes("*"));

    if (directive === "stricthostkeychecking" && value.toLowerCase() === "no") {
      findings.push({
        ruleId: "CFG001",
        severity: "high",
        file: filePath,
        line: lineNo,
        message: `Host "${currentHost}" 关闭了主机密钥校验（StrictHostKeyChecking no），容易遭受中间人攻击`,
        remediation: "改为 StrictHostKeyChecking accept-new 或 yes",
      });
    }

    if (directive === "userknownhostsfile" && (/^\/dev\/null$/i.test(value) || value.toLowerCase() === "none")) {
      findings.push({
        ruleId: "CFG002",
        severity: "high",
        file: filePath,
        line: lineNo,
        message: `Host "${currentHost}" 丢弃了 known_hosts 记录（UserKnownHostsFile ${value}）`,
        remediation: "删除该配置或使用默认 ~/.ssh/known_hosts",
      });
    }

    if (directive === "forwardagent" && value.toLowerCase() === "yes") {
      findings.push({
        ruleId: "CFG003",
        severity: isWildcard ? "high" : "medium",
        file: filePath,
        line: lineNo,
        message: `Host "${currentHost}" 开启了 ForwardAgent yes，远端受控主机可借用本地 ssh-agent 签名`,
        remediation: "优先改用 ProxyJump (-J)，避免在通配符 Host * 下启用 ForwardAgent",
      });
    }

    if (directive === "forwardx11trusted" && value.toLowerCase() === "yes") {
      findings.push({
        ruleId: "CFG004",
        severity: "medium",
        file: filePath,
        line: lineNo,
        message: `Host "${currentHost}" 启用了 ForwardX11Trusted yes，扩大了本机图形会话暴露面`,
        remediation: "如非必要请关闭 ForwardX11Trusted",
      });
    }

    if (directive === "kexalgorithms") {
      explicitKexLine = lineNo;
      const list = value.replace(/^[+^-]/, "").split(",").map((s) => s.trim()).filter(Boolean);
      const bad = list.filter((a) => WEAK_KEX.has(a));
      if (bad.length > 0) {
        findings.push({
          ruleId: "CFG005",
          severity: "high",
          file: filePath,
          line: lineNo,
          message: `Host "${currentHost}" 配置了弱密钥交换算法：${bad.join(", ")}`,
          remediation: "移除 SHA-1 / group1 KEX，改用 mlkem768x25519-sha256 或 curve25519-sha256",
        });
      }
      if (list.some((a) => PQ_KEX_PREFIXES.some((p) => a.startsWith(p)))) {
        hasPqKex = true;
      }
    }

    if (directive === "ciphers") {
      const list = value.replace(/^[+^-]/, "").split(",").map((s) => s.trim()).filter(Boolean);
      const bad = list.filter((a) => WEAK_CIPHERS.has(a));
      if (bad.length > 0) {
        findings.push({
          ruleId: "CFG006",
          severity: "medium",
          file: filePath,
          line: lineNo,
          message: `Host "${currentHost}" 配置了过时或 CBC/RC4 对称加密算法：${bad.join(", ")}`,
          remediation: "改用 chacha20-poly1305@openssh.com、aes256-gcm@openssh.com",
        });
      }
    }

    if (directive === "macs") {
      const list = value.replace(/^[+^-]/, "").split(",").map((s) => s.trim()).filter(Boolean);
      const bad = list.filter((a) => WEAK_MACS.has(a));
      if (bad.length > 0) {
        findings.push({
          ruleId: "CFG007",
          severity: "medium",
          file: filePath,
          line: lineNo,
          message: `Host "${currentHost}" 配置了弱 MAC 算法（MD5/SHA-1）：${bad.join(", ")}`,
          remediation: "改用 hmac-sha2-512-etm@openssh.com、hmac-sha2-256-etm@openssh.com",
        });
      }
    }

    if (directive === "hostkeyalgorithms" || directive === "pubkeyacceptedalgorithms" || directive === "pubkeyacceptedkeytypes") {
      const list = value.replace(/^[+^-]/, "").split(",").map((s) => s.trim()).filter(Boolean);
      const bad = list.filter((a) => WEAK_KEY_ALGOS.has(a));
      if (bad.length > 0) {
        findings.push({
          ruleId: "CFG008",
          severity: "medium",
          file: filePath,
          line: lineNo,
          message: `Host "${currentHost}" 在 ${match[1]} 中允许了弱签名算法：${bad.join(", ")}`,
          remediation: "改用 ssh-ed25519、sk-ssh-ed25519@openssh.com 或 rsa-sha2-512",
        });
      }
    }
  }

  if (explicitKexLine !== null && !hasPqKex) {
    findings.push({
      ruleId: "PQ001",
      severity: "low",
      file: filePath,
      line: explicitKexLine,
      message: "手动覆盖了 KexAlgorithms 但未包含后量子混合密钥交换算法（OpenSSH 9.9+/10.0+ 已默认启用）",
      remediation: "在 KexAlgorithms 列表最前加入 mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com 或删除手动覆盖以跟随系统默认",
    });
  }

  return findings;
}
