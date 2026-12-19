import path from "node:path";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  gray: "\x1b[90m",
};

function badge(severity, color) {
  const label = severity.toUpperCase().padEnd(6);
  if (!color) return `[${label.trim()}]`;
  if (severity === "high") return `${ANSI.bold}${ANSI.red}[${label.trim()}]${ANSI.reset}`;
  if (severity === "medium") return `${ANSI.bold}${ANSI.yellow}[${label.trim()}]${ANSI.reset}`;
  if (severity === "low") return `${ANSI.cyan}[${label.trim()}]${ANSI.reset}`;
  return `${ANSI.gray}[${label.trim()}]${ANSI.reset}`;
}

function shortPath(filePath, target) {
  const rel = path.relative(target, filePath);
  if (!rel || rel === "") return path.basename(filePath);
  if (!rel.startsWith("..")) return rel;
  return filePath;
}

export function formatText(report, { color = true } = {}) {
  const lines = [];
  const c = (code, text) => (color ? `${code}${text}${ANSI.reset}` : text);

  lines.push(c(ANSI.bold, `ssh-key-lint 审计报告 — ${report.target}`));
  const s = report.summary;
  lines.push(
    `扫描文件：${s.filesScanned} | 审计公钥：${s.keysAudited} | 发现问题：${s.totalFindings} ` +
      `(HIGH ${s.bySeverity.high}, MEDIUM ${s.bySeverity.medium}, LOW ${s.bySeverity.low}, INFO ${s.bySeverity.info})`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push(c(ANSI.green, "未发现安全风险或配置问题。"));
    return lines.join("\n");
  }

  for (const f of report.findings) {
    const loc = f.line ? `${shortPath(f.file, report.target)}:${f.line}` : shortPath(f.file, report.target);
    lines.push(`${badge(f.severity, color)} ${c(ANSI.bold, f.ruleId)} ${c(ANSI.dim, loc)}`);
    lines.push(`  问题：${f.message}`);
    lines.push(`  建议：${f.remediation}`);
  }

  return lines.join("\n");
}

export function formatMarkdown(report) {
  const s = report.summary;
  const lines = [
    `# ssh-key-lint 审计报告`,
    "",
    `- 目标：` + `\`${report.target}\``,
    `- 扫描文件：${s.filesScanned}，审计公钥：${s.keysAudited}，总问题：${s.totalFindings}`,
    `- 分级统计：HIGH ${s.bySeverity.high} / MEDIUM ${s.bySeverity.medium} / LOW ${s.bySeverity.low} / INFO ${s.bySeverity.info}`,
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("未发现安全风险或配置问题。");
    return lines.join("\n");
  }

  lines.push("| 级别 | 规则 | 位置 | 问题描述 | 修复建议 |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const f of report.findings) {
    const loc = f.line ? `${shortPath(f.file, report.target)}:${f.line}` : shortPath(f.file, report.target);
    const esc = (v) => String(v).replace(/\|/g, "\\|");
    lines.push(`| ${f.severity.toUpperCase()} | ${f.ruleId} | \`${esc(loc)}\` | ${esc(f.message)} | ${esc(f.remediation)} |`);
  }
  return lines.join("\n");
}

export function formatJson(report) {
  return JSON.stringify(report, null, 2);
}
