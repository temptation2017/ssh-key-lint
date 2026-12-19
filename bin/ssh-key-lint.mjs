#!/usr/bin/env node
import os from "node:os";
import path from "node:path";
import { auditDirectory, auditFile, severityRank } from "../src/auditor.mjs";
import { formatText, formatMarkdown, formatJson } from "../src/formatter.mjs";

const VERSION = "0.1.0";

function printHelp() {
  console.log(`ssh-key-lint v${VERSION} — 本地 SSH 密钥、签名白名单与配置安全审计工具（零依赖）

用法：
  ssh-key-lint [选项]

选项：
  --dir <path>         审计指定 SSH 目录（默认 ~/.ssh）
  --file <path>        仅审计单个文件（*.pub / authorized_keys / allowed_signers / config / 私钥头）
  --format <fmt>       输出格式：text（默认）| markdown | json
  --fail-on <level>    达到该级别及以上时返回退出码 1：high（默认）| medium | low | info | none
  --skip-dir-perm      跳过目录权限检查（适合在共享示例目录或 CI 检出目录测试）
  --now <iso-date>     指定参考时间（用于 allowed_signers 过期检查，默认当前时间）
  --no-color           关闭终端颜色输出
  -v, --version        显示版本号
  -h, --help           显示帮助

隐私说明：
  全程本地离线运行，不联网、不上传任何内容；检查私钥时仅读取文件头部的封装与加密方式，绝不输出私钥内容。`);
}

function parseArgs(argv) {
  const opts = {
    dir: null,
    file: null,
    format: "text",
    failOn: "high",
    skipDirPerm: false,
    now: null,
    color: process.stdout.isTTY && !process.env.NO_COLOR,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else if (arg === "--no-color") {
      opts.color = false;
    } else if (arg === "--skip-dir-perm") {
      opts.skipDirPerm = true;
    } else if (arg === "--dir" && argv[i + 1]) {
      opts.dir = argv[++i];
    } else if (arg === "--file" && argv[i + 1]) {
      opts.file = argv[++i];
    } else if (arg === "--format" && argv[i + 1]) {
      opts.format = argv[++i];
    } else if (arg === "--fail-on" && argv[i + 1]) {
      opts.failOn = argv[++i];
    } else if (arg === "--now" && argv[i + 1]) {
      opts.now = argv[++i];
    } else {
      throw new Error(`未知参数：${arg}`);
    }
  }

  if (!["text", "markdown", "json"].includes(opts.format)) {
    throw new Error(`不支持的输出格式：${opts.format}`);
  }
  if (!["high", "medium", "low", "info", "none"].includes(opts.failOn)) {
    throw new Error(`不支持的 --fail-on 级别：${opts.failOn}`);
  }
  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`参数错误：${err.message}\n使用 --help 查看用法。`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    console.log(VERSION);
    process.exit(0);
  }

  let report;
  try {
    if (opts.file) {
      report = auditFile(opts.file, { now: opts.now });
    } else {
      const targetDir = opts.dir || path.join(os.homedir(), ".ssh");
      report = auditDirectory(targetDir, { skipDirPerm: opts.skipDirPerm, now: opts.now });
    }
  } catch (err) {
    console.error(`审计失败：${err.message}`);
    process.exit(2);
  }

  if (opts.format === "json") {
    console.log(formatJson(report));
  } else if (opts.format === "markdown") {
    console.log(formatMarkdown(report));
  } else {
    console.log(formatText(report, { color: opts.color }));
  }

  if (opts.failOn !== "none") {
    const threshold = severityRank(opts.failOn);
    const failed = report.findings.some((f) => severityRank(f.severity) >= threshold);
    if (failed) process.exit(1);
  }
}

main();
