# ssh-key-lint

零依赖本地 SSH 密钥、`authorized_keys`、`allowed_signers` 与 `ssh_config` 安全及后量子（Post-Quantum）就绪度审计 CLI。

受近期开源安全事件（签名密钥保护）与 GitLab 支持后量子 SSH 密钥启发，帮助你快速排查本机或服务器上的弱密钥、未加密私钥、权限过宽、重复/过期签名公钥及不安全的 SSH 客户端配置。

## 它能查什么

- **公钥强度与算法**：识别已废弃的 DSA（`ssh-dss`）、低于 2048 位的高危 RSA、低于 3072 位的旧 RSA，区分现代 `ssh-ed25519` 与 FIDO2 硬件密钥 `sk-ssh-ed25519@openssh.com`。
- **私钥保护（仅读文件头）**：只解析 OpenSSH `openssh-key-v1` 或旧式 PEM 头部元数据，检查是否未设口令（`cipher=none`）或仍用弱 KDF 的旧 PEM 格式，**绝不读取或输出私钥内容**。
- **文件与目录权限**：检查 `.ssh` 目录（`0700`）、私钥文件（`0600`）及 `config` / `authorized_keys` / `allowed_signers` 的 POSIX 权限位。
- **`authorized_keys` 卫生**：检测重复公钥指纹，提醒自动化/部署用途公钥补齐 `restrict` 与转发限制。
- **`allowed_signers`（Git SSH 签名白名单）**：检查 `valid-before` 是否已过期、是否缺少 `namespaces="git"`、是否存在重复条目。
- **`ssh_config` 安全与后量子就绪度**：拦截 `StrictHostKeyChecking no`、`UserKnownHostsFile /dev/null`、通配符 `ForwardAgent yes`、弱 KEX/Cipher/MAC，并检查手动覆盖 `KexAlgorithms` 时是否遗漏后量子混合算法（`mlkem768x25519-sha256` / `sntrup761x25519-sha512@openssh.com`）。

## 环境要求与安装

仅需 **Node.js >= 18**，无任何第三方依赖。

```bash
git clone https://github.com/temptation2017/ssh-key-lint.git
cd ssh-key-lint

# 直接对自带的虚构示例目录试跑
node ./bin/ssh-key-lint.mjs --dir ./examples/sample-ssh --skip-dir-perm
```

如需全局使用：

```bash
npm link
ssh-key-lint --help
```

## 常用命令

```bash
# 审计本机 ~/.ssh 目录（默认）
node ./bin/ssh-key-lint.mjs

# 审计指定目录
node ./bin/ssh-key-lint.mjs --dir /path/to/ssh-dir

# 仅审计单个文件（自动识别 .pub / authorized_keys / allowed_signers / config / 私钥头）
node ./bin/ssh-key-lint.mjs --file ~/.ssh/config

# 输出 Markdown 表格（方便贴进安全整改记录或 PR）
node ./bin/ssh-key-lint.mjs --dir ./examples/sample-ssh --skip-dir-perm --format markdown --fail-on none

# 输出 JSON 并在出现 MEDIUM 及以上风险时以退出码 1 拦截 CI
node ./bin/ssh-key-lint.mjs --dir ./examples/sample-ssh --skip-dir-perm --format json --fail-on medium
```

## 示例输出

运行 `node ./bin/ssh-key-lint.mjs --dir ./examples/sample-ssh --skip-dir-perm --no-color`：

```text
ssh-key-lint 审计报告 — .../examples/sample-ssh
扫描文件：5 | 审计公钥：9 | 发现问题：13 (HIGH 5, MEDIUM 5, LOW 3, INFO 0)

[HIGH] KEY001 authorized_keys:5
  问题：检测到已废弃且不安全的 DSA 密钥（SHA256:...）
  建议：改用 ssh-keygen -t ed25519 或硬件 FIDO2 密钥 ed25519-sk，并撤销旧 DSA 公钥
[HIGH] CFG001 config:7
  问题：Host "legacy-box.example.invalid" 关闭了主机密钥校验（StrictHostKeyChecking no），容易遭受中间人攻击
  建议：改为 StrictHostKeyChecking accept-new 或 yes
[LOW] PQ001 config:4
  问题：手动覆盖了 KexAlgorithms 但未包含后量子混合密钥交换算法（OpenSSH 9.9+/10.0+ 已默认启用）
  建议：在 KexAlgorithms 列表最前加入 mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com 或删除手动覆盖以跟随系统默认
```

## 规则一览

| 规则 | 级别 | 说明 |
| --- | --- | --- |
| `KEY001` | HIGH | 检测到已废弃的 DSA（`ssh-dss`）公钥 |
| `KEY002` | HIGH | RSA 密钥长度低于 2048 位 |
| `KEY003` | MEDIUM | RSA 密钥长度在 2048–3071 位之间，建议升级至 Ed25519 或 4096 位 RSA |
| `KEY004` | INFO | 使用传统 ECDSA nistp256 公钥 |
| `KEY005` | HIGH | 私钥文件未设置口令加密（`cipher=none`） |
| `KEY006` | LOW | 私钥仍使用旧式 PEM 封装格式（弱 KDF） |
| `PERM001` | HIGH | SSH 目录权限过宽（非 `0700`） |
| `PERM002` | HIGH | 私钥文件对同组或其他用户可访问（非 `0600`） |
| `PERM003` | MEDIUM | `config` / `authorized_keys` / `allowed_signers` 允许组或其他用户写入 |
| `AUTH001` | MEDIUM | `authorized_keys` 或 `allowed_signers` 中存在重复公钥 |
| `AUTH002` | LOW | 疑似自动化/受限用途公钥未添加 `restrict` 或禁止转发选项 |
| `SIGN001` | MEDIUM | `allowed_signers` 中存在已过期的 `valid-before` 条目 |
| `SIGN002` | LOW | `allowed_signers` 条目未限定 `namespaces` |
| `CFG001`–`CFG008` | HIGH/MEDIUM | `ssh_config` 中的不安全校验、代理转发与弱加密/MAC/KEX 配置 |
| `PQ001` | LOW | 手动覆盖 `KexAlgorithms` 但未包含后量子混合 KEX 算法 |

## 隐私与安全说明

- **完全离线**：没有任何网络请求或遥测上报。
- **私钥最小化读取**：检查私钥时仅读取前 1 KB 头部以提取 `openssh-key-v1` 的 `ciphername` 与 `kdfname`，绝不向终端、JSON 或 Markdown 输出私钥字节。
- **示例数据全部虚构**：`examples/sample-ssh/` 下的公钥与配置均为代码生成的占位样例，不含任何真实密钥或个人信息。

## 测试

```bash
npm test
```

## 限制与后续可改进点

- 目前针对客户端 `ssh_config` 与常见密钥文件；暂未覆盖服务端 `sshd_config` 的 `Include` 递归展开与 `Match` 条件求值。
- Windows 环境下跳过 POSIX 文件权限位检查（`PERM001`–`PERM003`）。
- 后续可增加：检测本机 `ssh -V` OpenSSH 版本是否已支持 `mlkem768x25519-sha256`、支持 `ssh-agent` 已加载密钥审计、以及 SARIF 输出格式接入 GitHub Code Scanning。

## License

MIT
