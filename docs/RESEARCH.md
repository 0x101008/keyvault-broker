# Research and comparison

Research date: 2027-01-01. Sources are official documentation where available.

## Existing secret stores

|方案|优点|局限|是否直接满足“AI 可用但不可见”|
|---|---|---|---|
|[1Password CLI `op run`](https://www.1password.dev/cli/secrets-environment-variables)|成熟托管保险柜、service account 可按 vault 限权、运行时环境注入|子进程本身能读环境，普通 shell/MCP 设计仍可能把值打印回模型；依赖 1Password 服务|部分。适合作为导入源，需 broker 脱敏和策略层|
|[Doppler CLI](https://docs.doppler.com/docs/cli)|`doppler run` 注入环境，项目/config 分层、审计和托管体验好|注入值对进程可见，网络/账户依赖，未提供通用响应脱敏代理|部分|
|[Infisical CLI](https://github.com/Infisical/cli)|开源/可自托管、CLI inject、环境和项目模型|仍是常规 secret fetch/inject，AI 通过 MCP 使用时需额外防泄漏层|部分|
|[HashiCorp Vault](https://developer.hashicorp.com/vault/docs/about-vault/what-is-vault)|动态凭据、身份策略、审计、轮换、KMS/HSM 生态|部署和运维复杂，客户端拿到值后仍可能泄漏|部分，作为企业后端很强|
|[Bitwarden CLI](https://bitwarden.com/help/cli/)|开源生态、个人/团队密码管理、组织 vault|CLI/MCP 直接读取会把明文交给调用方，服务端依赖|否，需 broker 包装|
|AWS Secrets Manager / GCP Secret Manager|云 IAM、KMS、版本和轮换、审计|云绑定、SDK 返回明文给调用进程，跨云本地开发复杂|部分，适合作为后端适配器|
|Windows Credential Manager / DPAPI|Windows 原生保护、用户/设备绑定|Windows 特有，API 读取后仍是明文，跨平台不足|存储层可满足，使用层需 broker|
|macOS Keychain|系统钥匙串和用户确认|macOS 特有，读取 API 返回值|存储层可满足，使用层需 broker|
|`pass`|简单、Unix、GPG 管理|调用 `pass show` 直接输出明文，密钥/进程运维由用户负责|否，需包装|
|[sops](https://github.com/getsops/sops) / [age](https://age-encryption.org/)|Git 友好、可审查、密钥在文件中加密|解密步骤通常把明文给命令或 shell，策略/审计需额外建设|存储层可满足，使用层需 broker|

## MCP and agent integration findings

搜索了 “MCP server secrets never expose plaintext to LLM”, “AI agent secret broker”, “Claude Code plugin secrets”, “Codex MCP secrets”, “1Password MCP server”, “Vault MCP server”。MCP 本身只定义 JSON-RPC 工具调用，不自动阻止工具返回敏感文本。现有密码管理器/数据库/Vault MCP server 多数提供 get/read/search，调用结果可能直接进入模型上下文。shell-exec MCP 甚至允许任意命令输出。安全实现必须在服务器边界执行 allowlist、输出脱敏和最小返回。

KeyVault 因此只暴露 `list_secrets`, `exec`, `http`, `audit_tail`, `help`。没有 `get`/`reveal`/文件资源。`exec` 仅把选择的值注入子进程环境，返回前替换精确值、URL 编码和 base64 变体。`http` 在 broker 内展开模板并发请求，响应经过同一脱敏器。

本轮实现沿用 [Model Context Protocol](https://modelcontextprotocol.io/specification/2024-11-05)
的 stdio JSON-RPC 传输。MCP 工具规范本身不规定秘密脱敏，因此脱敏、策略、超时和审计必须在服务器边界完成。1Password、Doppler、Bitwarden
适配器只在本机 CLI 存在时尝试接入，缺少 CLI 时给出安装提示，避免把凭据或账户状态写进项目。

## Harness 接入

* Codex 支持 `config.toml` 的 stdio MCP server，并可在 `AGENTS.md` 约束工具使用。
* Claude Code 支持插件元数据 `.claude-plugin/plugin.json`、skills 和 `.mcp.json`。
* Cursor、OpenCode、Copilot 等支持 stdio MCP JSON 配置，字段名称略有差异，均可运行 `python -m keyvault.mcp`。

## 结论与互补关系

MVP 采用本地 AES-256-GCM + scrypt 加密文件，主密码由管理命令读取，默认 Windows 文件权限收紧。DPAPI、1Password、Doppler、Infisical、Vault、云 Secret Manager 可作为后续导入/适配层，保留其轮换、托管、IAM 和审计优势。KeyVault 的独特边界是 AI-facing broker 层，模型得到名称/状态和经过脱敏的操作结果，却没有读取明文的工具。它不能阻止拥有同一用户权限的恶意进程，也不能阻止模型通过合法 HTTP 通道把业务数据外传。
