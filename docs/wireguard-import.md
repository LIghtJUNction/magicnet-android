# WireGuard 配置导入 / WireGuard import

MagicNet 的工具 → 配置 → WireGuard / NordVPN 支持服务商合法提供的标准客户端 .conf 文件，或者手动粘贴。若服务商提供 WireGuard 配置（如适用的 NordVPN NordLynx 配置），即可直接导入；MagicNet 不是 NordVPN 官方客户端，不提供账号登录、私钥提取或订阅转换。

1. 选择文件，检查一个 Interface 和一个 Peer 的预览，再保存配置。
2. 单独点击启用（会重启核心），此时在节点选择器显示 wireguard-import。已有订阅时由用户选节点；全新空配置可用此配置独立启动，明确启用后将其作为唯一代理节点。
3. 禁用可移除该节点；原有 WARP 配置和节点保留。如果它是唯一代理且未配置其他订阅，禁用将停止核心并清理相关网络状态。替换配置前先禁用。

Supported: one interface and one peer, full tunnel IPv4 (0.0.0.0/0) and optional IPv6 (::/0), interface Address including IPv6, MTU, DNS IP values, PublicKey, PrivateKey, optional PresharedKey, Reserved, PersistentKeepalive and host/port or bracketed IPv6 Endpoint. DNS values are retained in the local profile; MagicNet DNS policy remains authoritative. Split routes, multiple peers, wg-quick scripts and unsupported fields produce explicit errors rather than silently dropping behavior. The import limit is 64 KiB.

Import saves the profile with mode 0600 via the existing atomic secret writer. It does not perform a handshake, restart the core, upload a key or change the active routing. Keys are not included in the status response or MCP file projection; the original downloaded .conf remains where the user put it. Root-equivalent processes can access local configuration.

CLI: `cli wireguard status`, `cli wireguard import-file <path> [--system]`, `cli wireguard enable`, `cli wireguard disable`. With the shipped empty MagicNet template and no existing subscription or other proxy source, explicit enable also supplies the local standalone source; disable safely stops the core when it is the only transport. The feature uses the MagicNet-generated config source; provider-owned configurations use their existing override system. An enabled profile participates in normal runtime materialization under the existing config lock. No automatic selection, external traffic or account integration is performed by import.


The managed tag `wireguard-import` is reserved. Import and materialization reject an existing endpoint/outbound or dangling selector reference using that name. A previously generated endpoint is removable only when it exactly matches the saved profile; a conflicting configuration is preserved without changing selectors or WARP. The UI reads the schema-1 `--json wireguard status` capability: saved enable intent is independent of live node availability, and a provider-owned or unknown configuration source disables the local mutation controls. Live availability is a local core observation, not proof of a handshake or active VPN path.
