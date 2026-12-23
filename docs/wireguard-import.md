# WireGuard 配置导入 / WireGuard import

MagicNet 的工具 → 配置 → WireGuard / NordVPN 支持服务商合法提供的标准客户端 .conf 文件，或者手动粘贴。若服务商提供 WireGuard 配置（如适用的 NordVPN NordLynx 配置），即可直接导入；MagicNet 不是 NordVPN 官方客户端，不提供账号登录、私钥提取或订阅转换。

1. 选择文件，检查一个 Interface 和一个 Peer 的预览，再保存配置。
2. 单独点击启用（会重启核心），此时在节点选择器显示 wireguard-import。节点选择仍需用户操作。
3. 禁用可移除该节点；原有 WARP 配置和节点保留。替换配置前先禁用。

Supported: one interface and one peer, full tunnel IPv4 (0.0.0.0/0) and optional IPv6 (::/0), interface Address including IPv6, MTU, DNS IP values, PublicKey, PrivateKey, optional PresharedKey, Reserved, PersistentKeepalive and host/port or bracketed IPv6 Endpoint. DNS values are retained in the local profile; MagicNet DNS policy remains authoritative. Split routes, multiple peers, wg-quick scripts and unsupported fields produce explicit errors rather than silently dropping behavior. The import limit is 64 KiB.

Import saves the profile with mode 0600 via the existing atomic secret writer. It does not perform a handshake, restart the core, upload a key or change the active routing. Keys are not included in the status response or MCP file projection; the original downloaded .conf remains where the user put it. Root-equivalent processes can access local configuration.

CLI: `cli wireguard status`, `cli wireguard import-file <path>`, `cli wireguard enable`, `cli wireguard disable`. The feature uses the MagicNet-generated config source; provider-owned configurations use their existing override system. An enabled profile participates in normal runtime materialization under the existing config lock. No automatic selection, external traffic or account integration is performed by import.
