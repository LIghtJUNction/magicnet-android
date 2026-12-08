# 省电默认配置

MagicNet 通过减少周期性测速和配置目录扫描，降低空闲期间的后台工作量。
这些设置由现有订阅生成器和监督器使用，适用于 Android root 模块。

## 默认值与使用代价

| 项目 | 调整前 | 当前默认 | 使用代价 |
| --- | --- | --- | --- |
| 受管 `proxy-auto`、`chain-auto` 测速间隔 | 3 分钟 | 10 分钟 | 自动组发现节点延迟变化的周期变长 |
| 受管自动组空闲超时 | 10 分钟 | 10 分钟 | 沿用已有空闲暂停行为 |
| 配置文件扫描间隔 | 15 秒 | 60 秒 | 直接编辑配置文件后，通常在下一轮扫描应用 |
| 正常联网检查 | 5 分钟 | 5 分钟 | 沿用已有故障检查和退避 |
| 本地 TUN 路由检查 | 60 秒 | 60 秒 | 沿用已有路由恢复时限 |

受管自动组保留 `lazy_start: true`，只有使用该组或明确手动测速时才启动测试；
`interrupt_exist_connections: false` 保留已有连接处理方式。四个 AI 自动组继续使用
10 分钟间隔。订阅生成、归一化和链式代理生成采用一致的默认值，后续刷新继续生效。
自定义及导入策略组保留自己的测速参数，保存的节点选择继续沿用。
完整有效的旧 3 分钟配置仍可离线启动；订阅重新生成时更新默认周期。

配置扫描沿用 `MAGICNET_FSWATCH_INTERVAL` 覆盖入口、现有文件排除和生命周期锁。
WebUI/CLI 的显式应用仍立即执行。直接文件编辑的发现时间还受设备休眠、单轮
扫描耗时和应用锁占用影响，60 秒是扫描间隔。热点和 Wi-Fi 策略保留原有检查频率。

## 验证方法

以下回归覆盖生成、旧 3 分钟配置迁移、自定义组保留、选择保留、重复应用和失败时
保留旧配置。使用仓库固定的 sing-box fork，验证配置并执行本地实际转发：

```sh
bash scripts/test-service-selectors.sh
bash scripts/test-singbox-chain.sh
bash scripts/test-anthropic-routing.sh
python3 scripts/test-fswatch-kamfw.py
```

设备应用前用已安装的核心校验候选配置；应用后确认核心及数据面就绪、运行指纹、
自动组实际参数、监督器实际扫描间隔和真实 HTTPS 请求。测试期间保留原订阅、
节点选择、规则、覆写和用户停止意图。

按持续运行的调度频率计算，配置扫描由每小时约 240 次降至 60 次，受管自动组的
定时测速由每小时约 20 轮降至 6 轮。启动、手动测速、空闲暂停及执行耗时会影响
实际次数。这些是调度频率变化；续航改善需在同设备、同网络、同亮屏和负载条件下
进行较长时间的电量或功耗对照。

## 依据

- [sing-box URLTest 配置](https://sing-box.sagernet.org/configuration/outbound/urltest/)：
  测速周期、空闲超时与连接处理。
- [固定核心的 URLTest 实现](https://github.com/LIghtJUNction/sing-box/blob/3a155d21872b22e6b9b75326c98d11f7ff159a2e/protocol/group/urltest.go)：
  测速间隔须小于或等于空闲超时。
- [Android 网络耗电说明](https://developer.android.com/develop/connectivity/network-ops/network-access-optimization)：
  频繁的小请求会增加无线电活跃时间，减少独立请求有助于扩大空闲窗口。
