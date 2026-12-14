# nrftest

`nrftest` 用 nRF52840 模拟 BLE 外设，通过真实无线链路测试 BLE Central。板上运行 Zephyr Bluetooth Tester。
PC 上的 Python Host 通过串口直连 Bluetooth Test Protocol（BTP）。被测应用只通过自己的蓝牙控制器与外设通信。

**每块板同时只允许一个传输通道，只读查询也要独占设备。** [Host CLI](host/nrftest/cli.py) 和测试用的
[`DirectFixture`](host/nrftest_fixture/direct_fixture.py) 共用[纯 Python 直连运行时](host/nrftest_fixture/)，
通过 `pyserial` 收发 BTP，均不依赖 AutoPTS 或 `socat`。运行 Host 命令无需本机 Zephyr 源码、west 工作区或 SDK。

| 板卡 | BTP 串口 | 固件交付 |
|---|---|---|
| nRF52840 Dongle（PCA10059） | 应用的原生 USB CDC ACM | 保留原厂引导程序，通过 USB DFU 安装开发包 |
| nRF52840 DK | 板载 J-Link OB 的 UART 桥 | 通过 SWD 写入 HEX，支持 multifunction fault v2 镜像 |

Zephyr 和 SDK 的版本只以 [`upstream.lock.toml`](upstream.lock.toml) 为准。本文介绍操作和判定规则。
[设计与验收计划](docs/PLAN.md) 区分现行实现和历史资料，具体设备、平台及 RF 结果另行留证。

## 离线检查

从仓库根目录运行 `pixi run just <recipe>`。可用入口和参数顺序见 [`justfile`](justfile)。
环境就绪后，下面的检查无需连接设备或准备固件工具链。

```text
pixi run just profile-check
pixi run just profile-check profiles/rebuild-gatt-v1.json
pixi run just fixture-check host/nrftest_fixture/firmware/images/multifunction-rf-v2-a.json host/nrftest_fixture/firmware/profiles/multifunction-rf-v2-a.json
```

`profile-check` 输出 Profile 身份、角色、语义签名和源文件 SHA-256。`fixture-check` 另查镜像声明与同槽位 Profile 的配对、设置和能力。

| 独立 Profile | `profile_id` | 广播名 | `read-only` 初值 |
|---|---|---|---|
| [基础](profiles/basic-gatt-v1.json) | `nrf52840-basic-gatt-v1` | `RF-Basic` | `READ_1` |
| [重建样例](profiles/rebuild-gatt-v1.json) | `nrf52840-rebuild-gatt-v1` | `RF-Rebuild` | `Rebuild` |

这两份 schema v1 样例都有 `read-write`、`updates`、`read-only` 和 `write-only` 四个角色。
`profile-check`、`host-doctor` 和 `host-clean-profile` 默认选基础样例。重建样例需显式指定，和下文的 DK 槽位 B 无关。

## 连接设备

按需将 [配置模板](nrftest.local.example.toml) 复制为 `nrftest.local.toml`，也可用 `NRFTEST_CONFIG` 指向本机配置。
在 `[device]` 中用 `serial` 指定应用或 J-Link OB 的 USB 身份，多端口时用 `port` 指定 BTP 串口。
端口名不能代替硬件身份。命令中的尖括号表示要替换的参数，方括号表示可选参数。

`host-*` 配方省略端口时使用本机配置。没有配置端口时，设备必须唯一匹配。多板或多串口环境请显式指定端口及对应的设备序列号。

### 只读查询

```text
pixi run just host-attestation <new-proof.json> [port]
pixi run just host-notification-observation [port]
```

两条命令都从运行中的固件读取镜像身份，不注册 GAP/GATT，不广播、不复位、不刷写。
CLI 在打开串口前后、操作返回后和关闭串口后复核端口、VID/PID、规范化序列号、USB 位置和租约。任何一次不符都判失败。

`host-attestation` 在会话清理成功后将实读身份原子写入新文件，拒绝覆盖已有文件或符号链接。
命中 A/B 契约的镜像摘要时，所有身份字段和能力顺序都必须一致。采集到其他镜像的身份不会自动授予 RF 测试资格。

### 只读查询通知观测能力

`host-notification-observation` 先校验证明。仅在声明 `notification-tx-observation-v1` 时，才在同一会话中各发一次
`GET_LIMITS` 和厂商 `QUERY 0x23`，核对启动标识和快照。探针不启用观测器，不重试，也不回退到会修改广播策略的 `0x20`。

| 探针结果 `status` | 报告 `outcome` | Host CLI 退出码 |
|---|---|---|
| `supported`，快照有效且清理正常 | `pass` | `0` |
| `unsupported`，证明有效但未声明能力，未发后续查询且清理正常 | `capability_skip` | `2` |
| `query-unsupported`，已声明能力但 QUERY 返回 BTP `UNKNOWN_CMD` | `failure` | `1` |
| `limits-rejected` 或 `query-rejected`，报告保留固件 `result` | `failure` | `1` |
| 身份、协议、传输、探测或清理出错 | `failure` | `1` |

`supported` 只说明可查询。是否启用看 `snapshot.enabled`，通知是否送达要看 Central 的接收记录。
清理失败时原始 `status` 仍可见，应同时查看 `outcome` 和退出码。详细判定见[通知观测与错误码](docs/PLAN.md#通知观测与错误码)。

### 配置或清理 GATT

下面两个命令会修改设备状态。请先确认板卡空闲，并选对 Profile。

```text
pixi run just host-doctor [port] [profile]
pixi run just host-clean-profile [port] [profile]
```

- `host-doctor` 探测 GAP/GATT 命令，必要时注册服务，读取控制器信息。它会创建缺失的 Profile，或核验常驻结构后恢复特征和普通描述符初值。报告给出实际角色句柄。该命令不启动广播。
- `host-clean-profile` 按服务声明中的 UUID 删除匹配的动态实例，包括重复实例。每次删除后都重新核对整张属性表。没有匹配项时可成功删除零项。它不创建 Profile，也不重置整个数据库。详见 [GATT 分页与定向清理](docs/PLAN.md#gatt-分页与定向清理)。

### 查看报告

Host CLI 在配置的 `[paths].reports` 下按操作写入 JSON 诊断报告。`primary_detail` 保留主错误，`cleanup_errors` 单列清理错误。
`cleanup_classification` 的 `not-started`、`clean`、`unexpected` 分别表示尚未取得资源、清理正常和清理出错。`clean` 本身不能判定操作成功。
除通知能力明确缺失外，四个子命令正常完成返回 `0`，处理到的操作错误返回 `1`。中断会在清理和尝试写报告后继续抛出。

[报告与安装证明](docs/PLAN.md#报告与安装证明) 说明诊断报告、独立 proof 文件、刷写后的安装验证和本轮 RF 会话回执各能证明什么。

## 声明式 multifunction fault v2 镜像

DK 的 A/B 槽位各有一组同名 JSON。`images/` 定义构建输入，`profiles/` 定义运行时数据，`contracts/` 保存预期镜像身份。
旧镜像契约和旧身份映射已退役。现场会话使用本轮冻结的契约和 Profile，并重新读取设备证明。

| 槽位 | 镜像声明 | Profile | 预期契约 |
|---|---|---|---|
| A | [nrf-multifunction-rf-v2-a](host/nrftest_fixture/firmware/images/multifunction-rf-v2-a.json) | [nrf52840-multifunction-v2-a](host/nrftest_fixture/firmware/profiles/multifunction-rf-v2-a.json) | [A 契约](host/nrftest_fixture/firmware/contracts/multifunction-rf-v2-a.json) |
| B | [nrf-multifunction-rf-v2-b](host/nrftest_fixture/firmware/images/multifunction-rf-v2-b.json) | [nrf52840-multifunction-v2-b](host/nrftest_fixture/firmware/profiles/multifunction-rf-v2-b.json) | [B 契约](host/nrftest_fixture/firmware/contracts/multifunction-rf-v2-b.json) |

两槽使用相同的 **15 项有序能力**，都支持通知发送观测。五角色 Profile 增加了专用的 `indications`。
ATT 故障控制支持读、带响应写和 CCC 写。等待请求最长 10 秒，`HELD` 最长 40 秒，故障值上限为 244 字节。
`RESOLVE(REJECT)` 可选传入 `att_error_code`，默认 `0x0E`。详见[镜像契约](docs/PLAN.md#镜像契约)和 [ATT 故障控制](docs/PLAN.md#att-故障控制)。

## 固件构建与安装

安装、构建、打包和刷写前须准备本机配置。`[toolchains].zephyr_root` 指向已有的唯一 Zephyr 源码目录，
`west_workspace` 中的 `zephyr/` 通过符号链接指向它。用 `pixi run just toolchain-paths` 查看解析结果。
`setup` 准备 west 模块、SDK 和主机构建工具，`setup-firmware` 还会安装 Nordic 打包工具。安装可能联网。
驱动和 udev 规则由 `setup-platform-provisioning` 单独处理，可能请求系统授权。

| 目的 | `pixi run just` 后的命令 |
|---|---|
| 核对上游源码、west 模块和 SDK | `verify-upstream` |
| 构建 PCA10059 并打包 | 依次运行 `firmware-build` 和 `firmware-package`，或用 `firmware-reproduce` 连同环境一起准备 |
| 构建普通 DK 镜像 | `firmware-build-dk` |
| 两遍构建声明式 DK 镜像 | `firmware-build-dk-image <declaration.json> <profile.json>` |
| 导出新的预期契约 | `firmware-export-contract <manifest.json> <declaration.json> <profile.json> <new-contract.json>` |
| 只读校验已有契约 | `firmware-check-contract <manifest.json> <declaration.json> <profile.json> <contract.json>` |

声明式构建要求 `source_mode="release"` 和干净的锁定源码。普通调试构建可用 `development`。
构建、导出和校验均不刷写设备。详见[构建与交付约束](docs/PLAN.md#构建与交付约束)。

### 显式刷写与复位

仅在已确认目标和产物时选择相应操作。DK 通过配置的 J-Link 原生库和 `debugger_serial` 编程。
macOS 上的 `verify-jlink` 只检查手工安装的 SEGGER 软件包收据和 `JLinkExe` 归属。

| `pixi run just` 后的命令 | 操作与证据范围 |
|---|---|
| `firmware-flash <bootloader-port> <package-sha256>` | 核对独立配置的 `bootloader_serial` 和包摘要，通过 PCA10059 原厂引导程序刷写 |
| `firmware-flash-dk <manifest.json> <hex-sha256>` | 写入指定 DK 构建的 HEX，只记录编程器操作结果 |
| `firmware-provision-dk <manifest.json> <hex-sha256> <contract.json> <new-proof.json>` | 在同一租约内刷写 DK，再通过 BTP 读取并核对安装身份 |
| `target-reset [port] [disappearance_timeout] [reappearance_timeout]` | 仅用外置 J-Link 复位 PCA10059 并核对 USB 重枚举，拒绝 DK 串口 |

## 导出和核对测试专用 ZIP

```text
pixi run just fixture-runtime-export <zip>
pixi run just fixture-runtime-check <zip>
```

[导出工具](tools/export_fixture_runtime.py) 将 `host/nrftest_fixture/` 的 Python 源码和包内三组固件 JSON 写入包目录外的 `.zip`，并生成同名 `.zip.sha256`。
包中不含本机 CLI 或可刷写镜像。检查命令离线重建预期内容，只读核对成员、完整字节和摘要文件。

BLEngine 仅在测试中加载核过摘要的 ZIP。测试宿主用 `prepare_session()` 冻结输入，按[会话与安全退出](docs/PLAN.md#会话与安全退出)管理设备和回执。
场景编排、Central 断言和最终证据由使用夹具的项目维护。
