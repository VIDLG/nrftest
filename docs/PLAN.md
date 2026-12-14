# nrftest 直连 BTP 设计与验收计划

本计划约束 `nrftest` 的固件交付、Host 运行时和夹具证据。操作入口见 [README](../README.md) 和 [justfile](../justfile)。
Zephyr 源码和 SDK 的现行版本以 [`upstream.lock.toml`](../upstream.lock.toml) 为准。
平台、安装和无线测试结果由各次运行单独记录。[历史资料](#历史资料)仅供追溯当时的候选和设计依据。

## 控制链路与分工

```text
测试编排器 → nrftest Python Host → 串口 BTP → nRF52840 外设
测试编排器 → 被测 Central 应用 → 平台蓝牙控制器 ← BLE 无线链路 → 同一外设
```

- Zephyr Bluetooth Tester 在板上运行 BTP Server、GAP/GATT 和蓝牙协议栈。PCA10059 通过原生 USB CDC ACM 收发 BTP，DK 通过 J-Link OB 的 UART 桥收发。串口只传 BTP 帧，诊断文本须隔离。
- [`host/nrftest_fixture/`](../host/nrftest_fixture/) 提供唯一的纯 Python 直连 BTP 运行时，负责设备租约、串口、帧分派、镜像证明、Profile、广播和 ATT 故障控制。运行时与 Host CLI 均不依赖 AutoPTS 或 `socat`。
- [`host/nrftest/`](../host/nrftest/) 负责本机端口选择、四个 CLI 子命令、诊断报告、外部进程租约代理和显式复位。CLI 直接复用 `nrftest_fixture`，无需固件构建环境。
- 使用夹具的项目负责选择板卡与槽位、驱动被测应用、关联两侧事件和判定场景。BLEngine 只在测试中加载[核过摘要的运行时 ZIP](../README.md#导出和核对测试专用-zip)。运行时、镜像输入和契约在 `nrftest` 维护。

Central 通过平台自己的控制器访问外设。Host 不接管 HCI，不向被测后端注入事件。协议、拓扑、硬件角色、验收条件或归档范围的变更须先获批准。新增厂商命令须说明标准 BTP 的缺口、命名空间、能力协商和兼容边界。

## 构建与交付约束

[本机配置](../nrftest.local.example.toml) 保存安装位置、设备选择和输出目录。显式参数优先于 `NRFTEST_*` 环境变量、本机配置和默认值。
[Pixi](../pixi.toml) 管理开发环境。Windows 的 DTC 由 `setup-host-tools` 准备，macOS 和 Linux 使用 Pixi 提供的 DTC。
Nordic DFU 工具和 SEGGER 软件只在本机使用，不随测试 ZIP 分发。系统驱动和 udev 配置须单独授权。

### Zephyr 工作区

[`setup-upstream-sources`](../tools/setup_upstream.py) 校验已有 `zephyr_root` 的来源和版本，使用独立的 `west_workspace`。
其中 `zephyr/` 是指向唯一源码目录的符号链接。初始化或完成标记与锁定版本不符时更新模块，显式刷新用 `update-upstream-sources`。
`verify-upstream` 核对源码、west 清单项目、完成标记、模块和 ARM SDK。版本不符时停止，不重置工作树，不清除本地文件。

[构建工具](../tools/build_firmware.py) 直接使用 Zephyr 的 `tests/bluetooth/tester` 和[板卡配置](../firmware/app/)，不应用归档补丁。
默认 `source_mode="development"` 允许普通调试构建保留 Zephyr 本地改动，来源、版本和模块仍须核对。
声明式 DK 构建在编译前要求 `source_mode="release"`，未忽略的未跟踪文件也会阻止发布构建。

### 构建产物

- PCA10059 使用 `nrf52840dongle/nrf52840`，保留原厂引导程序。`firmware-package` 按[打包规则](../firmware/package.toml)生成开发用未签名 DFU ZIP，规范化 ZIP 元数据后重新解析。刷写前复核引导端口、独立的引导程序身份和包摘要。
- 普通 `firmware-build-dk` 生成 DK 传输镜像。`firmware-build-dk-image` 才使用显式声明和 Profile，按 `images/<image_id>/` 隔离输出。新构建开始时使该候选的旧成功清单失效。
- 声明式构建冻结两份输入，首遍使用全零摘要槽，第二遍写入首遍计算的规范化 SHA-256。两遍均核对解析后的配置、唯一的 `FIXTURE_ATTESTATION_SHA256_SLOT_V1` 摘要槽、HEX 地址段和 BIN 内容。空洞按 `0xff` 还原，额外地址数据、摘要不一致或输入漂移均阻止发布。
- 源码审计 schema 2 覆盖 Tester、`subsys/bluetooth/host/` 和 `include/zephyr/bluetooth/`，记录文件清单、摘要和归档。该范围不涵盖整个 SDK 或编译器的完整依赖。构建工具自身的版本和工作树状态由独立回执记录。
- [契约导出与校验](../tools/export_fixture_contract.py) 复查锁定来源、输入快照、配置、ELF/HEX/BIN 和规范化摘要。导出只写新文件，校验只读。契约描述预期构建身份，安装身份另由设备读回。

## 镜像契约

[镜像声明、Profile 和契约](../README.md#声明式-multifunction-fault-v2-镜像) 按槽位配对。
[通用构建校验](../tools/firmware_image.py) 检查字段、板卡、目录名、安全文本、配置白名单、Profile 身份和编码长度。
[夹具策略](../tools/multifunction_fixture_policy.py) 在 `fixture-check`、契约导出和校验时另查 multifunction v2 配对、八项设置和五个角色。
安装验证核对清单和契约中的镜像身份，现场会话还会校验冻结的 Profile。

两槽的 `fixture_role` 都是 `multifunction-rf`，`image_version` 都是字符串 `"2"`，目标板都是 `nrf52840dk/nrf52840`。
镜像 ID、Profile ID 和根服务 UUID 必须对应同一槽位。广播名取自 `advertising.local_name`，并与清单、契约及设备证明逐字核对。广播名本身不足以确定槽位。

### 统一能力与设置

A/B 均按 [`MULTIFUNCTION_CAPABILITIES`](../host/nrftest_fixture/fixture_contract.py) 声明以下 15 项能力。缺项、多项、重复或重排均不符合契约。

```text
normal-rf
gatt-reset
notification
indication
passive-disconnect
att-read-fault-v2
att-write-fault-v2
att-ccc-fault-v2
att-precommit-defer-v2
att-fault-arm-timeout-10000
att-fault-hold-timeout-40000
att-fault-value-244
att-reject-error-v1
advertising-persistent-v1
notification-tx-observation-v1
```

两份声明的 `settings` 一致。生成配置时另补 `CONFIG_BT_TESTING_ATT_FAULT_REGRESSION=n`，并检查两遍最终配置都解析出 `CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER=y`。

```text
CONFIG_BT_TESTING_ATT_FAULT=y
CONFIG_BTTESTER_ATT_FAULT=y
CONFIG_BTTESTER_FIXTURE_ATTESTATION=y
CONFIG_BT_MAX_CONN=1
CONFIG_BT_EATT=n
CONFIG_BTTESTER_NOTIFY_OBSERVATION=y
CONFIG_BT_GATT_NOTIFY_MULTIPLE=y
CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS=1
```

[证明编码](../host/nrftest_fixture/image_identity.py) 使用 schema 1。生成器写全 16 个能力槽，未使用的槽显式置空。
每个能力名最多 32 个 UTF-8 字节。镜像 ID、版本、板卡、Profile ID 和广播名共计 `T` 字节，最多 320 字节。
能力数为 `N`，能力名共计 `S` 字节。证明载荷须满足 `75 + T + N + S <= 1019`，超限直接拒绝。

### 运行时 Profile

[共享模型](../host/nrftest_fixture/profile_schema.py) 使用 schema v1。独立的 [基础](../profiles/basic-gatt-v1.json) 和 [重建](../profiles/rebuild-gatt-v1.json) 样例有四个角色。
现场 v2 会话要求一个参与广播的主服务和五个角色。`read-write` 支持读及两种写，`write-only` 支持两种写，`read-only` 只读，`updates` 支持读、通知和指示，`indications` 只支持读和指示。

驱动从冻结的 Profile 获取广播名、厂商数据、服务数据、特征和描述符初值。A/B 的 `read-only` 初值为 `READ_1`，`read-write` 初值为 `00`，`updates` 的可读写描述符 `0x2901` 初值为 `Events`。
镜像证明不包含这些 GATT 值。广播数据和扫描响应分别受 31 字节限制，包含各自的字段开销。

## 设备身份与串口

1. [Host CLI 端口选择](../host/nrftest/serial_port.py) 识别 PCA10059 应用和 DK J-Link OB。候选必须唯一，即使按序列号筛选过，也要在完整枚举中复查端口名的唯一性。显式端口仍须匹配配置的序列号。
2. [`DeviceLease`](../host/nrftest_fixture/resource_lease.py) 按设备类型和规范化序列号取得[跨进程锁](../host/nrftest_fixture/interprocess_lock.py)。J-Link 十进制序列号忽略前导零，nRF USB 序列号统一大写。同一用户的不同工作树和同一板的不同 VCOM 共享锁。冲突立即失败，不删除锁文件。
3. 只可借用本进程内有效且匹配的租约。租约内另行独占传输通道，每次串口读写前后核验使用权。借用方归还通道，原持有方负责释放租约。外部进程通过[租约代理](../host/nrftest/resource_lease.py)持锁。
4. CLI 的 `open_direct_session()` 在持锁后打开串口前、打开后、操作正常返回后和关闭后重新枚举。端口、VID/PID、规范化身份、USB `location` 和通道所有权都须保持一致。最后一次检查仍在租约内，失败会阻止成功、跳过和证明发布。

独立的 [DK 端口探测](../host/nrftest_fixture/jlink_probe.py) 在同一租约内逐个探测 VCOM，只接受唯一能报告 Core、GAP 和 GATT 的端口。指定端口也须与该结果一致。它与 CLI 的按配置选端口使用同一套直连协议。

### BTP 会话

[`BtpSession`](../host/nrftest_fixture/btp_session.py) 通过 `LeasedTransport` 和 `FramedTransport` 收发二进制帧。
Tester 帧上限 1024 字节，含 5 字节帧头。协议没有通用请求 ID，同一会话至多有一条命令等待响应。
[分派器](../host/nrftest_fixture/btp_protocol.py) 按服务、操作码和索引关联响应。BTP `STATUS` 错误必须是单个非零字节。异步事件按顺序独立排队，上限 256 帧。

请求默认超时 1 秒。分片和交错事件共用截止时间，嵌套 `budget()` 取较早的单调时钟截止时间。请求收发超时、响应错配、畸形帧或事件积压超限会关闭会话，保留已收到的事件供诊断。空闲轮询没有事件可返回 `None`。

## 报告与安装证明

### Host CLI 报告

[CLI](../host/nrftest/cli.py) 在设备操作结束并清理后，通过 [`write_json_report()`](../host/nrftest/telemetry.py) 写入带 UTC 时间和唯一标识的 JSON 文件。
报告包含 `transport=nrftest-fixture-direct-btp`、起止时间、已选设备 `identity`、`outcome` 和诊断字段。配置或 Profile 预检可能在创建操作记录前失败。

| 子命令 | 报告目录 | 主要内容 |
|---|---|---|
| `attestation` | `fixture-attestation` | 输出位置和实读身份。已解码但契约不符的响应仍保留在失败报告中 |
| `notification-observation` | `fixture-notification-observation` | 原始证明、能力名、`status`、快照和固件 `result` |
| `doctor` | `host-doctor` | Host 平台、Python 版本、Profile 源摘要及语义签名、服务和命令掩码、控制器信息、角色句柄 |
| `clean-profile` | `host-clean-profile` | Profile ID、服务 UUID、已核实的 `removed_instances` 和 `removed_handles` |

`primary_detail` 保留主错误，`cleanup_errors` 按阶段记录独立的清理错误，`detail` 汇总诊断。
`cleanup_classification` 只描述资源清理情况。

| 分类 | 判定 |
|---|---|
| `not-started` | 尚未成功进入资源作用域，也没有清理错误 |
| `clean` | 已进入资源作用域且清理无错，主操作仍可能失败 |
| `unexpected` | 任一回滚、关闭、释放或证明临时文件清理出错，包括只发生清理错误的情况 |

构造会话中断时也要关闭已打开的串口。会话自动关闭的错误、通道和租约释放错误不能掩盖主错误。
任何清理错误都会使操作失败。报告写入也出错时保留两类异常。中断在尝试记录后继续传播。分享报告前须检查设备标识及本机路径。

### 独立证明与刷写后验证

`host-attestation` 读取厂商 `READ_IMAGE_ATTESTATION`，按[证明格式](../host/nrftest_fixture/fixture_attestation_wire.py)解码。
命中已评审契约的完整镜像摘要时，[逐项核对](../host/nrftest_fixture/fixture_attestation.py)镜像 ID、版本、摘要、板卡、Profile ID、服务 UUID、广播名和有序能力。未知摘要可供诊断采集，不能据此认定 A/B 配对成立。

只有会话正常退出后才发布独立 proof。先在同目录写完临时文件并 `fsync`，再用硬链接原子创建目标名，拒绝符号链接父目录和已占用的目标。
证明发布先于诊断报告写入。后续清理或报告失败时文件可能已存在，须检查整次操作结果。`run_attestation()` 成功时返回报告路径和不可变的实读对象。

[DK 刷写](../tools/flash_dk_firmware.py) 使用显式选择的清单及其同目录下的 `zephyr/zephyr.hex`。核对 HEX 的 SHA-256 后，J-Link 只读取本次私有快照。`flashed_bytes` 是编程 API 的返回值，不能证明已安装的镜像身份。

[`firmware-provision-dk`](../tools/provision_dk_firmware.py) 在同一个物理租约内完成安装验证。

1. `device_serial` 和 `debugger_serial` 须对应同一块 DK。刷写前核对源码审计、清单、私有 HEX 的规范化摘要、契约快照、端口和新证明的输出位置，冻结 `installed_identity`。
2. 编程器关闭并归还通道后复核端口，再借用原租约读取 BTP 证明。只在借用租约且读证明本身遇到 EOF 或超时、清理无错时重试。总计最多 4 次，间隔 0.5 秒，始终绑定首选端口和身份。独立 CLI 只尝试一次。
3. 用本次内存中的 BTP 响应核对刷写前冻结的身份，再复核端口。验收不重新读取可被替换的 proof 或契约文件。快照清理和租约释放也成功后，安装报告才写入 `outcome=passed` 和 `proof`。失败时 `proof` 为空，分列 `phase`、`primary_detail` 和 `cleanup_detail`。

## GATT 分页与定向清理

[`NrfDoctor.ensure_services()`](../host/nrftest_fixture/doctor.py) 先通过 Core 查询支持的服务，要求同时具备 GAP 和 GATT。逐一读取 `READ_SUPPORTED_COMMANDS`，能响应就复用。仅在对应服务明确返回 `UNKNOWN_CMD` 时注册一次并复查一次。超时、其他错误和复查失败都终止操作。

### 属性表与常驻 Profile

Tester 动态 GATT 服务端有 10 个服务槽、100 个属性槽、4096 字节缓冲区和 8 个 CCC 跟踪槽。单个属性值上限为 512 字节，写入可在可用空间内扩容。静态服务另占表行，不能把动态池容量当作枚举终点。

[`GET_ATTRIBUTES`](../host/nrftest_fixture/gatt_commands.py) 读取包含两端的句柄区间，默认从 `1` 到 `0xffff`。每页沿用 UUID 过滤条件。

- 1019 字节载荷中有 1 字节计数，最长一行占 20 字节。成功页若放不下另一条最长记录，就从末句柄加一继续读。
- 大区间返回通用 `FAILED` 时，先在低位密集区按能保证装下的 50 个句柄拆分，较高区间二分。只有合并后条目实际超过 1018 字节，才按溢出处理。其他失败照常上报。
- 逐页核对条数、长度、UUID、过滤条件、句柄范围和严格递增顺序。截断、尾随数据、重复或越界都使整次读取失败。

`host-doctor` 用同一份 Profile 字节生成计划、语义签名和摘要。读取控制器信息后，[配置逻辑](../host/nrftest_fixture/profile.py)检查整张属性表和服务声明。
目标不存在且特征无冲突时才创建服务、特征、托管 CCC 和普通描述符，启动服务器后重新枚举实际句柄。
目标已存在时，必须先确认唯一主服务、特征声明、属性、原生权限、值句柄及描述符归属，再写回特征和普通描述符初值。托管 CCC 不用 `SET_VALUE` 重写。结构不符时停止，不追加另一份服务。

### `host-clean-profile` 的删除边界

1. 打开设备前拒绝 GAP、GATT、DIS、OTS 和 `CHANGE_DB` 专用测试服务。只协商 BTP 服务，不执行 `doctor` 的 Profile 配置步骤。
2. 读取完整属性表，解析主、次服务声明 `0x2800` 和 `0x2801` 的值，按目标服务 UUID 固定本轮待删句柄。零匹配可成功，超过 16 个匹配在删除前拒绝。
3. 每次只对一个匹配实例调用 GATT `REMOVE_HANDLE_FROM_DB 0x23`。重新枚举并核对只有该服务区间消失，其他属性和服务声明完全不变。无进展或出现额外变化就停止，只计入已验证的删除。

该命令不自动重建、复位或回滚已删除的服务。删除不保证回收全部底层存储。常规场景优先复用已验证的常驻 Profile。
[Service Changed 测试](../host/nrftest_fixture/service_changed.py) 单独探测 `CHANGE_DB` 命令位，只恢复本轮创建的测试服务和标记值。

## ATT 故障控制

[`fault_control.py`](../host/nrftest_fixture/fault_control.py) 实现 v2 票据。`GET_LIMITS` 校验操作掩码、固定 ATT 承载、单连接、单活动槽、值长度和各阶段时限。

| 阶段 | 固件上限 | 含义 |
|---|---|---|
| `ARMED` | 10 秒 | 等待匹配的远端请求 |
| `HELD` | 40 秒 | 固件已捕获请求，等待处理决定 |
| Resolution | 2 秒 | 处理决定的时间预算 |
| Retirement | 5 秒 | 票据退出与资源回收预算 |

ARM 绑定启动标识、会话所有者、连接、承载和数据库代次、对端、操作、句柄及前值。`ARM_READ` 不带请求值。
`ARM_WRITE` 只针对带响应写，前值和请求值分别编码长度，可不等长，各最多 244 字节。`ARM_CCC` 指向所属 CCC 描述符，前值和请求值各为 2 字节。
`ARMED` 仅表示就绪，须从 `STATUS` 看到 `HELD` 才能认定已捕获。查询状态不会续期。

`RESOLVE(COMMIT)` 走正常处理。`RESOLVE(REJECT)` 默认返回 ATT `0x0E`，可在 57 字节载荷末尾追加 1 字节 `att_error_code`。
只接受 `0x01–0x13`、`0x80–0x9F`、`0xE0–0xFF` 范围内的整数。`COMMIT`、`ABORT` 和 `STATUS` 都不能带该参数。

`RESOLVE` 应答只说明决定已排队。`release_hold()` 默认共用 7 秒等待处理和回收。须核对同一票据已 `RETIRED`、可再次 ARM、六项引用计数归零且无基础设施错误。
读成功只证明本地响应已排序。写成功还要核对回调、提交标记、实际请求和写后值。注入拒绝应无目标回调、无提交且值不变。Central 实际收到的 ATT 错误码须由 Central 留证，不能从 `STATUS` 推断。

## 通知观测与错误码

[只读探针](../host/nrftest_fixture/notification_probe.py) 在同一会话先验证实读身份和编码限制，再检查 `notification-tx-observation-v1`。
已评审摘要对应的证明若缺项或重排，直接判 `noncompliant`。只有通过验证且确实未声明能力的镜像才可跳过，跳过时不发 `GET_LIMITS` 或 `QUERY`。

声明能力后先读 `GET_LIMITS`，成功后发一次厂商 `QUERY 0x23`。两次响应的启动标识必须相同。
[快照解码](../host/nrftest_fixture/notification_observation.py) 校验版本、156 字节成功响应、23 个计数器、历史和状态标志。观测器的 `value_max` 为 20 字节，与 ATT 故障值的 244 字节上限分开。
命中已评审摘要时还要求 `profile=2`、`(batch_flags & 0x03) == 3`、`flush_ms=1`。探针既不配置观测器，也不发送设置广播策略的厂商 `0x20`。GATT 服务下的 `0x23` 是删除命令，不能与厂商查询混用。

| `status` | 含义 |
|---|---|
| `supported` | 快照有效，允许观测器处于关闭状态 |
| `unsupported` | 证明有效但未声明能力 |
| `noncompliant` | 身份或已评审的快照设置不符 |
| `query-unsupported` | 仅指 QUERY 返回 BTP `UNKNOWN_CMD`（`0x02`） |
| `btp-status-error` | 其他 BTP 错误状态，包括 `GET_LIMITS` 的 `UNKNOWN_CMD` |
| `limits-rejected`、`query-rejected` | 对应命令返回合法的非零固件 `result`，保留数值，不按 BTP 状态码解释 |
| `protocol-error`、`transport-error` | 协议或启动标识不符，或传输失败 |
| `probe-error` | 未取得探针结果，例如端口选择或读取证明失败 |

清理正常时 `supported` 对应 `pass` 和退出码 `0`，`unsupported` 对应 `capability_skip` 和 `2`。其余结果或清理失败对应 `failure` 和 `1`。
这些是 Host CLI 探针的退出码。固件 `result`、BTP 状态和对端 ATT 错误码各有独立含义。刷写、安装和 `target-reset` 工具的已处理错误返回 `2`，不表示能力跳过。

## 会话与安全退出

### 冻结输入与现场回执

1. [`prepare_session()`](../host/nrftest_fixture/fixture_session.py) 在新目录冻结契约和 Profile。`fixture-request.json` 绑定两份摘要、会话 ID、服务 UUID、端口、物理身份和广播策略。此时只枚举 USB，不打开串口。广播默认 `one-shot`，显式选择 `persistent` 需声明相应能力。
2. [`DirectFixture`](../host/nrftest_fixture/direct_fixture.py) 取得或核验租约，复核端口身份后建立唯一会话。`attest_session()` 在同一租约内实读镜像，读前读后核对请求和租约。匹配后才原子创建新的 `fixture-receipt.json`，禁止复用旧回执。
3. 现场回执绑定 `proof_method=btp-vendor-live-under-device-lease`、进程及进程组、采集时间、请求身份与实读镜像。缺少进程组身份支持时无法签发。`verify_receipt()` 要求当前 schema、原快照、预期进程和有效时间。`verify_receipt_contents()` 只校验内容，不证明本轮新鲜度。
4. 启动时协商 GAP/GATT，要求故障引擎空闲且没有未接管的连接，再配置 GATT、核对广播策略并启动广播。`start(deadline=...)` 使用绝对单调时钟截止时间。带截止时间的启动失败只释放本地资源。

### 连接与关闭

多轮场景用 `prepare_next_cycle()` 先确认旧连接结束，再恢复广播。`drop_peer()` 通过当前 ATT 对端或本会话唯一的 GAP 对端发起断连，要求两侧信息一致，并等待断连确认。场景仍须记录 Central 实际观察到的断连和恢复。

| 退出方式 | 行为与证明范围 |
|---|---|
| `close_resources()` | 幂等释放本地会话、串口和租约作用域，不发 BTP 命令，不对广播和连接状态作结论 |
| `stop()` | 有操作权限时可主动断开已观察到的连接并停止广播。带 `FixtureSession` 的运行保留 GATT。无会话计划时，只有确认独占且已启动或本次新增服务，才允许重置动态服务器 |
| `stop_advertising_and_close(deadline=...)` | 在同一已证明会话中执行一次被动关闭，符合全部条件才返回 `AdvertisingCloseReceipt` |

被动关闭前用 `settle_no_peer()` 排空事件，核对 GAP 记录和控制器都没有对端。关闭时在同一截止时间内复查租约、启动标识、引擎空闲和无连接，发送一次 `STOP_ADVERTISING`，再读控制器信息并复查无连接。
只有控制器支持 `ADVERTISING` 位且该位清零、资源关闭无错且没有超时，才返回回执。缺少读回能力、出现连接事件或无法排空队列均不能判通过。

被动关闭不会主动断连、重试、另开串口、重置或刷写。超时也要释放本地资源，系统关闭动作可能晚于截止时间。主错误和释放错误一起保留，借入的物理租约仍由调用方释放。回执只证明控制器读回和本地关闭结果，空口行为需单独观测。

[显式复位](../tools/target_reset.py) 只适用于 PCA10059 和外置 J-Link。复位、调试器关闭和 USB 重枚举期间同时占用两个资源，按应用 USB 身份重新发现端口。之后仍须重新验证 BTP 和 Profile。

## 验收与证据

- Windows x64、macOS Apple Silicon、Linux x64 是 Host 验证目标。每个平台独立核对权限、USB 枚举与重连、独占冲突、能力协商、常驻 Profile 恢复、进程重启和异常退出。需要进程组支持的现场证明另行核对。
- 每个候选分别保留构建来源与产物摘要、安装证明、运行时 ZIP 摘要、会话请求与回执、清理结果。用同一运行标识关联 Host 命令、外设事件和 Central 时间线。单测、构建和离线核对不能代替 RF 证据。
- RF 验收覆盖扫描过滤、连接、发现、读写、通知、指示、取消订阅后的静默、断连与重新发现。写入核对角色、句柄、值和属性变更事件。通知送达按 Central 接收记录判定，指示的逐包确认需要独立证据。
- 重复连接、10 轮常驻生命周期和 1000 包通知长测分别记录。指示长测须先具备逐包确认依据。分批核对丢失、重复、乱序和跨批数据，分别报告 BTP 控制速率与 BLE 应用吞吐。
- 未执行项标为 `not_executed`，平台、板卡、镜像和被测实现之间不互相推定结果。发布前另查可复现构建、许可证和分发范围。夹具不替代消费者的确定性后端测试或其他蓝牙栈的专项验证。

## 历史资料

早期 Phase 0–5 使用当时的源码、传输和候选。旧报告里的 direct probe 指当时直接调用 `pybtp`。AutoPTS 适配器、`socat` 转接和旧镜像身份兼容层均已退役。下表只索引历史证据，报告内的命令、配额和平台结论仅限原记录。原 Phase 6–7 的长测与发布目标归入上节验收条件。

| 历史阶段 | 原始记录 |
|---|---|
| 方案调研与 Phase 0 | [分层调查](research/2026-09-06-btp-ble-layered-investigation.md)、[早期协议审计](research/2026-09-06-zephyr-tester-autopts-audit.md)、[日志与断言](research/2026-09-08-zephyr-tester-zero-backend-logging-assertion.md) |
| Phase 1 | [服务生命周期](research/2026-09-08-zephyr-tester-service-lifecycle-and-reset.md)、[GAP 场景](research/2026-09-08-phase1-gap-rf-smoke.md) |
| Phase 2 | [动态 GATT 审计](research/2026-09-08-autopts-zephyr-dynamic-gatt-audit.md)、[GATT 场景](research/2026-09-09-phase2-dynamic-gatt-rf.md) |
| Phase 3 | [通知与指示](research/2026-09-09-phase3-notification-indication-rf.md) |
| Phase 4 | [数据库生命周期与复位](research/2026-09-09-phase4-database-lifecycle-and-reset.md) |
| Phase 5 | [Windows Host 基线](research/2026-09-10-phase5-windows-host-baseline.md)、[跨平台配置审计](research/2026-09-10-cross-platform-source-config-audit.md) |
| Zephyr 集成 | [源码迁移](research/2026-09-11-zephyr-fork-integration.md)、[纯配置构建](research/2026-09-11-zephyr-fork-pure-configuration.md)、[历史补丁](../firmware/patches/archive/) |

[Connectivity 与 Blatann 归档](../archive/connectivity-blatann-2026-09-06/) 保留原实现、输入和当时的记录。活动代码不从归档导入或运行。删除或压缩归档须另获批准。
