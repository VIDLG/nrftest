# nrftest

`nrftest` 是一个独立、跨平台、PC 可控制的 BLE Peripheral 硬件测试夹具，用于通过真实 BLE RF 测试 BleHub Central。

## 架构

```text
外部 HIL Runner
├── nrftest Host → BTP serial → nRF52840 Peripheral
└── BleHub Central → 自己的 Central Controller
                              ↕ BLE RF
                         nRF Peripheral
```

当前主线支持两种明确的 Peripheral 硬件 profile：

- Nordic nRF52840 Dongle（PCA10059）：stock USB bootloader/USB CDC DFU 路径；
- Nordic nRF52840 DK：板载 J-Link OB SWD 烧录，通过 J-Link OB UART bridge 提供 BTP CDC transport；
- 两者都运行 `VIDLG/zephyr` fork 中固定集成 commit 的 Zephyr Bluetooth Tester/BTP Server；
- BTP over a board-specific serial transport；
- 固定 AutoPTS `pybtp` Client；
- Pixi 管理的 Windows x64、Linux x64 和 macOS Apple Silicon Host 环境；
- Just 提供稳定的 setup、build、package、flash 和硬件测试入口。

nrftest 与 BleHub 不存在仓库、代码或进程依赖，两者只通过真实 BLE RF 交互。

## 当前状态

- Phase 0–4 已完成；
- Windows x64 Phase 5 Host gate 已通过；
- Linux x64 和 macOS Apple Silicon 实机验证尚未执行；
- 当前固定 AutoPTS 的无界 teardown 风险仍待单独设计决策。

未经实机验证的平台不会标记为已支持。详细状态、架构决策和验证边界见 [`docs/PLAN.md`](docs/PLAN.md)。

## 常用入口

所有项目命令通过 Pixi 运行：

```text
pixi run just <recipe>
```

首次使用先复制并填写本机配置：

```text
nrftest.local.example.toml → nrftest.local.toml
```

常用命令：

```text
pixi run just setup
pixi run just setup-firmware
pixi run just firmware-reproduce
pixi run just host-attestation .work/attestation.json
pixi run just host-doctor
pixi run just fmt
pixi run just lint
pixi run just test
```

普通 setup、build、test、`host-attestation` 和 `host-doctor` 不会刷写设备。只有显式
`firmware-flash`、`firmware-flash-dk` 或 `firmware-provision-dk` 会执行刷写；
`host-attestation` 只通过 BTP 读取当前 installed image，driver/udev 安装由可能请求
UAC/sudo 的 `setup-platform-provisioning` 单独处理。

### Fork checkout 与 west workspace 复用

nrftest 不把 Zephyr 或 AutoPTS 作为 submodule。`upstream.lock.toml` 固定 fork
repository 和精确 commit；`nrftest.local.toml` 提供本机 checkout/workspace 路径。

`[toolchains].zephyr_root` 是唯一 canonical Zephyr fork checkout，必须匹配
`upstream.lock.toml`；`[toolchains].west_workspace` 是生成的 west workspace，保存
`.west/`、modules 和 build state，并包含一个指向 canonical checkout 的 `zephyr/`
manifest symlink，不是第二个 clone。

`source_mode=development` 用于本地调试：workspace 直接复用 `contrib/zephyr` 的 dirty
working tree，构建会保存 dirty status 和 patch，但这种产物不能 export contract 或
provision。提交 fork 并准备发布时切换 `source_mode=release`；该模式要求 Zephyr 和
AutoPTS clean、locked、可复现。`setup-upstream-sources` 只同步 manifest 声明的 modules，
已有 workspace 直接复用。普通 build/test 不会自动 reset 或刷写硬件。

PCA10059 和 DK 的构建/烧录入口保持分离，避免把 DK 错当成 dongle bootloader：

```text
pixi run just firmware-build
pixi run just firmware-package
pixi run just firmware-build-dk
pixi run just firmware-build-dk-image <image-declaration.json> <canonical-rf-profile.json>
pixi run just firmware-export-contract <manifest.json> <image-declaration.json> <canonical-rf-profile.json> <new-contract.json>
pixi run just firmware-check-contract <manifest.json> <image-declaration.json> <canonical-rf-profile.json> <contract.json>
pixi run just firmware-flash-dk <manifest.json> <hex-sha256>
pixi run just firmware-provision-dk <manifest.json> <hex-sha256> <contract.json> <new-attestation.json>
```

`firmware-flash-dk` 和 `firmware-provision-dk` 的 CLI 必须显式选择 manifest；只消费
该 manifest 同目录下固定的 `zephyr/zephyr.hex`，不会搜索首个匹配文件、猜测最新镜像或
回退到默认产物。旧内部 Python API 的默认目录仅保留兼容，公共 recipe 不再隐式选择。
`firmware-flash-dk` 只接受 DK 构建生成的 manifest、精确 SHA-256、本机配置的
`debugger_serial` 和 J-Link native library；它不会调用 nRF5 SDK DFU，也不会把返回的
`flashed_bytes` 当作 installed-image proof。普通 PCA10059 的非 attested build/package/DFU
和普通 DK transport build 保留，不属于 v2 fault identity policy。

`firmware-build-dk-image` 是 caller-owned DK attested 镜像的构建入口，不是 BleHub RF
admission：从 declaration/profile
快照生成 Kconfig，执行两遍 normalized digest 构建。每一遍都验证所有声明的 setting
显式存在于最终 `.config` 且逐项一致、binary 中嵌入的是该遍预期 digest，以及可刷 HEX
的对应地址区间与 BIN 完全一致；两遍 normalized digest 必须一致。最终 manifest 记录
从已验证配置提取的 `installed_identity` 和 settings。选定输出后、新构建尝试开始时
移除旧成功 manifest，失败后旧产物不能继续授权新候选。锁定 Zephyr Tester 缺失所需
`config`/`menuconfig` symbols 时在 Kconfig 前拒绝；digest slot 缺失或不匹配时拒绝发布。

`firmware-provision-dk` 是唯一把刷写和安装证明串起来的显式命令：刷写前先要求 attested
manifest，将精确确认的 HEX、normalized digest、manifest 身份快照与 contract 绑定；
普通或旧版无 `installed_identity` 的 manifest 必须重新构建，不能进入该入口。
然后通过 `host-attestation` 读取真实 DK 的 BTP vendor attestation，要求其与刷写前的
manifest 身份快照完全一致（包括精确有序的 11 项 capabilities），不能通过中途替换
contract 重定义成功。缺失或 dirty source audit、非当前 lock provenance 和 zero-digest
build probe 不能进入 provision。
报告保存 HEX/digest、manifest/contract 快照 hash、预期与实读身份。readback 缺失、wrong
image、wrong profile 或 capability 不符都不是成功。Host 端会按 USB identity 识别 PCA10059 `2FE3:0004` 或 DK J-Link OB `1366:1061`，
仍要求显式 serial/port 消除多板歧义。

### 声明式 multifunction fault v2 镜像

RF 消费者拥有 image declaration 与 canonical profile；nrftest 通过显式文件参数接收它们，
不导入 BleHub 源码，也不猜测相邻 checkout。通用 builder 不限制为 BleHub A/B、版本
`"2"`、精确 capability 列表或五角色布局；这些是 contract export/provision 中具名的
[`tools/blehub_fixture_policy.py`](tools/blehub_fixture_policy.py) admission。通用构建成功
不授权未知 image/family 进入 BleHub RF。该 admission 仍只维护下述 exact v2 family，
不保留 v1 read-hold/watchdog policy。普通 RF、READ/write/CCC fault 统一使用
`fixture_role="multifunction-rf"`，Central cancellation 不是固件 capability。

通用机制位于 [`tools/firmware_image.py`](tools/firmware_image.py)：保留精确字段形状、
safe Kconfig text、受支持的 DK/dongle board、安全输出目录名及 profile 身份一致性。
settings 仍必须包含下列五个已知键；两个 fault 开关可同时为 `y` 或同时为 `n`，其余
三个值固定不变。唯一可选键是 `CONFIG_BT_TESTING_ATT_FAULT_REGRESSION=n`；未知键、
非字符串、注入换行/引号、额外 identity/transport CFG 均拒绝。正式 fault renderer 会
补上 regression-off，并在两遍 resolved `.config` 中验证，不能借通用化开启 regression、
多连接、EATT 或旧 read-hold。下面的 A/B、精确有序 capabilities、fault 开启及五角色
布局属于 BleHub admission，而不是 renderer 的通用能力限制。

| 字段 | A | B |
|---|---|---|
| image_id | `nrf-multifunction-rf-v2-a` | `nrf-multifunction-rf-v2-b` |
| image_version | string `"2"` | string `"2"` |
| profile_id | `blehub-nrf52840-multifunction-v2-a` | `blehub-nrf52840-multifunction-v2-b` |

board 必须是 `nrf52840dk/nrf52840`；local name 和 service UUID 从 canonical profile
提取，不再手写第二份。BleHub admission 的五个必需 settings 必须为：

```text
CONFIG_BT_TESTING_ATT_FAULT=y
CONFIG_BTTESTER_ATT_FAULT=y
CONFIG_BTTESTER_BLEHUB_ATTESTATION=y
CONFIG_BT_MAX_CONN=1
CONFIG_BT_EATT=n
```

capabilities 必须精确按以下顺序声明，不接受子集、额外项、重复项或重排：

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
att-fault-hold-timeout-20000
```

唯一 renderer 输出全部 16 capability slots，未使用的 slots 显式为空；不截断文本。
每个 capability 名最多 32 UTF-8 bytes；image ID/version、board、profile ID、local name
五文本合计最多 320 UTF-8 bytes。设五文本总长为 T、能力数为 N、能力名总长为 S，
实际 attestation payload 必须满足 `75 + T + N + S <= 1019`（加 5-byte BTP header 后
frame 最多 1024 bytes）。声明、renderer、resolved config 复用安全机制；export/provision
另外执行具名 BleHub exact-v2 admission。所有 16 slots 都显式输出，预算不截断、不放宽。

输出隔离为 `build_dir/images/<image_id>/`，与普通 DK/dongle transport 输出分离。
两遍构建复用同一份输入快照；manifest 保留 declaration/profile 原始字节的 SHA-256、
快照路径、resolved config、生成配置及产物 hash。每个镜像使用独立临时 Kconfig staging。
防链接检查覆盖被消费/发布的固定文件及父路径，允许 Zephyr 自身生成的 syscall links。

source 必须匹配当前 `upstream.lock.toml`，且 Zephyr、West modules 和 AutoPTS 通过
clean-source 检查；没有 dirty allowlist。未忽略的 untracked 文件也会阻止构建，包括遗留
`tests/bluetooth/tester/read_hold/` harness；普通 build 不删除文件或静默忽略它们。
source audit schema 2 的逐文件 inventory、SHA-256 和归档覆盖
`tests/bluetooth/tester/`、`subsys/bluetooth/host/`、`include/zephyr/bluetooth/`，
包括实际 `att.c`、`att_fault.h/.inc` 和 host Kconfig；不再只记录 Tester 子树。
构建前检查必要 fault source 存在，两遍之间及发布前检查这些源码与 config/overlay/lock
漂移。export/provision 拒绝旧 Tester-only audit；`tester-source-*` 文件名仅沿用产物命名，
不表示 scope 仍限于 Tester。这是 scoped source inventory，不是完整 Zephyr、West modules、
SDK 或编译器实际 include/dependency closure 的归档证明，后者仍需实际构建证据。
先 review/提交真实 Zephyr v2 源码，再更新 lock 与 West completion marker，最后验证并 build；不为
尚未存在的 commit 填 pin，也不把未提交草稿当成规范构建。当前 v2 的软件 policy/单测
不证明已经完成对应的 clean build、contract export 或硬件验证。

本轮不在 build manifest 内引入 nrftest 自身 commit/hash 循环。最终 pin 经审查、候选
源码提交后，须从 committed tree 重放 tests/lint 和 A/B build/export/check；独立 receipt
记录 nrftest commit/tree、工作树状态、外部 pins、调用方输入摘要、实际命令、manifest/
artifact/contract 摘要及结果。现有 manifest 的 Zephyr source audit 不替代这个 builder
来源记录；旧 dirty-worktree 构建不能追认为新提交的 same-candidate 通过。旧 Zephyr
`82f7b2b0e63960f18fed3fff3ab376b0ef443cb9` 的 A/B 构建不证明当前 lock 中
`433a6f37340990f96f597ed2a542224ff1460c9c` 候选通过；实际构建/export 须在 main
同步 canonical 后从 committed tree 后置重放，本轮不运行真实构建、硬件或 RF。

contract exporter 要求当前 declaration/profile 与 manifest 快照一致，重新验证配置、
ELF/HEX/BIN hash、HEX/BIN 地址一致性和 normalized digest；只发布 expected build identity，
**绝不是 installed proof**。输出禁止覆盖；已有 contract 用 `firmware-check-contract` 只读校验。
换镜像必须显式 provision，再 physical assert，最后 read-only RF run；普通测试不自动刷机。

### 共享物理租约与不可变刷机快照

AutoPTS session、DK flash 和 attested provision 共用 `host/nrftest/resource_lease.py`
的 serial-based kernel lock；BleHub 直接 BTP fixture/capture/doctor/diagnostic 通过 Pixi
broker 使用同一 authority。锁文件位于 `~/.cache/nrftest/resource-locks/`，不按工作树或
VCOM 路径区分。J-Link USB/debugger serial 的十进制前导零不改变物理身份。冲突 fail fast，
不接管旧锁、不删除锁文件；进程退出释放 kernel lock。AutoPTS 全局锁保护另一种资源，仍保留。

`firmware-provision-dk` 要求 `device_serial` 与 `debugger_serial` canonical identity 一致，
持有同一租约完成 preflight → flash → physical attestation → assertion。借用租约只接受当前
进程内 active 对象，没有 CLI bypass token。刷写先将已确认的 HEX/manifest 复制到本次私有
临时目录并校验，J-Link 消费快照，不读取会被并行重建替换的 canonical HEX；报告保存原路径
和 SHA-256。快照离开 attempt scope 后销毁。

这保护协作工作流，不防御恶意 same-UID 修改或不遵守租约的外部工具。macOS/POSIX broker
readiness、EOF release、冲突和失败回收已通过软件测试；Windows descendant cleanup 尚未验证。
真实 provision/readback 和 RN same-image RF 结果分别记录在 BleHub 的测试报告，不能由
构建、contract export、单测或 J-Link 返回值推断。

### 可选 DK J-Link 开发工具（macOS，实验性）

SEGGER J-Link 软件由开发者从[官方页面](https://www.segger.com/downloads/jlink/)取得并作为 macOS PKG **显式手工安装**；它不是 Pixi 包，也不通过普通 `setup`、build、test 或 Just 自动安装。当前验证目标是 `com.segger.pkg.JLink` 收据版本 9.80、`/Applications/SEGGER/JLink_V980/JLinkExe` 及该文件的 PKG 所有权。`verify-jlink` 只读检查这些身份，不依赖 Homebrew 安装记录，不刷板：

```text
pixi run just verify-jlink
```

这里的 Pixi 只提供项目管理的 Python 和 Just；已安装的 `JLinkExe` 是独立的系统软件，不依赖 Pixi 才能运行。手工安装的 PKG 本身没有经项目记录 SHA-256 复核，因此验证收据和可执行文件**不等于**验证下载文件摘要或 DK 固件/BTP/RF。若将来重新安装，应单独核对官方发布物和许可，不能绕过签名/来源检查。

## 目录

```text
firmware/   Zephyr 板卡 config/overlay、历史 patch provenance 和 DFU package 规则
host/       nrftest Python Host API
profiles/   可复用的 Peripheral Profile JSON
tools/      setup、build、flash 和诊断工具
tests/      非硬件单元测试
docs/       计划与调查/验证报告
archive/    已退出主线的完整 Connectivity/Blatann 历史实现
```

`archive/` 中的历史结果不能证明当前 BTP 主线通过；其中第三方二进制仍归各自权利人所有，并保留来源与摘要说明。
