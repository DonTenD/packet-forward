# PacketForward (Zygisk)

`packet-forward` 是一个只做**旁路转发**的 Zygisk 模块：在《闪耀！优俊少女》（`com.bilibili.umamusu`）进程内，把 IL2CPP 网络层的**明文 msgpack 副本**通过 HTTP 转发到局域网接收端。

- 只挂 2 个函数：`Gallop.HttpHelper::CompressRequest_BUMA` / `DecompressResponse_BUMA`
- 只读：原函数照常执行，返回值原样透传
- 无 companion、无 dex、无 Java hook、无 sqlite3/LZ4、无资源/文本替换
- 不做 TLS 解密、不改包、不做事件去重

> 本项目修改目标进程的运行时代码（入口 4 字节补丁），可能被反作弊系统识别。使用风险自负。

---

## 1. 项目简介

| 项 | 值 |
|---|---|
| 模块 ID | `pf_ura_forward` |
| 目标包 | `com.bilibili.umamusu`（国服 2.0.5，arm64-v8a） |
| 版本 | `0.1.4` / `versionCode 5` |
| 运行环境 | Android + Zygisk（Root 管理器 + Zygisk Next 等） |
| 构建 ABI | `arm64-v8a`（生产）、`x86_64`（仅模拟器引导） |

能力边界：

- **会做**：捕获两个网络明文接缝、复制到内存队列、异步 POST 到接收端。
- **不会做**：保证所有事件完整送达（见 §4/§8）、解析 msgpack 业务字段、修改游戏数据、TLS MITM、去重/幂等。

---

## 2. 工作原理

```
arm64 真机：
  Zygisk 加载 zygisk/arm64-v8a.so
    → preAppSpecialize 匹配包名
    → postAppSpecialize 启动 capture 线程
    → 等待 libil2cpp.so + domain 就绪
    → 解析两个方法 → 安装 4B 入口补丁 + trampoline
    → 启动 sender 线程 → ready

x86_64 模拟器（两段式）：
  Zygisk 加载 zygisk/x86_64.so
    → setenv(PF_PKG)
    → 延迟 20 s，用 ART Runtime.load0 加载 /data/data/<pkg>/arm64-v8a.so
    → arm64 payload 的 constructor 看到 PF_PKG 后自启动
```

数据路径：

```
游戏线程 → 被 Hook 的 Compress/Decompress
            ├─ 调 orig()（trampoline 重放原指令）
            ├─ 复制明文副本
            └─ 原样返回

副本 → Ring 队列（8 × 2 MiB） → sender 线程 → HTTP/1.1 POST → 接收端
```

- 所有网络 I/O 在 sender 线程；Hook 线程只做数组校验 + `memcpy` + 入队。
- 配置在 capture 线程启动时读取一次，**不热更新**。

---

## 3. 两个 Hook 接缝与数据流

| Hook | 目标方法 | 转发内容 | 元数据 |
|---|---|---|---|
| 请求 | `CompressRequest_BUMA(Byte[])` | **入参**（压缩/加密前的明文） | 返回值帧头用于 id/frame_len |
| 响应 | `DecompressResponse_BUMA(Byte[])` | **返回值**（解密/解压后的明文） | 入参帧头用于 id/frame_len |

### 3.1 入口补丁与 trampoline

- 目标入口写入 1 条 4 字节 `B <stub>`（4 字节对齐，单次原子 store）。
- 近邻匿名页布局：
  - `+0x00`：`ldr x16, #8; br x16; <hook 地址>`
  - `+0x10`：原 4 条指令 + **单条 `B target+16`**
- 回跳 `B` 的编码/解码在写入前完成独立回验，超出 ±128 MiB 或编码失败则 fail-closed。
- 入口 stub 使用 x16（函数入口的 IP0 scratch，允许）；trampoline 回跳不再读写 x16/x17。

### 3.2 fail-closed 条件

安装前逐项检查，任一失败则不发布原函数指针、不改入口：

- 目标不在可执行段 / `target+16` 越界；
- 目标 16 字节覆盖的任一页不可读（XOM 页仅临时加 `R`，读完还原）；
- 前 4 条含 PC 相对指令（`B/BL/B.cond/CBZ/TBZ/ADR/ADRP/LDR-literal`）；
- 前 3 条出现 `RET/BR`，或出现 `BLR`/`LDRAA`/`LDRAB`/PAC/BTI/`ERET`/白名单外指令；
- 近邻页分配失败或回跳 `B` 无法编码；
- 目标页权限恢复失败（此时返回 `installed_restore_failed`，上层进入 `protection=degraded`）。

#### 双 Hook 启动门禁（`install_state.h` 的启动契约）

以上逐 Hook 的 fail-closed 只保证“单个 Hook 不装错”；**是否允许转发**另有独立门禁（实现：`jni/install_state.h` 的 `plan_init()` + `jni/main_zygisk.cpp` 的 `capture_thread`）：

| 安装结果组合 | 转发 | sender | 正常 `ready` | 日志/状态 |
|---|---|---|---|---|
| `installed` + `installed` | **开** | 启动 | 输出 | `protection=ok` |
| `installed` + `failed`（或反之） | **关** | 不启动 | **不输出** | `protection=partial … reason=partial-install` |
| 任一 `installed_degraded` | **关** | 不启动 | **不输出** | `protection=degraded … reason=page-perms` |
| `failed` + `failed` | 关（完全 idle） | 不启动 | 不输出 | 仅 `LOGE("no hook installed, idle")` |

- **部分安装不是“部分可用”**：转发是双向语义，只装上一个方向时**不开启任何转发**，并且**不得**报告 `ready`、**不得**让状态机得出 “Forwarding verified”。
- 已生效的那一侧 Hook **不卸载**：入口补丁与 trampoline 保留，回调仍先调用 `orig()` 并原样返回，对游戏行为无影响（仅不再复制/入队）。
- `installed_degraded` 一律按 `degraded` 上报；`degraded` 优先级高于 `partial`；两者互斥。

> **版本边界（重要）**：上述门禁属于 **v0.1.5**（源码 `6a90dd9c6aa0adaee323886560cb75c31fab2529`，`0.1.5` / `versionCode 6`，tag `v0.1.5`，ZIP `80578213…`），**不在**已发布的 **v0.1.4**（ZIP `caf81f94…` / ARM64 `e9dc0a88…`）中。v0.1.4 在“部分安装”时仍会按旧逻辑开启转发并输出 `protection=ok` + `ready (live=1)` —— 这是已确认缺陷 **F-01**，已在 **v0.1.5** 修复（P1.2/P1.5/P1.9/P1.9.1 一并进入）。身份、限制与差异见 `docs/STATUS.md` 与 `docs/RELEASE_NOTE_0.1.5_DRAFT.md`。

### 3.3 只读自检（`verify`）

`verify:true` 时：

- 请求：调用前后对入参做 FNV-1a，打印 `in_same=1`（真实比较）；
- 响应：调用前后对输入帧做 FNV-1a，打印 `frame_same=1`（真实比较）。

> **不再输出** 旧字段 `returned_is_orig`（那是无条件常量，B.5/F-08 已删）。
> 返回值按设计就是原函数的返回值（`return out;`），无法也不需要在日志里“再比较”一次。

这只证明 **Hook 自身没有改数据**，不等于"与不装模块逐字节一致"。

> **日志隐私（F-09）**：`evt=` 行只记元数据（方向/seq/tid/长度/入队结果/事件 id），
> **不打印 payload 前缀**（也不打印十六进制）；`VERIFY` 行只含长度与 FNV 哈希。

### 3.4 帧头识别

- 只做轻量识别：长度 ≥ 88、首字节 `Q`/`I`、88 字节全可打印；
- 取第 4..19 字节作为 id；
- **id 不是可靠配对键**，配对只能靠 FIFO/时间；`v1` 协议才带显式事件 ID。

---

## 4. 队列与投递限制

### 4.1 队列

| 项 | 值 |
|---|---|
| 槽数 | 8 |
| 单槽/单包上限 | 2 MiB |
| 静态占用 | ≈16 MiB |
| 生产者 | 游戏线程（请求/响应可能不同线程） |
| 消费者 | 单 sender 线程 |
| 满策略 | **拒绝新包**（drop-new） |
| 生产者竞争 | try-lock 失败即丢新包，不阻塞 |

### 4.2 会丢什么

| 情况 | 结果 |
|---|---|
| 单包 > 2 MiB | `too_big`，整条丢弃 |
| 队列已满（8 条） | `full`，丢新包 |
| 另一生产者持锁 | `contended`，丢新包 |
| 明文 > `maxBytes`（默认 8 MiB） | **静默丢弃**（无计数、无日志） |
| 数组头/长度/跨度异常 | 拒绝，日志限频 |

- 丢弃只影响**转发副本**，不影响游戏自身网络请求/响应。
- 不对已入队事件做覆盖/淘汰；不存在半条/撕裂数据。
- **不保证事件完整**：接收端可能出现缺口；`ura` 协议不携带生产者 seq，接收端无法从数据流发现缺口。

### 4.3 投递语义

| 结果 | 是否重试 |
|---|---|
| 收到 HTTP 2xx | 否（成功） |
| 连接失败 / **连请求头都未发出**（`bytes_sent==0`） | 重试 **1 次** |
| 等待响应超时 / 连接重置 / 响应非法 / 发送中途失败（`bytes_sent>0`） | **不重试**（可能已送达） |
| 地址不是数字 IP（`dns_failed`） | 不重试 |
| URL 非法（`bad_url`） | **重试 1 次**（已知问题 Q-06，未修复） |

> `bytes_sent` 统计的是**已交给内核的完整请求字节（请求头 + 正文）**，不是仅正文；
> 因此“重试”的充要条件是连接未建立或一个**请求字节**都未发出，而非“正文未发出”。

- 语义：**只有能证明未送达时才 at-least-once，其余 at-most-once**；**不是 exactly-once**。
- 重试间隔 100 ms。
- 每 20 个已处理事件输出一次 `stats`；drop 计数只在 logcat，`pf.log` 不含 drop。

---

## 5. 安装与配置

### 5.1 前提

- arm64-v8a 游戏进程；
- Zygisk 环境（本仓库只在 APatch + Zygisk Next 上完成 0.1.4 安装/冒烟）；
- 接收端能监听 `POST /notify/request` 与 `POST /notify/response`（`application/x-msgpack`）。

### 5.2 安装

```bash
# APatch
adb push pf-0.1.4.zip /data/local/tmp/pf.zip
adb shell "su -c '/data/adb/ap/bin/apd module install /data/local/tmp/pf.zip'"
adb shell "su -c '/data/adb/ap/bin/apd soft-reboot'"

# KernelSU（当前候选未验证，仅给出等价命令）
adb shell "su -c '/data/adb/ksu/bin/ksud module install /data/local/tmp/pf.zip'"
adb shell "su -c '/data/adb/ksu/bin/ksud soft-reboot'"
```

- 必须用管理器 CLI 安装；手建 `/data/adb/modules/<id>` 不会被 Zygisk 接管。
- 安装后必须重启/软重启，合并 `modules_update`。

### 5.3 配置模型

```
WebUI / backend.sh save
   → canonical: /data/adb/pf_ura_forward/config.json (0700/0600)
   → mirror:    /sdcard/Android/data/<pkg>/pf.json (0644)
   → 游戏进程启动时读取 mirror（只读一次）
```

- 游戏进程读不到 `/data/adb`（SELinux），所以实际生效的是 mirror。
- `notifier.txt` 只是 `service.sh` 的输入；仅当 canonical 不存在时做一次性迁移。
- 更高优先级的 `/data/data/<pkg>/files/pf.json` 会遮蔽 mirror（WebUI 显示 Blocked，但不会删除它）。

配置示例（使用 RFC 5737 保留地址，仅作格式示例）：

```json
{
  "enable": true,
  "packetNotifier": "http://192.0.2.10:4693",
  "protocol": "ura",
  "requests": true,
  "responses": true,
  "maxBytes": 8388608,
  "timeoutMs": 3000,
  "logFirst": 8,
  "verify": false
}
```

> WebUI 输入框中的 `192.168.1.10` 仅为**占位示例**（不是默认接收端）。模块默认 `enable=false`、`packetNotifier` 为空；未配置时不会向任何地址发送数据。请替换为自己的接收端 LAN IPv4。

| 键 | 说明 |
|---|---|
| `enable` | 关闭时模块完全惰性 |
| `packetNotifier` | **只接受数字 IP**：IPv4 或 `[IPv6]:port`；域名会在请求期 `dns_failed` |
| `protocol` | `ura`（裸 msgpack）/ `v1`（带 `X-Cap-*` 头） |
| `maxBytes` | 第二道闸门（先命中 2 MiB 槽位）。**缺失** → 默认 `8388608`；**显式 `0` → 禁止转发**（保留 0，不会换成默认值）；`1..8388608` → 原值；`> 8388608` → 钳制 `8388608`；负数/非数字/超出 int64 → **整份配置无效**（idle） |
| `timeoutMs` | **单次请求总预算**：`0` 按 1 ms；负数/非数字回落默认 `5000`；超过 `60000` 钳制为 `60000` |
| `logFirst` | 前 N 条**事件元数据**日志（默认 8，上限 64，0 关闭；不含 payload） |
| `verify` | 只读自检（逐事件日志 + FNV，有额外成本） |

> `queueDepth` 仅为兼容字段，**不生效**；队列容量固定为 8。
> **配置边界**：`pf.json` 超过 **128 KiB** 时**整份判定无效**（静默截断已被禁止）：模块保持 idle（不装 Hook、不转发），logcat 打印 `config rejected (config-too-large)`。`packetNotifier` 只允许可打印 ASCII——含控制字符或空格会被判为无效并清空（`config rejected (notifier-charset)`）。`maxBytes` 为负数/非数字/超出 int64 时同样整份无效（`config rejected (max-bytes-invalid)`）；而 `maxBytes: 0` 是**有效值**：模块照常装 Hook 并输出 `ready`，但**不转发任何 payload**。

### 5.4 命令行配置

```bash
su -c 'sh /data/adb/modules/pf_ura_forward/backend.sh get'
su -c 'sh /data/adb/modules/pf_ura_forward/backend.sh save <PC_IP> 4693'
su -c 'sh /data/adb/modules/pf_ura_forward/backend.sh reset'
su -c 'sh /data/adb/modules/pf_ura_forward/backend.sh status'
```

退出码：`0` 成功 / `2` 参数非法 / `3` 写失败 / `4` 校验失败 / `5` 内部错误。

### 5.5 WebUI

- KernelSU / APatch：管理器 → 模块 → WebUI；
- Magisk：无原生 WebUI，需要第三方宿主（如 KsuWebUIStandalone），未随本仓库提供；
- 页面写操作只经 `backend.sh`，不直接改文件。

### 5.6 生效时间

| 修改 | 生效 |
|---|---|
| mirror `pf.json` | 重启游戏 |
| `/data/data/<pkg>/files/pf.json` | 重启游戏（优先级更高） |
| `notifier.txt` | 重启手机 / 手动跑 `service.sh` |
| `disable` 文件 | zygote 重启 |

### 5.7 接收端

本仓库仅包含一个**最小参考接收端** `tools/receiver.mjs`（Node，URA 兼容；用法 `node packet-forward/tools/receiver.mjs [port]`，默认端口 4693，监听 `0.0.0.0`）。落盘目录是**相对进程当前工作目录**的 `packet-forward/captures/`（脚本内固定写相对路径、**不**解析脚本自身位置）：按上述用法从仓库的**父目录**启动时，文件才落在本仓库的 `captures/`；从其它目录启动则会在那里新建 `<当前目录>/packet-forward/captures/`。每条报文存为 `<序号>-<req|resp|other>.msgpack`，并向前述目录的 `index.log` 追加“方法/URL/字节数/pair-id + 前 48 B 十六进制 + 前 64 B 可打印字符 + 全部请求头”，同时打印到 stdout。生产环境请自行替换。生产部署的接收端需自行提供，监听：

- `POST /notify/request`
- `POST /notify/response`
- `Content-Type: application/x-msgpack`

body 为明文 msgpack；返回任意 2xx 即视为投递成功。

### 5.8 卸载

```bash
adb shell "su -c '/data/adb/ap/bin/apd module uninstall pf_ura_forward'"
adb shell "su -c '/data/adb/ap/bin/apd soft-reboot'"
```

`uninstall.sh` 只打印保留项，不删除 canonical/mirror/遮蔽文件。

---

## 6. 构建

### 6.1 要求

| 项 | 要求 |
|---|---|
| NDK | r30（或其他支持 C++17 的 NDK；路径自定） |
| 7-Zip | 仅打包 ZIP 时需要 |
| adb | 仅安装/排障时需要 |

### 6.2 构建

在仓库根目录（`packet-forward/`）执行：

```bash
"$NDK/ndk-build.cmd" -j4        # Windows
# 或 "$NDK/ndk-build" -j4       # Linux/macOS
```

- `APP_ABI := arm64-v8a x86_64`
- `APP_PLATFORM := android-24`
- `-std=c++17 -fno-exceptions -fno-rtti -fvisibility=hidden -O2`
- `-Wl,-z,max-page-size=16384`（16 KB 页对齐）

产物：

```
libs/arm64-v8a/libpf.so          # 生产模块
libs/x86_64/libpf_boot.so        # 模拟器引导入口
```

### 6.3 打包

```bash
cp libs/arm64-v8a/libpf.so    dist/zygisk/arm64-v8a.so
cp libs/x86_64/libpf_boot.so  dist/zygisk/x86_64.so
(cd dist && 7z a -tzip ../pf-0.1.4.zip .)
```

ZIP 根目录应为模块布局：`module.prop`、`service.sh`、`backend.sh`、`action.sh`、`uninstall.sh`、`notifier.txt`、`webroot/`、`zygisk/`。

### 6.4 测试

主机侧测试源码与脚本**随本仓库公开**（`tests/` 下的 `.cpp`/`.h`/`.mjs`/`.sh`），用系统 `g++`/`clang++` 或 `sh` 直接编译执行，无构建系统依赖；运行产物（`*.log`、`*.txt`、`.sandbox*` 沙箱）**不公开**，由 `.gitignore` 排除。设备侧测试需自备 arm64 设备与 NDK 手工编译（见各文件头注释）。

### 6.5 独立构建边界

- **构建**只依赖 NDK；`Android.mk` 的源码全部在 `jni/` 内。
- **打包**只依赖 7-Zip 与 `dist/`。
- 本仓库包含**生产构建与运行所需文件**，以及**已批准的测试源码、测试脚本与开发工具**；`docs/`、审计报告、抓包、运行日志、设备配置均不公开。
- `tools/` 公开 `receiver.mjs`（参考接收端）与 `verify-readonly.sh`（判定 Hook 是否改动了输入/帧的自检脚本；**所谓“只读”指被验证的 Hook 不改 payload，不是脚本本身无副作用**）：`--check-log <file>` 为纯离线判定（只读给定日志，无副作用）；不带参数时走**设备流程且会改动环境**——改写 `work/temp/pf.json`（置 `verify=true`、`logFirst=4`）、`adb push` 到 `/data/local/tmp/pf.json`（并 `chmod 0644`）、`adb logcat -c` **清空设备日志缓冲**、`am force-stop` 后冷启动游戏并等待约 70 s，主机侧还会建临时日志文件后删除；退出码 0/1/2。`tools/deploy.sh` 因已知缺陷（F-03）**不随仓库公开**，安装/配置请按 §5 手工执行。

### 6.6 修改目标包名（非默认场景）

当前只支持 `com.bilibili.umamusu`。若需改包名，必须同时修改 **8 个源文件（共 10 处）** 并重新构建；另需处理 **2 个预构建二进制内的字符串**（重新构建后自动更新，**不要**手改 `.so`）：

| 文件 | 位置 | 作用 |
|---|---|---|
| `jni/main_zygisk.cpp` | `:46` `kPackages[]` | 真机 Zygisk 路径的包名匹配 |
| `jni/main_zygisk.cpp` | `:152` `flog()` 默认日志路径 | `/data/data/<pkg>/files/pf.log` 兜底 |
| `jni/boot_x86_64.cpp` | `:38` `kPackages[]` | x86_64 引导入口匹配 |
| `jni/config.h` | `:136` `pk` 兜底默认值 | 配置路径模板的 pkg 参数 |
| `dist/service.sh` | `:21` `PKG=${PF_PKG:-…}` | 开机同步 / 镜像 / payload 路径 |
| `dist/backend.sh` | `:23` `PF_PKG=${PF_PKG:-…}` | WebUI 后端默认包名 |
| `dist/uninstall.sh` | `:15` `PKG=…`（另 `:12` 帮助文本路径） | 卸载提示 |
| `dist/action.sh` | `:57` 帮助文本路径 | 手工配置指引 |
| `dist/webroot/index.html` | `:46` 遮蔽配置路径展示 | 页面提示 |

- **2 处二进制字符串**：`zygisk/arm64-v8a.so` 与 `zygisk/x86_64.so` 各内嵌 1 处包名字符串（来自上述 `kPackages` / 兜底常量）。
- `dist/webroot/app.js` **不含**包名（全部由后端返回值驱动）。
- 行号基于工作区 commit `ccd8d4b`；修改包名时请同步更新本节。

---

## 7. 已验证设备与兼容性

### 7.1 当前 0.1.4 候选（本轮实测）

| 项 | 结果 |
|---|---|
| 设备 | Redmi K30 Pro Zoom Edition（Android 17 / API 37 / arm64-v8a） |
| Root/Zygisk | APatch（`apd 11307`）+ Zygisk Next |
| 游戏 | `com.bilibili.umamusu` 2.0.5（11220） |
| 安装 | `apd module install` + `soft-reboot`；live 版本 0.1.4/5 |
| Hook | 双 Hook，RVA `0x2e717f4` / `0x2e722cc`；`patch=4B`、`perms=r-xp`、`restore=1` |
| 转发 | 16 POST（8 请求 + 8 响应）全部 HTTP 200；最大 1,358,248 B |
| 稳定性 | 0 崩溃、0 ANR |

### 7.2 历史/其他环境

| 环境 | 结论 |
|---|---|
| MuMu 12 / Android 15 / x86_64 + ARM 翻译（`libnb`） | 0.1.3 构建端到端 PASS；**当前 0.1.4 候选未在模拟器复跑** |
| KernelSU 系（SukiSU Ultra）/ Xiaomi Pad 6 Pro / Android 17 | **0.1.0 构建**有 WebUI/安装证据；当前候选未验证 |
| KernelSU + Zygisk Next（KernelSU 系设备） | **0.1.0 构建**有安装验收；当前候选未验证 |
| Magisk | 仅契约级；当前候选运行态未验证 |

### 7.3 未验证（不得视为兼容）

- Android 13/14、其他 ROM/厂商内核；
- 16 KB 页设备、BTI/PAC 启用环境、MTE；
- 32 位（x86 / armeabi-v7a）——未构建、不支持；
- 当前候选在 KernelSU/Magisk/模拟器上的组合；
- 其他游戏版本/ABI、长时间 soak、跨核 I-cache 压力；
- DNS 域名配置（明确不支持）。

---

## 8. 已知风险与限制

| 编号 | 风险 | 影响 | 状态 |
|---|---|---|---|
| Q-06 | `bad_url` 仍会重试 1 次（+100 ms、2 条日志） | 仅手改非法配置可触发；不影响游戏网络 | **OPEN（未修复）**；0.1.4 以已知限制提供 |
| H-03 | 跨 PE I-cache / 远端 CS 未显式执行 | 极端情况漏一次 Hook；不崩溃、不混合指令 | 未关闭；无跨核统计实验 |
| L-01 | `Runtime.load0` 按实例方法调用 | 其他 ART/ROM 可能静默加载失败 | 仅两个环境验证 |
| L-02 | x86_64 loader 固定 20 s | 模拟器启动早期流量可能遗漏 | 仅模拟器路径 |
| Q-01 | 队列满/竞争/超大包/超 `maxBytes` 丢副本；drop 指标不完整 | 接收端事件不完整；不影响游戏 | 设计取舍 |
| Q-03 F-4 | `verify=true` 每 Hook 1 条日志 + 全量 FNV | 诊断模式额外成本 | 非默认配置 |
| Q-05/B-4 | 只支持数字 IP；配置预检仍放行手填域名 | 域名配置会先装 Hook、后逐事件失败 | 已知限制 |
| H-02-4 | BTI/PAC 未启用、未验证 | 未来启用 BTI 需重评入口 stub | 未验证 |
| H-04 | 真实厂商 XOM 未覆盖 | 特定 ROM 可能拒绝挂载（fail-closed） | 已知缺口 |
| S-1 | 20 次带模块冷启动中 1 次崩溃，PC 在第三方模块内 | 跨模块启动稳定性未定论 | 披露；建议单模块环境观察 |

其他明确限制：

- **不保证事件完整送达**，也不是 exactly-once；
- 不做 TLS；`https://` 会被拒绝；
- 不实现 unhook；trampoline 页不释放；
- 不保证所有 ROM/内核/页大小兼容；
- Hook 修改运行时代码，存在被反作弊识别的风险。

---

## 9. 版本信息与 Release

| 项 | 值 |
|---|---|
| 版本 | `0.1.4` / `versionCode 5` |
| ZIP | `pf-0.1.4.zip`，128,251 B |
| ZIP SHA-256 | `caf81f94b6beb1b945d15fdcb26e73071976ab2c723e74ffad91634a85677683` |
| ARM64 payload | 201,400 B / `e9dc0a88aa7b6e9d828a799ab3e8e648001c4ea75cc180b57a27285931e53551` |
| x86_64 loader | 85,152 B / `be907f2338e51ee58d289f556c3f9409ddb8fc55774d13e4bd08501212a3236f` |
| 回滚目标 | `pf-0.1.3.zip`，128,251 B / `2a1b0a1002c7ea611cb86e1501351619bfb34657f13038acdc0ba05be91920de` |

> **Release 状态**：v0.1.4 已正式发布。
> Release 页面：<https://github.com/DonTenD/packet-forward/releases/tag/v0.1.4>
> 下载 `pf-0.1.4.zip`（128,251 B），请用上表完整 SHA-256 校验。
> 不要用版本号或文件大小作为唯一身份；同一版本可能存在多个不同哈希的历史 ZIP。

> **身份权威**：上表为正式发布身份摘要；项目内唯一权威表为工作区 `docs/STATUS.md`（`docs/` 不在本 Git 仓库内）。tag / commit / 资产三者的核实记录见 `docs/audit/PHASE0_1_REMOTE_RELEASE_IDENTITY.md`。
> **本地同名文件警告**：工作区可能存在另一个同名 `pf-0.1.4.zip`（**128,657 B / `7adced4de11ca842e110e04d365f74803b3bc6a1ec396ef69cae37c6fb31d159`**，含未发布的 F-01 修复）。它**不是** Release 资产，**不得**用于校验、分发或代表 v0.1.4。
> **F-01 披露**：正式 v0.1.4 不包含 F-01（双 Hook 启动门禁）。其行为与修复后源码的差异见 §3.2「版本边界」。
