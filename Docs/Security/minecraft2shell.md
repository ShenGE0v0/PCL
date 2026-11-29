# Minecraft2Shell 漏洞确认报告与修复方案

> 版本：2026-11-29 第二版（第一版经独立审查后修正了 maxp/glyf 字段偏移、变体轰炸误杀、VB 目标框架兼容性、玩家指引等 6 项阻塞问题）
> 适用对象：PCL（Plain Craft Launcher 2）维护者与使用者
> 配套代码：[ModM2sGuard.vb](../../Plain%20Craft%20Launcher%202/Modules/Security/ModM2sGuard.vb)

---

## 0. 一页结论

| 问题 | 答案 |
| --- | --- |
| 漏洞是否真实存在 | **是**。有完整技术 writeup 与可下载 PoC，资源包 SHA-1 与作者声明一致 |
| 攻击面 | Minecraft Java 版 **Windows x64 客户端**，经服务器资源包投递特制 TrueType 字体 |
| 是否需要交互 | **需要**。玩家必须接受资源包（默认即为询问），或手动启用恶意材质包 |
| PCL 本身会中招吗 | **不会**。PCL 是 .NET WPF 启动器，不解析 TTF hinting 字节码。风险在它启动的游戏进程 |
| 官方修了吗 | **26.x 已修**（2026-11-27 重发 26.3 元数据，字体库换成自带 FreeType 2.15.0 的 fork）<br>**1.20.5 ~ 1.21.11 未修**，仍捆绑 FreeType 2.13.2 |
| PCL 该做什么 | 1) 依赖体检，识别仍指向旧字体库的实例；2) 资源包静态扫描；3) 下载/导入环节提示 |
| 本仓库已落地 | `Modules/Security/ModM2sGuard.vb`：三层静态解析，net48 目标 0 警告 0 错误，已通过误报基准与边界场景测试 |

---

## 1. 漏洞档案

| 字段 | 内容 |
| --- | --- |
| 名称 | Minecraft2Shell |
| 披露 | 2026-11-22，GitHub 用户 `bikini` 公开 PoC；11-24 起被多家媒体报道 |
| 类型 | 远程代码执行（原生堆越界写 → 控制流劫持 → ROP） |
| 根因 | FreeType `src/truetype/ttinterp.c` 的 `Ins_SHZ` 按 zone 的"表观点数"迭代，未校验物理点缓冲的分配边界 |
| 触发指令 | TrueType 字节码 `SHZ`（0x36），配合 `IDEF`（0x89）自定义指令语义 |
| 载荷形态 | 单一资源包：144 个 TTF + 144 个 JSON font provider |
| 需要的交互 | 接受资源包 |
| 影响版本 | 1.20.5 ~ 1.21.11、26.1 ~ 26.4 快照；1.20.4 及更早、基岩版不受影响 |
| 官方修复 | 26.x：`lwjgl-freetype:3.4.3` → `3.4.3-mojang-2.15.0`（FreeType 2.15.0）<br>1.20.5 ~ 1.21.11：**无** |
| 社区缓解 | `m2sfix` 1.0.0（Java agent / mod，关闭字体 hinting） |

---

## 2. 技术原理（据公开 writeup 归纳）

1. **堆排布**：构造复合字形的 hinting，使嵌套 component 的 zone `cur` 落在点缓冲 `P + 0x208`，表观 66 点；`Ins_SHZ` 以 `+0x80` 位移扫过 `P + 0x410`，越过 `P + 0x340` 的分配边界，命中紧随其后的 832 字节 `TT_ExecContextRec`（`P + 0x350`）。
2. **错误分发劫持**：扫写把 `context.error` 改成 FreeType 的 `Invalid_Opcode` 值，解释器据此去查字体自定义的 `IDEF`（opcode `0x36`），进入**字体自己提供的恢复程序**；同一笔画里再把 `zp2.cur` 偏移 `+0x80`，让后续点操作变成对 context 内存的读写。
3. **字节码回读与修复**：`GC` 读出被改写的回调指针与指令指针高低 32 位，`SHPIX` 修复堆头和必需字段，规避 ASLR。
4. **ROP 落地**：字体声明 `maxp.maxStackElements = 8192`，FreeType 按 `stackSize = maxStack + max(maxStack/2,128)` 分配 VM 栈；字节码在 `exec->stack + 0x7000` 写入 ROP 链，最后用 `SCFS` 把解释器回调改成 `pop rsp; ret` gadget，栈枢轴进入 ROP。`WS` 写入的持久存储由 `maxp.maxStorage = 16384` 支撑。
5. **API 调用**：链上依次 `GetModuleHandleExW` → `GetProcAddress` → `WinExec("calc.exe")` → `ExitProcess`，只用模块内既有代码与 IAT，不落可执行堆、不注入 shellcode。

投递侧：`server.properties` 提供 `resource-pack` / `resource-pack-sha1` / `require-resource-pack=true`，进服后由 `title ... actionbar` 依次发送 `F`、`A` 触发对应字形加载。

---

## 3. 本地实测

以下均在本机复现，非转述二手结论。

### 3.1 样本校验

```
resource-pack.zip  319477 字节
SHA-1 = f2e2859318152e32fc331d2291c2ec40ffb3c372   ← 与作者 README 声明一致
289 个条目 = pack.mcmeta + 144 × deferred-NNN.json + 144 × deferred-NNN.ttf
```

`deferred-000.json` 确认 `space` provider 在前（给 `A`/`F`/`G` advance 64.0）、`ttf` provider 在后，与 writeup 一致。

### 3.2 恶意字体画像（maxp / glyf 按 OpenType 规范字段偏移读取）

对 144 个 TTF 逐个静态解析，结果完全一致：

| maxp 字段（偏移） | 值 | 正常字体对照 |
| --- | --- | --- |
| `numGlyphs` @4 | 9 | 154 ~ 5395 |
| `maxZones` @14 | 2 | 2 |
| **`maxStorage` @18** | **16384** | 47 ~ 64 |
| `maxFunctionDefs` @20 | 0 | 0 ~ 180 |
| **`maxInstructionDefs` @22** | **1** | 全为 0 |
| **`maxStackElements` @24** | **8192** | 913 ~ 3201 |
| `maxSizeOfInstructions` @26 | 10426 | 6303 等 |
| `fpgm` 表长度 | 10426 | 0 ~ 4124 |
| `prep` 表长度 | 4 | 4 ~ 25 |

`glyf` 内实际指令 **57 字节**，其中 **2 个复合字形携带指令**（51 字节与 1 字节），2 个简单字形各带 4 / 1 字节。复合字形正是 writeup 所述的 SHZ 载体。

三个最强判据全部落在恶意样本上、正常字体无一命中：`maxInstructionDefs=1`（正常恒为 0）、`maxStorage=16384`（正常 < 100）、`maxStackElements=8192`（正常 < 3300）。

### 3.3 三个 FreeType 构建对照

| 来源 | 坐标 | DLL 文件版本 | 大小 |
| --- | --- | --- | --- |
| 1.20.5 ~ 1.21.11 | `lwjgl-freetype:3.3.3` | **2.13.2** | 2,091,008 |
| LWJGL 上游 | `lwjgl-freetype:3.4.3` | **2.14.3** | 2,348,544 |
| Mojang fork | `lwjgl-freetype:3.4.3-mojang-2.15.0` | **2.15.0** | 2,415,608 |

三方二进制互不相同（SHA-256 全异），Mojang 的 fork 不是简单重打包。

### 3.4 修复落地的时间线

同一份 `26.3` 版本元数据，在两次抓取之间发生了变化：

| 抓取时刻 | 元数据 SHA-1 | `time` 字段 | lwjgl-freetype 坐标 |
| --- | --- | --- | --- |
| 11-29 16:41 | `ead839cb…` | 2026-09-15 | `3.4.3`（FreeType **2.14.3**）|
| 11-29 16:52 | `daeed026…` | **2026-11-27 14:59** | `3.4.3-mojang-2.15.0`（**2.15.0**）|

`client.jar` 的 SHA-1 在两份元数据中完全相同（`e877b6a0…`）——**官方修复完全发生在 natives 库层，游戏代码未变**。
`26.4-pre-2`（11-27 发布）也使用同一份 2.15.0 natives，SHA-1 一致。

### 3.5 动态复现：仅记录观察，未完成归因

在独立进程中用 ctypes 把 144 个字体依次喂给上述两版 DLL（开启 / 关闭 `FT_LOAD_NO_HINTING` 对照），**未观察到** `calc.exe` 启动或进程崩溃。

**这不足以证明"换宿主即失效"**。该脚本只统计了 `calc.exe` 数量与 `FT_Load_Glyph` 返回码，缺少以下证据：是否真的走到 `Ins_SHZ` 分支、`TT_ExecContextRec` 与点缓冲的实际相邻关系、越界是否发生但未形成可用链。作者本人也只声称该 PoC 针对特定构建，未声称通用于其它 FreeType 构建。

因此对该观察的定位是：**未复现，原因未定**。它既不能证明 DLL 已修复，也不能证明 DLL 有漏洞——判定应依赖 3.3 / 3.4 的版本事实，而非此阴性结果。

---

## 4. 影响矩阵

| Minecraft | freetype 坐标 | 实际 FreeType | 官方修复 | 建议 |
| --- | --- | --- | --- | --- |
| ≤ 1.20.4 | 无该依赖 | — | — | 不受影响 |
| 1.20.5 ~ 1.21.11 | `3.3.3` | 2.13.2 | **无** | 必须本地缓解 |
| 26.1 ~ 26.2 | `3.4.1-mojang-2.15.0.3` | 2.15.0 | 已含 | 安全 |
| 26.3（旧元数据） | `3.4.3` | 2.14.3 | 被替换 | 刷新元数据后重装 |
| 26.3（11-27 后元数据） | `3.4.3-mojang-2.15.0` | 2.15.0 | 已含 | 安全 |
| 26.4 快照 | 同 26.3 新元数据 | 2.15.0 | 已含 | 安全 |
| 基岩版 | — | — | — | 不受影响 |

---

## 5. 修复方案

### 5.1 玩家侧

1. **拿到修复后的版本元数据**。PCL 的「补全文件」按当前实例的 JSON 补库（`DlClientFix` → `McLibNetFilesFromInstance`），**不会重新抓取 manifest**，所以对已装好的旧实例无效。可行做法：
   - 先在版本列表里刷新一次，确认该版本仍存在，再在 PCL 里重新安装它（若提示已存在，先删除该版本目录再装）；
   - 安装流程并非每次都强制重抓：`ModDownload` 在版本列表已缓存该 ID 时会直接复用缓存 URL，所以**刷新列表是必要前置**；
   - 或改用官方启动器；
   - 删除实例目录前先备份存档与实例配置；不要手动删除 `libraries/` 共享目录——其它版本也在用。
2. **收口资源包授权**：多人游戏列表 → 编辑服务器 → 「服务器资源包」设为 **提示** 或 **禁用**。重点检查那些曾被点过"允许"的服务器。
3. **不手动安装来路不明的材质包 / 整合包**，尤其是含自定义字体的（`assets/*/font/*.ttf`）。
4. **旧版本用户**（1.20.5 ~ 1.21.11，官方不修）：装社区 `m2sfix`（关闭 hinting），并坚持第 2、3 条。
5. 已经点过"允许"的陌生服务器：按可疑处置——查开机启动项、临时目录可执行文件；有异常立即断网取证。

### 5.2 服主侧

1. `server.properties`：`require-resource-pack=false`；不给自己都不确定来源的 `resource-pack`。
2. 用带资源包扫描的防护插件，例如 BotchedGuard 0.8.0 的 `crash.resource-pack-scanner`（检测带 hinting 程序的 TTF、损坏字体表、zip 炸弹，默认 warn，可设 block）。
3. 正常材质包几乎不需要自定义 TTF，别把自家包做成"字体游戏"。

### 5.3 PCL 侧

三层防线，位于 [ModM2sGuard.vb](../../Plain%20Craft%20Launcher%202/Modules/Security/ModM2sGuard.vb)：

| 层 | 函数 | 作用 |
| --- | --- | --- |
| 依赖体检 | `M2sAuditLibs(json, librariesRoot, arch)` | 解析 `libraries` 判断 freetype 是否已含修复。三态 `Safe/Unsafe/Unknown` |
| 资源包扫描 | `M2sScanPack(zip)` / `M2sScanFolder(dir)` | 静态解析包内全部字体；带解压预算（单文件 32 MB、单包 256 MB、4096 条目），单条失败不影响其余 |
| 单字体画像 | `M2sScanFont(bytes)` | 纯字节解析，不调用 FreeType |

**依赖体检的判定纪律**：只有确证安全才返回 `Safe`，其余一律 `Unknown`。

- 规则语义逐行对齐 `ModMinecraft.McJsonRuleCheck`：`os.name`、`os.version` 正则、`os.arch`、`features.is_demo_user`、`features.quick_play` 全部参与判定。**偏离任何一条都会让 `disallow` 过度生效，把启动器实际会加载的旧库排除掉，反而误判成"不受影响"**
- 只评估带 Windows natives 的条目；若清单里只有纯 Java 绑定（不含 DLL），返回 `Unknown` 而非猜测
- classifier 选择对齐 PCL：`natives.windows` 的**原始值**优先作为 `downloads.classifiers` 的键，原样键不存在时才展开 `${arch}`
- 按当前架构只取 `:natives-windows` 或 `:natives-windows-arm64`
- **坐标里的 `-mojang-` 只作线索，不作结论**：必须从本地 natives jar 解出 `freetype.dll` 读出真实 FileVersion 才能定性
- 多条 freetype 依赖时逐条评估，取最不利结论；对外暴露的 `Coordinate` / `NativesJar` / `DllVersion` 绑定到**决定整体状态的那一条**，避免出现"整体 Unsafe 却显示 2.15.0"
- 含 `inheritsFrom` 的原始 JSON 视为未合并，直接返回 `Unknown`

实测（fixtures 覆盖真实 jar 与伪造用例）：

```
上游 3.4.3（真实文件）              Unsafe   dll=2.14.3
mojang-2.15.0（真实文件）           Safe     dll=2.15.0
伪造 mojang 名但实为 2.13.2          Unsafe   dll=2.13.2    ← 不再被名字骗过
旧库 + features.is_demo_user disallow  Unsafe   dll=2.13.2    ← disallow 不匹配，库仍加载
旧库 + os.version:^0$ disallow         Unsafe   dll=2.13.2    ← 版本正则不匹配，库仍加载
旧库 + quick_play disallow             Unsafe   dll=2.13.2
修复条在前、旧条在后                  Unsafe   dll=2.13.2    ← 顶层字段绑定到旧条
旧条在前、修复条在后                  Unsafe   dll=2.13.2
classifier 原样键=旧、展开键=新        Unsafe   dll=2.13.2    ← 对齐 PCL 取键
rules 禁用修复坐标，旧坐标胜出          Unsafe   dll=2.13.2
仅 allow linux 的条目被排除            Unsafe   dll=2.13.2
仅纯 Java 绑定（无 native）           Unknown  —            ← 不再猜测
含 inheritsFrom 未合并                Unknown  —
JAR 缺失 / JAR 损坏 / path 越界       Unknown  —
空 name / 空 libraries / 坏 JSON / 裸数组 / 无效成员   Unknown
MC 26.3（新元数据）                 Safe     dll=2.15.0
MC 1.21.10                         Unsafe   dll=2.13.2
MC 1.20.4                          Safe     —（无该依赖）
```

**评分模型**（针对"是否为了原生内存操控而搭建 hinting 结构"，而非"有没有 hinting"）：

| 信号 | 分值 |
| --- | --- |
| 存在任意 hinting 字节码（仅前提） | +10 |
| `maxInstructionDefs > 0`（正常字体恒为 0） | +40 |
| `maxStorage ≥ 4096`（正常 < 100） | +25 |
| `maxStackElements ≥ 4096`（正常 < 3300） | +25 |
| `numGlyphs ≤ 64` 但 `fpgm ≥ 1024` | +25 |
| `fpgm / numGlyphs ≥ 200` 且 `fpgm ≥ 512` | +20 |
| `maxSizeOfInstructions` 与实际指令字节矛盾 | +10 |
| `maxZones > 2` | +10 |

总分封顶 100。`≥100` → **Malicious**，`≥50` → **Dangerous**，`≥15` → **Suspicious**，其余 **Clean**。
只有 Malicious / Dangerous 会置 `Blocking`；「同尺寸变体 ≥8」仅作标注（`VariantBurst`），**不单独触发拦截**。

**实测表现**（net48 编译产物）：

```
PoC 资源包          144/144 Malicious（100 分）  blocking=True   burst=True
consola.ttf         10 分 Clean   stack=3201  storage=47   instDef=0
arial.ttf           10 分 Clean   stack=1303  storage=64   instDef=0
times.ttf           10 分 Clean   stack=1513  storage=64   instDef=0
segoeui/tahoma/verdana/georgia/cour/micross   均 10 分 Clean
PCL 自带 Font.ttf    0 分 Clean   stack=0     storage=0    instDef=0
8 份相同合法字体     0 分 Clean   blocking=False  burst=True
```

边界场景：

```
截断/垃圾/全零 TTF   解析失败但不影响其余条目，不阻断
缺失/损坏 JSON       依赖体检返回 Unknown，safe=False
path 含 ../../ 的条目 路径被拒绝，不读取库目录之外的文件
```

**建议接入点**（本仓库只含模块，实际挂接需在完整工程中完成）：

```vb
' 1) 启动前依赖体检
'    【首选】直接复用 PCL 已经解析好的支持库列表：
'    路径、classifier、rules 全部由启动器自己决定，本模块只读本地 DLL 的版本，
'    因此不存在"体检选的包"与"启动实际加载的包"分叉的可能。
'    Arch 取自本次启动所选 JVM 的 os.arch（amd64/x86_64 → "x64"，aarch64/arm64 → "arm64"）。
Dim JvmArch As String = M2sArchFromJvmProperty
Dim Audit = M2sAuditMcLibEntries(McLibListGetWithJson(Instance.JsonObject), JvmArch)
Select Case Audit.State
    Case M2sLibState.Unsafe
        McLaunchLog($"字体渲染库存在风险：{Audit.Coordinate} / dll={Audit.DllVersion}")
        Hint("该版本自带的字体渲染库存在远程代码执行漏洞，建议重新安装该版本或安装 m2sfix。", HintType.Red)
    Case M2sLibState.Unknown
        McLaunchLog($"无法判定该版本的字体渲染库状态：{Audit.Message}")
    Case Else
        McLaunchLog($"字体渲染库已含修复：{Audit.DllVersion}")
End Select

' 备选：只有拿到的是版本 JSON 时才需要自己解析（M2sAuditLibrariesToken / M2sAuditLibs）。
' 这两个入口会尽量复刻 PCL 的 rules 与 classifier 解析，但不如上面的零分叉方式可靠。

' 2) 资源包下载 / 整合包导入后提示（不删除文件，交由用户确认）
Dim Report = M2sScanPack(DownloadedFilePath)
If Report.Blocking Then
    If MyMsgBox($"该资源包被判定为 {Report.MaxSeverity}：" & vbCrLf &
                 "其内字体的 hinting 结构与 Minecraft2Shell 利用载荷一致。" & vbCrLf &
                 "来源：" & Report.Path & vbCrLf & "是否禁用（改名后资源包将不再被加载）？",
                 "安全提示", "保留", "禁用（重命名）", IsWarn:=True) = 2 Then
        IO.File.Move(DownloadedFilePath, DownloadedFilePath & ".disabled")
    End If
End If
```

启发式判定存在假阳性可能，因此示例给了"禁用（重命名）"而非直接删除；接入时建议先经过一个版本周期的日志观察期再收紧。

---

## 6. 审查记录

本产物经八轮独立审查（代号 62sol，模型 GPT-6.2-Sol），前八轮均判 reject（第八轮的阻塞已在第六轮末修掉），以下为逐条修正记录。

### 第一轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 1 | `maxp.maxStackElements` 读成偏移 26（实为 `maxSizeOfInstructions`），偏移 24 才是 VM 栈 | 全部 maxp 字段按规范重读，新增 `maxStorage` @18、`maxInstructionDefs` @22 |
| 2 | 简单字形 `instructionLength` 按 `2+2n` 读取，规范是 `10+2n` | 修正，并在 `loca` 短格式补上遗漏的 `×2` |
| 3 | 复合字形指令被整体跳过，而载荷正藏在复合字形里 | 实现组件遍历 + `WE_HAVE_INSTRUCTIONS(0x100)` 解析 |
| 4 | `String.Contains(String, StringComparison)` 在 .NET Framework 4.8 不存在 | 改用 `IndexOf(...) >= 0`，并以 net48 目标实测编译 |
| 5 | 8 个同尺寸合法字体触发 `Blocking` | 变体轰炸降级为标注，拦截只看严重级别 |
| 6 | 依赖体检解析失败时默认 `Safe`；路径拼接可越界 | 改为三态且默认 Unknown；路径由 `M2sSafeCombine` 约束在库根目录内 |
| 7 | 报告称「补全文件」能刷新同版本元数据 | 已按 `DlClientFix` 实际行为改写 |
| 8 | §3.5 把阴性结果当作归因证据 | 改为"未复现，原因未定"，不作为判定依据 |

### 第二轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 9 | 依赖体检忽略 `rules`，被禁用的修复坐标仍能覆盖判定 | 按 `McJsonRuleCheck` 语义实现 `M2sRuleAllows`；改为逐条评估、取最不利结论 |
| 10 | 坐标含 `-mojang-` 就直接宣告 Safe，伪造名字可绕过 | 坐标只作线索，必须从本地 natives jar 解出 DLL 读真实版本才能定性 |
| 11 | 本地 JAR 缺失/损坏时沿用旧结论 | 统一返回 Unknown |
| 12 | `{"libraries":[null,{},{"name":42}]}` 被判 Safe | 无有效条目时返回 Unknown |
| 13 | 只读 x64，arm64 环境会判错 | 增加 `Arch` 参数，按 `:natives-windows[-arm64]` 精确选包 |
| 14 | 纯 Java 绑定条目不含量 DLL，被误判为未知 | 优先只评估带 Windows natives 的条目 |
| 15 | §5.1 对"重装即刷新 manifest"过度承诺 | 补充"需先刷新版本列表"，并说明 `ModDownload` 存在缓存复用路径 |
| 16 | §5.3 隔离示例有个无实现的"删除"按钮 | 改为两按钮，只保留"保留 / 禁用（重命名）" |

### 第三轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 17 | `M2sRuleAllows` 忽略 `features` 与 `os.version`，导致 `disallow` 过度生效，把启动器实际会加载的旧库排除后判 Safe | 逐行对齐 `McJsonRuleCheck`：补 `os.version` 正则、`features.is_demo_user`、`features.quick_play`；`os.arch` 也改回原版判定 |
| 18 | `natives.windows` 含 `${arch}` 时先展开再查键，与 PCL 的"原样键"不一致，可能取到另一个 jar | 原样键优先，原样键不存在时才展开 |
| 19 | 多条依赖时顶层 `Coordinate`/`NativesJar`/`DllVersion` 固定取第一条，出现"整体 Unsafe 却显示 2.15.0" | 改为绑定到决定整体状态的那一条（Unsafe > Unknown > Safe） |
| 20 | 只有纯 Java 绑定时回退评估它，与文档"不评估"矛盾 | 明确返回 `Unknown`，不再回退 |
| 21 | 空 `name`、含 `inheritsFrom` 未合并的 JSON 仍可能被当作有效清单 | 空名不计入有效条目；`inheritsFrom` 直接返回 `Unknown` |
| 22 | §5.3 示例漏传 `Arch`；"禁用（重命名）"实际只是同目录重命名 | 示例显式传 JVM 架构；文案改为"禁用（重命名）"，后缀 `.disabled` |

### 第四轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 23 | `os.arch` 用字面量比较，与 PCL 对 `JToken` 的后期绑定行为不一致；`allow ... arch=arm64` 时 PCL 加载旧库、体检却判 Safe | 改为保守方向：`x86` 确定排除；`arm64` 的 allow 条件保留条目进入评估（不排除），匹配的 disallow 仍正常排除——实测前者 Unsafe 2.13.2、后者 Safe，与 PCL 的 True/False 一致 |
| 24 | 规则缺 `action` 时按"禁用"处理，PCL 则直接抛异常；两者都会让条目消失 | 标记 `Malformed`，条目保留并继续评估；整体汇总后若为 Safe 则降级为 Unknown |
| 25 | classifier 原样键缺失时取了展开键的元数据路径；PCL 是回退到 Maven 坐标路径，两者可能指向不同 jar | 改为按 `group/artifact/version` 拼 `...-<classifier>.jar`，与 PCL 一致（但元数据**字段齐全**时仍以元数据 `path` 为准，这是 PCL 的 Try 分支行为，不是"永远走 Maven"） |
| 26 | `inheritsFrom` 只拦字符串，数字与 null 仍可能判 Safe | 只要该属性出现即 Unknown |
| 27 | 接入示例传 `Instance.JsonObject.ToString`，而 PCL 合并后仍保留 `inheritsFrom`，正常实例会一直 Unknown | 新增 `M2sAuditLibrariesToken`，示例改为传合并后的 `libraries` |
| 28 | 示例的架构取自启动器进程环境变量 | 改为取自本次启动所选 JVM 的 `os.arch` |
| 29 | `Safe` 一律记为"已含修复"，无该库的版本会显示空 DLL | 区分"已修复"与"无需加载" |

### 第五轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 30 | classifier 原样键存在且带 `path`/`sha1` 但**缺 `size`** 时，体检直接用元数据 path（读到修复包 → Safe）；PCL 在 `ModMinecraft.vb:1708` 读 `size` 抛异常，回退 Maven 路径（读到旧包） | 元数据 `path`/`size`/`sha1` 任一缺失即视为不可用，回退 Maven 路径 |
| 31 | `${arch}` 展开按 JVM 架构（arm64），PCL 按 OS 位数（64/32） | 回退路径的 `${arch}` 统一按 `Environment.Is64BitOperatingSystem` 展开，与 PCL 兜底一致 |
| 32 | `M2sAuditLibrariesToken` 会原地删除调用方 JToken 的 null 属性；`RulesMalformed` 只赋值未使用 | 改为只跳过不修改；坏规则汇总后把 Safe 降级为 Unknown |

### 第六轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 33 | `rules: null` 被当成"空规则数组"（`Required=False`）把条目排除；PCL 是先删 null 属性再按无规则放行 | `M2sRuleAllows` 显式判断 `JTokenType.Null` → 放行；非数组的 rules 标记 Malformed 并保留条目 |
| 34 | `artifact` 缺 `size` 时 PCL 回退 `McLibGet`，体检却丢掉坐标里的 classifier | 新增 `M2sMcLibPath` 逐字复刻 `McLibGet`：目录取前三段，文件名 = 第 2 段起用 `-` 连接 |
| 35 | `artifact` 缺 `sha1` 时 PCL 用 `("sha1")?.ToString`（可空）保留显式 path，体检却回退 | `sha1` 不再参与判定，只有 `size`/`path` 缺失才回退 |
| 36 | 首选入口 `M2sAuditMcLibEntries` 对"读不到 DLL"一律跳过，`AnyUnknown` 从未被赋值；「一个已修复 native + 一个缺失 native」返回 Safe | 区分"本来就是 Java 绑定"与"声明为 native 却读不到"（`IsNatives` 或名字含 `:natives-`），后者置 `Unknown`；整体按 Unsafe > Unknown > Safe 收敛 |
| 37 | 模块只能自己复刻 PCL 的解析，天然存在分叉风险 | 新增 **零分叉入口** `M2sAuditMcLibEntries`：直接吃 `McLibListGetWithJson` 的返回值，只读 `LocalPath` 里的 DLL 版本。文档将其列为首选，JSON 解析入口降级为备选 |
| 38 | classifier 兜底只替换结尾 `.jar`，PCL 的 `Replace` 会替换所有出现 | 改为 `Base.Replace(".jar", ...)`，与 PCL 一致 |

### 第七轮

| # | 问题 | 修正 |
| --- | --- | --- |
| 39 | 首选入口按 `.jar` 后缀筛条目；PCL 原样接受 `downloads.artifact.path`，`ModLaunch` 不检查后缀，`.zip` 归档同样进 classpath | 去掉后缀过滤，按归档实际格式解析 |
| 40 | `Unknown` 不参与顶层字段绑定（`KeyRank` 只有 0 和 2），混合 Unknown 时字段仍指向修复包 | `Unknown` 以 rank 1 参与同一套绑定，实测顶层指向缺失条目且 DLL 为空 |
| 41 | 同一个版本里互斥架构的 native（`:natives-windows` 与 `:natives-windows-arm64`）都会被 PCL 放进 classpath，缺席的那份会把整体拖成 Unknown | 按 `Arch` 跳过不匹配架构的条目 |

### 第十轮结论

经 62sol 独立核验（net48 编译、真实 `McLibEntry`、真实 2.13.2 / 2.15.0 / ARM64 归档、JVM classpath 资源解析实测）：

- **blocking_issues 为空**，判定 `conditional` 通过
- A–E 全部指定回归通过：`.zip` / 无后缀 / `.JAR` 改名的旧归档两种顺序均 `Unsafe`；缺失同架构 native 为 `Unknown` 且顶层指向缺项；架构互斥组合得到预期状态
- 剩余 minor（不阻塞合入）：
  1. 首选入口尚未挂接到生产启动流程（本仓库的结构限制，见下）
  2. Calibri 被判 `Suspicious`（35 分，低于 50 的阻断线）
  3. 架构互斥目前依据坐标而非归档内实际资源路径；审查标注为 `unverifiable`（缺真实 JVM 选中旧 DLL 的动态证据）——后续迭代可改为按归档内 `windows/x64/` 与 `windows/arm64/` 的实际条目判定

### 遗留事项（合入时须知）

模块已加入 `.vbproj` 的 `<Compile>`，但**仓库内没有实际调用点**——完整工程的大部分逻辑在闭源部分。报告 §5.3 给出接入示例，实际挂接需在完整工程中完成，并按上述纪律处理 `Unknown`、把 `Arch` 绑定到本次启动的 JVM。这是本产物当前的上线限制。

---

## 7. 参考

- PoC 仓库与完整 writeup：<https://github.com/bikini/minecraft2shell>
- 讨论与时间线：<https://github.com/bikini/minecraft2shell/issues/2>
- 媒体整理：<https://www.bisecthosting.com/zh-cn/blog/what-is-the-minecraft2shell-vulnerability> · <https://fr.vgtimes.com/news/175719-minecraft-java-bug-let-crafted-fonts-run-code-on-windows.html>
- 服务端扫描插件：<https://www.spigotmc.org/resources/botchedguard-free-anti-dupe-anti-lag-and-anti-crash.140947/updates>
- 版本元数据：<https://piston-meta.mojang.com/mc/game/version_manifest_v2.json>
- OpenType 规范（maxp / glyf / head）：<https://learn.microsoft.com/en-us/typography/opentype/spec/maxp> · <https://learn.microsoft.com/en-us/typography/opentype/spec/glyf>
- 复核工具：[ttf_hintscan.py](tools/ttf_hintscan.py)（与 VB 同偏移、同评分）
