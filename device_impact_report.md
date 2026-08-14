# 恶意软件设备影响分析报告

**报告编号**: IMA-THREAT-2026-0814-001
**报告日期**: 2026-08-14
**分析对象**: RenPy Loader 恶意框架变种（"STATE Z / Disney Classic Games Collection" 伪装游戏包）
**样本来源**: 多层投毒分发链（hm3rvz4p.store → 192169475.com → get.192169451.com）+ 腾讯云存储直链原包（753,128,751 字节）
**机密等级**: 内部研究（可脱敏后用于举报/科普）

---

## 一、样本定性

| 项目 | 结论 |
|---|---|
| 家族归属 | **RenPy Loader**（Malwarebytes 2026-07 报道：假游戏 + MSBuild + EtherHiding 传播 Stealer；AhnLab 报道同套路分发 Rhadamanthys） |
| 载荷类型 | **InfoStealer（信息窃取木马）**，附 SSH 远控组件 |
| 伪装形式 | Ren'Py 开源引擎打包的"游戏"（STATE Z / Disney 合集等多马甲，文件名可任意更换） |
| 投递方式 | 多级动态跳转分发链 + 浏览器端注入 692MB 假文件 + 一键式 ZIP 解压运行 |
| 反分析 | 全系虚拟机/沙箱检测 + 双层加密载荷 + MSBuild 白利用 + .NET 加壳 |

## 二、设备端执行流程（已静态取证确认）

```
[0] 用户解压 718MB ZIP，运行 Setup.exe / 游戏启动器
    │
[1] Ren'Py 游戏运行时加载 data/python-packages/sys_config/ 恶意模块
    ├─ 检测 VirtualBox / VMware / QEMU / Xen / Parallels（注册表 10 项 + 驱动文件 20+ 个 + 进程 12 个）
    ├─ 检测沙箱账户（wdagutilityaccount / vagrant / sandbox）
    ├─ 检测用户配置文件年龄（判断是否新装系统/诱饵环境）
    ├─ PowerShell 检测硬盘容量（沙箱磁盘特征）
    └─ 检测网络连通性（google.com）
    │    └─ 判定为虚拟/沙箱环境 → 立即装死退出（不影响游戏显示，迷惑分析者）
    │
[2] 真实机放行 → 读取 data/.GEX（XOR 加密配置，密钥 81034149cd6f48c8821340204f92766e）
    └─ 配置字段：file_nm=EkEDMM0TadXS.RK / pasw=sOcdKz9s5O / exc_fl=fm6tvjK2k.cmd / pb_s=T_T901_eb15_h5t_54
    │
[3] 用密码 sOcdKz9s5O XOR 解密 data/EkEDMM0TadXS.RK（11.2MB）
    └─ 得到内层 ZIP：4 个伪装 RenciSshNet 项目文件 + fm6tvjK2k.cmd
    │
[4] 执行 fm6tvjK2k.cmd：
    ├─ conhost.exe --headless 无窗口启动（用户无感知）
    ├─ 版本检测（Win10 1809+ 用隐藏模式）
    └─ 调用系统签名工具 MSBuild.exe 构建 RenciSshNet.csproj（LOLBin 白利用）
         └─ csproj Import .user/.props/.targets
              └─ MSBuild 属性函数（MSBUILDENABLEALLPROPERTYFUNCTIONS=1）将 hex 解码：
                   ├─ RenciSshNet.csproj.user → 287,734B .NET DLL（代码节加密/加壳）
                   └─ RenciSshNet.targets     → 472,130B 加密载荷（二次加密）
    │
[5] 加载 .NET DLL（内含 Renci.SshNet = .NET SSH 库）→ 执行窃密载荷
    └─ 回传统计/分组上报：面板标识 T_T901_eb15_h5t_54（EtherHiding：BSC 智能合约隐藏 C2）
```

## 三、对设备的具体影响（按维度）

### 3.1 进程与系统资源
| 影响 | 说明 |
|---|---|
| 静默执行 | conhost --headless 无窗口模式，任务管理器可见性低，用户无感知 |
| CPU/内存占用 | MSBuild 构建 + 解密载荷期间短时高占用（数秒~数分钟） |
| 多进程嵌套 | Ren'Py 游戏进程 → cmd → conhost → MSBuild → .NET 子进程（载荷注入链） |
| 隐藏窗口欺骗 | 游戏继续正常显示（假加载界面），掩饰后台恶意行为 |

### 3.2 文件系统
| 影响 | 说明 |
|---|---|
| 临时文件释放 | 内层 ZIP、.cmd、.NET DLL 在游戏目录/临时目录释放 |
| 数据收集 | 遍历并复制浏览器配置目录、钱包插件目录、SSH 密钥目录（.ssh/id_rsa 等） |
| 打包上传 | 窃取数据压缩后经网络回传（典型 Stealer 行为） |
| 无显式持久化 | 已知样本未注册自启动/计划任务（依赖用户主动运行），但不排除载荷变体增加持久化 |

### 3.3 网络行为
| 影响 | 说明 |
|---|---|
| 回传统计 | 首次运行即向 get.192169451.com 上报（?_=2&k=） |
| C2 通信 | EtherHiding 技术：从 BSC 智能合约读取加密的 C2 域名（域名随时轮换，难封禁） |
| 数据外传 | 窃取的凭据/文件经 HTTPS 上传 C2 |
| SSH 外连 | Renci.SshNet 支持 SSH 隧道/反向连接（远控与横向移动能力） |

### 3.4 数据窃取清单（Stealer 典型行为，家族情报高置信）
| 数据类别 | 具体内容 |
|---|---|
| **浏览器凭据** | Chrome / Edge / Firefox 的密码库、Cookie、自动填充、历史记录、书签 |
| **加密货币钱包** | MetaMask、Phantom、Keplr 等浏览器钱包扩展的密钥/助记词文件（Amatera/Lumma 专长） |
| **登录会话** | 各大网站的 Cookie/令牌 → 直接以你的身份登录（邮箱、网银、游戏平台、社交） |
| **SSH 密钥** | ~/.ssh/ 私钥（id_rsa、id_ed25519 等）→ **服务器/内网沦陷**（对开发者与运维致命） |
| **即时通讯** | Telegram / Discord / Steam 的会话令牌 |
| **剪贴板** | 持续监控，加密货币地址替换（转账劫持） |
| **系统指纹** | 硬件信息、用户名、主机名、安装软件、外设信息（用于定向/画像） |
| **文件筛选** | 常见"有价值"文档（桌面/文档目录的 txt/doc/xls/密钥文件） |

### 3.5 账户与资产风险
| 风险 | 后果 |
|---|---|
| 账号被盗 | 游戏、社交、邮箱、购物账号凭据泄露 → 被盗登/被改密/被用于诈骗 |
| 加密资产损失 | 钱包密钥泄露 + 剪贴板地址替换 → 资产直接转走 |
| 服务器失守 | SSH 私钥泄露 → 攻击者登录你的云服务器/服务器集群（横向渗透） |
| 身份冒用 | 受害者通讯录/社交账号被用于传播恶意链接（扩大感染） |

## 四、风险等级评估

| 维度 | 等级 | 说明 |
|---|---|---|
| 危害程度 | 🔴 严重 | 信息窃取 + 远控能力，直接经济损失与数据泄露 |
| 隐蔽性 | 🔴 高 | 白利用 + 无窗口 + 反沙箱 + 双层加密 + 假界面 |
| 传播性 | 🟠 高 | 以盗版游戏为诱饵，社交渠道裂变传播 |
| 对抗能力 | 🟠 高 | EtherHiding 动态 C2 + 动态子域 + 品牌轮换 |
| 技术复杂度 | 🔴 高 | 多阶段链：Ren'Py + XOR 调度 + MSBuild 白利用 + .NET 加壳 + SSH |

## 五、已感染设备的处置建议

1. **立即断网**：阻止窃取数据继续外传（拔网线/关 Wi-Fi）
2. **备份关键数据**（加密资产助记词离线转移、重要文件外置备份）
3. **全盘杀毒**：使用 360/火绒/Windows Defender 离线版全盘扫描
4. **修改密码**：所有浏览器保存的密码逐一更换（先换邮箱/银行/游戏平台），并开启两步验证
5. **清除会话**：退出所有平台登录，撤销可疑设备授权
6. **检查 SSH 密钥**：如本机存在 ~/.ssh/ 私钥 → 立即吊销并更换服务器密钥
7. **检查加密钱包**：若存有助记词/私钥在浏览器扩展 → 视为已泄露，迁移到新钱包
8. **清理残留**：删除游戏目录、检查临时目录（%TEMP%）中的内层 ZIP/.cmd/.DLL
9. **溯源上报**：保留样本，提交 VirusTotal + 上报 12321/国家反诈中心

## 六、检测与防御要点（IOC）

- 域名：`*.hm3rvz4p.store`、`*.192169475.com`、`get.192169451.com`
- URL 特征：`/share/?api=1&t=`、`filename=*_Archive_*.zip`
- 文件特征：
  - Setup.exe SHA-256: `7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab`
  - .NET DLL SHA-256: `42b7ebeec37283ee599cd359a77dce1db257483fcb7d0368680f7e27667b2c4b`
  - 内层 ZIP SHA-256: `4f08a47ca76fcd264d59cafc2745f3935162dbc8042f4b83e0feb9f9eaf33769`
- 行为特征：`MSBuild.exe` 被异常调用构建非标准 csproj、`conhost.exe --headless` 启动 cmd、Ren'Py 游戏目录出现 `.cmd`/`RenciSshNet.*`
- 防御建议：禁用 MSBuild 属性函数权限管控、EDR 监控 LOLBin 调用链（cmd→conhost→MSBuild→子进程）、禁止未知来源游戏运行

## 七、置信度说明

| 结论 | 置信度 | 依据 |
|---|---|---|
| 反沙箱/反 VM 检测 | 确认（100%） | sys_config 模块静态取证 |
| 双层加密载荷链 | 确认（100%） | .GEX 解密 + .RK 解密全流程复现 |
| MSBuild 白利用 | 确认（100%） | fm6tvjK2k.cmd 全文取证 |
| SSH 组件存在 | 确认（100%） | Renci.SshNet 库 + .NET DLL |
| Stealer 窃密行为 | 高置信（~85%） | 家族情报（Malwarebytes/AhnLab/Lumma 系列）推断；.NET DLL 加壳未动态脱壳验证 |
| EtherHiding C2 | 中高置信（~75%） | 家族框架特征 + pb_s 分组标识 |

---

*报告完*
*附：完整取证材料见《恶意投毒体系完整取证报告.md》与最终完整证据包*
