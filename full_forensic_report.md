# 恶意软件投毒体系完整取证报告

**报告日期**: 2026-08-14
**研究对象**: 以"汉化破解版/免费游戏"为诱饵的恶意投毒分发体系
**诱饵名称（已发现）**: STATE Z 免费下载 v1.0 / Disney_Classic_Games_Collection_Switch_N 等（可任意更换马甲）

---

## 一、总体结论

这是一个**工业化、多马甲的恶意软件投毒体系**：以盗版游戏/破解软件为诱饵，通过多层动态跳转分发，浏览器端注入混淆载荷，游戏运行时利用反沙箱检测规避分析，最终解密执行恶意批处理。基础设施大量使用动态子域、一次性签名、品牌仿冒（伪装成 Icedrive/TeraHost/GoShare 等境外网盘）对抗封禁与溯源。

## 二、完整攻击链

```
[传播] 社交渠道/论坛/QQ群散播"汉化破解版"短链
   ↓
[分发] linkXXXX.hm3rvz4p.store （动态子域，data参数携带文件信息）
   ↓ JS 0秒跳转（一次性签名 cbac87）
[分发] generateXXXX.hm3rvz4p.store （标题"Generating link..."）
   ↓ JS 0秒跳转（新签名 13ddf7）
[分发] shareXXXX.hm3rvz4p.store （GET→204；POST→302）
   ↓ 302 Location（data含redirect字段）
[网盘] fileXXXX.hm3rvz4p.store （品牌轮换下载页：GoShare/TeraHost/CloudFile/Icedrive…）
   ↓ 点击 Download（iframe 加载，校验浏览器特征）
[展示] XXXX.192169475.com/share/{token} （展示页：iShare/MediaFlame…）
   ↓ JS 读取 SHARE_CONFIG → 跨域 XHR
[API]  get.192169451.com/share/?api=1&t={token}&f={文件名}
   ↓ 返回 JSON {data: base64(ZIP 27.5MB), filename, _h, _k}
[注入] 浏览器端 JSZip：
       ① 解压 ZIP
       ② 定位 data/ 下隐藏配置 data/.GEX
       ③ base64解码 → JSON 解析失败则 XOR 解密（密钥 81034149cd6f48c8821340204f92766e）
       ④ 篡改配置（注入/更新 hash 字段，对应服务器 _h）
       ⑤ 若含 data/python-packages/ 目录，注入 692MB 假文件
       ⑥ 重新打包 ZIP → Blob 触发下载（718MB）
       ⑦ sendBeacon 回传统计
   ↓
[交付] 受害者获得 718MB ZIP（27.5MB 原包 + 692MB 填充）
   ↓ 解压运行 Setup.exe / 游戏
[执行] Ren'Py 游戏运行时：
       ① sys_config 反沙箱检测（VM→装死，真实机→继续）
       ② 读取 data/.GEX 配置
       ③ 用密码 sOcdKz9s5O 解密 data/EkEDMM0TadXS.RK
       ④ 释放并执行 fm6tvjK2k.cmd（恶意批处理）
       ⑤ 上报面板标识 pb_s: T_T901_eb15_h5t_54
```

## 三、恶意行为清单（按证据分类）

### A. 反分析/反沙箱（规避检测）
| 文件 | 行为 |
|---|---|
| data/python-packages/sys_config/sys_file.py | 检测 VirtualBox/VMware：注册表 `SOFTWARE\Oracle\VirtualBox Guest Additions`、`HARDWARE\ACPI\DSDT\VBOX__`、`VBoxGuest`、`VMware Tools` 等 + 驱动文件 `VBoxMouse.sys`/`VBoxGuest.sys` 等 |
| data/python-packages/sys_config/sys_spec.py | 调用 PowerShell `Get-PSDrive C \| Select-Object Used,Free` 检测磁盘容量（沙箱磁盘特征） |
| data/python-packages/sys_config/sys_check.py | 多维度加权评分（5→2.0 / 3→1.5 / 1→1.0），综合判定沙箱/虚拟机 |
| data/python-packages/sys_config/access_internet.py | VM 环境下返回 "Internet checks disabled." 假信号 |

### B. 加密配置与载荷调度
| 文件 | 内容 |
|---|---|
| data/.GEX（332B，XOR加密） | 解密 JSON：`file_nm=EkEDMM0TadXS.RK`、`pasw=sOcdKz9s5O`、`exc_fl=fm6tvjK2k.cmd`、`pb_s=T_T901_eb15_h5t_54`、`hash=04dfca01...` |
| data/EkEDMM0TadXS.RK（11.2MB） | 加密载荷（3.68MB 压缩存储），密码 sOcdKz9s5O |
| 目标执行 | fm6tvjK2k.cmd（恶意批处理，需解密 .RK 后释放） |

### C. 可执行组件
| 文件 | 分析 |
|---|---|
| Setup.exe（104448B） | x64 PE，编译 2023-09-19，**畸形 PE 头（SizeOfOptionalHeader=4096）+ 导入极少 + LoadLibrary/GetProcAddress 动态解析** = 加壳/保护特征，疑似加载器 |
| lib/py3-windows-x86_64/nvdrs.dll（14848B） | 非 Ren'Py 标准组件，NVIDIA DRS API 模拟垫片（导出 DRS_CreateSession/DRS_SetSetting 等），可疑 |

### D. 浏览器端投递（Web 侧）
| 行为 | 证据 |
|---|---|
| 注入 692MB 假文件 | data/python-packages/libpython.rpmc=339,738,624B、lib/python_x64.bin=343,932,928B、lib/python_x86.bin=41,943,040B（与混淆 JS 常量 0x144/0x148*0x400*0x400 精确吻合） |
| 篡改隐藏配置 | JS 修改 .GEX 的 hash 字段 |
| 回传统计 | sendBeacon → get.192169451.com/share/?_=2&k={_k} |

### E. 基础设施对抗
| 行为 | 证据 |
|---|---|
| 动态子域轮换 | link/generate/share/file/展示页每次随机子域（link930390→generate6824cb→share2247c1…） |
| 一次性签名 | 每跳校验参数（cbac87/13ddf7/da5ff2/d4a6a9…）单次有效，重放即 404 |
| 品牌仿冒 | 同一套模板轮换 6+ 个境外网盘品牌名，诱导信任 |
| 主域无 A 记录 | hm3rvz4p.store 根域不解析，仅随机子域解析（Cloudflare 托管） |
| 请求特征反爬 | 缺 Sec-Fetch-* 头/非浏览器指纹 → 404/204/降级首页/截断响应 |

## 四、IOC（入侵指标）

### 域名
- hm3rvz4p.store（分发域，子域 link*/generate*/share*/file* 随机）
- 192169475.com（下载/展示域，子域随机 hex）
- 192169451.com（API 域：get.192169451.com）

### URL 模式
- `https://{link|generate|share|file}{数字}{hex}.hm3rvz4p.store/?data=...&{6位签名}={8位hex}`
- `https://get.192169451.com/share/?api=1&t={token}&f={文件名}`
- `https://{hex}.192169475.com/share/{32hex}?t={6位}&f=...`
- `https://multimedia.qfile.qq.com/download?...&filename=*_Archive_*.zip`（腾讯云存储）

### 文件哈希
| 文件 | SHA-256 |
|---|---|
| Setup.exe | 7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab |
| Setup.exe (MD5) | 0323998e0e85eca5fd90d9f8ecbbd6c2 |
| setup.py | 5a2d8e648e3f4cbdcd32cbd2bb0ba48d10de32fe14042e201a8bb7088cefad79 |
| nvdrs.dll | 068b0c02c881a5d8587a24929e30d8c596305543ae6da5f264f8230a2e45d300 |

### 密钥/标识
- .GEX XOR 密钥: `81034149cd6f48c8821340204f92766e`
- .RK 解密密码: `sOcdKz9s5O`
- 恶意批处理名: `fm6tvjK2k.cmd`
- 攻击者面板标识: `T_T901_eb15_h5t_54`
- 上传时间: 2026-08-12 09:13（当前样本）

### 文件名模式
- `*_Archive_{get|x86|...}_{随机数}.zip`（马甲名可任意：STATE_Z_免费下载_v1.0_最新版本 / Disney_Classic_Games_Collection_Switch_N 等）

## 五、建议打击/处置渠道（正规途径）

1. **样本提交**：VirusTotal（https://www.virustotal.com）提交 Setup.exe / nvdrs.dll / 完整包
2. **域名处置**：
   - Cloudflare abuse：https://www.cloudflare.com/abuse/（域名托管在 CF）
   - .store 注册局 Identity Digital：https://www.identity.digital/legal/abuse
   - .com 注册局 Verisign：https://www.verisign.com/en_US/channel-resources/domain-registry-products/registry-abuse/index.xhtml
3. **国内举报**：12321 网络不良与垃圾信息举报受理中心、国家反诈中心 APP、网信办举报（www.12377.cn）
4. **厂商**：腾讯电脑管家/360/火绒等安全厂商威胁情报上报
5. **平台**：easylink.cc 服务商举报该文件（腾讯云 COS 存储 abuse：https://cloud.tencent.com/act/event/abuse）
6. **安全社区**：FreeBuf/先知/看雪发布分析报告，扩散 IOC

## 六、取证材料清单

- 分发链路全记录（每跳响应/签名/token）
- 混淆 JS 反混淆源码（jquery.js → 注入逻辑）
- .GEX 解密配置（gex_decoded.json）
- sys_config 恶意模块源码（4 个文件）
- Setup.exe / nvdrs.dll PE 分析
- 718MB 包中央目录（1409 文件清单 filelist.txt）
- 腾讯云直链响应头（Content-Range: 753128751 等）

## 七、终极载荷解密（最新突破）

### .RK 解密链（2026-08-14 完成）
```
data/EkEDMM0TadXS.RK (11,256,858B, 压缩存储 3,683,440B)
  └─ zlib 解压
  └─ XOR 密钥: sOcdKz9s5O（来自 .GEX 配置 pasw 字段）
  └─ 得到内层 ZIP (PK, 11.2MB)
      ├─ RenciSshNet.targets        (947,145B  XML, 内嵌 472,130B hex 加密载荷)
      ├─ RenciSshNet.csproj.user    (577,921B  XML, 内嵌 287,734B hex → PE32 .NET DLL, 加壳)
      ├─ RenciSshNet.Shared.props   (153,342B  XML 伪装)
      ├─ RenciSshNet.csproj         (9,576,322B XML 伪装/填充)
      └─ fm6tvjK2k.cmd              (1,532B 恶意批处理 ← .GEX 配置 exc_fl 指定执行)
```

### fm6tvjK2k.cmd 行为（MSBuild 白利用）
1. 检测 conhost.exe + Windows 版本 (CurrentBuildNumber>=17763) 
2. conhost.exe --headless 隐藏窗口启动（躲避检测）
3. MSBUILDENABLEALLPROPERTYFUNCTIONS=1（允许属性函数执行 .NET 代码）
4. 调用系统签名工具 %WINDIR%\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe 构建 RenciSshNet.csproj
5. csproj Import .user/.props/.targets → 属性函数把 hex 解码为 PE 并执行

### 内嵌载荷
| 文件 | 大小 | 性质 |
|---|---|---|
| user_RepositoryBranch.bin | 287,734B | PE32 i386 DLL (Mono/.NET 伪装)，代码节加密（自定义壳），SHA-256 42b7ebeec37283ee… |
| targets_PackageIcon.bin | 472,130B | 加密数据（已知密钥 XOR 无果，疑 AES 或二次加密），SHA-256 32e659ab88c77a78 |

### 技术定性
**MSBuild 白利用 + .NET 加壳 DLL + Renci.SshNet(SSH) 远控组件**——攻击链完成度极高：
Ren'Py 游戏诱饵 → XOR 配置调度 → 双加密载荷（.RK→ZIP→hex→PE）→ 系统签名工具执行 → SSH 远控能力

### 新增 IOC
- .RK 解密密码: sOcdKz9s5O（已用）
- 内层 ZIP: SHA-256 4f08a47ca76fcd264d59cafc2745f3935162dbc8042f4b83e0feb9f9eaf33769
- .NET DLL: SHA-256 42b7ebeec37283ee599cd359a77dce1db257483fcb7d0368680f7e27667b2c4b
- targets 载荷: SHA-256 32e659ab88c77a78（.bin 前段）
- 批处理名: fm6tvjK2k.cmd
