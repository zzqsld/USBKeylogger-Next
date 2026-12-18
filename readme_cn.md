# USBKeylogger-Next

基于 **双 CH9350L + ESP-07S（ESP8266）** 的 USB 硬件键盘记录器修改版。设备串接在电脑与有线键盘之间，在保持 HID 透传的同时记录按键，并提供 Wi-Fi 后台、日志管理、加密推送、键盘 LED 状态读取和网页 OTA。

[**English**](readme.md) | [**中文**](readme_cn.md) | [下载 Release](https://github.com/zzqsld/USBKeylogger-Next/releases) | [生产文件](#生产文件) | [编译与烧录](#编译与烧录)

> **使用边界**：仅在你拥有或明确获授权管理的设备上测试和使用。请勿用于未经同意的输入采集、隐蔽监控或侵犯隐私。部署前应确认当地法律及所在单位的安全规范。

![焊接完成的 USBKeylogger-Next](Hardware/USBKeylogger-Next/images/assembled.jpg)

## 目录

- [本版改进](#本版改进)
- [功能总览](#功能总览)
- [硬件组成与数据通路](#硬件组成与数据通路)
- [快速开始](#快速开始)
- [后台功能](#后台功能)
- [Wi-Fi 配置](#wi-fi-配置)
- [日志与加密推送](#日志与加密推送)
- [键盘 LED 功能](#键盘-led-功能)
- [网页安全与配置备份](#网页安全与配置备份)
- [网页 OTA 更新](#网页-ota-更新)
- [忘记密码与恢复出厂](#忘记密码与恢复出厂)
- [编译与烧录](#编译与烧录)
- [生产文件](#生产文件)
- [项目结构](#项目结构)
- [验证状态与已知限制](#验证状态与已知限制)
- [开源说明](#开源说明)

## 本版改进

本仓库在原 USBKeylogger 项目上增加了以下能力：

- 同时监听 CH9350 上行按键帧和下行 LED 状态帧。
- 中文默认后台、设备诊断中心、原始 HID 帧查看和日志筛选导出。
- 普通文本、详细事件、原始 HID 三种记录模式，以及美式、英式、德式、法式布局。
- 三组 STA 网络按优先级切换、异步扫描和连接测试、AP 信道、可选静态 IP。
- 停止输入 5 秒后的增量推送、断点续传、指数退避、LED 推送重试和可选 HMAC。
- 密码-only 随机会话、登录失败限速、退出登录及 POST + CSRF 防护。
- 网页 OTA、配置备份恢复、首次启动向导和 5 次快速断电恢复。
- LED 接收记录管理、成功率统计及“仅同步三灯、不保存数据帧”模式。
- 随仓库提供修改版嘉立创工程、Gerber、BOM、贴片坐标和 PCB 图片。

当前固件版本号为 `1.3.1`，独立构建号为 `2026.12.18-security`。保留原版本号是为了避免触发旧固件的跨版本数据清空逻辑。

## 功能总览

### 键盘记录

- 解析标准 8 字节 HID 键盘报告，识别大小写、修饰键、小键盘及常用快捷键。
- 读取 Num Lock、Caps Lock、Scroll Lock 的真实状态，并用下行心跳纠偏大写状态。
- Num Lock 关闭时，小按键按导航键记录。
- 三种记录模式：
  - **普通文本**：保持原有紧凑格式。
  - **详细事件**：记录时间戳、开机会话号、锁定键、快捷键和长时间空闲分段。
  - **原始 HID**：保存带时间戳和会话号的完整 8 字节报告。
- 支持美式、英式、德式、法式布局；布局和模式只影响新日志。
- 每次开机生成独立会话号，统计每日及累计按键数、活跃时间。

### 日志管理与诊断

- 日志分页显示，支持关键词、日期、开机批次筛选和自动刷新。
- 下载当前日志或各个历史轮转槽位，导出 TXT/CSV。
- 分别清理键盘日志、LED 日志或全部日志，清理前有确认页面。
- 诊断页显示：
  - 最近按键、修饰键、HID 报文和最近 12 个原始 CH9350 帧。
  - 上行/下行最后通信时间、无效 HID、校验错误和 LED 解码错误。
  - 剩余内存、Flash、启动原因、运行时间、推送位置和健康告警。
- 原始诊断帧仅保存在 RAM 环形缓冲区，不写入 Flash。

### Wi-Fi 与远程推送

- AP + STA 同时运行，连接设备热点后仍可访问路由器网络。
- 三组常用网络按优先级自动切换，并定时尝试恢复主网络。
- 异步 Wi-Fi 扫描、SSID 回填、保存前临时连接测试。
- ntfy.sh 或自定义 HTTP 推送，AES-128-CBC 加密。
- 停止输入 5 秒后自动增量推送；开机全量和定时全量推送可独立配置。
- 推送失败保留队列，按 5 秒至 5 分钟的指数退避重试。
- 可选 HMAC-SHA256 完整性校验，默认关闭以兼容原接收端。
- 存储不足、串口错误突增、Wi-Fi 长时间离线告警。

### 网页与 OTA 安全

- 首次启动向导只强制修改默认热点密码，Web 二次验证密码可选。
- Web 登录**无需用户名**，使用 24 小时随机会话 Cookie。
- 同一 IP 连续输错 5 次后暂停登录 5 分钟，成功后清零。
- 设置、清空、重启、恢复出厂等操作采用 POST + CSRF 校验。
- 仅通过登录后的网页上传固件；独立 ArduinoOTA 监听已关闭，无单独 OTA 密码。
- 配置导出可选择是否包含热点、Web、ntfy 主题、推送令牌和 AES 密钥。

## 硬件组成与数据通路

当前生产版为修改过的小型 V1 PCB，主要器件如下：

| 器件 | 数量 | 作用 |
|---|---:|---|
| CH9350L | 2 | 分别完成电脑侧 USB Device 和键盘侧 USB Host 的 HID/UART 转换 |
| ESP-07S | 1 | 帧解析、日志、Wi-Fi、Web、推送和 OTA |
| AMS1117-3.3 | 1 | 向逻辑部分提供 3.3V 电源 |
| 100nF 电容 | 4 | 去耦 |
| 1uF 电容 | 2 | 电源滤波 |
| USB-A 公头/母座 | 各 1 | 分别连接电脑和键盘 |

```text
电脑 USB
   │
   ▼
电脑侧 CH9350L（USB Device）
   │  成对 UART 通信帧
   ├───────────────┬────────────────┐
   │               │                │
   │ pin 28        │ pin 27         │
   │ 上行按键帧     │ 下行 LED 帧     │
   ▼               ▼                ▼
ESP GPIO3      ESP GPIO4       键盘侧 CH9350L（USB Host）
硬件串口 RX     软件串口 RX              │
                                      ▼
                                   有线键盘
```

- **上行**：按键帧经电脑侧 CH9350L pin 28 送到 ESP-07S GPIO3。
- **下行**：LED `0x12` 状态帧经电脑侧 CH9350L pin 27 送到 ESP-07S GPIO4。
- ESP 的 TX 未接入 CH9350 控制链路，因此当前硬件**不能向电脑注入按键，也不能主动控制键盘 LED**。
- `UART_9350` 排针仍可用于 USB-TTL 被动嗅探；调试时应共地，避免同时驱动同一信号线。

> 原项目的 V1/V2 文件仍保留在 `Hardware/V1/`、`Hardware/V2/`。本轮新增功能以 `Hardware/USBKeylogger-Next/` 中的修改版硬件为准。

## 快速开始

### 1. 连接设备

1. 将键盘插入设备 `KEYBOARD` 端。
2. 将设备 `HOST` 端插入电脑。
3. 系统应像普通 USB 键盘一样识别设备，同时 ESP 启动 Wi-Fi 热点。

### 2. 首次启动向导

全新配置下，默认热点为：

- SSID：`USBKeylogger_XXXXXX`（MAC 地址后 6 位）
- 密码：`12345678`

连接热点后，系统可能自动弹出配置页面；也可手动访问：

- `http://192.168.5.1`
- `http://usbkeylogger.local`（客户端支持 mDNS 时）

首次向导要求：

1. 修改热点名称和默认热点密码。
2. 可选设置 Web 二次验证密码；留空则连接热点后直接进入后台。
3. 保存并重启后，重新连接新热点。

**密码无法找回**。忘记时可使用 5 次快速断电恢复，详见[忘记密码与恢复出厂](#忘记密码与恢复出厂)。

## 后台功能

| 页面 | 地址 | 功能 |
|---|---|---|
| 首页 | `/` | 存储、推送、AP/STA、OTA、三灯、时间和按键统计 |
| 键盘日志 | `/log` | 分页、搜索、日期/会话筛选、自动刷新 |
| 日志下载 | `/logDownload` | 当前或历史日志，TXT/CSV |
| 设备诊断 | `/diag` | 双串口、HID、内存、原始帧、健康告警 |
| 原始帧 CSV | `/diag.csv` | 最近诊断帧导出 |
| LED 接收 | `/ledrx` | 三灯状态、成功率、最近帧、HEX/ASCII 表格 |
| 设置 | `/settings` | 网络、日志、推送、安全、OTA、备份恢复 |

后台默认显示中文，也支持 English 和 Русский。

## Wi-Fi 配置

### 扫描与连接测试

在 **设置 → 通用 → 路由器网络** 中：

1. 点击“扫描并选择”，选择附近 SSID。
2. 输入密码后点击“测试连接（不保存）”。
3. 测试在后台异步执行，最多等待 15 秒；测试密码不会写入 Flash，结束后恢复原网络。
4. 确认成功后保存设置并重启。

### 多网络与静态 IP

- 网络 1 为主网络，网络 2、3 为备用。
- 断线后按优先级轮询；使用备用网络时，每 10 分钟重试主网络。
- AP 信道支持 1–13，默认 2。
- 默认使用 DHCP。静态 IP 需填写地址、网关、子网掩码，DNS 可选。
- 静态配置对所有 STA 网络生效；不同路由器网段不一致时不要使用同一静态配置。

页面会显示实际的 `wl_status_t` 状态，包括找不到 SSID、密码错误、连接失败、连接中断和超时。ESP8266 无法提供的底层断开原因不会被虚构。

## 日志与加密推送

### 推送方式

- **ntfy.sh**：使用服务器地址和随机主题。
- **自定义 HTTP**：使用 URL，可选 Bearer Token。
- 推送正文格式保持 `AES128CBC:<Base64>`，可使用根目录的 `KeylogDecrpyt.html` 在本地浏览器解密。
- HTTP 传输的是 AES 密文；请妥善保存 AES 密钥、ntfy 主题和订阅链接。

### 推送策略

| 策略 | 行为 |
|---|---|
| 空闲增量 | 新日志产生后，停止输入 5 秒自动发送未确认部分 |
| 开机全量 | 默认开启，启动后从最旧日志重新发送全部内容 |
| 断点续传 | 关闭“开机全量”后，从上次服务器成功确认的位置继续 |
| 定时全量 | 按设定分钟数重新发送完整日志，0 为关闭 |
| 失败重试 | 5、10、20、40……秒递增，最长 300 秒 |
| LED 重试 | LED 队列仅在成功后清除，失败保留并退避 |

如果接收端只需要新日志、不希望每次开机重复全量内容，请关闭“开机全量推送”。

### 可选 HMAC

开启后，设备对 **AES 解密后的明文** 计算 HMAC-SHA256，并发送请求头：

```text
X-Payload-HMAC-SHA256: <64 位小写十六进制>
```

HMAC 使用与 AES 相同的 16 字节原始密钥。关闭时请求格式与旧版完全兼容。接收端需要自行校验该请求头。

### 开放热点探测

可选功能会在 STA 推送不可用时扫描无密码热点并尝试推送。开放网络不可信，虽然正文经过 AES 加密，仍可能遭遇流量分析、伪造响应或网络阻断。仅在明确接受风险时开启。

## 键盘 LED 功能

### 三灯状态

设备读取 Num、Caps、Scroll 的真实状态，用于：

- 判断字母应记录为大写还是小写。
- 正确处理 Num Lock 关闭时的小键盘导航键。
- 在首页和 LED 页面显示三灯状态。

### LED 下行数据帧

PC 端可通过 HID Output Report 改变 LED，设备从下行帧中解码数据。协议包含前导、起始字节、长度、数据、CRC8 和结束字节。

由于 CH9350 LED 状态约随 1 秒心跳上线，本版采用**时序无关、符号驱动**协议，而非 Manchester 定时方案：

| 模式 | 数据位 | 时钟位 | 推荐符号保持时间 |
|---|---|---|---|
| 3 灯 | Num、Caps | Scroll，每符号翻转 | ≥1.5 秒 |
| 2 灯 | Num | Caps，每符号翻转 | ≥1.5 秒 |

单帧数据为 1–64 字节。详细协议见 [`docs/led_channel.md`](docs/led_channel.md)。

发送示例（Python 3 + pyhidapi）：

```bash
# 发送 Hello，3 灯
python tools/led_sender.py --vid 0x1a2c --pid 0x0b2a 48656C6C6F

# 从文件发送，2 灯
python tools/led_sender.py --vid 0x1a2c --pid 0x0b2a --lamps 2 --file payload.bin

# 离线自检
python tools/led_rx_selftest.py
```

后台可选择：

- **记录并展示数据帧**：写入 LED 日志、显示 HEX/ASCII，并按配置推送。
- **仅同步三灯**：保留三灯状态和成功/错误统计，但不保存或推送 LED 数据帧。

错误统计每 60 秒且仅在变化时写入 Flash，正常重启会再保存一次，避免逐帧磨损。

> 该信道速率很低，且无线键盘可能忽略或延迟 LED 输出报告。传输期间三灯会闪烁，用户手动改变锁定键会中止当前帧。

## 网页安全与配置备份

### 登录与退出

- 设置 Web 密码后，连接热点进入后台前需要再次输入密码。
- 无需用户名，也没有 `admin` 账号概念。
- 会话为随机 Cookie，绑定客户端 IP，24 小时后过期。
- 同一 IP 连续失败 5 次会锁定 5 分钟。
- 首页“退出登录”可立即清除当前会话。

### 配置备份恢复

在 **设置 → 系统 → 配置备份与恢复** 中：

- “导出配置（不含密钥）”适合分享或普通备份。
- “导出完整配置（含密钥）”包含热点、Web、ntfy 主题、推送令牌和 AES 密钥，必须妥善保管。
- 恢复时可选择是否导入文件中的密钥。
- 配置文件先校验，再原子写入，成功后自动重启。

## 网页 OTA 更新

1. 在后台打开 **设置 → 系统 → 网页 OTA**。
2. 选择 `.bin` 文件。支持的浏览器会显示文件大小和 SHA-256；设备上传后也会重新计算。
3. 开始上传并查看进度，期间不要断电。
4. 成功后设备自动重启。

当前构建信息显示为 `v1.3.1 / 2026.12.18-security`。OTA 不需要独立密码，但必须处于已登录后台状态；未设置 Web 密码时，能进入后台即可上传。

独立 ArduinoOTA/espota 监听已关闭，不能绕过网页认证。

## 忘记密码与恢复出厂

### 保留日志的恢复方法

设备没有硬件复位键。忘记热点或 Web 密码时：

1. 快速断电重插 **5 次**。
2. 每次上电时间保持在 **20 秒以内**。
3. 设备删除配置文件并重新进入首次启动向导。

热点恢复为 `USBKeylogger_XXXXXX / 12345678`，**键盘日志、推送状态和历史数据保留**。之后需要重新设置热点名称和密码。

### 清除全部数据

登录后台后使用“恢复出厂设置”，会删除配置、全部键盘日志、LED 日志、统计、序号和推送状态。该操作不可撤销，与保留日志的断电恢复不同。

## 编译与烧录

### PlatformIO（推荐）

安装 PlatformIO Core 后，在仓库根目录执行：

```bash
pio run -e esp12e
```

固件输出：

```text
.pio/build/esp12e/firmware.bin
```

串口烧录：

```bash
pio run -e esp12e --target upload --upload-port COM5
```

Windows 也可使用：

```bat
:: 直接烧录；没有固件时会先编译
flash_esp07s.bat COM5

:: 强制重新编译后烧录
flash_esp07s.bat -b COM5
```

脚本会调用 PlatformIO，不会重复打包或修改固件。若下载器没有自动复位电路，需手动让 ESP-07S 进入下载模式。

### Arduino IDE

打开 `USBKeylogger.ino/USBKeylogger/USBKeylogger.ino`，选择 **Generic ESP8266 Module**：

| 项目 | 设置 |
|---|---|
| CPU | 80 MHz |
| Flash | 4MB（FS:3MB，OTA 约 512KB） |
| Flash Mode | DOUT |
| lwIP | v2 Lower Memory |
| Debug | Disabled / None |
| Upload Speed | 115200（烧录器稳定时可提高） |

依赖库：ESPAsyncTCP、ESPAsyncUDP、ESPAsyncWebServer、ESPAsyncDNSServer。PlatformIO 会按 `platformio.ini` 自动安装。

### 前端构建

修改 `USBKeylogger.ino/common_fixed.js` 后，必须重新生成 gzip 资源：

```bash
cd USBKeylogger.ino
python rebuild_html_h.py
```

然后回到仓库根目录重新执行 `pio run -e esp12e`。直接修改 `html.h` 中普通 HTML 字符串不需要重新压缩 JS。

## 生产文件

本轮生产文件统一位于 [`Hardware/USBKeylogger-Next/`](Hardware/USBKeylogger-Next/)：

| 文件 | 用途 |
|---|---|
| `USBKeylogger-Next.epro2` | 当前嘉立创 EDA Pro 工程，包含原理图和 PCB |
| `PCB_键盘记录器_2025-10-05.epro2` | 早期 PCB 工程备份 |
| `Gerber_USBKeylogger-Next_2026-12-18.zip` | PCB 制板 Gerber、钻孔和飞针测试文件 |
| `BOM_Schematic1_USBKeylogger-Next_2026-12-18.xlsx` | 原理图 BOM |
| `PickAndPlace_USBKeylogger_Next_2026_12_18.xlsx` | 贴片坐标及正反面、旋转角度 |
| `images/assembled.jpg` | 焊接完成实物图 |
| `images/pcb-top.png` | 顶层仿真图 |
| `images/pcb-bottom.png` | 底层仿真图 |

### PCB 顶层与底层

| 顶层 | 底层 |
|---|---|
| ![PCB 顶层](Hardware/USBKeylogger-Next/images/pcb-top.png) | ![PCB 底层](Hardware/USBKeylogger-Next/images/pcb-bottom.png) |

生产前请核对板框、USB 插头方向、ESP-07S 型号、CH9350L 封装及最新原理图。贴片坐标中的旋转角度以嘉立创 EDA 导出结果为准。

> **CH9350L 批次警告**：原项目记录过部分芯片长按按键后持续重复键值的问题。若出现该现象，请更换芯片批次，并先用普通键盘验证数据通路。

## 项目结构

```text
USBKeylogger-Next/
├── USBKeylogger.ino/
│   ├── USBKeylogger/
│   │   ├── USBKeylogger.ino          # ESP8266 主固件
│   │   ├── html.h                   # 页面模板及 gzip 前端资源
│   │   └── favicon.h
│   ├── common_fixed.js              # CSS、i18n、页面交互
│   └── rebuild_html_h.py            # 前端资源生成脚本
├── Hardware/
│   ├── USBKeylogger-Next/           # 当前修改版工程和生产文件
│   ├── V1/                          # 原版小型硬件
│   └── V2/                          # 原版 USB Hub 硬件
├── tools/
│   ├── led_sender.py                # PC 端 LED 发送参考实现
│   ├── led_channel_probe.py         # UART 被动探测工具
│   └── led_rx_selftest.py           # 离线解码自检
├── docs/led_channel.md              # LED 协议说明
├── flash_esp07s.bat                 # Windows 烧录脚本
├── KeylogDecrpyt.html               # 本地 AES 解密工具
├── platformio.ini
├── TODO.md                          # 本轮功能清单及验证记录
└── LICENSE
```

## 验证状态与已知限制

本轮已完成：

- `pio run -e esp12e` 编译通过。
- `node --check common_fixed.js` 通过。
- `python tools/led_rx_selftest.py` 返回 `ALL PASS`。
- 最终固件时间晚于源码，`Version` 保持 `1.3.1`。

**编译和离线自检不等同于实板验证。** 新硬件到货或更新固件后，应实际检查：

1. 双 CH9350 数据通路、按键记录和三灯状态。
2. 热点自动弹页、手动 IP、登录/退出及失败限速。
3. 三组 Wi-Fi 切换、静态 IP、扫描和测试。
4. 日志轮转、断电续传、服务器确认及 HMAC。
5. LED 实际帧接收、错误统计和“仅同步三灯”模式。
6. 网页 OTA、配置恢复和 5 次断电恢复。

其他限制：

- 只支持 HID 键盘协议能覆盖的按键；消费控制、多媒体或厂商自定义报告不一定能解析。
- ESP 没有 CH9350 控制写入通道，不能注入 HID 或主动点亮 LED。
- LED 下行速率很低，不适合大文件或实时控制。
- 部分无线键盘的 LED 省电策略不兼容。
- ntfy 公共服务的消息保留策略以其服务条款为准，长期保存建议自建服务。

## 开源说明

- 本修改版仓库：<https://github.com/zzqsld/USBKeylogger-Next>
- 原项目：<https://github.com/Push3AX/USBKeylogger>
- 原版硬件：<https://oshwhub.com/ant-project/USBKeylogger>
- 许可证：GNU GPL v3，详见 [`LICENSE`](LICENSE)。

修改版保留原项目署名和许可证。发布衍生固件或硬件时，请继续遵守 GPL v3 的源码提供要求。
