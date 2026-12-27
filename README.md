# SOCKS5 代理扫描器 v2.0

基于 PySide6 的 SOCKS5 代理可用性与质量检测桌面工具。在“能不能连”之外，通过代理**真实下载 HLS 分片**来量化速度与质量，并内置可实际播放 m3u8 的验证窗口。

## 功能特性

- **智能代理导入**：粘贴任意文本自动提取 `IP:端口`，支持一行多个、协议前缀、中文冒号/逗号、空格分隔，自动去重并统计无效项。
- **测试 URL 勾选窗口**：内置 10 条测试 URL 可勾选、全选、恢复默认，同时保留自定义 URL 输入。
- **真实质量评估**：不只检测连通性，还校验播放列表内容（`#EXTM3U`）并真实下载首个媒体分片，拒绝“假 200 / 网页分片”，按实测吞吐量计算质量分。
- **质量排序与入口/出口展示**：结果表格显示入口代理、出口 IP、出口位置/运营商、实测速度、质量分、响应时延，默认按质量分降序排列，可点击表头切换排序。
- **实际播放测试**：双击结果行或点击“播放选中代理”，经本地 HLS 中继通过代理拉流播放，实时显示下载速度、已下载量、分片数与失败数。
- **实时测试进度**：左侧显示 `已测 X/总数 · 进行中 · 校验中`，底部状态栏同步进度，结果行区分“排队中 / 测试中”。
- **结果导出**：支持 TXT / CSV 导出，每条结果末尾附带代理地址（CSV 最后一列为“代理地址”）。
- **界面功能**：深色/浅色主题切换、搜索与状态筛选、右键复制/播放、可调整列宽。

## 界面截图

![深色主题](docs/screenshots/ui_dark.png)

![浅色主题](docs/screenshots/ui_light.png)

![测试 URL 选择](docs/screenshots/url_picker.png)

## 下载使用

打包好的单文件程序可在 Releases 页面下载：

[下载 SOCKS5代理扫描工具 v2.0.exe](https://github.com/bbzgcb/socks5-proxy-scanner/releases/download/v2.0/SOCKS5%E4%BB%A3%E7%90%86%E6%89%AB%E6%8F%8F%E5%B7%A5%E5%85%B7%20v2.0.exe)

- 双击运行即可，内置 `proxy.exe` 引擎，无需安装 Python。
- 单文件 exe 首次启动需解压运行库，等待数秒属正常现象。
- 设置与历史输入保存在 `%APPDATA%\Socks5ScannerV2\settings.json`。
- 部分安全软件可能对未签名的 PyInstaller 单文件程序告警，请自行确认信任后放行。

## 从源码运行

环境要求：Windows 10/11、Python 3.12。

```bash
pip install -r requirements.txt
# 将 proxy.exe 放到项目根目录（或程序目录），然后：
python app/main.py
```

> 说明：`proxy.exe` 是独立的 Go 检测引擎，源码仓库不附带该二进制文件，请自行准备并放置于项目根目录，或通过界面右上角“更换引擎”指定路径。

## 打包为单文件 exe

```bash
pyinstaller --noconfirm --clean --onefile --windowed ^
  --name "SOCKS5代理扫描工具 v2.0" ^
  --icon app/assets/icon.ico ^
  --add-binary "proxy.exe;." ^
  --add-data "app/assets;app/assets" ^
  --paths . app/main.py
```

## 质量评分规则

在“播放列表内容校验（推荐）”模式下，质量分（0–100）由三部分构成：

| 维度 | 权重 | 说明 |
| --- | --- | --- |
| URL 通过率 | 50% | 通过代理可用的测试 URL 占比 |
| 实测分片速度 | 35% | 首个媒体分片下载速度的对数归一化值（0–4096 KB/s） |
| 响应时延 | 15% | 播放列表请求耗时（0–5000 ms 线性归一化） |

- “可疑”代理质量分乘以 0.6，“失效”为 0 分。
- 仅状态码模式按 URL 通过率 75% + 响应时延 25% 计分。
- 内容校验由程序独立完成：播放列表仅要求 `#EXTM3U`，并继续下载首个媒体分片；若返回网页或非媒体内容则判定失败。

## 导出格式

- **TXT**：按有效 / 可疑 / 失效 / 待测分组，每条结果行末尾为该代理地址。
- **CSV**：UTF-8 BOM，最后一列为“代理地址”，可直接用 Excel 打开。

## 项目结构

```
app/
  main.py              程序入口（兼容源码与 PyInstaller）
  assets/              应用图标
  s5scan/
    engine.py          proxy.exe 包装、输出解析、结果聚合与质量评分
    tester.py          独立校验客户端（SOCKS5/4A/HTTP）+ 分片测速
    relay.py           本地 HLS 中继（播放列表改写、分片转发、统计）
    player.py          QtMultimedia 实际播放窗口
    ui.py              PySide6 主界面、模型/代理模型、对话框与导出
docs/screenshots/      界面截图
release/               本地打包输出（exe 通过 GitHub Releases 发布）
requirements.txt       Python 依赖
```

## 免责声明

本项目仅用于合法授权的网络与代理质量检测、学习研究。程序内置的测试 URL 来自公开网络示例，使用前请遵守当地法律法规及相关服务条款，不得用于任何未授权访问或侵害他人权益的用途。
