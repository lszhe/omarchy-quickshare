# Omarchy Quick Share (`local.quickshare`)

原生 **Omarchy Shell** Quick Share（附近分享）插件，兼容 Android Quick Share 协议，无需依赖 `packet` 或 `xdg-desktop-portal-gnome`。后台守护进程基于 **C + OpenSSL** 原生实现，常驻内存约 2 MB，支持局域网加密双向收发、状态栏集成与全键盘交互。

## 功能特性

- **轻量原生守护进程**：后台服务 `quickshare-daemon` 使用 C 与 OpenSSL EVP 原生编译，空载常驻内存约 2 MB，支持 AES-NI / SHA-NI 硬件加速。
- **局域网双向收发**：兼容 Android Quick Share 设备，支持扫描附近设备多选发送，以及接收手机或其他设备传来的文件。
- **状态栏集成与键盘流**：提供自适应主题色的状态栏图标（传输或来件时自动高亮），配合 `KeyboardPanel` 完成设备扫描、来件确认与进度查看。
- **用户级后台自启**：通过 `systemd --user` 管理服务生命周期，可在面板内一键启停或开关开机自启。
- **可见性与名称管理**：支持实时切换设备可见性，并在面板内直接修改对外广播的设备名称。
- **安全与目录保护**：收到文件时触发桌面通知并展示 4 位 PIN 校验码；自动清洗传入文件名、防范路径穿越与重名覆盖，支持一键打开或更换接收目录。
- **双语界面**：内置简体中文与英文翻译，随 Omarchy 系统语言自动切换。

## 安装

### 运行依赖

- `gcc`、`openssl`（含开发头文件）
- `avahi`（需确保 `avahi-daemon` 服务处于运行状态）
- `python3`（含 `python-gobject`，用于调用系统 XDG FileChooser Portal）

### 编译与安装

```bash
git clone https://github.com/lszhe/omarchy-quickshare.git ~/.config/omarchy/plugins/local.quickshare
cd ~/.config/omarchy/plugins/local.quickshare
make install
```

### 防火墙配置

如需从手机等外部设备接收文件，请确保防火墙已放行默认监听端口 `53317/tcp`（以 `ufw` 为例）：

```bash
sudo ufw allow 53317/tcp
```

## 使用说明

安装完成后，状态栏会出现 Quick Share 图标。点击图标或通过快捷方式打开面板后，即可启停后台服务、调整设备可见性、选择附近设备发送文件，或在收到传输请求时核对 4 位 PIN 码并确认接收。

### 面板快捷键

| 快捷键 | 说明 |
| :--- | :--- |
| `R` | 立即扫描附近设备 |
| `V` | 切换设备可见性 |
| `O` | 打开接收目录 |
| `Y` / `N` | 接收 / 拒绝待确认的传入文件 |
| `Esc` | 关闭面板或取消名称编辑 |

## 技术与安全概览

- **mDNS 设备发现**：通过 Avahi mDNS（`_FC9F5ED42C8A._tcp`）在局域网内广播和发现兼容设备，默认监听 TCP `53317` 端口（端口被占用时自动回退至随机可用端口），并自动过滤本机局域网地址。
- **端到端加密与防重放**：握手阶段基于 UKEY2（ECDH P-256 + HKDF-SHA256）协商会话密钥，并生成用于人工核对的 4 位 PIN 校验码；传输阶段采用 AES-256-CBC 加密与 HMAC-SHA256 完整性校验，配合严格递增的序列号防止重放攻击。
- **低开销流式传输**：`quickshare-daemon` 采用 `TCP_NODELAY`、4 MB Socket 缓冲与 512 KB 流式分块读写，在保持约 2 MB 常驻内存占用的同时，可充分跑满局域网带宽。

## License

MIT
