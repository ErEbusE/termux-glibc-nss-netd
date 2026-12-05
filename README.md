# termux-glibc-nss-netd

面向 Android Termux `glibc` 环境的轻量级 glibc NSS（Name Service Switch）域名解析模块，直接通过 `/dev/socket/dnsproxyd` 向 Android 系统 `netd` 查询 DNS。

## 解决什么问题

在 Android Termux 中运行原生 Linux `arm64` glibc 程序（如 [opencode-termux](https://github.com/ErEbusE/opencode-termux)、[dsh-termux](https://github.com/ErEbusE/dsh-termux)、glibc Node.js / Bun 等）时，glibc 解析器会绕过 Android `netd`，直接读取 `$PREFIX/glibc/etc/resolv.conf`（默认指向 `8.8.8.8` / `8.8.4.4`）发送裸 UDP 53 查询，导致：

- **绕过 Android VPN / FakeIP**：无法拿到 VPN 分配的 FakeIP，请求被迫以裸 UDP 53 经代理绕海外或走直连；
- **5~15 秒 DNS 超时**：代理 UDP 丢包或国内网络直连 `8.8.8.8` 时频繁触发 glibc 默认的 5 秒重试超时；
- **无法跟随网络切换**：切换 Wi-Fi、蜂窝网络、VPN 或系统私人 DNS（DoT）时不会自动生效。

`libnss_netd.so.2` 将 glibc 的 `hosts` 查询接入 Android 原生 `netd`：

- ✅ **零 root、零 proot、零 `/sdcard` 存储权限、零后台常驻进程**
- ✅ **零 `LD_PRELOAD`**：仅被 glibc 进程内部按 `nsswitch.conf` 动态加载，完全不污染 Termux Bionic 子进程（`bash`、`git`、`python` 等）
- ✅ **原生兼容 Android VPN FakeIP**、分流规则、系统私人 DNS（DoT）与网络切换
- ✅ **自动回退**：`hosts: files netd [NOTFOUND=return] dns`，若 `dnsproxyd` 不可用则自动回退到标准 `dns`（`resolv.conf`）
- ✅ **全局生效**：安装一次，Termux 下所有 glibc 程序同时受益，预编译版本仅依赖 `GLIBC_2.17` ABI

## 快速安装

> 仅支持 **arm64 (`aarch64`)** Android 设备，需已安装 Termux `glibc`（`pkg install glibc-repo && pkg install glibc`）。

**方式 A：从 GitHub Release 一键安装预编译版（推荐，无需安装编译器）**

```sh
curl -fsSL https://github.com/ErEbusE/termux-glibc-nss-netd/releases/latest/download/install.sh | bash
```

> 安装指定版本：`curl -fsSL https://github.com/ErEbusE/termux-glibc-nss-netd/releases/download/<tag>/install.sh | bash -s -- -r <tag>`

**方式 B：本地从源码编译安装**

需要安装 glibc 编译器：`pkg install gcc-glibc make`

```sh
git clone https://github.com/ErEbusE/termux-glibc-nss-netd.git
cd termux-glibc-nss-netd
make && make install
```

安装完成后会写入两处文件：
1. `$PREFIX/glibc/lib/libnss_netd.so.2`
2. `$PREFIX/glibc/etc/nsswitch.conf`（`hosts: files netd [NOTFOUND=return] dns`）

## 验证

用任意 glibc 程序测试解析（如 `getent`）：

```sh
env -u LD_PRELOAD "$PREFIX/glibc/bin/getent" ahosts registry.npmjs.org
```

若本机开启了带 FakeIP 的 VPN，应能毫秒级返回 FakeIP（如 `198.18.x.x`）；直连域名则按系统当前网络 / VPN 规则返回真实 IP。

## 卸载

```sh
curl -fsSL https://github.com/ErEbusE/termux-glibc-nss-netd/releases/latest/download/install.sh | bash -s -- --uninstall
```

或在仓库目录执行 `make uninstall`。卸载会移除 `$PREFIX/glibc/lib/libnss_netd.so.2` 并清理 `$PREFIX/glibc/etc/nsswitch.conf`。

## 工作原理

1. glibc 进程调用 `getaddrinfo()` / `gethostbyname*()` 时，读取 `$PREFIX/glibc/etc/nsswitch.conf`；
2. 匹配到 `netd` 后加载 `libnss_netd.so.2`，调用 `_nss_netd_gethostbyname4_r` / `_nss_netd_gethostbyname3_r`；
3. 模块通过 `AF_UNIX` 套接字连接 Android 系统的 `/dev/socket/dnsproxyd`（与 Bionic `libc` 协议一致），发送 `getaddrinfo` 请求并解析返回结果；
4. 解析成功返回 `NSS_STATUS_SUCCESS`；域名不存在返回 `NSS_STATUS_NOTFOUND`（配合 `[NOTFOUND=return]` 立即返回，不再等待 `resolv.conf` 超时）；若 `dnsproxyd` 连接失败返回 `NSS_STATUS_UNAVAIL`，自动回退到 `dns`。

## 许可证

[MIT](LICENSE) © ErEbusE
