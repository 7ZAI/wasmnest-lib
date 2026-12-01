# Android / AAudio 采集装配配方

`wasmnest-audio-engine` 默认形态不依赖任何原生音频库；Android 采集由宿主以
`common-host` + `backend-cpal` 两个 feature 装配，cpal 在 Android 上走 AAudio。
本文件给出可复现的构建前提、链接方式与权限装饰器用法，供宿主侧装配与排障使用。

## 1. 构建前提

- Rust 目标：`aarch64-linux-android`（或设备实际 ABI 对应目标），通过
  `rustup target add aarch64-linux-android` 安装。
- Android NDK：设置 `ANDROID_NDK_HOME`（或 `NDK_HOME`），并让 cargo 能找到
  NDK 内的 clang 作为链接器；推荐在宿主仓 `.cargo/config.toml` 固定
  `[target.aarch64-linux-android] linker` / `ar`，避免每个开发者手工导出。
- API 级别：AAudio 自 API 26 起可用；宿主最低 API 低于 26 时需要提供回退后端，
  不得在运行期静默把采集失败当作「无麦克风」。

## 2. 依赖与 feature

宿主 crate 只依赖能力 crate 的装配 feature，不直接依赖 cpal：

```toml
[dependencies]
wasmnest-audio-engine = { path = "<能力仓>/wasmnest-audio-engine", features = ["common-host", "backend-cpal"] }
```

- `common-host` 负责把能力域接到 `wasmnest:audio@0.0.1` 的 WIT 绑定；
- `backend-cpal` 提供真实采集后端；Android 目标下 cpal 使用 AAudio；
- 默认形态（不加这两个 feature）保持零原生音频依赖，`cargo tree -e normal`
  不应出现 `cpal` / `wasmtime` / `wit-bindgen`。

链接由 cpal 的 Android 后端声明 `libaaudio`；宿主无需手写 `#[link]`，但需要确认
最终产物确实带上了 AAudio 动态库（`readelf -d` 查看 `NEEDED` 项）。

## 3. 装配形态

宿主装配沿用桌面同形：

1. 实现 `AudioPorts`（本仓提供宿主权限门的 `check_permission` 适配）；
2. 用 `AudioHub::new(backend, AudioLimits)` 安装引擎；
3. 通过 `install_hub` 注册能力域，并由模块自报 `MODULE_NAME` /
   `MODULE_INTERFACES` / `MODULE_PERMISSIONS`；
4. 权限门只允许 `audio:capture`（open/start/stop/close）与 `audio:io`
   （list-devices/status/ring-fetch/level）；两域独立授予。

## 4. 系统麦克风授权（RECORD_AUDIO）

- `AndroidManifest.xml` 声明 `RECORD_AUDIO` 只是静态前提；插件侧采集还需要运行时
  授权。
- 授权不要扩展 `AudioPorts`：以 `CaptureBackend` 装饰器包住真实后端，在 `open` /
  `start` 前请求 `RECORD_AUDIO`，拒绝时返回 `AudioError::AccessDenied`，让插件侧
  错误映射保持单一来源。
- 拒绝结果在进程内缓存，用户勾选「不再询问」后不再重复弹窗；提示引导用户去系统
  设置授权。
- 录音中系统撤销权限或路由切换由引擎的 `status.termination` 上报；若后端不产生
  终止原因，插件会在停止阶段得到空音频，需在真机报告中显式记录该退化。

## 5. 音频焦点与后台切换

- 采集前请求音频焦点，失去焦点时按产品策略停止或继续；停止路径必须走
  `stop` + `close`，不得只停流不释放句柄。
- 应用退到后台时，Android 可能回收麦克风；插件依赖 `status` 的终止原因收敛，
  不假设后台常驻录音。

## 6. 验证

```bash
cargo check --manifest-path <能力仓>/wasmnest-audio-engine/Cargo.toml \
  --features backend-cpal --target aarch64-linux-android
```

- 成功：编译通过。
- 失败：按跨仓阻塞上报，不得改 WIT、不得降级为 WebView 录音。
- 本机未安装 Android 目标或 NDK 时，本条只能记录为「未验证」，不得记为通过。