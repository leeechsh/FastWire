# FastWire

FastWire 是一个 C 语言网络引擎，负责让两台设备直接相连，连不上时走中继。[FastPeer](https://github.com/leeechsh/fastpeer) 和 [FastRemote](https://github.com/leeechsh/FastRemote) 使用它。界面、安装、更新和账号登录页面由应用自己负责。

| 公开头文件 | 提供什么 |
| --- | --- |
| [fastp2p.h](include/fastp2p.h) | 创建、启停、登录网关、转发、IP 包收发 |
| [fastp2p_session.h](include/fastp2p_session.h) | 按服务名连接对端，带可靠流和数据报通道，互验设备密钥 |
| [fastp2p_service.h](include/fastp2p_service.h) | 运行中改规则和组网、免网卡访问、诊断、更新回调 |

函数名仍以 `fastp2p_` 开头，沿用搬迁前的接口。0.x 版本之间接口可能变化，请锁定具体版本。

引擎需要一个网关来登录和交换信令，本仓库不含网关。`tests/gateway.py` 只供本机测试，不能部署。

## 构建

需要 CMake 3.18、Ninja、Python 3 和 C11 编译器。先编译锁定版本的依赖，再编译引擎。

```bash
python3 scripts/build-deps.py macos-arm64
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DFASTP2P_DEPS_ROOT="$HOME/fastp2p-dev/cross/prefix/macos-arm64"
cmake --build build
ctest --test-dir build --output-on-failure
```

支持 `macos-arm64`、`macos-x86_64`、`linux-x86_64`、`windows-x86_64`，以及 Android、iOS 和 musl 目标，名称见 `scripts/build-deps.py --help`。端到端测试占用本机 `127.0.0.1` 的 27180 至 27183 端口，还需要 `openssl` 命令。

## 在应用中使用

- **动态库**：链接 `fastp2p`，只导出公开头文件里的函数。
- **源码**：把本仓库加为子目录，链接静态目标 `fastp2p_engine`。它会内置应用提供的网关地址和公开 CA，不含任何密钥。

```cmake
set(FASTP2P_BOOTSTRAP_FILE "${CMAKE_CURRENT_SOURCE_DIR}/gateway.json" CACHE FILEPATH "")
add_subdirectory(fastwire)
target_link_libraries(my-app PRIVATE fastp2p_engine)
```

`gateway.json` 的格式见 [bootstrap.example.json](common/bootstrap.example.json)。应用不要引用 `src/` 和 `core/` 下的头文件。

## 目录

| 路径 | 内容 |
| --- | --- |
| `include/` | 公开接口 |
| `src/` | 打洞、连接、会话、转发、虚拟组网 |
| `core/` | 路径选择、路由表、流量统计 |
| `common/` | 应用和引擎共用的小工具、网关预设 |
| `tests/`、`core/*/tests/` | 测试 |
| `docs/` | 设计说明：[会话中继](docs/site-relay.zh-CN.md)、[端口转发](docs/forward.zh-CN.md)、[虚拟组网](docs/mesh.zh-CN.md)、[自己收发 IP 包](docs/ip-io.zh-CN.md)等 |

## 发布

更新 `VERSION`，推送同名标签 `v<版本>`。CI 测试通过后发布各平台动态库、头文件和校验值。

代码从 FastPeer 迁出，保留了提交历史。许可证为 [MIT](LICENSE)。
