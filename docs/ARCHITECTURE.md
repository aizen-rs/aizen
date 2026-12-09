# Aizen 系统架构

Aizen 是可嵌入 Rust 应用的后量子 TLS 工具套件，覆盖端点评估、服务入口和点对点通信。产品目标与交付顺序见 [产品需求文档](aizen_prd.md)。

## 模块与依赖

| Crate | 职责 |
| --- | --- |
| `aizen-core` | 共享 TLS 配置、握手证据、错误、评级与已授权连接类型 |
| `aizen-scan` | 目标解析、DNS、连接与握手超时、有界并发、流式报告 |
| `aizen-gate` | 入口 TLS 终结、SNI 证书选择、独立的上游连接策略 |
| `aizen-tunnel` | 双向认证、强制混合密钥交换与转发 |
| `aizen` | CLI 参数、运行编排、报告渲染与退出码 |

CLI 通过 `aizen-scan` 运行巡检。Core 提供共享安全契约。CLI 通过 `aizen-gate` 启动网关。CLI 也可启动 `aizen-tunnel` 的客户端或服务端。

## TLS 配置

`crypto::client_config(policy, roots)` 返回 `Result<Arc<ClientConfig>, ConfigError>`，以显式传入的根证书集执行 WebPKI 服务端验证。`crypto::server_config(policy, chain, key, client_roots)` 返回 `Result<Arc<ServerConfig>, ConfigError>`。配置消费私钥所有权，提供客户端信任根时强制校验客户端证书。两者均使用显式 AWS-LC provider，配置可跨连接共享。

| `NegotiationPolicy` | 候选组，按优先顺序 | 协议 |
| --- | --- | --- |
| `HybridPreferred` | X25519MLKEM768、X25519、secp256r1、secp384r1 | TLS 1.3、TLS 1.2 |
| `HybridRequired` | X25519MLKEM768 | TLS 1.3 |
| `ClassicOnly` | X25519、secp256r1、secp384r1 | TLS 1.3、TLS 1.2 |

当前配置禁用会话恢复，以便每次连接都有独立握手。握手执行者负责设置截止时间。常规构建器对证书执行标准验证。

## 探测、证据和评级

```rust
pub fn handshake_evidence(connection: &rustls::CommonState)
    -> Result<HandshakeEvidence, ProbeError>;

impl RiskPolicy {
    pub fn assess(&self, evidence: &HandshakeEvidence) -> RiskAssessment;
}
```

- `ProbeError` 表达 DNS 失败、TCP 超时或拒绝、TLS 超时或握手失败、本地证书验证失败、证据提取失败及可确认的本地策略违反。对端的通用 TLS alert 保留为握手错误。
- `HandshakeEvidence` 包含已协商的 TLS 版本、可选的密钥交换组、密码套件及对端提供的证书链摘要。协议、组和密码套件同时序列化 TLS 编号与可读名称。证书摘要包含公钥算法 OID、可识别时的密钥长度、可指明时的曲线 OID 和 Unix 秒有效期。这份报告反映调用方提供的连接，其证书验证语义来自该连接的 TLS 配置。
- `RiskAssessment` 表达此次连接的密钥交换等级。TLS 1.3 的 X25519MLKEM768 为 `Hybrid`，已识别的经典组为 `Classical`，TLS 1.2 或更早为 `Legacy`，其他组合为 `Indeterminate`。经典握手结果仅反映本次协商。客户端兼容性和服务端的其他候选组需要另外取证。

`ProbeTls::inspect` 在扫描专用入口完成 TLS 握手并返回证据。默认严格验证证书链、名称和有效期。显式启用 `--insecure` 时，握手签名仍由 AWS-LC 验证，报告标记 `certificate_trust: unverified`。混合组的结果描述与应答方的协商。应答方身份是否验证由证书状态单独表达。

## 扫描与 CLI

`Scanner::scan` 产出单目标报告。`Scanner::scan_many` 消费目标流，按配置限制同时运行的探测数，并按完成顺序产出报告。DNS、TCP 连接和 TLS 握手各有独立的超时。TCP 候选地址依次尝试，未用完的阶段预算在剩余候选间重新均分，报告记录成功或最后尝试的 IP。系统 DNS 调用在实际结束前一直持有并发许可。

```sh
aizen scan www.example.com:443 --format json
aizen scan --file targets.txt --insecure --timeout 5 --concurrency 16
aizen scan www.example.com --policy hybrid-required --fail-on-vulnerable
```

目标文件每行一个地址，支持空行和以 `#` 开头的注释。CLI 默认使用 WebPKI 公共根，可用 `--ca-cert` 追加私有 CA。库调用方可以传入自己的信任根。JSON 流式输出数组。成功报告包含证据、评级及证书信任状态，失败报告通过 `error.kind` 表达具体阶段。启用 `--fail-on-vulnerable` 时，任一目标缺少混合协商证据即退出 1，包括探测失败。无目标、输入错误及命令运行错误退出 2。

## 网关

`HybridServer::for_ingress` 组装服务端认证的 `IngressTls`。入站接受混合优先或混合强制策略，返回包含实际协商状态的 `IngressConnection`。优先模式允许经典回退。强制模式只允许 TLS 1.3 与 X25519MLKEM768。要求双向认证的隧道使用独立的 `AuthorizedHybridStream` 契约。

网关当前转发 HTTP/1.1，启动时加载证书并解析一个固定上游 origin。入站 TLS 和上游传输分别配置和记录。HTTP 上游使用明文 TCP。HTTPS 上游用独立的经典 TLS 配置验证证书和主机名。结构化事件使用 `link=ingress` 或 `link=upstream` 标识链路，并记录各自实际协商的 TLS 参数及耗时。HTTP 响应前的上游故障映射为 502，超时映射为 504。

请求与响应的数据帧按背压流式转发，移除逐跳头和 trailer。网关重建来源 IP、入站协议和混合组标记。当前每个 HTTP 请求短用一条上游连接。入站监听在活动连接达到上限时停收，计数包含正在握手的连接。入站连接复用启动期的 `Arc<Gate>`。读写空闲阈值、HTTP 头部期限和握手期限独立于停机排空期限。关闭时先停止监听，取消未完成握手，并在排空限时内完成在途 HTTP 请求，超时后终止剩余连接。HTTP/2、多路由和 SNI 选证书属于后续能力。

## 授权连接与资源

`HybridClient` 和 `HybridServer` 持有私有配置，强制混合协商。客户端校验服务端身份并在收到请求时提交客户端证书。服务端强制校验客户端身份。只有完成对应角色的对端验证且协商出 TLS 1.3 与 X25519MLKEM768，端点才返回持有该连接的 `AuthorizedHybridStream<IO>`。远端对本端身份的验收由远端角色执行。

令牌字段私有，消费令牌才释放对应的 TLS 流。令牌及端点提供脱敏的 `Debug`。证据、评级、错误可克隆和序列化。隧道的双向转发入口消费授权流。网关可依据部署场景使用允许经典回退的配置，并独立选择上游 TLS 策略。

配置在连接建立前组装和复用。证书解析、报告分配和诊断日志位于证据采集路径。授权检查只读取已有 TLS 状态并移动流的所有权。

## 点对点隧道

客户端监听本地应用的 TCP 连接，并使用 `HybridClient` 连接固定隧道服务端。服务端使用 `HybridServer` 校验客户端证书，只在授权后连接固定 TCP 目标。两端各自显式加载对端 CA，TLS 段要求 TLS 1.3、X25519MLKEM768 和双向证书认证。两侧的本地应用 TCP 段保持原始协议。

服务端完成认证并连接目标后，对授权 TLS 流写入版本化就绪标记。客户端等待该标记，以确保服务端已进入已授权转发状态。标记在 TLS 段内消费。转发函数只接收 `AuthorizedHybridStream`，通过 Tokio `copy_bidirectional` 传输两侧字节并传递半关闭。任一方向有字节进度都会刷新整条连接的空闲期限。

网关与隧道共用 core 的有界监听器。隧道连接数包含建立阶段和转发阶段，接受和外连的 TCP 套接字均启用 NODELAY。关闭时停止接收并取消建立中的连接，已授权且完成就绪协商的流可在排空时间内结束。

## 验证

Core 测试使用内存双工流和本地测试证书，覆盖实际混合协商、经典回退、强制混合拒绝、证书证据及授权流的构造边界。网关测试覆盖实际混合协商、独立 HTTP / HTTPS 上游、强制策略拒绝、连接上限和排空。扫描和 CLI 集成测试使用回环端点，覆盖证书模式、超时、拒绝连接、并发上限、文件输入、JSON 与退出码。工作区使用 `Cargo.lock` 固定解析后的依赖版本。

```sh
RUSTFLAGS="-D warnings" cargo test --workspace
RUSTFLAGS="-D warnings" cargo check --workspace
```
