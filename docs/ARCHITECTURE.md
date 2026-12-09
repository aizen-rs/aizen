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

各功能 crate 依赖 `aizen-core`。CLI 负责组装与调度。本阶段已经实现 core，功能 crate 的职责描述用于后续实现。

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
- `HandshakeEvidence` 包含已协商的 TLS 版本、可选的密钥交换组、密码套件及对端提供的证书链摘要。协议、组和密码套件以 TLS 编号序列化。证书摘要包含公钥算法 OID、可识别时的密钥长度、可指明时的曲线 OID 和 Unix 秒有效期。这份报告反映调用方提供的连接，其证书验证语义来自该连接的 TLS 配置。
- `RiskAssessment` 表达此次连接的密钥交换等级。TLS 1.3 的 X25519MLKEM768 为 `Hybrid`，已识别的经典组为 `Classical`，TLS 1.2 或更早为 `Legacy`，其他组合为 `Indeterminate`。经典握手结果仅反映本次协商。客户端兼容性和服务端的其他候选组需要另外取证。

扫描计划以相同的 `Result<HandshakeEvidence, ProbeError>` 贯穿 DNS、TCP、TLS 和证据采集。应用层可以保留原始证据，再按独立策略评级。在途任务与结果缓冲应具备明确上限。

## 授权连接与资源

`HybridClient` 和 `HybridServer` 持有私有配置，强制混合协商。客户端校验服务端身份并在收到请求时提交客户端证书。服务端强制校验客户端身份。只有完成对应角色的对端验证且协商出 TLS 1.3 与 X25519MLKEM768，端点才返回持有该连接的 `AuthorizedHybridStream<IO>`。远端对本端身份的验收由远端角色执行。

令牌字段私有，消费令牌才释放对应的 TLS 流。令牌及端点提供脱敏的 `Debug`。证据、评级、错误可克隆和序列化。后续隧道的转发入口应消费授权流。网关可依据部署场景使用允许经典回退的配置，并独立选择上游 TLS 策略。

配置在连接建立前组装和复用。证书解析、报告分配和诊断日志位于证据采集路径。授权检查只读取已有 TLS 状态并移动流的所有权。

## 验证

Core 测试使用内存双工流和本地测试证书，覆盖实际混合协商、经典回退、强制混合拒绝、证书证据及授权流的构造边界。工作区使用 `Cargo.lock` 固定解析后的依赖版本。

```sh
RUSTFLAGS="-D warnings" cargo test -p aizen-core
RUSTFLAGS="-D warnings" cargo check --workspace
```
