# security_gateway

[English](./README.md) | 简体中文

`credential_router` 存储层的 Python 实现：一个基于代码内 schema 的加密字段存储库。它移植 Go 服务的 `crypto`、`platform` 与 `vault` 三个包；Go 服务本身是外部参考实现，不在本仓库中。

客户端和 LLM 网关集成由调用方实现；本包只提供密码学原语、平台层和 vault。

## 目录

```
src/                  security_gateway 包（package-dir 把 src 映射为 security_gateway）
  crypto/             密码学原语与落盘格式
  platform/           错误封装、配置与进程级保护
  vault/              通用加密字段存储（schema、记录、密钥、轮换）
tests/
  unit/               每个包一个目录
```

每个子包与一个 Go 包一一对应。上游 Go 实现只作为行为参考，不在本仓库中；每个 Python 模块的 docstring 记录了它移植的规则和原因，因此以 docstring 和本 README 作为主要参考。

## 能力

- 记录按 id 存取，字段由宿主在代码里声明的 `Schema` 描述。
- 字段可以原样存储，也可以用数据加密密钥（DEK）加密。schema 是权威来源；落盘字节上的标记只用于读取时交叉校验。
- DEK 由密钥加密密钥（KEK）包裹。KEK 由三份分片（文件、SQLite、内置常量）异或后再经 PBKDF2 派生。内置常量分片随包发布，应视为公开值。安全边界是：只拿到文件分片或只拿到 SQLite 分片的攻击者都无法还原 KEK；这防的是离线数据窃取，不是能同时读取文件与数据库的本地提权。
- 记录字段编码为 `VREC` 容器后存进 `vault_record.data`；schema、密钥元数据和同步状态分别放在 `vault_schema`、`vault_key_metadata` 与 `vault_sync_state`。
- 支持 DEK 轮换、自动轮换和接管未完成的轮换。新 schema 只在加性变更时被接受：已有字段必须保留原类型和加密状态；重命名、删除、改类型或改加密状态会被拒绝，需要显式迁移。存储会保留已经见过的旧 schema 版本，旧记录仍可读取。
- 记录以 id 为键。唯一的批量读取是 `Vault.list(prefix)`，它列出 id 以该前缀开头的记录；没有按字段查询的接口，也没有二级索引。

## 安装

```sh
pip install -e .
pip install -e '.[dev]'
```

核心包只依赖 `cryptography` 与 `PyYAML`。

## 测试

```sh
pip install -e '.[dev]'
pytest tests -q
```

当前测试位于 `tests/unit/`，覆盖 `crypto`、`platform` 与 `vault`。尚未移植的行为以 Go 服务的测试为参考。

## 读写记录

```python
from security_gateway.vault import (
    Config as VaultConfig,
    FieldDef,
    Record,
    Schema,
    Type,
    Value,
    Vault,
)

schema = Schema(version=1, fields=[
    FieldDef(name="kind", type=Type.STRING),
    FieldDef(name="secret", type=Type.BYTES, encrypted=True),
])
vault = Vault.open(VaultConfig(data_dir="/var/lib/credential-router/vault"), schema)

record = Record(id="some/record/id")
record.set("kind", Value.new_string("api_key"))
record.set("secret", Value.new_bytes(b"..."))
vault.put(record)
secret = vault.get("some/record/id").get_bytes("secret")
```

## etcd 与集群

etcd 是 vault 的写权威；不配 `etcd` 就是单机模式。

### 客户端

`etcd.client` 选择后端。唯一支持的后端是 `etcd3gw` 可选 extra；旧 gRPC `etcd3`
extra 已移除——上游 etcd3 0.12 的生成代码无法在任何含 CVE 修复的 protobuf
运行时上加载（CVE-2025-4565、CVE-2026-0994），保留该 extra 会把 protobuf 钉死在
无修复的 3.x 线：

```sh
pip install "security-gateway[etcd3gw]"   # HTTP/JSON gateway，无 protobuf 依赖
```

`etcd3gw` 要求 etcd 开放 `/v3/*` HTTP gateway，且 Python 3.11 以上。未安装时，
连接会直接报错。

### 存量 gRPC（`etcd3`）部署的迁移

移除 extra 不会改动运行中的集群，但仍选择 `etcd3` 的配置会在校验阶段被拒绝
（`platform/config.py` 的 `Config._validate_etcd`），拨号入口（`vault/etcd.py` 的
`dial_etcd`）也会拒绝旧客户端——即使环境里仍装有旧依赖。未启用 etcd 的单机部署、
以及已使用默认 `etcd3gw` 的部署不受影响。原地升级步骤：

1. 确认 etcd 服务端已开放 `/v3/*` HTTP/JSON gateway，核对端点协议
   （`http://` / `https://`）与 TLS / mTLS 配置；若服务端为 gateway 单独配置了监听地址，
   需把 `etcd.endpoints` 指向该地址。
2. `pip install "security-gateway[etcd3gw]"`。
3. 将配置中的 `etcd.client` 改为 `etcd3gw`，或删除该项以采用默认值。
4. 保留已有节点身份，用迁移后的配置以 etcd 模式打开 vault，写入一条隔离的验证记录
   并读回，确认集群读写正常后删除该记录。不要对存量节点重复执行 `vault.provision`：
   它只向本地节点密钥库写入身份，已有身份时会报错退出（返回码 2），也不会访问集群，
   因此既不能作为升级步骤，也不能证明网关可以读写目标集群。仅对确实缺少身份的新节点，
   先按下文「节点身份」执行一次 `vault.provision`。
5. 移除 extra 声明不会自动卸载已安装的包。用 `pip list` 检查环境中是否残留
   `etcd3`、`grpcio`、`protobuf<4`，确认无其他组件依赖后移除。

### 节点身份

节点 id 不再配置：首次打开 etcd 模式时在 `<data_dir>/node-id` 生成并持久化一个 UUID；
data_dir 丢失即视为新节点。旧部署可以用 `cluster.node_id` 作为一次性的迁移 seed，文件
生成后就不再读取。

身份私钥建议放进节点密钥库（独立单机 vault，路径不在任何 vault 的 data_dir 下）：

```yaml
node_key_store:
  data_dir: /var/lib/security-gateway/node-keys
  logical_name: vault
cluster:
  node_ca_file: /etc/security-gateway/node-ca.pem
```

```sh
python -m security_gateway.vault.provision \
  --store /var/lib/security-gateway/node-keys \
  --logical vault \
  --cert /etc/security-gateway/node.pem \
  --key /etc/security-gateway/node.key
```

路由器自己的凭据库使用 `--logical credentials`。运行时只读密钥库，不写记录。

### 四组证书

| 配置 | 作用 |
|---|---|
| `etcd.tls.server_ca_file` | 验证 etcd 服务端证书 |
| `etcd.tls.client_cert_file` / `client_key_file` | 本节点向 etcd 出示的客户端证书（mTLS） |
| `cluster.node_cert_file` / `node_key_file` | 节点 handover 身份，必须是 ECDSA（也可由 `node_key_store` 提供） |
| `cluster.node_ca_file` / `trusted_peer_fingerprints` / `trust_roster` | 决定哪些节点证书可以接收集群密钥；配置 CA 或指纹时两者只能选一个，或配置 `trust_roster: true` 并开启 etcd mTLS |

`etcd.tls.server_ca_file` 可以单独存在；client 证书和私钥必须成对。节点身份和
etcd 客户端证书是两套材料，不能互相替代。

只有在显式设置 `cluster.trust_roster: true`、同时开启 etcd mTLS
（`etcd.tls.server_ca_file` + `client_cert_file`/`client_key_file`）且所有 endpoint
都是 `https://` 时，才可以用 etcd roster 代替集群信任锚。仅仅配置 mTLS 不会隐式切换信任策略：
没有 `trust_roster` 时缺少信任锚仍会拒绝启动。此时节点信任 etcd roster 里有效且可用于客户端认证的证书，
前提是 etcd 服务端确实开启了 `--client-cert-auth` 和 RBAC，并且只有受信任的集群节点
持有 etcd 客户端证书。明文 etcd 和只验证服务端的普通 TLS 仍必须配置
`cluster.node_ca_file` 或 `cluster.trusted_peer_fingerprints` 二者之一。
`platform.Config.validate()` 从显式 `etcd.tls` 文件判断 mTLS，或在启用
`node_key_store` 时交给 vault 层在打开时校验证书库里保存的客户端证书对；
直接打开 vault `Config` 时，由 `node_key_store` 提供的客户端证书对也算开启 mTLS。

三套示例：

```yaml
# 1. 明文 etcd
etcd:
  endpoints: ["http://127.0.0.1:2379"]
  namespace: credential-router
  client: etcd3gw
cluster:
  node_ca_file: /etc/security-gateway/node-ca.pem
node_key_store:
  data_dir: /var/lib/security-gateway/node-keys
```

```yaml
# 2. 只验证 etcd 服务端
etcd:
  endpoints: ["https://etcd.example:2379"]
  tls:
    server_ca_file: /etc/etcd/ca.pem
```

```yaml
# 3. mTLS
etcd:
  endpoints: ["https://etcd.example:2379"]
  tls:
    server_ca_file: /etc/etcd/ca.pem
    client_cert_file: /etc/etcd/client.pem
    client_key_file: /etc/etcd/client.key
```

> 示例 2、3 只列出 `etcd` 段；实际配置还要合并 `cluster` 身份，以及 `node_key_store`（或 `cluster.node_cert_file`/`node_key_file`）。示例 1、2 还必须有 `cluster` 信任锚；示例 3 要省略信任锚，还必须同时设置 `cluster.trust_roster: true`（`https://` endpoint 上的 etcd mTLS 是前提，不是隐式切换），否则 `validate()` 会拒绝。

### 下线节点

每个节点定期刷新 roster 的 `last_seen`。超过 `ROSTER_GRACE_SECONDS`（当前 1 小时）
既没有 presence、也没有刷新 last_seen 的节点，其 roster 记录会被清掉；宽限期远长于
15 秒的 presence 租约，短暂分区不会误删。

## 当前范围

- 本包不监听端口，也不实现 UDS 服务。HTTP 接口、凭据路由和 LLM 网关集成由调用方实现。
- `VREC` 容器、包裹后的 DEK、密钥快照文件、SQLite DDL 与密钥派生参数都属于兼容性契约；改动需要两侧一起迁移。

## 兼容性规则

这些不是风格偏好。破坏任意一条，都会让读取另一方写入数据的部署失效。

1. **落盘格式不变。** `VREC` 容器、包裹后的 DEK 和密钥快照文件都由格式固定；改动需要两侧迁移。
2. **SQLite DDL 不变。** 表、列、索引和默认值保持一致。
3. **密钥派生不变。** 同样的三份分片、异或、盐、迭代次数和每种模式的 PRF。
4. **etcd keyspace 不变。** 前缀、值编码和 generation fence 保持一致。
5. **UDS 帧格式不变。** 长度前缀、JSON 形状和错误码保持一致。本包既不实现 UDS 监听器，也不实现帧编解码；帧格式属于外部服务封装与上游实现，本仓库没有对应的编解码代码。
