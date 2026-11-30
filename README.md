# 冷卷 Merkle 恢复台（Flask）

日志热卷损坏后的分批恢复服务：封存时只留有原始 Merkle 根，冷库里的正文与
路径证明分批发回。服务按 Merkle 包含证明逐个子树开放下载，无需等整卷到齐。

## 目录

```
app/
  merkle.py     SHA-256 Merkle 原语：叶子/内部节点域分离哈希、子树证明验证
  logindex.py   UTF-8 JSONL 扫描：片内行/首尾分片、跨行拼接、trace_id 抽取
  store.py      持久化层：SQLite（摘要/锚点/计数器/trace 索引）+ 只写正文文件
  web.py        Flask 路由（页面、初始化、补片、证明、下载、trace 检索、重置）
  templates/    恢复页面
samples/
  generate_sample.py  生成确定性样例卷、子树证明与分批清单（二进制 Merkle 夹具）
  drive_sample.py     真实 HTTP 驱动：两种到达顺序 + 混合批次 + 篡改修复
  generate_log_sample.py 生成刻意跨行的 UTF-8 JSONL 卷与期望命中区间
  drive_log_sample.py    全链路演示：跨行命中在重传/补证前后的开合
tests/
  selftest.py      纯函数 / 存储语义 / Flask 端到端 / 重启持久化（69 项）
  selftest_log.py  日志检索：跨行、核验闸门、重传替换、64KiB、重启、无回读、
                   并发查询、Flask 路由（93 项）
Dockerfile, docker-compose.yml, requirements.txt
```

## Merkle 约定

- 叶子（0 层）：`SHA256(0x00 || chunk)`；内部节点：`SHA256(0x01 || left || right)`，
  域分隔前缀保证两类摘要不可互混。
- `k` 层节点覆盖连续 `2^k` 片；父节点 `(k+1, j//2)`，兄弟 `(k, j^1)`。
- 子树证明 = 自底向上的兄弟摘要列表，长度恰为 `h - subtree_level`，
  折叠结果与封存根做恒定时间比较。
- 片数范围 2～4096 且必须为 2 的幂（h ∈ [1, 12]）。

## 生命周期与安全规则

1. `/init` 用原根与片数封存任务；之后不可重复封存（重置除外）。
2. `POST /chunks` 按原编号补正文：
   - 已验证片返回 **409，不可覆盖**；
   - 未验证片可重传，旧正文被原子替换，其祖先摘要先失效再重算；
   - 上传路径**从不回读已存正文**，叶子摘要直接由入站字节计算。
3. `POST /proofs` 另传子树摘要 + 路径证明：
   - 路径折叠不等于根 → 标记 `proof_invalid`，对应整片范围在页面标红；
   - 证明有效但摘要与当前正文不符 → `body_mismatch`，同样标红范围，
     重传正确的未验证片后自动翻为 `verified`；
   - 证明有效且正文未齐 → `pending`，到齐即自动验证。
4. 只有某片处于 `verified` 子树内时 `GET /download/<i>` 才开放，
   按子树粒度放行，不等整卷。

## 日志检索（trace_id 车道）

在 `/init` 封存时带 `log_search`（页面勾选框，或 JSON `"log_search": true`）
即可开启；未开启的任务调用检索会返回 400，车道状态记录在 `meta` 中并随重启保留。

**数据约定**：原卷为 UTF-8 JSONL，每行一个 JSON 对象且以 `\n` 结束、含字符串
字段 `trace_id`，单行 ≤ 64 KiB，一行最多跨过一条相邻片边界（可落在相邻两片）。
开启后补传的片必须非空（空片返回 400）。

**索引只在入站字节上构建**（`app/logindex.py` + `store._index_log_chunk`）：

- 补片时直接扫描入站字节，按换行切成“片内整行 / 首部续行 / 尾部待续”，
  片段字节与字节区间写入 SQLite 表 `log_chunks`、`log_lines`；
  **不回读任何已存正文文件**，`body_rereads_total` 恒为 0。
- 跨片行由相邻两片的首尾片段拼接后解析 `trace_id`，按“行首位置”唯一去重；
  两片任意顺序到达都能汇合（晚到的左片会对右片已存首段做迟到归类）。
- 未验证片重传：先删除所有触碰该片的索引行，再用当前入站字节重建——
  **只认当前正文**，旧内容立即失效；已验证片仍返回 409 不可覆盖。
- 多行 UTF-8 字符若从字节中间被切开，按字节拼接后再解码，区间仍精确。

**检索与核验闸门**（`GET /search?trace_id=...`）：

- 只查 `log_lines` 上 `trace_id` 的索引和锚点核验状态，不读正文、不扫全卷；
- 一条命中返回所在片号与**片内字节区间**（跨片行给两段），可逐字节重建整行；
- **整行所在的每一片、以及判定行首的片，都通过原根核验后才会命中**；
  仍未核验的候选行计入 `hidden_unverified` 暂隐，不泄露未验内容；
- 整卷未核验完成时 `results_may_be_incomplete=true`，页面与 JSON 均提示
  “结果可能不全”；全部核验后该提示消失。
- 补证明期间，其他已核验片上的查询在同一把可重入锁下照常返回
  （见 `selftest_log.py` 的并发用例）。
- 索引、片段、计数器全部持久化在 SQLite，**重启后可继续补片与查询**。

检索相关计数（已索引行、检索次数、已核验命中/暂隐候选、格式异常/超长跳过）
显示在页面“日志索引计数”面板并出现在 `/snapshot` 中。

## 读取预算与实读计数

- 每补一片，向上折叠时每层只读取**一个**兄弟摘要，因此每片计数读取
  ≤ h 条（h=树高），优于题面“最多 4h 条”的上限；页面与 `/snapshot`
  同时显示预算 4h、最近一片实读、累计实读与**正文回读（恒为 0）**。
- 计数只覆盖写路径上的摘要表读取（`_get_digest` 命中才计数）；
  页面渲染用批量查询，不占用写预算。
- 计数器持久化在 SQLite，重启后保留。

## 持久化与重启

- `bodies/NNNNNNNN.bin`：正文，原子替换；`recovery.db`：摘要、锚点、计数器
  以及日志检索的 `log_chunks` / `log_lines` 索引。
- 重启后已验证 / 待验证片、pending/异常锚点、计数器、trace 索引与片段全部
  保留，可继续补传、补证明和检索。
- 旧版数据库缺少日志表列时启动会自动 `ALTER TABLE` 补齐（前向迁移）。
- 部署固定 **1 个 worker + 多线程**（内存连接与精确计数依赖单进程），
  所有变更在同一把锁内完成。

## 本地运行（无 Docker）

```bash
pip install -r requirements.txt
export RECOVERY_DATA=./data PORT=8080
python -m app.web
# 或 gunicorn --workers 1 --threads 8 'app.web:create_app()'
```

## docker compose

```bash
docker compose up --build
# 打开 http://localhost:8080 ；状态在命名卷 recovery-data 中持久保留
```

## 样例与试跑

```bash
# 1) 生成 16 片样例卷（4 个 4 片子树、4 个批次）
python samples/generate_sample.py --leaves 16 --subtree-level 2 \
    --batches 4 --out sample_data

# 2) 服务已在 :8080 后，分别跑两种到达顺序
python samples/drive_sample.py --mode bodies-first
python samples/drive_sample.py --mode proofs-first
python samples/drive_sample.py --mode mixed --tamper   # 含篡改-修复演示

# 3) 自测（不依赖网络服务）
python -m tests.selftest
python -m tests.selftest_log

# 4) JSONL 日志检索全链路（服务在 :8080 后）
python samples/generate_log_sample.py --leaves 32 --chunk-size 120 \
    --subtree-level 2 --out sample_log
python samples/drive_log_sample.py --sample sample_log
```

`drive_log_sample.py` 会按逆序补片、先验一个子树、再篡改并重传未验证的跨行
承载片，最后补齐证明；每一步都断言跨片 `trace_id` 的命中/暂隐状态，并把命中
区间重建为原卷中的那一行。

## 已知边界与余项

- 定位为受信内网运维台：无鉴权/TLS，`RECOVERY_SECRET` 仅用于 flash 签名，
  生产需置于反代与访问控制之后。
- 子树范围限定为 2 的幂且与树网格对齐（Merkle 子树的自然形状）。
- 上传体上限 64 MiB（`MAX_CONTENT_LENGTH`）；日志单行硬上限 64 KiB，
  超长行计入 `log_oversize_lines` 并跳过，不影响相邻行入库。
- 日志车道按题面约定只支持“一行最多跨相邻两片”；若来卷出现跨三片及以上的
  异常行，该行不会被索引（其余行照常），可从格式异常计数发现。
- 不是合法 JSON 对象、缺字符串 `trace_id` 或非 UTF-8 的行计入
  `log_malformed_lines` 跳过，不阻断补片流程。
- 单 worker 设计：水平扩容需把计数/连接外置，当前版本未做。
