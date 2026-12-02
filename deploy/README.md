# 部署（设计方案 §4.5 "3+1" 部署模式 / §7.4 容量设计）

| 目录 | 内容 | 对应模式 |
|---|---|---|
| `docker/` | API、Worker、边缘探针镜像 | 全部 |
| `compose/` | 本地/单机依赖栈（Kafka、NebulaGraph、ClickHouse、Milvus、Redis、immudb、Presidio、vLLM） | 开发联调 |
| `k8s/base/` | 基础清单（Namespace、ConfigMap、API/Worker Deployment、Service） | D1 |
| `k8s/overlays/d1-center/` | 中心私有云集中式（K8s 3 节点起步） | D1 |
| `k8s/overlays/d2-edge/` | 边缘 K3s 轻探针（4C8G，72h 自治，仅上传脱敏元数据/图增量边/异常摘要） | D2 |
| `k8s/overlays/d3-hybrid/` | 混合云协同（出校仅元数据/统计量，经脱敏网关） | D3 |
| `k8s/overlays/d4-airgap/` | 气隙离线一体机（单向光闸导入、INT4/FP8 量化、离线规则包） | D4 |

## 使用方式

```bash
# 本地依赖栈（仅开发联调；框架默认 runtime_profile=local 时无需启动）
docker compose -f deploy/compose/docker-compose.yml up -d

# 生产模式运行平台（读取 config/deployment/<mode>.yaml）
export AEGIS__APP__RUNTIME_PROFILE=production
export AEGIS_DEPLOYMENT_MODE=d1_center_private_cloud
aegis serve --host 0.0.0.0 --port 8080

# K8s 部署
kubectl apply -k deploy/k8s/overlays/d1-center
```

## 容量与 SLO 对照（§7.4）

| 项 | 预算 | 清单落点 |
|---|---|---|
| 事件摄入 | 日均 10 万（容量 ≥50 万/日，峰值 500 万弹性） | Kafka 24 分区三副本、Flink 并行度 32 |
| 图谱写入 | 峰值 5000 TPS 边更新、CDC 秒级 | NebulaGraph 3×3、批量写 |
| 扫描吞吐 | 12,000 台全量 ≤24h（L2 档） | 16 并发探针分片 |
| 响应时延 | P50 1.85s / P99 3.77s | 边缘本地闭环 + 预编译剧本 + PEP 并行 |
| 图查询 | 3 跳 P95 ≤300ms | Flink 预聚合 + 热点子图缓存 |