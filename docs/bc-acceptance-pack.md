# B/C 验收输入包

已生成 `datasets/acceptance/bc-rehearsal-v1`，生成脚本为 `scripts/prepare_bc_rehearsal.py`（拒绝覆盖既有版本）。

- campus_ledger.csv：12000 台模拟设备，三类、20 栋楼、12 个组织、5% 影子，设备隔离划分。所有记录标记 synthetic；不是校园真实真值，也不是完整训练集，导入需按实际接口适配。
- connections.template.json：13 个外部连接登记项，覆盖所列系统及三 PEP（PacketFence/Cilium/OpenZiti）。端点未知留空，凭据只填环境变量名；此表不是应用配置。
- acceptance_matrix.json：D1–D4 启动、Kafka RF3/TLS、容量与故障场景证据清单，全部 not_run。
- environment.json：本机 PATH 未发现 docker/kubectl；未取得远程环境，不能执行真实集群验收。
- manifest.json：固定种子、数量、输入摘要。

真实执行顺序：台账来源和双人复核 → 测试端点/CA/凭据接线 → 逐模式真机启动与就绪/重启记录 → Kafka 实际元数据和 TLS 验证 → 负载 → 隔离环境故障注入与恢复。

Kafka 需三独立故障域、24 分区、RF=3、minISR>=2、acks=all，验证证书主机名/CA和不可信连接拒绝。同机三进程不能证明跨机高可用。负载日50万/500万约5.79/57.87事件每秒，需另测突发、积压、资源、时延分布和唯一ID对账。单broker故障需记录ISR/偏移/消费进展；两broker故障需验证拒写或缓冲及恢复，不能假定仍可成功写入。三PEP需分别记录下发、目标侧效果、回执与回滚。

真实台账、外部连接、硬件环境和C类验收仍待实际环境；模拟输入不能替代这些证据。既有单机 bench 只作参考。启动清单沿用 deploy/k8s/overlays，部署模式配置沿用 config/deployment。连接表填好后仍需协议级验证，端口开放不算接入成功。
