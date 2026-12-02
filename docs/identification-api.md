# 实际观测识别接口（2026-11-13）

本轮对齐设计方案 §5.1 分层识别、§5.2 资产更新、§5.3 证据与置信度。新增接口不生成设备数据、不固定类别、不写入示例识别分数。

## 服务端流程

1. 使用 POST /api/v1/assets 纳管真实设备，取得 device_uuid。
2. POST /api/v1/assets/{device_uuid}/identify，提交 observation 与非空 evidence_ids。
3. observation 使用统一 Observation 契约：sessions、packets、probe_results、peer_stats、dns_queries；至少提供一种非空观测。设备 UUID 必须与目标一致。evidence_ids 应引用采集器的实际源记录。
4. 配置的规则执行 L0，配置的模型执行 L1；没有训练模型时跳过占位 L1，未识别结果进入后续兜底/人工确认，不伪造有效类别。
5. SQLite 保存输入观测、输入证据、识别输出、规则版本、模型版本与摘要；再更新资产图节点的识别字段。
6. GET /api/v1/assets/{device_uuid}/identifications?limit=100&offset=0 查询历史。返回 count、limit、offset、decisions；查询不依赖内存图中的资产存活，可在服务容器重建后读取。

请求契约可在服务的 OpenAPI 中查看。通过现有模型训练命令生成模型，然后在部署配置 fingerprint.model_path 指向已核验模型目录；不自动启用合成训练模型。

## 持久化配置

fingerprint.identification_store_path 可指定 SQLite 文件。未指定时使用 app.data_dir 下 identification/history.sqlite3。相对路径锚定项目根，SQL 参数绑定，历史按设备隔离并分页。

结果保存先于图更新：图更新失败时证据不会丢失，但两者尚未实现跨存储事务。图谱后端本身的生产持久化仍按原路线图推进。本轮 SQLite 是可运行的本地部署识别历史存储，不代表设计方案要求的 NebulaGraph / ClickHouse / MinIO 均已完成。

识别接口用于实际来源输入；测试夹具仅用于自动化验证。原始观测可能含网络元数据，部署时须沿用项目的访问控制、数据目录权限与留存规范。SQLite 当前保存完整请求观测，不声称已接入外部脱敏平台。


## 后续闭环更新

已补齐可选 SQLite 图存储、统一 API 认证授权、CLI/API 共用识别服务、幂等与待同步补偿。此前“无补偿”的限制已改善，具体协议与仍存在的分布式事务边界见 [后端闭环说明](backend-closure.md)。
