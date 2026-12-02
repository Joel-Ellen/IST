# 修复与回归状态（2026-11-06）

原修复代理因 API Arrearage 报错退出。本轮从历史 journal 恢复了原始 9 项 high/medium 审查发现，并补齐修复与回归。

| 原始发现 | 处理与证据 |
|---|---|
| 非平台预测器静默回退污染台账 | 缺席时不登记；CLI 支持 --no-record/--platform-predictor；缺席回归测试 |
| trained 转人工仍计为识别正确 | L3 label=None，Top-1 留作参考；强制全量低于阈值回归 |
| 重复事件日志污染 stdout | 日志改走 stderr；重复日志输出可被 json.loads 且 rejected=1 |
| 非 UTF-8 / 不可读文件中断批处理 | 坏行/坏文件计数并继续；混合编码、PermissionError 回归 |
| 非法或越界时间戳导致崩溃 | 解析失败返回 None 并计数；数字字符串、坏字符串、1e300 端到端回归 |
| BOM 导致首条记录丢失 | utf-8-sig；带 BOM 回归 |
| 台账只有裸数字，无来源 | predictor/dataset/version/split/report_id 落盘；M3 split=all；重录清旧来源 |
| M3 台账只检查召回率 | secondary 持久化并参与判定；FPR=20 判失败，缺 FPR 不判通过 |
| 多写者 stale overwrite | 锁覆盖整个 read/merge/replace；6 个并发子进程各写 20 次，全部键保留 |

额外修复：eval run --gate 使用指定平台预测器；M2 实测值及溯源写回台账；归属候选排除身份路径中的 Person 中间节点；M2 报告增加逐设备 owner_errors；baseline 脚本支持 --predictors、UTF-8 输出、默认不改验收台账；样例接入文档同步；limit 文件边界统计已回归。

## 最终验证

- pytest：249 passed，1 个第三方弃用告警。
- Ruff：All checks passed。
- 600 台合成集，test=169：trained M1=99.41%；fusion M1=9.47%；M2=85.21%；M3 recall=100%、FPR=1.75%。
- trained 口径整体门禁退出码 1：仅 M2 未达到 90%；保留失败，不放宽阈值。
- ingest：50 行，2 坏行，48 事件，9 台设备，CDC errors=0。
- 证据：var/eval/latest.json、var/metrics/actuals.json、var/tmp/verify/final_*。

## M2 剩余能力缺口

本轮修复后，test 的 169 台中归属识别错误 25 台（修复前 33 台）；位置准确率 100%，归属准确率 85.21%（修复前 80.47%）。缺少实名账号时只能依靠同房间对端，但房间并不保证单一组织归属；账号节点也可能关联多个组织。当前启发式元路径不是已训练的 HAN。逐设备错误已写入评测 JSON 的 M2 detail.owner_errors。

已完成观测证据 CSV 导入、与真值隔离的证据图谱模式、标签投毒回归与多组织冲突回归。用法见 [M2 接入文档](m2-evidence.md)。用户确认暂无真实导出，本轮按约定完成推理修复和接入接口。

达到 M2>=90% 仍需要补充可观测且可核验的账号-人员-组织映射、设备业务访问证据，并在独立留出集验证模型。不能把待预测真值直接播种回图谱，也不能删改错误样本或降低阈值来使门禁通过。合成数据结果不代表真实网络验收结果。
