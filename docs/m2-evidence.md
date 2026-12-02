# M2 观测证据接入与推理修复

## 输入

模板位于 datasets/raw/m2-templates/，只有表头，不包含虚构校园记录。

| 文件 | 必填列 | 来源约束 |
|---|---|---|
| identity.csv | device_uuid,account_id,person_id,org_id | RADIUS 实名绑定 + 可核验的人员组织目录；org_id 是账号人员的组织，不是从待测设备真值复制 |
| topology.csv | device_uuid,port_id,space_id | LLDP/SNMP 接入端口 + 配线架房间映射；可选 building_id |
| business.csv | device_uuid,peer_uuid,peer_org_id,window,bytes | 实测业务访问；peer_org_id 取对端已备案台账；window 如 24h，bytes 为流量字节数 |

允许 UTF-8 BOM。任一必填列或必填值缺失会报错。导入边保留文件名及行号作为 source/evidence_ids；账号和人员 ID 建议使用脱敏后的稳定标识。

## 导入与评测

先把真实导出映射为上述列名，再执行（任选已有的 --identity / --topology / --business 输入）：

```powershell
.\.venv\Scripts\python.exe scripts/import_attribution_evidence.py --identity PATH/identity.csv --topology PATH/topology.csv --business PATH/business.csv --out datasets/YOUR_DATASET/attribution_evidence.json
.\.venv\Scripts\python.exe -m campus_aegis.cli eval run --dataset datasets/YOUR_DATASET --predictors rule --metrics M2 --no-record --report-dir var/eval/m2-observed
.\.venv\Scripts\python.exe -m campus_aegis.cli eval gate var/eval/m2-observed/latest.json --metrics M2
```

正式使用前独立核验该数据集 ground_truth.csv，并固定 train/dev/test/blind 划分。导入器不下载或生成真实数据，不修改标注。

数据集根目录存在 attribution_evidence.json 时，M2 **仅使用该文件播种图谱**，即使它是空图也不回退到真值。待测设备直接 OWNED_BY / LOCATED_AT 结论被剔除；通过端口定位、账号人员组织、已知业务对端推断。source=observed_evidence 写入报告。save_dataset/load_dataset 支持证据往返。

旧 synthetic 没有观测证据文件，保留兼容评测，但明确标记 source=legacy_synthetic_truth_derived。这一旧图来自合成标注字段模拟观测事实，不能作为真实校园识别率的验收依据。

## 已修复

- 移除每房间仅前三台对端的任意截断，避免样本排序决定证据集合。
- 成员关系 ID 包含人员和组织，保留多组织冲突，不覆盖成假唯一归属。
- 仅在实名组织候选唯一时优先使用；存在冲突时按证据聚合，不强行猜唯一组织。
- Person 是身份路径中间节点，不混入组织候选；同分候选按稳定 ID 排序。
- M2 detail.owner_errors 输出逐台错误及候选；指标台账带评测报告来源。

## 验证结果与边界

既有 600 台合成集保持不变：dev 88.73%（71 台），test 85.21%（169 台，25 错），blind 90.00%（20 台）；位置三组均 100%。旧 test 基线 80.47%（33 错）。不以 blind 小样本代替 test 的结果，整体门禁仍因 M2 未达到 90% 失败。

合成器中约 15% 设备随机跨组织，业务观测没有明确表达这次跨组织归属；人员也可能对应多个组织。现有算法修复不能补出不存在的组织证据。用户确认暂无真实导出，本轮交付止于可运行的推理修复、接入接口和验证证据，等待实际数据后再验证 M2>=90%。
