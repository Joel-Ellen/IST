# L1 模型训练、持久化与运行时识别

## 已交付

- model train 只使用 train split；模型保存到新的版本目录，拒绝覆盖已有版本。
- manifest.json 保存模型类型/超参数、特征顺序、类别映射、阈值、训练数量、时间、库版本，以及训练数据、特征抽取器、指纹规则、模型文件摘要。
- model.pkl 是本地 pickle 模型文件，只加载可信训练任务生成的版本。加载校验模型摘要、特征契约、类别和模型维度；特征抽取器代码改变时要求重新训练。
- 加载后模型被冻结，eval warmup 不再重新训练；新进程预测的类别、置信度和 Top-3 与保存前完全一致。
- LayeredFusion：L0 规则优先；无命中时调用保存的 L1；低于阈值走既有 L2/L3，最终转人工的 asset_type=None。运行时阈值来自 fingerprint.confidence_tau。
- ingest file 按锚定 UUID 汇聚本次流记录，归一化并提取观测；输出 identifications，更新资产图节点的类别、置信度、层级、人工确认标志和证据引用。时间戳坏值沿用容错逻辑。

## 直接运行

```powershell
# 新版本目录；不能覆盖旧版本
.\.venv\Scripts\python.exe -m campus_aegis.cli model train --dataset datasets/synthetic --out var/models/l1-synthetic-v2

# 实际 ingest + 模型识别
.\.venv\Scripts\python.exe -m campus_aegis.cli ingest file --path tests/fixtures/zeek/conn.log.jsonl --model-path var/models/l1-synthetic-v2

# 冻结模型参与评测；--no-record 用于实验不覆盖验收台账
.\.venv\Scripts\python.exe -m campus_aegis.cli eval run --dataset datasets/synthetic --model-path var/models/l1-synthetic-v2 --predictors trained,fusion --metrics M1 --no-record --report-dir var/eval/persisted-l1
```

当前目录已生成 l1-synthetic-v2，首条训练命令再次运行会拒绝覆盖；继续训练请指定新版本名。

长期启用可在部署配置的 fingerprint 段设置 model_path（相对路径锚定项目根），然后启动服务。--model-path 只影响本次命令，不自动改全局配置。未配置模型时保留原来的规则/占位融合链路。

```yaml
fingerprint:
  model_path: var/models/l1-synthetic-v2
  confidence_tau: 0.85
```

## 验证与限制

跨进程一致性、冻结模型不重训、L0 优先、L1 与评测同分数、低置信转人工、损坏文件拒绝加载、版本覆盖保护及 ingest 端到端均有回归测试。

当前合成集 test=169：加载模型后 trained 和 fusion M1 均 99.41%。Zeek 样例锚定 9 台并输出 9 条识别结果。样例没有真实类别标注，不能把有输出等同于识别正确。合成训练模型尚未证明真实校园泛化能力，M2 门禁仍独立保留未达标状态。

var/models/ 与 var/eval/ 是运行产物，按仓库 .gitignore 不纳入源码；部署时需要同时分发模型目录和匹配的运行依赖。当前模型按一次 ingest 的本地观测聚合，跨批次持久化特征窗口仍属于后续接入扩展。
