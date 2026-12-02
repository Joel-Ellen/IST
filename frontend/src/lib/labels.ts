export const assetKinds: Record<string, string> = {
  wired_switch_router: '交换机 / 路由器',
  wireless_ap_controller: '无线 AP / 控制器',
  dc_server: '数据中心服务器',
  office_mobile_terminal: '办公与移动终端',
  generic_iot_sensor: 'IoT 传感器',
  security_camera: '安防摄像头',
  access_controller: '门禁控制器',
  lab_instrument: '科研仪器',
  building_hvac_meter: '楼宇设备',
  self_service_kiosk: '自助终端',
  other: '其他',
};

export function assetKindLabel(value?: string | null): string {
  if (!value) return '未识别';
  return assetKinds[value] ?? value;
}

export function ledgerKindLabel(value?: string | null): string {
  if (!value) return '未登记';
  return assetKinds[value] ?? value;
}

export const assetStatusLabels: Record<string, string> = {
  registered: '在管',
  managed: '在管',
  shadow: '影子',
  candidate: '候选',
  unknown: '未知',
};

export function assetStatusLabel(value?: string | null): string {
  if (!value) return '未知';
  return assetStatusLabels[value] ?? value;
}

export const criticalityLabels: Record<number, string> = {
  5: '核心',
  4: '重要',
  3: '一般',
  2: '较低',
  1: '低',
};

export function criticalityLabel(value?: number | null): string {
  if (value == null) return '未定级';
  return criticalityLabels[value] ?? `${value} 级`;
}

export const roleLabels: Record<string, [string, string]> = {
  orchestrator: ['任务编排', 'Supervisor'],
  scout: ['资产测绘', 'Scout'],
  assessor: ['风险评估', 'Assessor'],
  sentinel: ['异常研判', 'Sentinel'],
  responder: ['处置协同', 'Responder'],
  auditor: ['证据审计', 'Auditor'],
};

export function roleLabel(role?: string | null): string {
  if (!role) return '未分配角色';
  return roleLabels[role]?.[0] ?? role;
}

export const taskStateLabels: Record<string, string> = {
  pending: '待执行',
  scheduled: '已调度',
  running: '执行中',
  waiting_critic: '等待复核',
  waiting_human: '待人工复核',
  succeeded: '已完成',
  failed: '失败',
  timeout: '超时',
  degraded: '已降级',
  cancelled: '已取消',
  queued: '排队中',
  success: '成功',
  skipped: '已跳过',
  error: '失败',
};

export function taskStateLabel(value?: string | null): string {
  if (!value) return '未知';
  return taskStateLabels[value] ?? value;
}

export const taskTypeLabels: Record<string, string> = {
  full_campus_patrol: '全校巡检',
  campus_patrol_full: '全校巡检',
  shadow_asset_handling: '影子资产核查',
  attack_chain_investigation: '关联事件研判',
  asset_identification: '资产识别',
  'asset.identify': '资产识别',
  'identifications.reconcile': '识别同步补偿',
  'report.generate': '报告生成',
};

export function taskTypeLabel(value?: string | null): string {
  if (!value) return '未命名任务';
  return taskTypeLabels[value] ?? value;
}

export const escalationLabels: Record<string, string> = {
  escalate_human: '升级人工复核',
  prefer_critic: '采纳复核意见',
  prefer_assignee: '采纳执行结论',
  vote: '投票裁决',
};

export function escalationLabel(value?: string | null): string {
  if (!value) return '—';
  return escalationLabels[value] ?? value;
}

export const jobStateLabels: Record<string, string> = {
  queued: '排队中',
  running: '执行中',
  succeeded: '已完成',
  failed: '失败',
  cancelled: '已取消',
};

export const severityLabels: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
};

export function severityLabel(value?: string | null): string {
  if (!value) return '未定级';
  return severityLabels[value] ?? value;
}

export const tacticPhases: Record<string, string> = {
  initial_access: '初始访问',
  execution: '执行',
  persistence: '持久化',
  privilege_escalation: '权限提升',
  lateral_movement: '横向移动',
  command_and_control: '命令与控制',
  exfiltration: '数据外传',
  impact: '影响',
};

export function tacticPhaseLabel(value: string): string {
  return tacticPhases[value.toLowerCase()] ?? value;
}

export const playbookLabels: Record<string, string> = {
  pb_fastpath_contain_compromised_host: '快路径隔离受控主机',
  pb_l1_restrict_anomalous_account: 'L1 限制异常账号',
  pb_l3_major_campus_wide: 'L3 重大校区级处置',
};

export function playbookLabel(value?: string | null): string {
  if (!value) return '未命名剧本';
  return playbookLabels[value] ?? value;
}

export const approvalModeLabels: Record<string, string> = {
  dual_human_sign: '双人人工签核',
  duty_confirm: '值班确认',
  auto: '自动执行',
  denied: '已驳回',
  duty_confirm_timeout: '超时自动执行',
};

export const auditCategoryLabels: Record<string, string> = {
  api_access: 'API 访问',
  llm_call: '模型调用',
  pii_query: 'PII 查询',
  agent_trajectory: '智能体轨迹',
  approval: '审批',
  response: '处置',
};

export function auditCategoryLabel(value?: string | null): string {
  if (!value) return '未分类';
  return auditCategoryLabels[value] ?? value;
}

export const graphLabelLabels: Record<string, string> = {
  Asset: '资产',
  IPAddress: 'IP 地址',
  Space: '空间',
  SwitchPort: '接入端口',
  Organization: '组织',
  Account: '账号',
  Person: '人员',
  NetworkSession: '网络会话',
};

export function graphLabel(value: string): string {
  return graphLabelLabels[value] ?? value;
}

export function agentSlaText(sla: Record<string, unknown>): string {
  const parts: string[] = [];
  const num = (key: string) => typeof sla[key] === 'number' ? sla[key] as number : undefined;
  const patrol = num('full_patrol_hours');
  if (patrol != null) parts.push(`全量巡检 ≤${patrol}h`);
  if (sla.incremental_identify === 'ms_level') parts.push('增量识别 毫秒级');
  const highRisk = num('high_risk_hours');
  if (highRisk != null) parts.push(`高危复核 ≤${highRisk}h`);
  const scheduling = num('scheduling_ms');
  if (scheduling != null) parts.push(`调度 ≤${scheduling}ms`);
  const p50 = num('fastpath_p50_ms');
  if (p50 != null) parts.push(`快路径 P50 ${(p50 / 1000).toFixed(2)}s`);
  const p99 = num('fastpath_p99_ms');
  if (p99 != null) parts.push(`P99 ${(p99 / 1000).toFixed(2)}s`);
  const triage = num('triage_seconds');
  if (triage != null) parts.push(`分诊 ≤${triage}s`);
  const subgraph = num('subgraph_3hop_ms');
  if (subgraph != null) parts.push(`3 跳子图 ≤${subgraph}ms`);
  if (sla.daily_report === true) parts.push('每日报告');
  if (sla.realtime_supervision === true) parts.push('实时监督');
  return parts.join(' · ') || '—';
}

export const deploymentModeLabels: Record<string, string> = {
  d1_center_private_cloud: 'D1 中心私有云',
  d2_center_with_edge: 'D2 中心 + 边缘',
  d3_hybrid_cloud: 'D3 混合云',
  d4_airgap: 'D4 完全隔离',
};

export function deploymentModeLabel(value?: string | null): string {
  if (!value) return '未知部署';
  return deploymentModeLabels[value] ?? value;
}
