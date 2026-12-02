import type { AssetNode } from '../types';
import { ledgerKindLabel } from './labels';

export interface DistributionRow {
  key: string;
  label: string;
  value: number;
}

export interface AssetSummary {
  total: number;
  registered: number;
  shadow: number;
  identified: number;
  needsReview: number;
  critical: number;
  buildingCount: number;
  zoneCount: number;
  buildings: DistributionRow[];
  zones: DistributionRow[];
  kinds: DistributionRow[];
}

function countInto(map: Map<string, number>, key: string): void {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function toRows(map: Map<string, number>, total: number): DistributionRow[] {
  return Array.from(map.entries())
    .map(([label, value]) => ({ key: label, label, value }))
    .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label, 'zh-CN'))
    .slice(0, total);
}

export function summarizeAssets(assets: AssetNode[]): AssetSummary {
  const buildings = new Map<string, number>();
  const zones = new Map<string, number>();
  const kinds = new Map<string, number>();
  let registered = 0;
  let shadow = 0;
  let identified = 0;
  let needsReview = 0;
  let critical = 0;

  for (const asset of assets) {
    const props = asset.props ?? {};
    if (props.building) countInto(buildings, props.building);
    if (props.zone) countInto(zones, props.zone);
    countInto(kinds, ledgerKindLabel(props.type));
    if (props.status === 'shadow' || props.status === 'candidate') shadow += 1;
    else registered += 1;
    if (props.asset_type) identified += 1;
    if (props.needs_human_review) needsReview += 1;
    if ((props.criticality ?? 0) >= 4) critical += 1;
  }

  return {
    total: assets.length,
    registered,
    shadow,
    identified,
    needsReview,
    critical,
    buildingCount: buildings.size,
    zoneCount: zones.size,
    buildings: toRows(buildings, 12),
    zones: toRows(zones, 8),
    kinds: toRows(kinds, 12),
  };
}
