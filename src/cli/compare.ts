import { correlateTenantEvents, normalizeEvent } from '../correlation/correlator';
import { parseJsonlFile } from '../correlation/jsonl';
import { RawEventInput } from '../correlation/types';

function runOldRule(events: RawEventInput[]) {
  const hc = events.filter(
    (e) => e.severity === 'high' || e.severity === 'critical',
  );
  const parent = hc.map((_, i) => i);
  const find = (i: number): number =>
    parent[i] === i ? i : (parent[i] = find(parent[i]));
  const union = (i: number, j: number) => {
    const a = find(i);
    const b = find(j);
    if (a !== b) parent[b] = a;
  };

  for (let i = 0; i < hc.length; i++) {
    for (let j = i + 1; j < hc.length; j++) {
      if (hc[i].tenant_id !== hc[j].tenant_id) continue;
      const dt =
        Math.abs(
          new Date(hc[i].occurred_at).getTime() -
            new Date(hc[j].occurred_at).getTime(),
        ) / 60000;
      if (dt > 30) continue;
      if (
        hc[i].asset_id === hc[j].asset_id ||
        (hc[i].secret_id && hc[i].secret_id === hc[j].secret_id)
      ) {
        union(i, j);
      }
    }
  }

  const groups = new Map<number, RawEventInput[]>();
  hc.forEach((e, i) => {
    const r = find(i);
    const list = groups.get(r) ?? [];
    list.push(e);
    groups.set(r, list);
  });

  return Array.from(groups.values());
}

function main() {
  const filePath = process.argv[2] ?? 'events.jsonl';
  const { events, malformedLines } = parseJsonlFile(filePath);

  const oldGroups = runOldRule(events);
  const oldByTenant = {
    acme: oldGroups.filter((g) => g[0].tenant_id === 'acme').length,
    northwind: oldGroups.filter((g) => g[0].tenant_id === 'northwind').length,
  };

  const normalized = events.map(normalizeEvent);
  const tenants = Array.from(new Set(normalized.map((e) => e.tenantId)));
  const newOpenByTenant: Record<string, number> = {};
  const newTotalByTenant: Record<string, number> = {};

  for (const t of tenants) {
    const res = correlateTenantEvents(normalized.filter((e) => e.tenantId === t));
    newTotalByTenant[t] = res.length;
    newOpenByTenant[t] = res.filter((i) => i.status === 'open').length;
  }

  console.log('=== Old Rule vs New ZeroShield Engine ===');
  console.log(`Parsed: ${events.length} valid events (${malformedLines.length} malformed skipped)`);
  console.log(
    `Old Rule Incidents: acme=${oldByTenant.acme}, northwind=${oldByTenant.northwind}, total=${oldGroups.length}`,
  );
  console.log(
    `New Engine (Open):  acme=${newOpenByTenant.acme ?? 0}, northwind=${newOpenByTenant.northwind ?? 0}`,
  );
  console.log(
    `New Engine (All):   acme=${newTotalByTenant.acme ?? 0}, northwind=${newTotalByTenant.northwind ?? 0}`,
  );
}

main();
