import { createHash } from 'crypto';
import {
  CorrelatedIncident,
  CorrelatedMember,
  NormalizedEvent,
  RawEventInput,
  Severity,
} from './types';

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const CLOCK_SKEW_TOLERANCE_MS = 5 * 60 * 1000; // 5 minutes
const SECRET_LINK_WINDOW_MS = 4 * 60 * 60 * 1000; // 4 hours (catches slow-and-low chains)
const ASSET_LINK_WINDOW_MS = 2 * 60 * 60 * 1000; // 2 hours
const REPETITIVE_NOISE_THRESHOLD = 5;

/**
 * Computes a deterministic payload fingerprint so collector retries
 * (which assign new event_ids) are deduplicated idempotently.
 */
export function computeEventFingerprint(raw: RawEventInput): string {
  const canonical = [
    raw.tenant_id,
    raw.product,
    raw.event_type,
    raw.severity,
    raw.asset_id,
    raw.agent_id,
    raw.secret_id ?? '',
    new Date(raw.occurred_at).toISOString(),
  ].join('|');
  return createHash('sha256').update(canonical).digest('hex').slice(0, 24);
}

/**
 * Normalizes a raw event and corrects future clock skew
 * (e.g., an agent clock set hours ahead of server received_at).
 */
export function normalizeEvent(raw: RawEventInput): NormalizedEvent {
  const occurredAt = new Date(raw.occurred_at);
  const receivedAt = new Date(raw.received_at);
  const clockSkewCorrected =
    occurredAt.getTime() - receivedAt.getTime() > CLOCK_SKEW_TOLERANCE_MS;
  const effectiveAt = clockSkewCorrected ? receivedAt : occurredAt;

  return {
    eventId: raw.event_id,
    fingerprint: computeEventFingerprint(raw),
    tenantId: raw.tenant_id,
    product: raw.product,
    eventType: raw.event_type,
    severity: raw.severity,
    assetId: raw.asset_id,
    agentId: raw.agent_id,
    secretId: raw.secret_id ?? null,
    occurredAt,
    receivedAt,
    effectiveAt,
    clockSkewCorrected,
  };
}

/**
 * Order-independent, deterministic correlation for a single tenant's events.
 * Uses Union-Find (connected components) over (effectiveAt, fingerprint)-sorted events
 * so shuffled or late-arriving events always converge to the exact same incidents.
 */
export function correlateTenantEvents(
  events: NormalizedEvent[],
): CorrelatedIncident[] {
  if (events.length === 0) return [];

  // Deduplicate by payload fingerprint, keeping earliest receivedAt deterministically
  const byFingerprint = new Map<string, NormalizedEvent>();
  for (const ev of events) {
    const existing = byFingerprint.get(ev.fingerprint);
    if (
      !existing ||
      ev.receivedAt.getTime() < existing.receivedAt.getTime() ||
      (ev.receivedAt.getTime() === existing.receivedAt.getTime() &&
        ev.eventId < existing.eventId)
    ) {
      byFingerprint.set(ev.fingerprint, ev);
    }
  }

  const unique = Array.from(byFingerprint.values()).sort((a, b) => {
    const dt = a.effectiveAt.getTime() - b.effectiveAt.getTime();
    return dt !== 0 ? dt : a.fingerprint.localeCompare(b.fingerprint);
  });

  const parent = unique.map((_, i) => i);
  const find = (i: number): number =>
    parent[i] === i ? i : (parent[i] = find(parent[i]));
  const union = (i: number, j: number): void => {
    const ri = find(i);
    const rj = find(j);
    if (ri !== rj) parent[rj] = ri;
  };

  // Track exact link reasons for explainability
  const linkReasons = new Map<number, string[]>();
  const addReason = (idx: number, reason: string) => {
    const list = linkReasons.get(idx) ?? [];
    if (!list.includes(reason)) list.push(reason);
    linkReasons.set(idx, list);
  };

  for (let i = 0; i < unique.length; i++) {
    for (let j = i + 1; j < unique.length; j++) {
      const a = unique[i];
      const b = unique[j];
      const diffMs = Math.abs(b.effectiveAt.getTime() - a.effectiveAt.getTime());

      // Since sorted by effectiveAt, if diffMs > max window we can break early
      if (diffMs > SECRET_LINK_WINDOW_MS) break;

      const shareSecret =
        a.secretId !== null && b.secretId !== null && a.secretId === b.secretId;
      const shareAsset = a.assetId === b.assetId && diffMs <= ASSET_LINK_WINDOW_MS;

      if (shareSecret || shareAsset) {
        union(i, j);
        const parts: string[] = [];
        if (shareSecret) parts.push(`shared secret_id=${a.secretId}`);
        if (shareAsset) parts.push(`shared asset_id=${a.assetId}`);
        const diffMin = Math.round(diffMs / 60000);
        addReason(j, `Correlated with ${a.eventId} (${parts.join(' & ')}, ${diffMin}m apart)`);
      }
    }
  }

  // Group into connected components
  const components = new Map<number, number[]>();
  for (let i = 0; i < unique.length; i++) {
    const root = find(i);
    const list = components.get(root) ?? [];
    list.push(i);
    components.set(root, list);
  }

  const incidents: CorrelatedIncident[] = [];

  for (const indices of components.values()) {
    const componentEvents = indices.map((idx) => unique[idx]);
    const anchor = componentEvents[0];

    const distinctAssets = new Set(componentEvents.map((e) => e.assetId));
    const distinctTypes = new Set(componentEvents.map((e) => e.eventType));
    const secrets = new Set(
      componentEvents.map((e) => e.secretId).filter((s): s is string => s !== null),
    );

    const hasCritical = componentEvents.some((e) => e.severity === 'critical');
    const hasSecretChain =
      (distinctTypes.has('secret_exposure') || distinctTypes.has('secret_in_prompt')) &&
      distinctTypes.has('unusual_outbound');
    const isMultiStage = hasSecretChain || (distinctAssets.size > 1 && distinctTypes.size > 1);

    let maxSeverity: Severity = 'low';
    for (const e of componentEvents) {
      if (SEVERITY_RANK[e.severity] > SEVERITY_RANK[maxSeverity]) {
        maxSeverity = e.severity;
      }
    }

    // Classify noise vs actionable incident without hardcoding any IDs
    let status: 'open' | 'suppressed_noise' = 'open';
    let noiseSummary = '';

    const isRepetitiveSingleAssetLoop =
      componentEvents.length >= REPETITIVE_NOISE_THRESHOLD &&
      distinctAssets.size === 1 &&
      !hasCritical &&
      !hasSecretChain;

    const isActionableSignal =
      isMultiStage || hasCritical || secrets.size > 0;

    if (isRepetitiveSingleAssetLoop) {
      status = 'suppressed_noise';
      noiseSummary = `Suppressed as repetitive baseline noise (${componentEvents.length} events on single asset ${anchor.assetId} with no multi-stage escalation)`;
    } else if (!isActionableSignal) {
      status = 'suppressed_noise';
      noiseSummary = `Suppressed low-signal single-host ${maxSeverity} ${anchor.eventType} on ${anchor.assetId} (${componentEvents.length} event(s), no secret involved, no critical or multi-stage progression)`;
    }

    const members: CorrelatedMember[] = indices.map((idx, pos) => {
      const ev = unique[idx];
      const baseReasons = linkReasons.get(idx) ?? [];
      const notes: string[] = [];

      if (pos === 0) {
        notes.push(`Anchor event (${ev.product} ${ev.eventType}, severity=${ev.severity})`);
      } else {
        notes.push(...baseReasons);
      }
      if (ev.clockSkewCorrected) {
        notes.push(
          `Clock skew corrected: occurred_at=${ev.occurredAt.toISOString()} was ahead of received_at=${ev.receivedAt.toISOString()}; used received_at`,
        );
      }
      const lateMinutes = Math.round(
        (ev.receivedAt.getTime() - ev.effectiveAt.getTime()) / 60000,
      );
      if (lateMinutes > 10) {
        notes.push(`Late-arriving event (arrived ${lateMinutes}m after occurrence)`);
      }
      if (status === 'suppressed_noise' && pos === 0 && noiseSummary) {
        notes.push(noiseSummary);
      }

      return {
        event: ev,
        reason: notes.join('; '),
      };
    });

    // Deterministic incident ID derived from tenant + earliest member fingerprint
    const idHash = createHash('sha256')
      .update(`${anchor.tenantId}:${anchor.fingerprint}`)
      .digest('hex')
      .slice(0, 10);
    const id = `inc-${anchor.tenantId}-${idHash}`;

    const secretLabel = secrets.size > 0 ? ` [${Array.from(secrets).join(', ')}]` : '';
    const assetLabel = Array.from(distinctAssets).join(' -> ');
    const title = isMultiStage
      ? `Multi-stage attack on ${assetLabel}${secretLabel}`
      : `${anchor.eventType} on ${assetLabel}${secretLabel}`;

    incidents.push({
      id,
      tenantId: anchor.tenantId,
      title,
      severity: maxSeverity,
      status,
      isMultiStage,
      firstSeenAt: componentEvents[0].effectiveAt,
      lastSeenAt: componentEvents[componentEvents.length - 1].effectiveAt,
      members,
    });
  }

  return incidents;
}
