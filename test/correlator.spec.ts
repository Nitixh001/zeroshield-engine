import { correlateTenantEvents, normalizeEvent } from '../src/correlation/correlator';
import { RawEventInput } from '../src/correlation/types';

function makeEvent(overrides: Partial<RawEventInput>): RawEventInput {
  return {
    event_id: 'evt-1',
    tenant_id: 'tenant-a',
    product: 'DevSecShield',
    event_type: 'secret_exposure',
    severity: 'high',
    asset_id: 'repo-1',
    agent_id: 'agent-1',
    secret_id: null,
    occurred_at: '2026-11-30T10:00:00Z',
    received_at: '2026-11-30T10:00:10Z',
    ...overrides,
  };
}

describe('correlator (unit)', () => {
  it('deduplicates collector retries with different event_ids', () => {
    const e1 = normalizeEvent(
      makeEvent({
        event_id: 'evt-1',
        secret_id: 'sec-1',
        received_at: '2026-11-30T10:00:10Z',
      }),
    );
    const e2 = normalizeEvent(
      makeEvent({
        event_id: 'evt-2',
        secret_id: 'sec-1',
        received_at: '2026-11-30T10:02:10Z',
      }),
    );

    const incidents = correlateTenantEvents([e1, e2]);
    expect(incidents).toHaveLength(1);
    expect(incidents[0].members).toHaveLength(1);
    expect(incidents[0].members[0].event.eventId).toBe('evt-1');
  });

  it('corrects future clock skew and correlates the attack chain', () => {
    const exposure = normalizeEvent(
      makeEvent({
        event_id: 'evt-a',
        event_type: 'secret_exposure',
        asset_id: 'repo-x',
        secret_id: 'sec-x',
        occurred_at: '2026-11-30T14:00:00Z',
        received_at: '2026-11-30T14:00:30Z',
      }),
    );
    const promptSkewed = normalizeEvent(
      makeEvent({
        event_id: 'evt-b',
        product: 'AIGuardX',
        event_type: 'secret_in_prompt',
        asset_id: 'host-x',
        agent_id: 'agent-skewed',
        secret_id: 'sec-x',
        occurred_at: '2026-11-30T16:08:00Z', // +2h clock skew
        received_at: '2026-11-30T14:08:20Z',
      }),
    );
    const outbound = normalizeEvent(
      makeEvent({
        event_id: 'evt-c',
        product: 'AIMesh Firewall',
        event_type: 'unusual_outbound',
        severity: 'critical',
        asset_id: 'host-x',
        secret_id: null,
        occurred_at: '2026-11-30T14:15:00Z',
        received_at: '2026-11-30T14:15:10Z',
      }),
    );

    expect(promptSkewed.clockSkewCorrected).toBe(true);
    const incidents = correlateTenantEvents([exposure, promptSkewed, outbound]);
    const open = incidents.filter((i) => i.status === 'open');
    expect(open).toHaveLength(1);
    expect(open[0].severity).toBe('critical');
    expect(open[0].isMultiStage).toBe(true);
    expect(open[0].members).toHaveLength(3);
  });

  it('produces identical final incidents regardless of arrival order', () => {
    const events = [
      normalizeEvent(
        makeEvent({
          event_id: 'evt-1',
          event_type: 'secret_exposure',
          severity: 'medium',
          asset_id: 'repo-pay',
          secret_id: 'sec-slow',
          occurred_at: '2026-11-30T05:00:00Z',
          received_at: '2026-11-30T05:00:10Z',
        }),
      ),
      normalizeEvent(
        makeEvent({
          event_id: 'evt-2',
          product: 'AIGuardX',
          event_type: 'secret_in_prompt',
          severity: 'medium',
          asset_id: 'app-pay',
          secret_id: 'sec-slow',
          occurred_at: '2026-11-30T06:30:00Z',
          received_at: '2026-11-30T11:30:00Z', // 5h late
        }),
      ),
      normalizeEvent(
        makeEvent({
          event_id: 'evt-3',
          product: 'AIMesh Firewall',
          event_type: 'unusual_outbound',
          severity: 'low',
          asset_id: 'app-pay',
          secret_id: null,
          occurred_at: '2026-11-30T07:50:00Z',
          received_at: '2026-11-30T11:32:00Z', // ~3.7h late
        }),
      ),
    ];

    const forward = correlateTenantEvents(events);
    const reversed = correlateTenantEvents([...events].reverse());
    const rotated = correlateTenantEvents([events[1], events[2], events[0]]);

    expect(reversed).toEqual(forward);
    expect(rotated).toEqual(forward);
    expect(forward[0].status).toBe('open');
    expect(forward[0].isMultiStage).toBe(true);
  });

  it('suppresses repetitive single-asset baseline noise without hardcoding IDs', () => {
    const noisy = Array.from({ length: 6 }, (_, i) =>
      normalizeEvent(
        makeEvent({
          event_id: `evt-noise-${i}`,
          product: 'AIMesh Firewall',
          event_type: 'unusual_outbound',
          severity: 'high',
          asset_id: 'some-cron-box',
          occurred_at: `2026-11-30T0${i}:00:00Z`,
          received_at: `2026-11-30T0${i}:00:05Z`,
        }),
      ),
    );

    const incidents = correlateTenantEvents(noisy);
    expect(incidents).toHaveLength(1);
    expect(incidents[0].status).toBe('suppressed_noise');
  });
});
