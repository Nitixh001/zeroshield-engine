import { Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { correlateTenantEvents, normalizeEvent } from './correlator';
import { NormalizedEvent, RawEventInput, Severity } from './types';

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export interface IngestResult {
  status: 'accepted' | 'duplicate';
  eventId: string;
  fingerprint: string;
  incidentId?: string;
}

@Injectable()
export class CorrelationService {
  constructor(private readonly prisma: PrismaService) {}

  /**
   * Ingests a single event idempotently and reconciles incidents for its tenant.
   */
  async ingestEvent(raw: RawEventInput): Promise<IngestResult> {
    const normalized = normalizeEvent(raw);

    const existing = await this.prisma.event.findUnique({
      where: { fingerprint: normalized.fingerprint },
      include: { incidentLink: true },
    });

    if (existing) {
      return {
        status: 'duplicate',
        eventId: existing.eventId,
        fingerprint: existing.fingerprint,
        incidentId: existing.incidentLink?.incidentId,
      };
    }

    const createdEvent = await this.prisma.event.create({
      data: {
        eventId: normalized.eventId,
        fingerprint: normalized.fingerprint,
        tenantId: normalized.tenantId,
        product: normalized.product,
        eventType: normalized.eventType,
        severity: normalized.severity,
        assetId: normalized.assetId,
        agentId: normalized.agentId,
        secretId: normalized.secretId,
        occurredAt: normalized.occurredAt,
        receivedAt: normalized.receivedAt,
        effectiveAt: normalized.effectiveAt,
        clockSkewCorrected: normalized.clockSkewCorrected,
      },
    });

    await this.reconcileTenant(normalized.tenantId, createdEvent);

    const linked = await this.prisma.incidentEvent.findUnique({
      where: { eventId: createdEvent.id },
    });

    return {
      status: 'accepted',
      eventId: createdEvent.eventId,
      fingerprint: createdEvent.fingerprint,
      incidentId: linked?.incidentId,
    };
  }

  /**
   * Batch-ingests events from an array (e.g., JSONL file), deduplicating
   * and reconciling each tenant once at the end for fast startup.
   */
  async ingestBatch(rawEvents: RawEventInput[]): Promise<{
    totalValid: number;
    inserted: number;
    duplicates: number;
  }> {
    let inserted = 0;
    let duplicates = 0;
    const touchedTenants = new Set<string>();

    const seenFingerprints = new Set(
      (await this.prisma.event.findMany({ select: { fingerprint: true } })).map(
        (e) => e.fingerprint,
      ),
    );

    const toInsert: NormalizedEvent[] = [];
    for (const raw of rawEvents) {
      const norm = normalizeEvent(raw);
      if (seenFingerprints.has(norm.fingerprint)) {
        duplicates++;
        continue;
      }
      seenFingerprints.add(norm.fingerprint);
      toInsert.push(norm);
      touchedTenants.add(norm.tenantId);
      inserted++;
    }

    for (const norm of toInsert) {
      await this.prisma.event.create({
        data: {
          eventId: norm.eventId,
          fingerprint: norm.fingerprint,
          tenantId: norm.tenantId,
          product: norm.product,
          eventType: norm.eventType,
          severity: norm.severity,
          assetId: norm.assetId,
          agentId: norm.agentId,
          secretId: norm.secretId,
          occurredAt: norm.occurredAt,
          receivedAt: norm.receivedAt,
          effectiveAt: norm.effectiveAt,
          clockSkewCorrected: norm.clockSkewCorrected,
        },
      });
    }

    for (const tenantId of touchedTenants) {
      await this.reconcileTenant(tenantId);
    }

    return { totalValid: rawEvents.length, inserted, duplicates };
  }

  /**
   * Deterministically correlates all events for a single tenant and updates
   * Incident, IncidentEvent, and IncidentHistory records.
   */
  private async reconcileTenant(
    tenantId: string,
    triggerEvent?: { id: string; eventId: string; receivedAt: Date; effectiveAt: Date },
  ): Promise<void> {
    const dbEvents = await this.prisma.event.findMany({
      where: { tenantId },
    });

    const dbEventByFingerprint = new Map(dbEvents.map((e) => [e.fingerprint, e]));
    const normalizedEvents: NormalizedEvent[] = dbEvents.map((e) => ({
      eventId: e.eventId,
      fingerprint: e.fingerprint,
      tenantId: e.tenantId,
      product: e.product,
      eventType: e.eventType,
      severity: e.severity as Severity,
      assetId: e.assetId,
      agentId: e.agentId,
      secretId: e.secretId,
      occurredAt: e.occurredAt,
      receivedAt: e.receivedAt,
      effectiveAt: e.effectiveAt,
      clockSkewCorrected: e.clockSkewCorrected,
    }));

    const targetIncidents = correlateTenantEvents(normalizedEvents);
    const existingIncidents = await this.prisma.incident.findMany({
      where: { tenantId },
      include: { events: true },
    });

    const existingById = new Map(existingIncidents.map((inc) => [inc.id, inc]));
    const targetIds = new Set(targetIncidents.map((inc) => inc.id));

    // Remove incidents that were absorbed/merged into a deterministically anchored incident
    const absorbedIds: string[] = [];
    for (const oldInc of existingIncidents) {
      if (!targetIds.has(oldInc.id)) {
        absorbedIds.push(oldInc.id);
        await this.prisma.incident.delete({ where: { id: oldInc.id } });
      }
    }

    for (const target of targetIncidents) {
      const existing = existingById.get(target.id);
      const memberDbIds = target.members.map(
        (m) => dbEventByFingerprint.get(m.event.fingerprint)!.id,
      );

      if (!existing) {
        await this.prisma.incident.create({
          data: {
            id: target.id,
            tenantId: target.tenantId,
            title: target.title,
            severity: target.severity,
            status: target.status,
            isMultiStage: target.isMultiStage,
            updatedAfterPublish: false,
            version: 1,
            firstSeenAt: target.firstSeenAt,
            lastSeenAt: target.lastSeenAt,
            events: {
              create: target.members.map((m) => ({
                eventId: dbEventByFingerprint.get(m.event.fingerprint)!.id,
                reason: m.reason,
              })),
            },
            history: {
              create: {
                version: 1,
                action: 'CREATED',
                details: `Incident created with ${target.members.length} event(s), severity=${target.severity}, status=${target.status}`,
                triggerEventId: triggerEvent?.eventId ?? target.members[0].event.eventId,
              },
            },
          },
        });
        continue;
      }

      // Check what changed on an existing incident
      const existingEventIds = new Set(existing.events.map((e) => e.eventId));
      const hasNewMember = memberDbIds.some((id) => !existingEventIds.has(id));
      const severityChanged = existing.severity !== target.severity;
      const statusChanged = existing.status !== target.status;

      if (!hasNewMember && !severityChanged && !statusChanged) {
        continue;
      }

      const nextVersion = existing.version + 1;
      const isLateTrigger =
        triggerEvent !== undefined &&
        triggerEvent.receivedAt.getTime() - triggerEvent.effectiveAt.getTime() >
          10 * 60 * 1000;

      const actions: string[] = [];
      if (isLateTrigger) actions.push('LATE_EVENT_ADDED');
      else if (hasNewMember) actions.push('EVENT_ADDED');
      if (severityChanged) {
        actions.push(`SEVERITY_CHANGED(${existing.severity}->${target.severity})`);
      }
      if (statusChanged) {
        actions.push(`STATUS_CHANGED(${existing.status}->${target.status})`);
      }
      if (absorbedIds.length > 0 && hasNewMember) {
        actions.push(`MERGED(${absorbedIds.join(',')})`);
      }

      // Re-sync links so reasons stay accurate & deterministic
      await this.prisma.incidentEvent.deleteMany({
        where: { incidentId: target.id },
      });

      await this.prisma.incident.update({
        where: { id: target.id },
        data: {
          title: target.title,
          severity: target.severity,
          status: target.status,
          isMultiStage: target.isMultiStage,
          updatedAfterPublish: true,
          version: nextVersion,
          firstSeenAt: target.firstSeenAt,
          lastSeenAt: target.lastSeenAt,
          events: {
            create: target.members.map((m) => ({
              eventId: dbEventByFingerprint.get(m.event.fingerprint)!.id,
              reason: m.reason,
            })),
          },
          history: {
            create: {
              version: nextVersion,
              action: isLateTrigger ? 'LATE_EVENT_ADDED' : 'UPDATED',
              details: actions.join('; '),
              triggerEventId: triggerEvent?.eventId ?? null,
            },
          },
        },
      });
    }
  }

  async listIncidents(tenantId: string, includeNoise = false) {
    const incidents = await this.prisma.incident.findMany({
      where: {
        tenantId,
        ...(includeNoise ? {} : { status: 'open' }),
      },
      include: {
        _count: { select: { events: true } },
      },
    });

    return incidents
      .sort((a, b) => {
        const sevDiff =
          (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0);
        if (sevDiff !== 0) return sevDiff;
        return b.lastSeenAt.getTime() - a.lastSeenAt.getTime();
      })
      .map((inc) => ({
        id: inc.id,
        tenantId: inc.tenantId,
        title: inc.title,
        severity: inc.severity,
        status: inc.status,
        isMultiStage: inc.isMultiStage,
        updatedAfterPublish: inc.updatedAfterPublish,
        version: inc.version,
        eventCount: inc._count.events,
        firstSeenAt: inc.firstSeenAt,
        lastSeenAt: inc.lastSeenAt,
      }));
  }

  async getIncidentById(tenantId: string, incidentId: string) {
    const incident = await this.prisma.incident.findFirst({
      where: {
        id: incidentId,
        tenantId, // Strict tenant isolation
      },
      include: {
        events: {
          include: { event: true },
          orderBy: { event: { effectiveAt: 'asc' } },
        },
        history: {
          orderBy: { version: 'asc' },
        },
      },
    });

    if (!incident) return null;

    return {
      id: incident.id,
      tenantId: incident.tenantId,
      title: incident.title,
      severity: incident.severity,
      status: incident.status,
      isMultiStage: incident.isMultiStage,
      updatedAfterPublish: incident.updatedAfterPublish,
      version: incident.version,
      firstSeenAt: incident.firstSeenAt,
      lastSeenAt: incident.lastSeenAt,
      events: incident.events.map((link) => ({
        eventId: link.event.eventId,
        product: link.event.product,
        eventType: link.event.eventType,
        severity: link.event.severity,
        assetId: link.event.assetId,
        agentId: link.event.agentId,
        secretId: link.event.secretId,
        occurredAt: link.event.occurredAt,
        receivedAt: link.event.receivedAt,
        effectiveAt: link.event.effectiveAt,
        clockSkewCorrected: link.event.clockSkewCorrected,
        reason: link.reason,
      })),
      history: incident.history.map((h) => ({
        version: h.version,
        action: h.action,
        details: h.details,
        triggerEventId: h.triggerEventId,
        recordedAt: h.recordedAt,
      })),
    };
  }
}
