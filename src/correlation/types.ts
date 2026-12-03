export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface RawEventInput {
  event_id: string;
  tenant_id: string;
  product: string;
  event_type: string;
  severity: Severity;
  asset_id: string;
  agent_id: string;
  secret_id: string | null;
  occurred_at: string;
  received_at: string;
}

export interface NormalizedEvent {
  eventId: string;
  fingerprint: string;
  tenantId: string;
  product: string;
  eventType: string;
  severity: Severity;
  assetId: string;
  agentId: string;
  secretId: string | null;
  occurredAt: Date;
  receivedAt: Date;
  effectiveAt: Date;
  clockSkewCorrected: boolean;
}

export interface CorrelatedMember {
  event: NormalizedEvent;
  reason: string;
}

export interface CorrelatedIncident {
  id: string;
  tenantId: string;
  title: string;
  severity: Severity;
  status: 'open' | 'suppressed_noise';
  isMultiStage: boolean;
  firstSeenAt: Date;
  lastSeenAt: Date;
  members: CorrelatedMember[];
}
