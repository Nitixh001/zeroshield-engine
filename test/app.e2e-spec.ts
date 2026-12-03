import { INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import * as fs from 'fs';
import * as path from 'path';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { PrismaService } from '../src/prisma/prisma.service';

describe('ZeroShield API (e2e)', () => {
  let app: INestApplication;
  let prisma: PrismaService;
  const testDbPath = path.resolve(__dirname, '../prisma/test-e2e.db');

  beforeAll(async () => {
    process.env.DATABASE_URL = `file:${testDbPath}`;
    if (fs.existsSync(testDbPath)) fs.unlinkSync(testDbPath);

    // Push schema to isolated test DB
    const { execSync } = require('child_process');
    execSync('npx prisma db push --skip-generate', {
      env: { ...process.env, DATABASE_URL: `file:${testDbPath}` },
      stdio: 'ignore',
    });

    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleRef.createNestApplication();
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        forbidNonWhitelisted: true,
        transform: true,
      }),
    );
    await app.init();
    prisma = app.get(PrismaService);
  });

  beforeEach(async () => {
    await prisma.incidentHistory.deleteMany();
    await prisma.incidentEvent.deleteMany();
    await prisma.incident.deleteMany();
    await prisma.event.deleteMany();
  });

  afterAll(async () => {
    await app.close();
    if (fs.existsSync(testDbPath)) fs.unlinkSync(testDbPath);
  });

  it('enforces tenant authentication and prevents cross-tenant access or spoofing', async () => {
    await request(app.getHttpServer()).get('/incidents').expect(401);

    // Caller authenticated as acme cannot ingest an event claiming tenant_id=northwind
    await request(app.getHttpServer())
      .post('/events')
      .set('x-tenant-id', 'acme')
      .send({
        event_id: 'evt-spoof',
        tenant_id: 'northwind',
        product: 'DevSecShield',
        event_type: 'secret_exposure',
        severity: 'high',
        asset_id: 'repo-1',
        agent_id: 'agent-1',
        secret_id: 's-1',
        occurred_at: '2026-11-30T10:00:00Z',
        received_at: '2026-11-30T10:00:05Z',
      })
      .expect(403);

    // Create an incident for northwind
    const ingestRes = await request(app.getHttpServer())
      .post('/events')
      .set('x-tenant-id', 'northwind')
      .send({
        event_id: 'evt-nw-1',
        tenant_id: 'northwind',
        product: 'DevSecShield',
        event_type: 'secret_exposure',
        severity: 'high',
        asset_id: 'repo-nw',
        agent_id: 'agent-21',
        secret_id: 's-shared-label',
        occurred_at: '2026-11-30T10:00:00Z',
        received_at: '2026-11-30T10:00:05Z',
      })
      .expect(200);

    const nwIncidentId = ingestRes.body.incidentId;
    expect(nwIncidentId).toBeDefined();

    // acme cannot list or read northwind's incident
    const acmeList = await request(app.getHttpServer())
      .get('/incidents')
      .set('x-tenant-id', 'acme')
      .expect(200);
    expect(acmeList.body.count).toBe(0);

    await request(app.getHttpServer())
      .get(`/incidents/${nwIncidentId}`)
      .set('x-tenant-id', 'acme')
      .expect(404);
  });

  it('is idempotent on duplicate events and tracks history when late events arrive', async () => {
    const first = {
      event_id: 'evt-1',
      tenant_id: 'northwind',
      product: 'DevSecShield',
      event_type: 'secret_exposure',
      severity: 'high',
      asset_id: 'repo-plant',
      agent_id: 'agent-21',
      secret_id: 's-204',
      occurred_at: '2026-11-30T10:10:00Z',
      received_at: '2026-11-30T10:10:54Z',
    };

    const res1 = await request(app.getHttpServer())
      .post('/events')
      .set('x-tenant-id', 'northwind')
      .send(first)
      .expect(200);
    expect(res1.body.status).toBe('accepted');

    // Retry with a different event_id -> must be deduplicated
    const resDup = await request(app.getHttpServer())
      .post('/events')
      .set('x-tenant-id', 'northwind')
      .send({
        ...first,
        event_id: 'evt-1-retry',
        received_at: '2026-11-30T10:12:54Z',
      })
      .expect(200);
    expect(resDup.body.status).toBe('duplicate');

    // Late event arrives 5 hours later -> updates the incident & records history
    await request(app.getHttpServer())
      .post('/events')
      .set('x-tenant-id', 'northwind')
      .send({
        event_id: 'evt-late-1',
        tenant_id: 'northwind',
        product: 'AIGuardX',
        event_type: 'secret_in_prompt',
        severity: 'high',
        asset_id: 'plant-02',
        agent_id: 'agent-22',
        secret_id: 's-204',
        occurred_at: '2026-11-30T10:15:00Z',
        received_at: '2026-11-30T15:15:00Z',
      })
      .expect(200);

    const detail = await request(app.getHttpServer())
      .get(`/incidents/${res1.body.incidentId}`)
      .set('x-tenant-id', 'northwind')
      .expect(200);

    expect(detail.body.events).toHaveLength(2);
    expect(detail.body.updatedAfterPublish).toBe(true);
    expect(detail.body.version).toBe(2);
    expect(detail.body.history).toHaveLength(2);
    expect(detail.body.history[0].action).toBe('CREATED');
    expect(detail.body.history[1].action).toBe('LATE_EVENT_ADDED');
  });
});
