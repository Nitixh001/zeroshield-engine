import { NestFactory } from '@nestjs/core';
import { AppModule } from '../app.module';
import { CorrelationService } from '../correlation/correlation.service';
import { parseJsonlFile } from '../correlation/jsonl';

async function main() {
  const filePath = process.argv[2] ?? 'events.jsonl';
  const app = await NestFactory.createApplicationContext(AppModule, {
    logger: ['error', 'warn'],
  });
  const correlation = app.get(CorrelationService);

  const { events, malformedLines } = parseJsonlFile(filePath);
  const result = await correlation.ingestBatch(events);

  console.log('=== ZeroShield Ingestion Summary ===');
  console.log(`File:            ${filePath}`);
  console.log(`Valid events:    ${result.totalValid}`);
  console.log(`Inserted:        ${result.inserted}`);
  console.log(`Duplicates skip: ${result.duplicates}`);
  console.log(`Malformed lines: ${malformedLines.length}`);

  for (const tenant of ['acme', 'northwind']) {
    const open = await correlation.listIncidents(tenant, false);
    const all = await correlation.listIncidents(tenant, true);
    console.log(
      `\nTenant "${tenant}": ${open.length} open incident(s) (${all.length} total incl. suppressed noise)`,
    );
    for (const inc of open) {
      console.log(
        `  - [${inc.severity.toUpperCase()}] ${inc.id} | ${inc.title} (${inc.eventCount} events)`,
      );
    }
  }

  await app.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
