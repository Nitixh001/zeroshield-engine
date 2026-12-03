import * as fs from 'fs';
import { RawEventInput } from './types';

export interface ParsedJsonlResult {
  events: RawEventInput[];
  malformedLines: Array<{ lineNumber: number; raw: string; error: string }>;
}

/**
 * Reads a JSONL file defensively, quarantining malformed or truncated lines
 * without crashing the ingestion pipeline.
 */
export function parseJsonlFile(filePath: string): ParsedJsonlResult {
  const content = fs.readFileSync(filePath, 'utf8');
  const lines = content.split(/\r?\n/);
  const events: RawEventInput[] = [];
  const malformedLines: Array<{ lineNumber: number; raw: string; error: string }> =
    [];

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as RawEventInput;
      if (!parsed.event_id || !parsed.tenant_id || !parsed.occurred_at) {
        malformedLines.push({
          lineNumber: index + 1,
          raw: trimmed,
          error: 'Missing required fields',
        });
        return;
      }
      events.push(parsed);
    } catch (err) {
      malformedLines.push({
        lineNumber: index + 1,
        raw: trimmed,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });

  return { events, malformedLines };
}
