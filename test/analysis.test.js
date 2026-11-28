import assert from 'node:assert/strict';
import test from 'node:test';
import { parseIoGraph } from '../server/analysis.js';

test('converte a estatística temporal real do tshark em buckets', () => {
  const rows = parseIoGraph({ data: `
| Interval | Frames | Bytes |
|  0 <> 1  |     42 | 33484 |
|  1 <> 2  |      3 |   274 |
|  4 <> Dur|     29 |  7120 |
` });
  assert.deepEqual(rows, [
    { key: { time_bucket_start: 0, time_bucket_end: 1 }, count: 42, bytes: 33484 },
    { key: { time_bucket_start: 1, time_bucket_end: 2 }, count: 3, bytes: 274 },
    { key: { time_bucket_start: 4, time_bucket_end: null }, count: 29, bytes: 7120 }
  ]);
});
