import assert from 'node:assert/strict';
import test from 'node:test';
import { parseInterfaceList } from '../server/interfaces.js';

test('converte a saída do dumpcap em opções de interface', () => {
  const result = parseInterfaceList({
    success: true,
    data: '1. \\Device\\NPF_{ABC} (Wi-Fi)\n2. eth0 (Ethernet)'
  });
  assert.deepEqual(result, [
    { id: '1', label: 'Wi-Fi — \\Device\\NPF_{ABC}' },
    { id: '2', label: 'Ethernet — eth0' }
  ]);
});

test('aceita interfaces já estruturadas', () => {
  assert.deepEqual(parseInterfaceList([{ id: '3', description: 'Loopback' }]), [{ id: '3', label: 'Loopback' }]);
});
