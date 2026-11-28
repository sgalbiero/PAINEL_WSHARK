import assert from 'node:assert/strict';
import test from 'node:test';
import { extractObservedDevices, isPrivateAddress } from '../server/devices.js';

test('reconhece endereços privados IPv4 e IPv6 locais', () => {
  assert.equal(isPrivateAddress('192.168.100.34'), true);
  assert.equal(isPrivateAddress('172.20.0.2'), true);
  assert.equal(isPrivateAddress('8.8.8.8'), false);
  assert.equal(isPrivateAddress('fe80::1'), true);
});

test('conta somente dispositivos locais observados', () => {
  const devices = extractObservedDevices({ data: { groups: [
    { key: { 'ip.addr': '192.168.1.10,8.8.8.8' }, count: 4 },
    { key: { 'ip.addr': '192.168.1.1,192.168.1.10' }, count: 2 }
  ] } });
  assert.deepEqual(devices, [
    { ip: '192.168.1.10', packets: 6 },
    { ip: '192.168.1.1', packets: 2 }
  ]);
});
