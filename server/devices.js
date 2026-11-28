export function isPrivateAddress(address) {
  const value = String(address ?? '').trim().toLowerCase();
  const parts = value.split('.').map(Number);
  if (parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
    return parts[0] === 10
      || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31)
      || (parts[0] === 192 && parts[1] === 168)
      || (parts[0] === 169 && parts[1] === 254);
  }
  return value.startsWith('fc') || value.startsWith('fd') || value.startsWith('fe80:');
}

export function extractObservedDevices(result) {
  const data = result?.data ?? result;
  const groups = Array.isArray(data?.groups) ? data.groups : [];
  const counts = new Map();
  for (const group of groups) {
    const count = Number(group.count ?? 0);
    const addresses = String(group.key?.['ip.addr'] ?? '').split(',').map((item) => item.trim());
    for (const address of addresses) {
      if (isPrivateAddress(address)) counts.set(address, (counts.get(address) ?? 0) + count);
    }
  }
  return [...counts].map(([ip, packets]) => ({ ip, packets })).sort((a, b) => b.packets - a.packets);
}
