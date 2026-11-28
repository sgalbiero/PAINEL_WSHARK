export function parseInterfaceList(result) {
  const data = result?.data ?? result;
  if (Array.isArray(data)) {
    return data.map((item, index) => ({
      id: String(item.id ?? item.name ?? index + 1),
      label: String(item.label ?? item.description ?? item.name ?? item.id ?? `Interface ${index + 1}`)
    }));
  }

  if (typeof data !== 'string') return [];
  return data
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line, index) => {
      const match = line.match(/^(\d+)\.\s+(.+?)(?:\s+\((.+)\))?$/);
      if (!match) return { id: String(index + 1), label: line };
      const [, id, name, description] = match;
      return { id, label: description ? `${description} — ${name}` : name };
    });
}
