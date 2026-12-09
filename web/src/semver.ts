export function normalizeVer(v?: string): string {
  return (v || '').trim().replace(/^[vV]/, '');
}

function parseNums(raw?: string): [number, number, number] | null {
  const s = normalizeVer(raw).split('+')[0].split('-')[0];
  if (!s || s.toLowerCase() === 'dev') return null;
  const parts = s.split('.');
  if (parts.length < 2 || parts.length > 3) return null;
  const a = Number(parts[0]);
  const b = Number(parts[1]);
  const c = parts.length === 3 ? Number(parts[2]) : 0;
  if (!Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c)) return null;
  if (a < 0 || b < 0 || c < 0) return null;
  return [a, b, c];
}

export function isOutdatedVer(current?: string, target?: string): boolean {
  const pt = parseNums(target);
  if (!pt) return false;
  const pc = parseNums(current);
  if (!pc) return true;
  if (pc[0] !== pt[0]) return pc[0] < pt[0];
  if (pc[1] !== pt[1]) return pc[1] < pt[1];
  return pc[2] < pt[2];
}
