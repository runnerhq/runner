export function teamPrice(count: number, annual: boolean) {
  if (!Number.isInteger(count) || count < 1 || count > 50) return null;
  const middle = Math.max(0, Math.min(count, 25) - 10),
    upper = Math.max(count - 25, 0);
  return annual
    ? (18000 + middle * 3840 + upper * 2880) / 100
    : 19 + middle * 4 + upper * 3;
}
