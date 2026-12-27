const UNITS: [number, string][] = [
  [86_400_000, "day"],
  [3_600_000, "hour"],
  [60_000, "minute"],
  [1000, "second"],
];

/** "4 minutes 10 seconds". At most two units; the sign is dropped. */
export function duration(ms: number): string {
  let rest = Math.round(Math.abs(ms) / 1000) * 1000;
  const parts: string[] = [];
  for (const [size, name] of UNITS) {
    const count = Math.floor(rest / size);
    rest -= count * size;
    if (count > 0) parts.push(`${count} ${name}${count === 1 ? "" : "s"}`);
    else if (parts.length > 0) break;
    if (parts.length === 2) break;
  }
  return parts.join(" ") || "0 seconds";
}

/** `2026-12-27 10:15:00 UTC` */
export function stamp(ms: number): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return "invalid date";
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

export function day(ms: number): string {
  return stamp(ms).slice(0, 10);
}
