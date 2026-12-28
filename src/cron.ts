// Minimal 5-field cron parser/scheduler (minute hour day-of-month month
// day-of-week), timezone-aware via Intl. Supports *, lists, ranges, steps,
// and day-of-week 0-7 (0 and 7 = Sunday). Standard cron semantics: when both
// day-of-month and day-of-week are restricted, a day matches if EITHER does.

export interface CronField {
  values: Set<number>;
  restricted: boolean;
}

export interface CronSchedule {
  expr: string;
  minutes: number[];
  hours: number[];
  dom: CronField;
  month: CronField;
  dow: CronField;
  minuteSet: Set<number>;
  hourSet: Set<number>;
}

export interface CronDateParts {
  minute: number;
  hour: number;
  day: number;
  month: number;
  weekday: number;
}

export interface ZonedParts extends CronDateParts {
  year: number;
  second: number;
}

export interface ZonedTimeParts {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
}

const FIELD_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0, 59], // minute
  [0, 23], // hour
  [1, 31], // day of month
  [1, 12], // month
  [0, 7],  // day of week
];

function parseField(
  text: string,
  [min, max]: readonly [number, number],
  label: string,
): CronField {
  const values = new Set<number>();
  for (const part of text.split(",")) {
    const m = part.match(/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/);
    if (!m) throw new Error(`invalid cron ${label} field: ${text}`);
    const step = m[2] ? Number(m[2]) : 1;
    if (step < 1) throw new Error(`invalid cron step in ${label}: ${text}`);
    let lo = min, hi = max;
    if (m[1] !== "*") {
      const [a, b] = m[1].split("-").map(Number);
      lo = a; hi = b ?? a;
    }
    if (lo < min || hi > max || lo > hi) {
      throw new Error(`cron ${label} out of range ${min}-${max}: ${text}`);
    }
    for (let v = lo; v <= hi; v += step) values.add(v);
  }
  return { values, restricted: text !== "*" };
}

export function parseCron(expr: string): CronSchedule {
  const fields = String(expr || "").trim().split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(
      `cron expression must have 5 fields (minute hour day month weekday): ${expr}`);
  }
  const labels = ["minute", "hour", "day-of-month", "month", "day-of-week"];
  const parsed = fields.map((f, i) => parseField(f, FIELD_RANGES[i], labels[i]));
  // Normalise Sunday 7 -> 0.
  if (parsed[4].values.has(7)) { parsed[4].values.delete(7); parsed[4].values.add(0); }
  return {
    expr: String(expr).trim(),
    minutes: [...parsed[0].values].sort((a, b) => a - b),
    hours: [...parsed[1].values].sort((a, b) => a - b),
    dom: parsed[2], month: parsed[3], dow: parsed[4],
    minuteSet: parsed[0].values, hourSet: parsed[1].values,
  };
}

// parts: {minute, hour, day, month, weekday} in the schedule's timezone.
export function cronMatches(cron: CronSchedule, parts: CronDateParts): boolean {
  if (!cron.minuteSet.has(parts.minute) || !cron.hourSet.has(parts.hour) ||
      !cron.month.values.has(parts.month)) return false;
  const domOk = cron.dom.values.has(parts.day);
  const dowOk = cron.dow.values.has(parts.weekday);
  if (cron.dom.restricted && cron.dow.restricted) return domOk || dowOk;
  return domOk && dowOk;
}

const dtfCache = new Map<string, Intl.DateTimeFormat>();
function formatter(tz: string): Intl.DateTimeFormat {
  let dtf = dtfCache.get(tz);
  if (!dtf) {
    dtf = new Intl.DateTimeFormat("en-GB", {
      timeZone: tz, hourCycle: "h23",
      year: "numeric", month: "numeric", day: "numeric",
      hour: "numeric", minute: "numeric", second: "numeric",
      weekday: "short",
    });
    dtfCache.set(tz, dtf);
  }
  return dtf;
}
const WEEKDAYS: Record<string, number> =
  { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

export function zonedParts(date: Date, tz: string): ZonedParts {
  const parts: Partial<Record<Intl.DateTimeFormatPartTypes, string>> = {};
  for (const p of formatter(tz).formatToParts(date)) parts[p.type] = p.value;
  return {
    year: Number(parts.year), month: Number(parts.month),
    day: Number(parts.day), hour: Number(parts.hour) % 24,
    minute: Number(parts.minute), second: Number(parts.second),
    weekday: WEEKDAYS[parts.weekday ?? ""],
  };
}

// Convert a wall-clock time in tz to a UTC instant (iterative offset fix-up;
// nonexistent times during DST spring-forward resolve to a nearby instant).
export function zonedTimeToUtc(
  { year, month, day, hour, minute }: ZonedTimeParts,
  tz: string,
): Date {
  let guess = Date.UTC(year, month - 1, day, hour, minute);
  for (let i = 0; i < 3; i++) {
    const p = zonedParts(new Date(guess), tz);
    const asUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
    const diff = Date.UTC(year, month - 1, day, hour, minute) - asUtc;
    if (diff === 0) break;
    guess += diff;
  }
  return new Date(guess);
}

// Next fire time strictly after `from` (Date), in timezone `tz`.
export function nextCronRun(cron: CronSchedule, from: Date, tz = "UTC"): Date {
  const start = zonedParts(from, tz);
  // Walk calendar days in tz; for each matching day, try its fire times.
  for (let addDays = 0; addDays < 366 * 5; addDays++) {
    const dayDate = new Date(Date.UTC(start.year, start.month - 1,
      start.day + addDays));
    const y = dayDate.getUTCFullYear(), mo = dayDate.getUTCMonth() + 1,
      d = dayDate.getUTCDate(), wd = dayDate.getUTCDay();
    if (!cron.month.values.has(mo)) continue;
    const domOk = cron.dom.values.has(d);
    const dowOk = cron.dow.values.has(wd);
    const dayOk = (cron.dom.restricted && cron.dow.restricted)
      ? (domOk || dowOk) : (domOk && dowOk);
    if (!dayOk) continue;
    for (const hour of cron.hours) {
      for (const minute of cron.minutes) {
        const candidate = zonedTimeToUtc(
          { year: y, month: mo, day: d, hour, minute }, tz);
        if (candidate.getTime() > from.getTime()) return candidate;
      }
    }
  }
  throw new Error(`no cron run found within 5 years for: ${cron.expr}`);
}
