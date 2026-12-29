// Japan's national holidays as published by the Cabinet Office (内閣府),
// "国民の祝日について" — https://www8.cao.go.jp/chosei/shukujitsu/gaiyou.html
// (CSV: syukujitsu.csv on the same page). Transcribed 2026-12-22; the Cabinet
// Office list covered 1955–2027 on that date.
//
// Why this exists: /holidays/check passed Nager.Date's JP list through
// unchanged, and that list drops 国民の休日 (22 Sep 2026), misses substitute
// holidays (22 Mar 2027) and shifts 3 May 2026 onto 6 May. For the years
// below the endpoint answers from this table and does not call Nager.Date.
//
// The CSV labels every substitute and citizens' holiday "休日"; the kind is
// derived from the Act on National Holidays: Art. 3(2) substitute (振替休日)
// after a holiday that falls on a Sunday, Art. 3(3) a day between two holidays
// (国民の休日). tests/holidays.test.ts re-checks both rules over the table.
//
// When the Cabinet Office publishes a new year (usually each February for the
// following year), add it here and extend the tests.

export type JapanHolidayCode =
  | "元日"
  | "成人の日"
  | "建国記念の日"
  | "天皇誕生日"
  | "春分の日"
  | "昭和の日"
  | "憲法記念日"
  | "みどりの日"
  | "こどもの日"
  | "海の日"
  | "山の日"
  | "敬老の日"
  | "秋分の日"
  | "スポーツの日"
  | "文化の日"
  | "勤労感謝の日"
  | "SUB"
  | "CIT";

export const JAPAN_HOLIDAY_NAMES: Record<JapanHolidayCode, { name: string; localName: string }> = {
  "元日": { name: "New Year's Day", localName: "元日" },
  "成人の日": { name: "Coming of Age Day", localName: "成人の日" },
  "建国記念の日": { name: "Foundation Day", localName: "建国記念の日" },
  "天皇誕生日": { name: "The Emperor's Birthday", localName: "天皇誕生日" },
  "春分の日": { name: "Vernal Equinox Day", localName: "春分の日" },
  "昭和の日": { name: "Shōwa Day", localName: "昭和の日" },
  "憲法記念日": { name: "Constitution Memorial Day", localName: "憲法記念日" },
  "みどりの日": { name: "Greenery Day", localName: "みどりの日" },
  "こどもの日": { name: "Children's Day", localName: "こどもの日" },
  "海の日": { name: "Marine Day", localName: "海の日" },
  "山の日": { name: "Mountain Day", localName: "山の日" },
  "敬老の日": { name: "Respect for the Aged Day", localName: "敬老の日" },
  "秋分の日": { name: "Autumnal Equinox Day", localName: "秋分の日" },
  "スポーツの日": { name: "Sports Day", localName: "スポーツの日" },
  "文化の日": { name: "Culture Day", localName: "文化の日" },
  "勤労感謝の日": { name: "Labour Thanksgiving Day", localName: "勤労感謝の日" },
  SUB: { name: "Substitute Holiday", localName: "振替休日" },
  CIT: { name: "Citizens' Holiday", localName: "国民の休日" },
};

export const JAPAN_HOLIDAYS: Record<number, ReadonlyArray<readonly [string, JapanHolidayCode]>> = {
  2020: [
    ["2020-01-01", "元日"],
    ["2020-01-13", "成人の日"],
    ["2020-02-11", "建国記念の日"],
    ["2020-02-23", "天皇誕生日"],
    ["2020-02-24", "SUB"],
    ["2020-03-20", "春分の日"],
    ["2020-04-29", "昭和の日"],
    ["2020-05-03", "憲法記念日"],
    ["2020-05-04", "みどりの日"],
    ["2020-05-05", "こどもの日"],
    ["2020-05-06", "SUB"],
    ["2020-07-23", "海の日"],
    ["2020-07-24", "スポーツの日"],
    ["2020-08-10", "山の日"],
    ["2020-09-21", "敬老の日"],
    ["2020-09-22", "秋分の日"],
    ["2020-11-03", "文化の日"],
    ["2020-11-23", "勤労感謝の日"],
  ],
  2021: [
    ["2021-01-01", "元日"],
    ["2021-01-11", "成人の日"],
    ["2021-02-11", "建国記念の日"],
    ["2021-02-23", "天皇誕生日"],
    ["2021-03-20", "春分の日"],
    ["2021-04-29", "昭和の日"],
    ["2021-05-03", "憲法記念日"],
    ["2021-05-04", "みどりの日"],
    ["2021-05-05", "こどもの日"],
    ["2021-07-22", "海の日"],
    ["2021-07-23", "スポーツの日"],
    ["2021-08-08", "山の日"],
    ["2021-08-09", "SUB"],
    ["2021-09-20", "敬老の日"],
    ["2021-09-23", "秋分の日"],
    ["2021-11-03", "文化の日"],
    ["2021-11-23", "勤労感謝の日"],
  ],
  2022: [
    ["2022-01-01", "元日"],
    ["2022-01-10", "成人の日"],
    ["2022-02-11", "建国記念の日"],
    ["2022-02-23", "天皇誕生日"],
    ["2022-03-21", "春分の日"],
    ["2022-04-29", "昭和の日"],
    ["2022-05-03", "憲法記念日"],
    ["2022-05-04", "みどりの日"],
    ["2022-05-05", "こどもの日"],
    ["2022-07-18", "海の日"],
    ["2022-08-11", "山の日"],
    ["2022-09-19", "敬老の日"],
    ["2022-09-23", "秋分の日"],
    ["2022-10-10", "スポーツの日"],
    ["2022-11-03", "文化の日"],
    ["2022-11-23", "勤労感謝の日"],
  ],
  2023: [
    ["2023-01-01", "元日"],
    ["2023-01-02", "SUB"],
    ["2023-01-09", "成人の日"],
    ["2023-02-11", "建国記念の日"],
    ["2023-02-23", "天皇誕生日"],
    ["2023-03-21", "春分の日"],
    ["2023-04-29", "昭和の日"],
    ["2023-05-03", "憲法記念日"],
    ["2023-05-04", "みどりの日"],
    ["2023-05-05", "こどもの日"],
    ["2023-07-17", "海の日"],
    ["2023-08-11", "山の日"],
    ["2023-09-18", "敬老の日"],
    ["2023-09-23", "秋分の日"],
    ["2023-10-09", "スポーツの日"],
    ["2023-11-03", "文化の日"],
    ["2023-11-23", "勤労感謝の日"],
  ],
  2024: [
    ["2024-01-01", "元日"],
    ["2024-01-08", "成人の日"],
    ["2024-02-11", "建国記念の日"],
    ["2024-02-12", "SUB"],
    ["2024-02-23", "天皇誕生日"],
    ["2024-03-20", "春分の日"],
    ["2024-04-29", "昭和の日"],
    ["2024-05-03", "憲法記念日"],
    ["2024-05-04", "みどりの日"],
    ["2024-05-05", "こどもの日"],
    ["2024-05-06", "SUB"],
    ["2024-07-15", "海の日"],
    ["2024-08-11", "山の日"],
    ["2024-08-12", "SUB"],
    ["2024-09-16", "敬老の日"],
    ["2024-09-22", "秋分の日"],
    ["2024-09-23", "SUB"],
    ["2024-10-14", "スポーツの日"],
    ["2024-11-03", "文化の日"],
    ["2024-11-04", "SUB"],
    ["2024-11-23", "勤労感謝の日"],
  ],
  2025: [
    ["2025-01-01", "元日"],
    ["2025-01-13", "成人の日"],
    ["2025-02-11", "建国記念の日"],
    ["2025-02-23", "天皇誕生日"],
    ["2025-02-24", "SUB"],
    ["2025-03-20", "春分の日"],
    ["2025-04-29", "昭和の日"],
    ["2025-05-03", "憲法記念日"],
    ["2025-05-04", "みどりの日"],
    ["2025-05-05", "こどもの日"],
    ["2025-05-06", "SUB"],
    ["2025-07-21", "海の日"],
    ["2025-08-11", "山の日"],
    ["2025-09-15", "敬老の日"],
    ["2025-09-23", "秋分の日"],
    ["2025-10-13", "スポーツの日"],
    ["2025-11-03", "文化の日"],
    ["2025-11-23", "勤労感謝の日"],
    ["2025-11-24", "SUB"],
  ],
  2026: [
    ["2026-01-01", "元日"],
    ["2026-01-12", "成人の日"],
    ["2026-02-11", "建国記念の日"],
    ["2026-02-23", "天皇誕生日"],
    ["2026-03-20", "春分の日"],
    ["2026-04-29", "昭和の日"],
    ["2026-05-03", "憲法記念日"],
    ["2026-05-04", "みどりの日"],
    ["2026-05-05", "こどもの日"],
    ["2026-05-06", "SUB"],
    ["2026-07-20", "海の日"],
    ["2026-08-11", "山の日"],
    ["2026-09-21", "敬老の日"],
    ["2026-09-22", "CIT"],
    ["2026-09-23", "秋分の日"],
    ["2026-10-12", "スポーツの日"],
    ["2026-11-03", "文化の日"],
    ["2026-11-23", "勤労感謝の日"],
  ],
  2027: [
    ["2027-01-01", "元日"],
    ["2027-01-11", "成人の日"],
    ["2027-02-11", "建国記念の日"],
    ["2027-02-23", "天皇誕生日"],
    ["2027-03-21", "春分の日"],
    ["2027-03-22", "SUB"],
    ["2027-04-29", "昭和の日"],
    ["2027-05-03", "憲法記念日"],
    ["2027-05-04", "みどりの日"],
    ["2027-05-05", "こどもの日"],
    ["2027-07-19", "海の日"],
    ["2027-08-11", "山の日"],
    ["2027-09-20", "敬老の日"],
    ["2027-09-23", "秋分の日"],
    ["2027-10-11", "スポーツの日"],
    ["2027-11-03", "文化の日"],
    ["2027-11-23", "勤労感謝の日"],
  ],
};

export const JAPAN_OFFICIAL_YEARS = Object.keys(JAPAN_HOLIDAYS).map(Number);

/** Japan's official holidays for `year`, or null when the table doesn't cover it. */
export function japanOfficialHolidays(year: number): Array<{ date: string; name: string; localName: string; kind: JapanHolidayCode }> | null {
  const list = JAPAN_HOLIDAYS[year];
  if (!list) return null;
  return list.map(([date, kind]) => ({ date, kind, ...JAPAN_HOLIDAY_NAMES[kind] }));
}
