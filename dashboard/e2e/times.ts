// The two forms the Dashboard writes a time in, as every spec checks them.

const day = String.raw`\d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4}`
const clock = String.raw`\d{2}:\d{2}:\d{2}`

// full is a time in the full form: 24-hour, day first, with its zone.
export const full = new RegExp(String.raw`^${day}, ${clock} UTC[+-]\d{2}:\d{2}$`)
// compact is the form of dense tables, which drop the date when it is today
// and name the zone once, in the column header.
export const compact = new RegExp(String.raw`^(${day}, )?${clock}$`)
