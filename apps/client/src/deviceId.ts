// Device IDs as the user types them (docs/stage2-client-design.md §7.1):
// spaces and "-" are allowed, the display is grouped 3-4-4, and the Luhn
// check digit is checked as soon as the ID is long enough. Rust checks
// again (DeviceId::parse); both use crates/protocol/tests/vectors.

const MIN_LEN = 11;
const MAX_LEN = 16;

export type DeviceIdCheck = "empty" | "incomplete" | "invalid" | "ok";

/** The characters the user typed, without spaces and "-". */
export function compact(input: string): string {
  return input.replace(/[\s-]/g, "");
}

function luhnCheckDigit(body: string): number {
  let sum = 0;
  for (let i = 0; i < body.length; i++) {
    let d = body.charCodeAt(body.length - 1 - i) - 48;
    if (i % 2 === 0) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return (10 - (sum % 10)) % 10;
}

export function checkDeviceId(input: string): DeviceIdCheck {
  const s = compact(input);
  if (s === "") return "empty";
  if (!/^[0-9]+$/.test(s) || s.startsWith("0") || s.length > MAX_LEN) return "invalid";
  if (s.length < MIN_LEN) return "incomplete";
  const body = s.slice(0, -1);
  return luhnCheckDigit(body) === s.charCodeAt(s.length - 1) - 48 ? "ok" : "invalid";
}

/** Groups of 3, then 4 ("123 4567 8903"); non-digits are dropped. */
export function formatDeviceId(input: string): string {
  const s = compact(input).replace(/[^0-9]/g, "");
  const groups = [s.slice(0, 3)];
  for (let i = 3; i < s.length; i += 4) groups.push(s.slice(i, i + 4));
  return groups.filter((g) => g !== "").join(" ");
}
