//! Service epochs: ISO-8601 UTC weeks "YYYY-Www" (Monday 00:00 UTC). A lease is sealed to the epoch containing its
//! `notAfter`; an epoch's private key is kept until `epochEnd + 7 d` and refused after that (spec §5).

use crate::error::{Result, VaultError};
use crate::types::DAY_MS;

pub const WEEK_MS: u64 = 7 * DAY_MS;
pub const RETAIN_AFTER_END_MS: u64 = 7 * DAY_MS;

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn year_from_days(z: i64) -> i64 {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    yoe + era * 400 + if m <= 2 { 1 } else { 0 }
}

/// The epoch id containing `ms`.
pub fn epoch_of(ms: u64) -> String {
    let d = (ms / DAY_MS) as i64;
    let weekday = (d + 3).rem_euclid(7); // Monday = 0
    let thursday = d - weekday + 3;
    let year = year_from_days(thursday);
    let week = (thursday - days_from_civil(year, 1, 1)) / 7 + 1;
    format!("{year:04}-W{week:02}")
}

/// Monday 00:00 UTC of `id`, in ms.
pub fn epoch_start(id: &str) -> Result<u64> {
    let bad = || VaultError::invalid("bad epoch id");
    let (y, w) = id.split_once("-W").ok_or_else(bad)?;
    let (y, w): (i64, i64) = (y.parse().map_err(|_| bad())?, w.parse().map_err(|_| bad())?);
    if !(1..=53).contains(&w) || y < 1970 {
        return Err(bad());
    }
    let jan4 = days_from_civil(y, 1, 4);
    let monday = jan4 - (jan4 + 3).rem_euclid(7) + (w - 1) * 7;
    let start = (monday as u64) * DAY_MS;
    if epoch_of(start) != id {
        return Err(bad());
    }
    Ok(start)
}

pub fn epoch_end(id: &str) -> Result<u64> {
    Ok(epoch_start(id)? + WEEK_MS)
}

/// The epochs a challenge offers at `now`: this week and the next (a 7-day lease ends in one of them).
pub fn offered(now: u64) -> [String; 2] {
    [epoch_of(now), epoch_of(now + WEEK_MS)]
}

/// True while an epoch's private key may still be used (and must still be kept).
pub fn usable(id: &str, now: u64) -> bool {
    epoch_end(id).map(|end| now < end + RETAIN_AFTER_END_MS).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_weeks() {
        // 2026-11-25 (Wednesday) is in 2026-W48; 2021-01-03 (Sunday) is in 2020-W53; 2024-12-30 is in 2025-W01.
        assert_eq!(epoch_of(1_795_651_200_000), "2026-W48");
        assert_eq!(epoch_of(1_609_632_000_000), "2020-W53");
        assert_eq!(epoch_of(1_735_516_800_000), "2025-W01");
        let s = epoch_start("2026-W48").unwrap();
        assert_eq!(epoch_of(s), "2026-W48");
        assert_eq!(epoch_of(s - 1), "2026-W47");
        assert_eq!(epoch_of(epoch_end("2026-W48").unwrap()), "2026-W49");
        assert!(epoch_start("2026-W54").is_err());
    }
}
