//! Pure presentation rules for the message feed (redesign R3): when consecutive
//! lines group under one author header, where day dividers go and what they read,
//! and where the "new since you were last here" divider sits. No `rsx!` and no
//! signals: `build_feed` in `main.rs` calls these, and they are unit-tested here.

use jiff::civil::{Date, Weekday};
use jiff::tz::TimeZone;
use jiff::Timestamp;

/// Two lines by the same author group under one header only while each follows the
/// previous within this gap. Longer pauses start a new header, so a reply hours
/// later reads as a new message rather than a continuation. Discord uses 7 minutes.
pub(crate) const GROUP_GAP_MS: u64 = 7 * 60 * 1000;

/// The local calendar date of a wall-clock instant, in `tz`. `None` for an instant
/// outside jiff's range (never a panic).
pub(crate) fn local_date_in(wall_clock_ms: u64, tz: &TimeZone) -> Option<Date> {
    let ms = i64::try_from(wall_clock_ms).ok()?;
    let ts = Timestamp::from_millisecond(ms).ok()?;
    Some(ts.to_zoned_datetime(tz.clone()).date())
}

/// [`local_date_in`] in the system time zone.
pub(crate) fn local_date(wall_clock_ms: u64) -> Option<Date> {
    local_date_in(wall_clock_ms, &TimeZone::system())
}

/// Whether a line at `time_ms` by `author` continues the group whose last line was
/// at `prev_ms` by `prev_author`: same author, same local day, and within
/// [`GROUP_GAP_MS`]. A clock that went backwards (peers' clocks differ) still
/// continues the group, since the feed is ordered by the sender's clock anyway.
pub(crate) fn continues_group<A: PartialEq>(
    prev: Option<(&A, u64)>,
    author: &A,
    time_ms: u64,
) -> bool {
    match prev {
        Some((prev_author, prev_ms)) => {
            prev_author == author && time_ms.saturating_sub(prev_ms) <= GROUP_GAP_MS
        }
        None => false,
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

fn weekday_name(day: Weekday) -> &'static str {
    match day {
        Weekday::Monday => "Monday",
        Weekday::Tuesday => "Tuesday",
        Weekday::Wednesday => "Wednesday",
        Weekday::Thursday => "Thursday",
        Weekday::Friday => "Friday",
        Weekday::Saturday => "Saturday",
        Weekday::Sunday => "Sunday",
    }
}

/// What a day divider reads: "Today", "Yesterday", a weekday and date within the
/// current year ("Monday, 7 December"), else the full date ("7 December 2025").
/// `today` is passed in so the rule stays pure; `None` (no clock) always gives the
/// full date.
pub(crate) fn day_label(day: Date, today: Option<Date>) -> String {
    if let Some(today) = today {
        if day == today {
            return "Today".to_string();
        }
        if today.yesterday().ok() == Some(day) {
            return "Yesterday".to_string();
        }
    }
    let month = usize::try_from(day.month() - 1)
        .ok()
        .and_then(|i| MONTHS.get(i))
        .copied()
        .unwrap_or("");
    match today {
        Some(today) if today.year() == day.year() => {
            format!("{}, {} {month}", weekday_name(day.weekday()), day.day())
        }
        _ => format!("{} {month} {}", day.day(), day.year()),
    }
}

/// Today's local date from the wall clock, for [`day_label`]. The one impure helper
/// here; the shell calls it once per render.
pub(crate) fn today() -> Option<Date> {
    Some(
        Timestamp::now()
            .to_zoned_datetime(TimeZone::system())
            .date(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn day_label_names_today_yesterday_this_year_and_older() {
        let today = date(2026, 12, 7);
        assert_eq!(day_label(today, Some(today)), "Today");
        assert_eq!(day_label(date(2026, 12, 6), Some(today)), "Yesterday");
        assert_eq!(
            day_label(date(2026, 11, 30), Some(today)),
            "Monday, 30 November"
        );
        assert_eq!(
            day_label(date(2025, 12, 31), Some(today)),
            "31 December 2025"
        );
        // Without a clock the label is always a full date.
        assert_eq!(day_label(today, None), "7 December 2026");
        // Yesterday across a year boundary.
        assert_eq!(
            day_label(date(2025, 12, 31), Some(date(2026, 1, 1))),
            "Yesterday"
        );
    }

    #[test]
    fn groups_break_on_author_change_or_long_gap() {
        let t = 1_000_000_000u64;
        assert!(!continues_group::<u8>(None, &1, t));
        assert!(continues_group(Some((&1u8, t)), &1, t + GROUP_GAP_MS));
        assert!(!continues_group(Some((&1u8, t)), &1, t + GROUP_GAP_MS + 1));
        assert!(!continues_group(Some((&1u8, t)), &2, t + 1));
        // A sender clock behind the previous line still continues the group.
        assert!(continues_group(Some((&1u8, t)), &1, t - 5_000));
    }

    #[test]
    fn local_date_is_total_and_zone_aware() {
        let utc = TimeZone::UTC;
        // 2026-12-07T23:30:00Z
        let ms = 1_796_686_200_000u64;
        assert_eq!(local_date_in(ms, &utc), Some(date(2026, 12, 7)));
        let plus2 = TimeZone::fixed(jiff::tz::offset(2));
        assert_eq!(local_date_in(ms, &plus2), Some(date(2026, 12, 8)));
        assert_eq!(local_date_in(u64::MAX, &utc), None);
    }
}
