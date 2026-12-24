//! When a user may sign in: `mon-fri 08:00-18:00, sat 10:00-14:00`, in this
//! PC's local time. Kept in state.json exactly as it is written here.

use chrono::{DateTime, Datelike, Local, Timelike};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const DAY: u32 = 24 * 60;

/// One window, repeated on the days it lists. One that ends before it starts
/// (`fri 22:00-02:00`) runs into the next day.
#[derive(Debug, Clone, PartialEq)]
struct Window {
    /// Monday first.
    days: [bool; 7],
    /// Minutes after midnight; `to` may be 24:00.
    from: u32,
    to: u32,
}

impl Window {
    /// Minutes left in this window at `minute` of weekday `day`, if it's open.
    fn left(&self, day: usize, minute: u32) -> Option<u32> {
        if self.from < self.to {
            return (self.days[day] && (self.from..self.to).contains(&minute)).then(|| self.to - minute);
        }
        if self.days[day] && minute >= self.from {
            return Some(DAY - minute + self.to);
        }
        (self.days[(day + 6) % 7] && minute < self.to).then(|| self.to - minute)
    }
}

/// The hours a user may sign in, as one or more weekly windows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hours(Vec<Window>);

impl Hours {
    /// When the hours open now (at Unix time `t`) end; `None` when they are
    /// closed. Windows that follow on from each other count as one.
    pub fn open_until(&self, t: i64) -> Option<i64> {
        let local = DateTime::from_timestamp(t, 0)?.with_timezone(&Local);
        let left = self.minutes_left(local.weekday().num_days_from_monday() as usize, local.hour() * 60 + local.minute())?;
        Some(t - local.second() as i64 + left as i64 * 60)
    }

    fn minutes_left(&self, day: usize, minute: u32) -> Option<u32> {
        let mut total = 0;
        // A week is as far as a weekly schedule can say anything new.
        while total < 7 * DAY {
            let at = day as u32 * DAY + minute + total;
            let left = self.0.iter().filter_map(|w| w.left((at / DAY) as usize % 7, at % DAY)).max();
            match left {
                Some(l) => total += l,
                None => break,
            }
        }
        (total > 0).then_some(total)
    }
}

fn parse_day(s: &str) -> Result<usize, String> {
    let s = s.trim().to_ascii_lowercase();
    DAYS.iter().position(|d| s.len() >= 3 && s.starts_with(d)).ok_or(format!("{s:?} isn't a day (mon, tue, wed, thu, fri, sat, sun)"))
}

fn parse_time(s: &str) -> Result<u32, String> {
    let bad = || format!("{s:?} isn't a time like 08:00");
    let (h, m) = s.trim().split_once(':').ok_or_else(bad)?;
    let (h, m): (u32, u32) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h > 24 || m > 59 || (h == 24 && m > 0) {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

impl FromStr for Hours {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let mut windows = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (days, times) = match part.rsplit_once(char::is_whitespace) {
                Some((d, t)) => (d.trim(), t),
                None => ("mon-sun", part), // every day
            };
            let mut on = [false; 7];
            for range in days.split_whitespace() {
                let (a, b) = range.split_once('-').unwrap_or((range, range));
                let (a, b) = (parse_day(a)?, parse_day(b)?);
                let mut d = a;
                loop {
                    on[d] = true;
                    if d == b {
                        break;
                    }
                    d = (d + 1) % 7;
                }
            }
            let (from, to) = times.split_once('-').ok_or(format!("{times:?} isn't a time range like 08:00-18:00"))?;
            let (from, to) = (parse_time(from)?, parse_time(to)?);
            if from == to || from == DAY {
                return Err(format!("{times:?} is empty: use 00:00-24:00 for the whole day"));
            }
            windows.push(Window { days: on, from, to });
        }
        if windows.is_empty() {
            return Err("no hours given; write them like \"mon-fri 08:00-18:00\"".into());
        }
        Ok(Hours(windows))
    }
}

impl fmt::Display for Hours {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, w) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            // Runs of days, as "mon-fri" or a single "sat".
            let mut d = 0;
            while d < 7 {
                let start = d;
                while d < 7 && w.days[d] {
                    d += 1;
                }
                match d - start {
                    0 => d += 1,
                    1 => write!(f, "{} ", DAYS[start])?,
                    _ => write!(f, "{}-{} ", DAYS[start], DAYS[d - 1])?,
                }
            }
            write!(f, "{:02}:{:02}-{:02}:{:02}", w.from / 60, w.from % 60, w.to / 60, w.to % 60)?;
        }
        Ok(())
    }
}

impl TryFrom<String> for Hours {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Hours> for String {
    fn from(h: Hours) -> String {
        h.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn left(h: &str, day: usize, time: &str) -> Option<u32> {
        h.parse::<Hours>().unwrap().minutes_left(day, parse_time(time).unwrap())
    }

    #[test]
    fn weekly_windows() {
        let h = "mon-fri 08:00-18:00, sat 10:00-14:00";
        assert_eq!(left(h, 0, "08:00"), Some(600));
        assert_eq!(left(h, 4, "17:59"), Some(1));
        assert_eq!(left(h, 4, "18:00"), None);
        assert_eq!(left(h, 5, "09:00"), None);
        assert_eq!(left(h, 5, "13:00"), Some(60));
        assert_eq!(left(h, 6, "12:00"), None);
        // Over midnight, and only from the day it starts on.
        assert_eq!(left("fri 22:00-02:00", 4, "23:00"), Some(180));
        assert_eq!(left("fri 22:00-02:00", 5, "01:00"), Some(60));
        assert_eq!(left("fri 22:00-02:00", 4, "01:00"), None);
        // Whole days run on: Monday noon to the end of Tuesday.
        assert_eq!(left("mon-tue 00:00-24:00", 0, "12:00"), Some(720 + 1440));
        assert_eq!(left("00:00-24:00", 3, "12:00").map(|m| m >= 7 * 1440), Some(true));
    }

    #[test]
    fn written_the_way_it_was_read() {
        for h in ["mon-fri 08:00-18:00, sat 10:00-14:00", "mon wed fri 09:30-24:00", "mon-sun 22:00-02:00"] {
            assert_eq!(h.parse::<Hours>().unwrap().to_string(), h);
        }
        assert_eq!("Friday-Monday 8:00-9:00".parse::<Hours>().unwrap().to_string(), "mon fri-sun 08:00-09:00");
        for bad in ["", "mon", "mon 8-9", "xyz 08:00-09:00", "mon 25:00-26:00", "mon 08:00-08:00", "mon 24:00-01:00"] {
            assert!(bad.parse::<Hours>().is_err(), "{bad:?} accepted");
        }
    }
}
