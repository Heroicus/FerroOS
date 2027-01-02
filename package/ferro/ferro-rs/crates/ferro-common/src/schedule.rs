// SPDX-License-Identifier: GPL-2.0-only
//! Pure weekday bitmask and HH:MM schedule window helpers shared across
//! FerroOS core crates and traffic-control adapters.

fn parse_leading_uint(s: &str) -> Option<u32> {
    let s = s.trim_start();
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if end == 0 {
        return None;
    }
    s[..end].parse::<u32>().ok()
}

/// Parse `"HH:MM"` into minutes-since-midnight (`0..=1440`, matching `sscanf("%u:%u")`).
/// Returns `Some(defval)` for an empty string.
pub fn parse_hhmm_minutes(s: &str, defval: u16) -> Option<u16> {
    if s.is_empty() {
        return Some(defval);
    }
    let (h_s, m_s) = s.trim().split_once(':')?;
    let hh = parse_leading_uint(h_s)?;
    let mm = parse_leading_uint(m_s)?;
    if hh == 24 && mm == 0 {
        return Some(1440);
    }
    if hh > 23 || mm > 59 {
        return None;
    }
    Some((hh * 60 + mm) as u16)
}

/// Bitmask matching `tm_wday` & kernel `days_mask`:
/// bit 0 = Sun (0 or 7), bit 1 = Mon (1) ... bit 6 = Sat (6).
pub fn parse_weekdays_mask(s: &str) -> u8 {
    if s.is_empty()
        || s.eq_ignore_ascii_case("all")
        || s.eq_ignore_ascii_case("daily")
        || s == "*"
    {
        return 0x7f;
    }
    if s.eq_ignore_ascii_case("weekdays") || s.eq_ignore_ascii_case("workdays") {
        return 0x3e;
    }
    if s.eq_ignore_ascii_case("weekend") || s.eq_ignore_ascii_case("weekends") {
        return 0x41;
    }

    let day_bit = |tok: &str| -> Option<u8> {
        if tok.eq_ignore_ascii_case("sun") || tok == "0" || tok == "7" {
            Some(0)
        } else if tok.eq_ignore_ascii_case("mon") || tok == "1" {
            Some(1)
        } else if tok.eq_ignore_ascii_case("tue") || tok == "2" {
            Some(2)
        } else if tok.eq_ignore_ascii_case("wed") || tok == "3" {
            Some(3)
        } else if tok.eq_ignore_ascii_case("thu") || tok == "4" {
            Some(4)
        } else if tok.eq_ignore_ascii_case("fri") || tok == "5" {
            Some(5)
        } else if tok.eq_ignore_ascii_case("sat") || tok == "6" {
            Some(6)
        } else {
            None
        }
    };

    let mut mask = 0u8;
    for tok in s.split(|c: char| matches!(c, ' ' | ',' | ';' | '\t')) {
        if tok.is_empty() {
            continue;
        }
        if let Some(d) = day_bit(tok) {
            mask |= 1 << d;
        } else if let Some((a, b)) = tok.split_once('-') {
            if let (Some(start), Some(end)) = (day_bit(a.trim()), day_bit(b.trim())) {
                let mut d = start;
                loop {
                    mask |= 1 << d;
                    if d == end {
                        break;
                    }
                    d = (d + 1) % 7;
                }
            }
        } else if let Some(hex) = tok.strip_prefix("0x") {
            if let Ok(v) = u32::from_str_radix(hex, 16) {
                mask |= (v as u8) & 0x7f;
            }
        }
    }
    if mask == 0 {
        0x7f
    } else {
        mask
    }
}

/// Evaluate whether `(wday, cur_min)` falls inside `[start_min, end_min)` for `days_mask`,
/// supporting cross-midnight windows (e.g. 23:00 -> 07:00).
pub fn time_window_is_active(
    days_mask: u8,
    start_min: u16,
    end_min: u16,
    wday: i32,
    cur_min: i32,
) -> bool {
    if !(0..=6).contains(&wday) || days_mask == 0 {
        return false;
    }
    let wbit = 1u8 << (wday as u8);
    if start_min == end_min {
        return (days_mask & wbit) != 0;
    }
    if start_min < end_min {
        if (days_mask & wbit) == 0 {
            return false;
        }
        return cur_min >= start_min as i32 && cur_min < end_min as i32;
    }
    // Cross-midnight window (e.g. 23:00 -> 07:00)
    if cur_min >= start_min as i32 && (days_mask & wbit) != 0 {
        return true;
    }
    let prev_wday = (wday + 6) % 7;
    cur_min < end_min as i32 && (days_mask & (1u8 << (prev_wday as u8))) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weekdays_and_time_windows() {
        assert_eq!(parse_weekdays_mask("all"), 0x7f);
        assert_eq!(parse_weekdays_mask("weekdays"), 0x3e);
        assert_eq!(parse_weekdays_mask("weekend"), 0x41);
        assert_eq!(parse_weekdays_mask("mon-fri"), 0x3e);
        assert_eq!(parse_hhmm_minutes("23:30", 0), Some(1410));
        assert_eq!(parse_hhmm_minutes("24:00", 0), Some(1440));
        assert_eq!(parse_hhmm_minutes("25:00", 0), None);
        assert!(time_window_is_active(0x02, 23 * 60, 7 * 60, 2, 6 * 60));
        assert!(!time_window_is_active(0x02, 23 * 60, 7 * 60, 2, 8 * 60));
    }
}
