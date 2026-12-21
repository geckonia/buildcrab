//! SUSE `.changes` to rpm changelog conversion for the
//! OBS-compat surface (`--changelog`).
//!
//! Narrow logical core: entries separated by a dashed rule, each
//! headed by `Www Mmm D [HH:MM:SS TZ] YYYY [-] who@host` (the
//! `* Www Mmm D YYYY Name <mail>` spelling is also accepted),
//! followed by `- item` body lines. Anything outside that grammar
//! — a Debian-format `.changes`, a malformed heading, an empty
//! entry, entries out of date order — refuses naming the
//! construct instead of being approximated or dropped. The
//! conversion mirrors the stock `changelog2spec --target rpm`
//! output shape: `* Www Mmm D YYYY who` headings (weekday
//! recomputed from the date, pre-1997 dates folded to
//! Thu Jan  2 1997 as rpm cannot represent earlier changelog
//! dates), `%` escaped as `%%`, and continuation lines indented.

use buildcrab_backends::rpm::escape_changelog_percent;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

struct Heading {
    year: i32,
    month: u8,
    day: u8,
    who: String,
}

/// Convert SUSE `.changes` text to rpm `%changelog` body text.
/// With `email_only`, a `Name <mail>` heading keeps only the
/// address (the SLE stock behaviour); otherwise the heading's
/// author text is kept verbatim.
pub(crate) fn convert_suse_changes(text: &str, email_only: bool) -> Result<String, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(".changes carries control characters; refusing".to_owned());
    }
    let mut entries: Vec<(Heading, Vec<String>)> = Vec::new();
    // A separator rule is an entry boundary, not decoration:
    // the next non-blank line after one (and the first line of
    // the file) must start an entry with a valid heading.
    // Discarding the rule would append a malformed next entry
    // to the previous entry's body and accept it.
    let mut expect_heading = true;
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r').trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if is_rule(line) {
            expect_heading = true;
            continue;
        }
        if let Some(heading) = parse_heading(line) {
            entries.push((heading?, Vec::new()));
            expect_heading = false;
            continue;
        }
        if expect_heading {
            return Err(if entries.is_empty() {
                if looks_like_debian_heading(line) {
                    "Debian-format .changes is not supported for the rpm \
                     backend; refusing instead of approximating it"
                        .to_owned()
                } else {
                    format!(
                        ".changes content before the first entry heading \
                         is not a SUSE changelog heading: {line:?}; refusing"
                    )
                }
            } else {
                format!(
                    ".changes content after a separator is not a SUSE \
                     changelog heading: {line:?}; refusing"
                )
            });
        }
        entries
            .last_mut()
            .expect("body text follows a heading")
            .1
            .push(line.to_owned());
    }
    if entries.is_empty() {
        return Err(".changes carries no changelog entries; refusing".to_owned());
    }
    if expect_heading {
        return Err(".changes separator carries no following entry; refusing".to_owned());
    }
    let mut out = String::new();
    let mut previous: Option<(i32, u8, u8)> = None;
    for (heading, body) in &entries {
        let date = (heading.year, heading.month, heading.day);
        if let Some(previous) = previous
            && date > previous
        {
            return Err(format!(
                ".changes entries are not in descending date order \
                 ({}-{:02}-{:02} follows {}-{:02}-{:02}); refusing",
                date.0, date.1, date.2, previous.0, previous.1, previous.2
            ));
        }
        previous = Some(date);
        if body.is_empty() {
            return Err(format!(
                ".changes entry {}-{:02}-{:02} carries no change lines; refusing",
                date.0, date.1, date.2
            ));
        }
        let who = if email_only {
            match heading
                .who
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
            {
                Some((mail, _)) if mail.contains('@') => mail.trim().to_owned(),
                _ => heading.who.clone(),
            }
        } else {
            heading.who.clone()
        };
        out.push_str(&format!(
            "* {} {}\n",
            render_date(heading)?,
            escape_changelog_percent(&who)
        ));
        for (index, line) in body.iter().enumerate() {
            out.push_str(&render_body_line(line, index == 0));
            out.push('\n');
        }
    }
    Ok(out)
}

/// A separator rule between entries: a line of dashes or equals
/// signs only, at least as long as the stock converter requires
/// before it treats the line as a rule rather than content.
fn is_rule(line: &str) -> bool {
    let trimmed = line.trim();
    (trimmed.len() >= 14 && trimmed.chars().all(|c| c == '-'))
        || (trimmed.len() >= 24 && trimmed.chars().all(|c| c == '='))
}

/// `package (version) distribution; ...` — the Debian changelog
/// heading shape, named so the refusal says what was found.
fn looks_like_debian_heading(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    matches!(
        (parts.next(), parts.next()),
        (Some(package), Some(version))
            if package
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '+' | '.'))
                && version.starts_with('(')
                && version.ends_with(')')
                && line.contains(';')
    )
}

/// Parse one entry heading. `None` means the line is body
/// content; `Some(Err(..))` means it has the heading shape but a
/// field outside the accepted grammar, which refuses naming the
/// field instead of falling through to body text.
fn parse_heading(line: &str) -> Option<Result<Heading, String>> {
    let line = line.strip_prefix("* ").unwrap_or(line);
    let mut tokens = line.split_whitespace();
    let weekday = tokens.next()?;
    if !WEEKDAYS.contains(&weekday) {
        return None;
    }
    let month_name = tokens.next()?;
    let Some(month_index) = MONTHS.iter().position(|name| *name == month_name) else {
        return Some(Err(format!(
            ".changes heading month {month_name:?} is not a month name; refusing"
        )));
    };
    let month = u8::try_from(month_index + 1).expect("month index fits");

    // Weekday + month is the heading shape: running out of
    // fields after it is an incomplete heading, not body text.
    macro_rules! heading_field {
        () => {
            match tokens.next() {
                Some(field) => field,
                None => {
                    return Some(Err("incomplete .changes heading: fields run out after \
                         the month; refusing"
                        .to_owned()));
                }
            }
        };
    }
    let day_token = heading_field!();
    let Ok(day) = day_token.parse::<u8>() else {
        return Some(Err(format!(
            ".changes heading day {day_token:?} is not a day number; refusing"
        )));
    };
    // Optional `HH:MM:SS TZ` between the day and the year.
    let mut next = heading_field!();
    if next.contains(':') {
        if !valid_time(next) {
            return Some(Err(format!(
                ".changes heading time {next:?} is not HH:MM:SS; refusing"
            )));
        }
        let Some(zone) = tokens.next() else {
            return Some(Err(
                ".changes heading time carries no time zone; refusing".to_owned()
            ));
        };
        if !zone.chars().all(|c| c.is_ascii_alphabetic())
            && !(zone.len() == 5
                && matches!(zone.as_bytes()[0], b'+' | b'-')
                && zone[1..].chars().all(|c| c.is_ascii_digit()))
        {
            return Some(Err(format!(
                ".changes heading time zone {zone:?} is not recognised; refusing"
            )));
        }
        next = heading_field!();
    }
    let Ok(year) = next.parse::<i32>() else {
        return Some(Err(format!(
            ".changes heading year {next:?} is not a year; refusing"
        )));
    };
    if !(1900..=9999).contains(&year) {
        return Some(Err(format!(
            ".changes heading year {year} is outside 1900-9999; refusing"
        )));
    }
    let rest: Vec<&str> = tokens.collect();
    let who = rest.join(" ");
    let who = who.strip_prefix("- ").unwrap_or(&who).trim().to_owned();
    if !who.contains('@') || who.chars().any(|c| c.is_control()) {
        return Some(Err(format!(
            ".changes heading author {who:?} carries no mail address; refusing"
        )));
    }
    // The date must exist; the written weekday is not trusted.
    let month_enum = time::Month::try_from(month).expect("month in range");
    if time::Date::from_calendar_date(year, month_enum, day).is_err() {
        return Some(Err(format!(
            ".changes heading date {year}-{month:02}-{day:02} does not exist; refusing"
        )));
    }
    Some(Ok(Heading {
        year,
        month,
        day,
        who,
    }))
}

fn valid_time(token: &str) -> bool {
    let mut parts = token.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let field = |value: &str, max: u8| {
        value.len() == 2 && value.parse::<u8>().is_ok_and(|number| number <= max)
    };
    field(hour, 23) && field(minute, 59) && field(second, 60)
}

/// `Www Mmm D YYYY` with the weekday recomputed from the date
/// and the day space-padded to width two, as rpm changelog
/// headings are written. Dates before 1997-01-02 fold to
/// Thu Jan  2 1997: rpm cannot represent earlier changelog
/// dates, and the stock converter folds the same way.
fn render_date(heading: &Heading) -> Result<String, String> {
    let (year, month, day) = if (heading.year, heading.month, heading.day) < (1997, 1, 2) {
        (1997, 1, 2)
    } else {
        (heading.year, heading.month, heading.day)
    };
    let month_enum = time::Month::try_from(month).expect("month in range");
    let date = time::Date::from_calendar_date(year, month_enum, day)
        .map_err(|_| format!(".changes date {year}-{month:02}-{day:02} does not exist"))?;
    let weekday = match date.weekday() {
        time::Weekday::Sunday => "Sun",
        time::Weekday::Monday => "Mon",
        time::Weekday::Tuesday => "Tue",
        time::Weekday::Wednesday => "Wed",
        time::Weekday::Thursday => "Thu",
        time::Weekday::Friday => "Fri",
        time::Weekday::Saturday => "Sat",
    };
    Ok(format!(
        "{weekday} {} {day:2} {year}",
        MONTHS[usize::from(month - 1)]
    ))
}

/// One body line in rpm changelog shape: `- item` lines stay,
/// indented items and continuations keep a two-space indent
/// (four or more collapse to four), `%` is escaped, a leading
/// `%%word` on the first line and a leading `#` on any
/// line are bracketed so rpm does not read them as macros or
/// comments. Mirrors the stock converter's rendering.
fn render_body_line(line: &str, first: bool) -> String {
    let trimmed = line.trim_end();
    let rendered = if first && trimmed.trim_start().starts_with('-') {
        // The stock converter dedents an indented first item.
        trimmed.trim_start().to_owned()
    } else if trimmed.starts_with('-') {
        trimmed.to_owned()
    } else if let Some(rest) = trimmed.trim_start().strip_prefix("- ") {
        format!("  - {rest}")
    } else if let Some(rest) = trimmed.trim_start().strip_prefix('*') {
        format!("  * {}", rest.trim_start())
    } else if trimmed.starts_with("    ") {
        format!("    {}", trimmed.trim_start())
    } else {
        format!("  {}", trimmed.trim_start())
    };
    let escaped = escape_changelog_percent(&rendered);
    let indent = escaped.len() - escaped.trim_start().len();
    let (head, tail) = escaped.split_at(indent);
    if first && tail.starts_with("%%") {
        let word_end = tail.find(|c: char| c.is_whitespace()).unwrap_or(tail.len());
        return format!("{head}[{}]{}", &tail[..word_end], &tail[word_end..]);
    }
    if let Some(rest) = tail.strip_prefix('#') {
        // rpm reads an unbracketed leading # as a comment and
        // drops the line, digits or not; the stock converter
        // brackets the # and any digits after it.
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .map(|index| index + 1)
            .unwrap_or(tail.len());
        return format!("{head}[{}]{}", &tail[..digits], &tail[digits..]);
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
-------------------------------------------------------------------
Mon Dec  1 10:00:00 UTC 2025 - a@example.com

- fix thing
  with a continuation
- second %done

-------------------------------------------------------------------
Fri Nov  1 10:00:00 UTC 2024 - B Example <b@example.com>

- old
";

    #[test]
    fn converts_suse_changes_to_rpm_changelog() {
        assert_eq!(
            convert_suse_changes(SAMPLE, false).unwrap(),
            "* Mon Dec  1 2025 a@example.com\n\
             - fix thing\n  with a continuation\n- second %%done\n\
             * Fri Nov  1 2024 B Example <b@example.com>\n- old\n"
        );
        // Email-only keeps the address, drops the name.
        assert!(
            convert_suse_changes(SAMPLE, true)
                .unwrap()
                .contains("* Fri Nov  1 2024 b@example.com\n")
        );
    }

    #[test]
    fn weekday_is_recomputed_and_old_dates_fold() {
        // 2025-12-01 is a Monday; a wrong written weekday is
        // corrected, not trusted. Pre-1997 folds to 1997-01-02.
        let text = "Tue Dec  1 2025 - a@example.com\n\n- x\n\n\
                    Wed Jan  1 1992 - a@example.com\n\n- y\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(out.contains("* Mon Dec  1 2025"), "{out}");
        assert!(out.contains("* Thu Jan  2 1997"), "{out}");
    }

    #[test]
    fn star_heading_and_indented_items() {
        let text = "* Fri Jun 07 2013 First Last <first.last@example.com>\n\
                    - top\n    - nested\n      deep\n";
        assert_eq!(
            convert_suse_changes(text, false).unwrap(),
            "* Fri Jun  7 2013 First Last <first.last@example.com>\n\
             - top\n  - nested\n    deep\n"
        );
    }

    #[test]
    fn hash_lines_are_bracketed_and_first_item_dedents() {
        let text = "Mon Dec  1 2025 - a@example.com\n\n  - first indented\n\
                    #1234 reference\n#hashtag note\n  # indented\n";
        assert_eq!(
            convert_suse_changes(text, false).unwrap(),
            "* Mon Dec  1 2025 a@example.com\n- first indented\n\
             \x20\x20[#1234] reference\n  [#]hashtag note\n  [#] indented\n"
        );
    }

    #[test]
    fn percent_is_escaped_in_heading_author_and_body() {
        let text = "Mon Dec  1 2025 - %{lua:print(1)}@example.com\n\n\
                    - fix\n  %done second line\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(
            out.contains("* Mon Dec  1 2025 %%{lua:print(1)}@example.com\n"),
            "{out}"
        );
        assert!(out.contains("  %%done second line\n"), "{out}");
    }

    #[test]
    fn refuses_outside_the_grammar() {
        for (text, needle) in [
            ("", "no changelog entries"),
            (
                "demo (1.0-1) unstable; urgency=low\n\n  * fix\n",
                "Debian-format",
            ),
            (
                "Mon Foo  1 2025 - a@example.com\n\n- x\n",
                "not a month name",
            ),
            ("Mon Dec 32 2025 - a@example.com\n\n- x\n", "does not exist"),
            ("Mon Dec  1 2025 - no-address\n\n- x\n", "no mail address"),
            ("Mon Dec  1 2025 - a@example.com\n", "no change lines"),
            (
                "Fri Nov  1 2024 - a@example.com\n\n- old\n\n\
                 Mon Dec  1 2025 - a@example.com\n\n- new\n",
                "descending date order",
            ),
            ("random text\n", "before the first entry heading"),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- x\nMon Dec\n",
                "incomplete .changes heading",
            ),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- x\nMon Dec  1\n",
                "incomplete .changes heading",
            ),
            // A separator is an entry boundary: the next entry
            // must start with a valid heading. A malformed
            // second entry is not body text of the first.
            (
                "-------------------------------------------------------------------\n\
                 Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
                 -------------------------------------------------------------------\n\
                 Bogus Dec 20 01:00:00 UTC 2026 - B <b@example.org>\n\n- second\n",
                "after a separator",
            ),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- first\n\n\
                 -------------------------------------------------------------------\n\
                 - orphan body\n",
                "after a separator",
            ),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- first\n\n\
                 ===================================================================\n\
                 Bogus Dec 20 01:00:00 UTC 2026 - B <b@example.org>\n\n- second\n",
                "after a separator",
            ),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- first\n\n\
                 -------------------------------------------------------------------\n",
                "no following entry",
            ),
        ] {
            let error = convert_suse_changes(text, false).unwrap_err();
            assert!(error.contains(needle), "{text:?}: {error}");
        }
    }
}
