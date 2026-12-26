//! SUSE `.changes` to rpm changelog conversion for the
//! OBS-compat surface (`--changelog`).
//!
//! Narrow logical core: entries separated by a dashed rule, each
//! headed by `Www Mmm D [HH:MM:SS TZ] YYYY [-] who@host` (the
//! `* Www Mmm D YYYY Name <mail>` spelling is also accepted),
//! followed by `- item` body lines; a Debian-format changelog
//! (`package (version) distribution; ...` entries) converts
//! the same way, email-only headings included. Anything
//! outside that grammar — a malformed heading, an empty
//! entry, entries out of epoch order, a time zone whose offset
//! is not modelled — refuses naming the construct instead of
//! being approximated or dropped. The conversion mirrors the
//! stock `changelog2spec --target rpm` semantics: entry order
//! and the rendered date follow the heading epoch (time and
//! zone included, a missing time read as noon UTC as stock
//! does), rendered in the first zoned entry's zone; separator
//! rules are the stock column-zero prefixes; an empty file
//! converts to empty text. Output shape: `* Www Mmm D YYYY who`
//! headings (weekday recomputed, pre-1997 dates folded to
//! Thu Jan  2 1997 as rpm cannot represent earlier changelog
//! dates), `%` escaped as `%%`, and continuation lines indented.

use buildcrab_backends::deb::{valid_debian_version, valid_package_name};
use buildcrab_backends::rpm::escape_changelog_percent;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

struct Heading {
    year: i32,
    month: u8,
    day: u8,
    /// Heading instant: the written time in its zone, or noon
    /// UTC when the heading carries no time (stock's rule).
    epoch: i64,
    /// Render-zone offset in seconds: stock takes it only
    /// from a named zone, never from a numeric offset.
    render_offset: Option<i64>,
    who: String,
}

/// Convert SUSE `.changes` text to rpm `%changelog` body text.
/// With `email_only`, a `Name <mail>` heading keeps only the
/// address (the SLE stock behaviour); otherwise the heading's
/// author text is kept verbatim.
#[cfg(test)]
pub(crate) fn convert_suse_changes(text: &str, email_only: bool) -> Result<String, String> {
    convert_suse_changes_with_epoch(text, email_only).map(|(converted, _epoch)| converted)
}

/// Convert, and report the latest entry epoch: stock
/// obs-build derives SOURCE_DATE_EPOCH from it, so the
/// caller stamps it on the build beside the changelog
/// text. An empty `.changes` has no epoch.
pub(crate) fn convert_suse_changes_with_epoch(
    text: &str,
    email_only: bool,
) -> Result<(String, Option<u64>), String> {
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
        // Only a column-zero line can start an entry: an
        // indented weekday line inside an entry is a body
        // continuation (`  Sun Java support`), and indented
        // before the first entry or after a separator it
        // starts no entry either, so the separator still
        // requires a column-zero heading.
        if !line.starts_with(char::is_whitespace)
            && let Some(heading) = parse_heading(line)
        {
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
    // An empty .changes (or separators only) is stock-accepted
    // and converts to no changelog text; the caller treats it
    // as the no-stamp build. A trailing separator after an
    // entry is likewise stock-accepted and dropped.
    if entries.is_empty() {
        return Ok((String::new(), None));
    }
    // Entries are descending; the first is the latest. A
    // pre-epoch heading has no SOURCE_DATE_EPOCH spelling.
    let latest_epoch = u64::try_from(entries[0].0.epoch).map_err(|_| {
        ".changes latest entry predates the epoch; refusing instead of stamping a wrapped SOURCE_DATE_EPOCH"
            .to_owned()
    })?;
    let _ = expect_heading;
    let mut out = String::new();
    let mut previous: Option<i64> = None;
    // Rendered in the first zoned entry's zone, as stock does.
    let mut render_offset: Option<i64> = None;
    for (heading, body) in &entries {
        let date = (heading.year, heading.month, heading.day);
        if let Some(previous) = previous
            && heading.epoch > previous
        {
            return Err(format!(
                ".changes entries are not in descending epoch order \
                 ({}-{:02}-{:02} entry follows an older one); refusing",
                date.0, date.1, date.2
            ));
        }
        previous = Some(heading.epoch);
        if render_offset.is_none() {
            render_offset = heading.render_offset;
        }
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
            render_date(heading.epoch + render_offset.unwrap_or(0)),
            escape_changelog_percent(&who)
        ));
        for (index, line) in body.iter().enumerate() {
            out.push_str(&render_body_line(line, index == 0));
            out.push('\n');
        }
    }
    Ok((out, Some(latest_epoch)))
}

/// Convert `.changes` text in either modelled format to rpm
/// `%changelog` body text: SUSE entries as above, or a
/// Debian-format changelog (`package (version) distribution;
/// ...` entries with a ` -- Name <mail>  date` trailer).
/// The Debian conversion mirrors stock
/// `changelog2spec --target rpm` on a Debian changelog,
/// including the email-only heading form: with `email_only`
/// a `Name <mail>` trailer keeps only the address, the form
/// stock's `--emailonly` gives SUSE headings and the Debian
/// trailer needs the same way.
pub(crate) fn convert_changes_with_epoch(
    text: &str,
    email_only: bool,
) -> Result<(String, Option<u64>), String> {
    let first = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .find(|line| !line.trim().is_empty() && !is_rule(line.trim_end()));
    if first.is_some_and(|line| looks_like_debian_heading(line.trim_end())) {
        convert_debian_changes_with_epoch(text, email_only)
    } else {
        convert_suse_changes_with_epoch(text, email_only)
    }
}

fn convert_debian_changes_with_epoch(
    text: &str,
    email_only: bool,
) -> Result<(String, Option<u64>), String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(".changes carries control characters; refusing".to_owned());
    }
    struct Entry {
        package: String,
        version: String,
        who: String,
        epoch: i64,
        render_offset: Option<i64>,
        body: Vec<String>,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(raw) = lines.next() {
        let line = raw.trim_end_matches('\r').trim_end();
        if line.trim().is_empty() || is_rule(line) {
            continue;
        }
        // Heading: `package (version) distribution; ...`.
        let mut parts = line.splitn(3, ' ');
        let (Some(package), Some(version), Some(rest)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                ".changes Debian heading {line:?} is not package (version) distribution; refusing"
            ));
        };
        // The heading shape is single-space separated, as
        // dpkg-parsechangelog judges it: a leading or doubled
        // space is a badly formatted heading, refused here
        // rather than read as another shape.
        let version = version
            .strip_prefix('(')
            .and_then(|value| value.strip_suffix(')'))
            .filter(|value| !value.is_empty());
        if !looks_like_debian_heading(line)
            || package.is_empty()
            || version.is_none()
            || rest.starts_with(char::is_whitespace)
            || !rest.contains(';')
        {
            return Err(format!(
                ".changes Debian heading {line:?} is not package (version) distribution; refusing"
            ));
        }
        if !valid_package_name(package) {
            return Err(format!(
                ".changes Debian package {package:?} is not a Debian package name; refusing"
            ));
        }
        let version = version.expect("heading shape checked").to_owned();
        if !valid_debian_version(&version) {
            return Err(format!(
                ".changes Debian version {version:?} is not a Debian version; refusing"
            ));
        }
        // One changelog is one package: an entry naming
        // another package is a different changelog spliced
        // in, refused like the SUSE branch's shape breaks.
        if let Some(first) = entries.first()
            && first.package != package
        {
            return Err(format!(
                ".changes Debian package changes from {:?} to {package:?}; refusing",
                first.package
            ));
        }
        let package = package.to_owned();
        let mut body = Vec::new();
        let mut trailer = None;
        for raw in lines.by_ref() {
            let line = raw.trim_end_matches('\r').trim_end();
            if line.trim().is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix(" -- ") {
                trailer = Some(rest.to_owned());
                break;
            }
            let Some(content) = line.strip_prefix("  ") else {
                return Err(format!(
                    ".changes Debian body line {line:?} is not two-space indented; refusing"
                ));
            };
            let content = content.trim_end();
            if content.is_empty() {
                continue;
            }
            // `* item` becomes `- item`, and a trailing
            // `(closes: #N)` is dropped, as stock renders it.
            let content = match content.strip_prefix('*') {
                Some(rest) if rest.starts_with(' ') => {
                    format!("- {}", rest.trim_start_matches(' '))
                }
                Some(rest) => format!("-{rest}"),
                None => content.to_owned(),
            };
            let content = strip_closes(&content);
            if !content.trim().is_empty() {
                body.push(content);
            }
        }
        let Some(trailer) = trailer else {
            return Err(".changes Debian entry has no maintainer trailer; refusing".to_owned());
        };
        // Trailer: `Name <mail>  Www, D Mmm YYYY HH:MM:SS +HHMM`.
        let Some((who, date)) = trailer.rsplit_once("  ") else {
            return Err(format!(
                ".changes Debian trailer {trailer:?} is not name <mail>  date; refusing"
            ));
        };
        let who = who.trim().to_owned();
        if !who.contains('@') {
            return Err(format!(
                ".changes Debian trailer author {who:?} carries no mail address; refusing"
            ));
        }
        let (epoch, render_offset) = parse_debian_date(date.trim())?;
        if body.is_empty() {
            return Err(format!(
                ".changes Debian entry {package} ({version}) carries no change lines; refusing"
            ));
        }
        entries.push(Entry {
            package,
            version,
            who,
            epoch,
            render_offset,
            body,
        });
    }
    if entries.is_empty() {
        return Ok((String::new(), None));
    }
    let latest_epoch = u64::try_from(entries[0].epoch).map_err(|_| {
        ".changes latest entry predates the epoch; refusing instead of stamping a wrapped SOURCE_DATE_EPOCH"
            .to_owned()
    })?;
    let mut out = String::new();
    let mut previous: Option<i64> = None;
    let mut render_offset: Option<i64> = None;
    for entry in &entries {
        if let Some(previous) = previous
            && entry.epoch > previous
        {
            return Err(".changes entries are not in descending epoch order; refusing".to_owned());
        }
        previous = Some(entry.epoch);
        if render_offset.is_none() {
            render_offset = entry.render_offset;
        }
        let who = if email_only {
            match entry
                .who
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
            {
                Some((mail, _)) if mail.contains('@') => mail.trim().to_owned(),
                _ => entry.who.clone(),
            }
        } else {
            entry.who.clone()
        };
        out.push_str(&format!(
            "* {} {}\n",
            render_date(entry.epoch + render_offset.unwrap_or(0)),
            escape_changelog_percent(&who)
        ));
        // Stock heads the converted body with the version
        // line, then the entry's change lines.
        let mut body = vec![format!("- version {}", entry.version)];
        body.extend(entry.body.iter().cloned());
        for (index, line) in body.iter().enumerate() {
            out.push_str(&render_body_line(line, index == 0));
            out.push('\n');
        }
    }
    Ok((out, Some(latest_epoch)))
}

/// Every `(closes: #N, ...)` reference on a Debian change
/// line, dropped as stock drops it. The join keeps word
/// spacing between alphanumeric neighbours and strands no
/// punctuation: `Fix (closes: #1).` renders `Fix.`, and
/// `Fix (closes: #1) more` renders `Fix more`.
fn strip_closes(content: &str) -> String {
    let mut out = content.to_owned();
    loop {
        let lower = out.to_ascii_lowercase();
        let Some(index) = lower.find("(closes:") else {
            return out;
        };
        let Some(end) = out[index..].find(')') else {
            return out;
        };
        let left = out[..index].trim_end().to_owned();
        let right = out[index + end + 1..].trim_start().to_owned();
        let joiner = if left.chars().last().is_some_and(|c| {
            c.is_alphanumeric() || matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']')
        }) && right.chars().next().is_some_and(|c| c.is_alphanumeric())
        {
            " "
        } else {
            ""
        };
        out = format!("{left}{joiner}{right}");
    }
}

/// `Www, D Mmm YYYY HH:MM:SS +HHMM` as an epoch and render
/// offset. A numeric zone sets the epoch; stock renders a
/// Debian entry in its first entry's zone, so the offset
/// travels as the render offset too.
fn parse_debian_date(date: &str) -> Result<(i64, Option<i64>), String> {
    let tokens: Vec<&str> = date.split_whitespace().collect();
    let [weekday, day, month, year, time, zone] = tokens.as_slice() else {
        return Err(format!(
            ".changes Debian trailer date {date:?} is not Www, D Mmm YYYY HH:MM:SS +HHMM; refusing"
        ));
    };
    if !WEEKDAYS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(weekday.trim_end_matches(',')))
    {
        return Err(format!(
            ".changes Debian trailer weekday {weekday:?} is not a weekday; refusing"
        ));
    }
    let Some(month_index) = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month))
    else {
        return Err(format!(
            ".changes Debian trailer month {month:?} is not a month name; refusing"
        ));
    };
    let month = u8::try_from(month_index + 1).expect("month index fits");
    let (Ok(day), Ok(year)) = (day.parse::<u8>(), year.parse::<i32>()) else {
        return Err(format!(
            ".changes Debian trailer date {date:?} has no day/year number; refusing"
        ));
    };
    if !(1900..=9999).contains(&year) {
        return Err(format!(
            ".changes Debian trailer year {year} is outside 1900-9999; refusing"
        ));
    }
    let month_enum = time::Month::try_from(month).expect("month in range");
    if time::Date::from_calendar_date(year, month_enum, day).is_err() {
        return Err(format!(
            ".changes Debian trailer date {year}-{month:02}-{day:02} does not exist; refusing"
        ));
    }
    let Some(seconds) = parse_time(time) else {
        return Err(format!(
            ".changes Debian trailer time {time:?} is not HH:MM:SS; refusing"
        ));
    };
    let Some((offset, _)) = zone_offset_seconds(zone) else {
        return Err(format!(
            ".changes Debian trailer time zone {zone:?} has no modelled offset; refusing"
        ));
    };
    let epoch = days_from_civil(year, month, day) * 86_400 + seconds - offset;
    Ok((epoch, Some(offset)))
}

/// A separator rule between entries, in the stock shape: a
/// column-zero prefix of at least fourteen dashes or
/// twenty-four equals signs, whatever follows it on the line.
/// An indented rule is body text, as in stock.
fn is_rule(line: &str) -> bool {
    line.starts_with("--------------") || line.starts_with("========================")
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
    if !WEEKDAYS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(weekday))
    {
        return None;
    }
    let month_name = tokens.next()?;
    let Some(month_index) = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month_name))
    else {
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
    // The zone must have a modelled offset: ordering and the
    // rendered date follow the epoch, so an unknown zone is
    // refused naming it rather than read as UTC.
    let mut next = heading_field!();
    let mut time_of_day: Option<i64> = None;
    let mut zone_offset: Option<i64> = None;
    let mut render_offset: Option<i64> = None;
    if next.contains(':') {
        let Some(seconds) = parse_time(next) else {
            return Some(Err(format!(
                ".changes heading time {next:?} is not HH:MM:SS; refusing"
            )));
        };
        time_of_day = Some(seconds);
        let Some(zone) = tokens.next() else {
            return Some(Err(
                ".changes heading time carries no time zone; refusing".to_owned()
            ));
        };
        let Some((offset, render)) = zone_offset_seconds(zone) else {
            return Some(Err(format!(
                ".changes heading time zone {zone:?} has no modelled offset; refusing"
            )));
        };
        zone_offset = Some(offset);
        render_offset = render;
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
    let epoch = days_from_civil(year, month, day) * 86_400 + time_of_day.unwrap_or(12 * 3600)
        - zone_offset.unwrap_or(0);
    Some(Ok(Heading {
        year,
        month,
        day,
        epoch,
        render_offset,
        who,
    }))
}

/// `HH:MM:SS` as seconds of day; a leap second folds to the
/// minute's end, as stock's date parser reads it.
fn parse_time(token: &str) -> Option<i64> {
    let mut parts = token.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let field = |value: &str, max: u8| -> Option<i64> {
        (value.len() == 2)
            .then(|| value.parse::<u8>().ok())
            .flatten()
            .filter(|number| *number <= max)
            .map(i64::from)
    };
    Some(field(hour, 23)? * 3600 + field(minute, 59)? * 60 + field(second, 60)?.min(59))
}

/// Epoch and render offsets in seconds for a heading zone,
/// following stock `changelog2spec`: a numeric `+HHMM` offset
/// sets the epoch only (stock's render zone comes from a
/// named zone), and a named zone carries the offset stock's
/// `Time::Zone` table gives it — IST is +05:30 there, and
/// abbreviations with no stock offset (WEST, SAST, TRT, ACST,
/// ACDT, AWST, Z) are unmodelled and refuse in the caller
/// naming the zone instead of carrying an invented offset.
fn zone_offset_seconds(zone: &str) -> Option<(i64, Option<i64>)> {
    if zone.len() == 5
        && matches!(zone.as_bytes()[0], b'+' | b'-')
        && zone[1..].chars().all(|c| c.is_ascii_digit())
    {
        let hours: i64 = zone[1..3].parse().ok()?;
        let minutes: i64 = zone[3..5].parse().ok()?;
        if hours > 14 || minutes > 59 {
            return None;
        }
        let offset = hours * 3600 + minutes * 60;
        let offset = if zone.starts_with('-') {
            -offset
        } else {
            offset
        };
        return Some((offset, None));
    }
    let offset = match zone.to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "UT" | "WET" => 0,
        "CET" | "BST" => 3600,
        "CEST" | "EET" => 2 * 3600,
        "EEST" | "MSK" => 3 * 3600,
        "IST" => 5 * 3600 + 1800,
        "EST" => -5 * 3600,
        "EDT" | "AST" => -4 * 3600,
        "CST" => -6 * 3600,
        "CDT" => -5 * 3600,
        "MST" | "PDT" => -7 * 3600,
        "MDT" => -6 * 3600,
        "PST" | "AKDT" => -8 * 3600,
        "AKST" => -9 * 3600,
        "HST" => -10 * 3600,
        "JST" | "KST" => 9 * 3600,
        "AEST" => 10 * 3600,
        "AEDT" => 11 * 3600,
        "NZST" => 12 * 3600,
        "NZDT" => 13 * 3600,
        _ => return None,
    };
    Some((offset, Some(offset)))
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm), exact over the accepted year range.
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Civil date for days since 1970-01-01, the inverse of
/// [`days_from_civil`].
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (
        i32::try_from(year + i64::from(month <= 2)).expect("year in accepted range"),
        u8::try_from(month).expect("month in range"),
        u8::try_from(day).expect("day in range"),
    )
}

/// `Www Mmm D YYYY` for an instant already shifted into the
/// render zone, weekday recomputed and day space-padded to
/// width two, as rpm changelog headings are written. Dates
/// before 1997-01-02 fold to Thu Jan  2 1997: rpm cannot
/// represent earlier changelog dates, and the stock converter
/// folds the same way.
fn render_date(shifted_epoch: i64) -> String {
    let days = shifted_epoch.div_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if (year, month, day) <= (1997, 1, 1) {
        return "Thu Jan  2 1997".to_owned();
    }
    // 1970-01-01 was a Thursday.
    let weekday = WEEKDAYS[usize::try_from((days + 4).rem_euclid(7)).expect("weekday in range")];
    format!(
        "{weekday} {} {day:2} {year}",
        MONTHS[usize::from(month - 1)]
    )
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
        // The latest entry epoch rides along: stock derives
        // SOURCE_DATE_EPOCH from it.
        let (_converted, epoch) = convert_suse_changes_with_epoch(SAMPLE, false).unwrap();
        assert_eq!(epoch, Some(1_764_583_200));
        assert_eq!(
            convert_suse_changes_with_epoch("", false).unwrap(),
            (String::new(), None)
        );
        // Email-only keeps the address, drops the name.
        assert!(
            convert_suse_changes(SAMPLE, true)
                .unwrap()
                .contains("* Fri Nov  1 2024 b@example.com\n")
        );
    }

    #[test]
    fn converts_debian_changes_with_emailonly() {
        // A Debian-format changelog converts to the rpm
        // shape stock changelog2spec renders, version line
        // first and closes references dropped; email-only
        // keeps the trailer address and drops the name.
        let text = "hello (1.0-1) unstable; urgency=medium\n\n  * Fix thing (closes: #123).\n  * Second %done\n\n -- B Example <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n\nhello (0.9-1) unstable; urgency=low\n\n  * Old.\n\n -- B Example <b@example.com>  Fri, 01 Nov 2024 10:00:00 +0000\n";
        let (out, epoch) = convert_changes_with_epoch(text, false).unwrap();
        assert_eq!(
            out,
            "* Mon Dec  1 2025 B Example <b@example.com>\n- version 1.0-1\n- Fix thing.\n- Second %%done\n* Fri Nov  1 2024 B Example <b@example.com>\n- version 0.9-1\n- Old.\n"
        );
        assert_eq!(epoch, Some(1_764_583_200));
        let (out, _) = convert_changes_with_epoch(text, true).unwrap();
        assert!(out.contains("* Mon Dec  1 2025 b@example.com\n"), "{out}");
        assert!(!out.contains("B Example"), "{out}");
        // Every closes reference drops, and the join keeps
        // word spacing without stranding punctuation.
        let text = "hello (1.0-1) unstable; urgency=low\n\n  * Fix (closes: #1) and (closes: #2) more, (closes: #3) done.\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n";
        let (out, _) = convert_changes_with_epoch(text, false).unwrap();
        assert!(out.contains("- Fix and more, done.\n"), "{out}");
        assert!(!out.contains("closes"), "{out}");
        // Malformed Debian entries refuse naming the shape.
        for (text, needle) in [
            (
                "hello (1.0-1) unstable; urgency=medium\n\n  * Fix.\n",
                "no maintainer trailer",
            ),
            (
                "hello (1.0-1) unstable; urgency=medium\n\nnot indented\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "two-space indented",
            ),
            (
                "hello  (1.0-1) unstable; urgency=low\n\n  * x\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "not package (version) distribution",
            ),
            (
                " hello (1.0-1) unstable; urgency=low\n\n  * x\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "not package (version) distribution",
            ),
            // The package is one package across entries, the
            // version is a Debian version, and an entry
            // carries change lines: the SUSE branch refuses
            // the same shapes.
            (
                "hello (1.0-1) unstable; urgency=low\n\n  * x\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n\nother (0.9-1) unstable; urgency=low\n\n  * y\n\n -- B <b@example.com>  Fri, 01 Nov 2024 10:00:00 +0000\n",
                "package changes",
            ),
            (
                "hello (bogus!) unstable; urgency=low\n\n  * x\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "not a Debian version",
            ),
            (
                "hello (1.0-1) unstable; urgency=low\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "no change lines",
            ),
            (
                "h (1.0-1) unstable; urgency=low\n\n  * x\n\n -- B <b@example.com>  Mon, 01 Dec 2025 10:00:00 +0000\n",
                "not a Debian package name",
            ),
        ] {
            let error = convert_changes_with_epoch(text, false).unwrap_err();
            assert!(error.contains(needle), "{needle}: {error}");
        }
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
    fn epoch_order_and_first_zone_rendering() {
        // Cross-zone: the second entry is older by epoch even
        // though its written date is the same day, and renders
        // in the first entry's zone (UTC), shifting its date.
        let text = "Mon Dec  1 01:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
                    -------------------------------------------------------------------\n\
                    Mon Dec  1 01:30:00 CEST 2025 - a@example.com\n\n- second\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(out.contains("* Mon Dec  1 2025 a@example.com"), "{out}");
        assert!(out.contains("* Sun Nov 30 2025 a@example.com"), "{out}");
        // A separator with trailing text is a stock rule
        // prefix; an indented rule is body text; a trailing
        // separator and an empty file are stock-accepted.
        let text = "-------------- trailing\n\
                    Mon Dec  1 2025 - a@example.com\n\n- first\n  --------------\n\
                    -------------------------------------------------------------------\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(out.contains("  --------------"), "{out}");
        assert_eq!(convert_suse_changes("", false).unwrap(), "");
        assert_eq!(
            convert_suse_changes(
                "-------------------------------------------------------------------\n",
                false
            )
            .unwrap(),
            ""
        );
    }

    #[test]
    fn numeric_zone_epoch_without_render_zone() {
        // Stock reads a numeric offset for the epoch but its
        // render zone comes only from a named zone, so this
        // entry renders in UTC on the previous day.
        let text = "Mon Dec  1 00:30:00 +0530 2025 - a@example.com\n\n- x\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(out.contains("* Sun Nov 30 2025"), "{out}");
    }

    #[test]
    fn indented_weekday_lines_are_body_text() {
        // An indented continuation is body text even when it
        // opens with a weekday: stock preserves it, and only a
        // column-zero line can start an entry.
        for continuation in [
            "  Sun Java support",
            "\tSun Java support",
            "  Fri Nov  1 10:00:00 UTC 2024 - a@example.com",
            "  * Sun Java support",
        ] {
            let text = format!(
                "Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- first\n{continuation}\n"
            );
            let out = convert_suse_changes(&text, false).unwrap();
            assert!(
                out.contains(&format!("  {}\n", continuation.trim())),
                "{continuation:?}: {out}"
            );
        }
        // Indented before the first entry, or after a separator,
        // a heading-shaped line starts no entry: the separator
        // still requires a column-zero heading.
        for (text, needle) in [
            (
                "  Mon Dec  1 2025 - a@example.com\n\n- first\n",
                "before the first entry heading",
            ),
            (
                "Mon Dec  1 2025 - a@example.com\n\n- first\n\n\
                 -------------------------------------------------------------------\n  \
                 Fri Nov  1 2024 - a@example.com\n\n- old\n",
                "after a separator",
            ),
        ] {
            let error = convert_suse_changes(text, false).unwrap_err();
            assert!(error.contains(needle), "{text:?}: {error}");
        }
    }

    #[test]
    fn refuses_outside_the_grammar() {
        for (text, needle) in [
            (
                "Mon Dec  1 10:00:00 XYZ 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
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
                "descending epoch order",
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
            // IST is +05:30 in stock, so this pair is not
            // incremental; zones stock cannot read refuse
            // instead of carrying an invented offset.
            (
                "Mon Dec  1 06:00:00 IST 2025 - a@example.com\n\n- first\n\
                 -------------------------------------------------------------------\n\
                 Mon Dec  1 02:00:00 UTC 2025 - a@example.com\n\n- second\n",
                "descending epoch order",
            ),
            (
                "Mon Dec  1 06:00:00 WEST 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 SAST 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 TRT 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 ACST 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 ACDT 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 AWST 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            (
                "Mon Dec  1 06:00:00 Z 2025 - a@example.com\n\n- x\n",
                "no modelled offset",
            ),
            // Same-day entries out of time order refuse: order
            // follows the epoch, not the written date.
            (
                "Mon Dec  1 01:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
                 -------------------------------------------------------------------\n\
                 Mon Dec  1 02:00:00 UTC 2025 - a@example.com\n\n- second\n",
                "descending epoch order",
            ),
        ] {
            let error = convert_suse_changes(text, false).unwrap_err();
            assert!(error.contains(needle), "{text:?}: {error}");
        }
    }

    #[test]
    fn equal_epoch_entries_are_accepted() {
        let text = "Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
                    -------------------------------------------------------------------\n\
                    Mon Dec  1 10:00:00 UTC 2025 - a@example.com\n\n- second\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert_eq!(
            out.matches("* Mon Dec  1 2025 a@example.com\n").count(),
            2,
            "{out}"
        );
        assert!(out.contains("- first\n"), "{out}");
        assert!(out.contains("- second\n"), "{out}");
    }

    #[test]
    fn january_and_february_dates_render_in_their_year() {
        for (text, heading) in [
            (
                "Wed Jan 15 2025 - a@example.com\n\n- x\n",
                "* Wed Jan 15 2025 a@example.com\n",
            ),
            (
                "Sat Feb 15 2025 - a@example.com\n\n- x\n",
                "* Sat Feb 15 2025 a@example.com\n",
            ),
        ] {
            let out = convert_suse_changes(text, false).unwrap();
            assert!(out.contains(heading), "{out}");
        }
        assert_eq!(civil_from_days(days_from_civil(2025, 1, 15)), (2025, 1, 15));
        assert_eq!(civil_from_days(days_from_civil(2025, 2, 15)), (2025, 2, 15));
        assert_eq!(civil_from_days(days_from_civil(2025, 12, 1)), (2025, 12, 1));
    }

    #[test]
    fn parse_time_is_seconds_of_day() {
        assert_eq!(parse_time("00:00:00"), Some(0));
        assert_eq!(parse_time("01:02:03"), Some(3600 + 2 * 60 + 3));
        assert_eq!(parse_time("23:59:59"), Some(23 * 3600 + 59 * 60 + 59));
        assert_eq!(parse_time("23:59:60"), Some(23 * 3600 + 59 * 60 + 59));
        assert_eq!(parse_time("24:00:00"), None);
        assert_eq!(parse_time("12:60:00"), None);
        assert_eq!(parse_time("12:00:61"), None);
    }

    #[test]
    fn zone_offsets_are_exact() {
        for (zone, offset) in [
            ("UTC", 0),
            ("GMT", 0),
            ("UT", 0),
            ("WET", 0),
            ("CET", 3600),
            ("BST", 3600),
            ("CEST", 2 * 3600),
            ("EET", 2 * 3600),
            ("EEST", 3 * 3600),
            ("MSK", 3 * 3600),
            ("IST", 5 * 3600 + 1800),
            ("EST", -5 * 3600),
            ("EDT", -4 * 3600),
            ("AST", -4 * 3600),
            ("CST", -6 * 3600),
            ("CDT", -5 * 3600),
            ("MST", -7 * 3600),
            ("PDT", -7 * 3600),
            ("MDT", -6 * 3600),
            ("PST", -8 * 3600),
            ("AKDT", -8 * 3600),
            ("AKST", -9 * 3600),
            ("HST", -10 * 3600),
            ("JST", 9 * 3600),
            ("KST", 9 * 3600),
            ("AEST", 10 * 3600),
            ("AEDT", 11 * 3600),
            ("NZST", 12 * 3600),
            ("NZDT", 13 * 3600),
        ] {
            assert_eq!(
                zone_offset_seconds(zone),
                Some((offset, Some(offset))),
                "{zone}"
            );
        }
        assert_eq!(zone_offset_seconds("+1400"), Some((14 * 3600, None)));
        assert_eq!(zone_offset_seconds("-1400"), Some((-14 * 3600, None)));
        assert_eq!(zone_offset_seconds("+0530"), Some((5 * 3600 + 1800, None)));
        assert_eq!(
            zone_offset_seconds("-0530"),
            Some((-(5 * 3600 + 1800), None))
        );
        assert_eq!(zone_offset_seconds("+0059"), Some((59 * 60, None)));
        assert_eq!(zone_offset_seconds("-0059"), Some((-59 * 60, None)));
        assert_eq!(zone_offset_seconds("+1500"), None);
        assert_eq!(zone_offset_seconds("+1460"), None);
        // Named zones are case-insensitive.
        assert_eq!(zone_offset_seconds("cet"), Some((3600, Some(3600))));
        assert_eq!(zone_offset_seconds("utc"), Some((0, Some(0))));
        assert_eq!(zone_offset_seconds("+0060"), None);
        assert_eq!(zone_offset_seconds("+05300"), None);
        assert_eq!(zone_offset_seconds("-05300"), None);
        assert_eq!(zone_offset_seconds("XYZ"), None);
        let out = convert_suse_changes(
            "Mon Dec  1 00:30:00 +1400 2025 - a@example.com\n\n- x\n",
            false,
        )
        .unwrap();
        assert!(out.contains("* Sun Nov 30 2025"), "{out}");
        let error = convert_suse_changes(
            "Mon Dec  1 00:30:00 +05300 2025 - a@example.com\n\n- x\n",
            false,
        )
        .unwrap_err();
        assert!(error.contains("no modelled offset"), "{error}");
    }

    #[test]
    fn email_only_keeps_author_without_mail_in_angle_brackets() {
        let text = "Mon Dec  1 2025 - Name <not-mail> a@example.com\n\n- x\n";
        let out = convert_suse_changes(text, true).unwrap();
        assert!(
            out.contains("* Mon Dec  1 2025 Name <not-mail> a@example.com\n"),
            "{out}"
        );
    }

    #[test]
    fn missing_time_is_noon_utc_for_ordering() {
        // Noon exactly: a no-time entry after 11:59:59 breaks
        // descending order, and one after 12:00:00 is the equal
        // epoch and is accepted.
        let text = "Mon Dec  1 11:59:59 UTC 2025 - a@example.com\n\n- first\n\n\
                    -------------------------------------------------------------------\n\
                    Mon Dec  1 2025 - a@example.com\n\n- second\n";
        let error = convert_suse_changes(text, false).unwrap_err();
        assert!(error.contains("descending epoch order"), "{error}");
        let text = "Mon Dec  1 12:00:00 UTC 2025 - a@example.com\n\n- first\n\n\
                    -------------------------------------------------------------------\n\
                    Mon Dec  1 2025 - a@example.com\n\n- second\n";
        let out = convert_suse_changes(text, false).unwrap();
        assert!(out.contains("- first\n"), "{out}");
        assert!(out.contains("- second\n"), "{out}");
    }

    #[test]
    fn civil_date_conversion_is_exact() {
        for ((year, month, day), days) in [
            ((1900, 1, 1), -25_567),
            ((1900, 3, 1), -25_508),
            ((1970, 1, 1), 0),
            ((1997, 1, 2), 9_863),
            ((2000, 1, 1), 10_957),
            ((2000, 2, 29), 11_016),
            ((2025, 1, 15), 20_103),
            ((2100, 3, 1), 47_541),
            ((2400, 2, 29), 157_113),
        ] {
            assert_eq!(
                days_from_civil(year, month, day),
                days,
                "{year}-{month}-{day}"
            );
            assert_eq!(civil_from_days(days), (year, month, day), "{days}");
        }
        for year in 1900..=2500 {
            for month in 1..=12_u8 {
                for day in [1_u8, 15, 28] {
                    assert_eq!(
                        civil_from_days(days_from_civil(year, month, day)),
                        (year, month, day),
                        "{year}-{month}-{day}"
                    );
                }
            }
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if leap {
                assert_eq!(
                    civil_from_days(days_from_civil(year, 2, 29)),
                    (year, 2, 29),
                    "{year}-2-29"
                );
            }
        }
    }

    #[test]
    fn pre_1997_fold_boundary() {
        for (text, heading) in [
            (
                "Tue Dec 31 1996 - a@example.com\n\n- x\n",
                "* Thu Jan  2 1997 a@example.com\n",
            ),
            (
                "Wed Jan  1 1997 - a@example.com\n\n- x\n",
                "* Thu Jan  2 1997 a@example.com\n",
            ),
            (
                "Thu Jan  2 1997 - a@example.com\n\n- x\n",
                "* Thu Jan  2 1997 a@example.com\n",
            ),
            (
                "Fri Jan  3 1997 - a@example.com\n\n- x\n",
                "* Fri Jan  3 1997 a@example.com\n",
            ),
        ] {
            let out = convert_suse_changes(text, false).unwrap();
            assert!(out.contains(heading), "{text:?}: {out}");
        }
    }
}
