// Deterministic amount parsing (contract fixtures): German "1.500,00 EUR"
// and Japanese "50万円". Currency-less or ambiguous amounts are errors and
// must block pending manual entry. Port of factory-ai ParseAmountLocale —
// regexes kept ASCII-exact ([0-9] instead of \d, Rust regex \d is unicode).
use regex::Regex;
use std::sync::OnceLock;

fn jp_yen_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([0-9]+(?:\.[0-9]+)?)\s*(万円|円)$").unwrap())
}

fn de_amount_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:[0-9]{1,3}(?:\.[0-9]{3})+|[0-9]+)(?:,([0-9]{2}))?\s+([A-Z]{3})$").unwrap()
    })
}

pub fn parse_amount_locale(raw: &str) -> Result<(i64, String), String> {
    let s = raw.trim();
    if let Some(m) = jp_yen_re().captures(s) {
        let f: f64 = m
            .get(1)
            .and_then(|c| c.as_str().parse().ok())
            .ok_or_else(|| format!("compliance: unresolvable amount {:?}", raw))?;
        let mut v = f as i64;
        if m.get(2).map(|c| c.as_str()) == Some("万円") {
            v *= 10000;
        }
        return Ok((v, "JPY".to_string()));
    }
    if let Some(m) = de_amount_re().captures(s) {
        let currency = m.get(2).map(|c| c.as_str()).unwrap_or("");
        let body = s.strip_suffix(currency).unwrap_or(s).trim();
        let parts: Vec<&str> = body.splitn(2, ',').collect();
        let int_part = parts[0].replace('.', "");
        if int_part.is_empty() {
            return Err(format!("compliance: unresolvable amount {:?}", raw));
        }
        let whole: i64 = int_part
            .parse()
            .map_err(|_| format!("compliance: unresolvable amount {:?}", raw))?;
        let mut frac: i64 = 0;
        if parts.len() == 2 {
            if parts[1].len() != 2 {
                return Err(format!("compliance: ambiguous fraction in {:?}", raw));
            }
            frac = parts[1]
                .parse()
                .map_err(|_| format!("compliance: unresolvable amount {:?}", raw))?;
        }
        return Ok((whole * 100 + frac, currency.to_string()));
    }
    Err(format!("compliance: unresolvable amount {:?}", raw))
}
