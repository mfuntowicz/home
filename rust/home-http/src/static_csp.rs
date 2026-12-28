use std::fs::File;
use std::io::Read as _;
use std::path::Path;

pub(super) const STRICT: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

/// Read once per router. Only the generated head is relevant, not the bundle
/// or any JavaScript that might contain a string resembling a meta tag.
pub(super) fn load(directory: &Path) -> String {
    let mut head = String::new();
    let read = File::open(directory.join("index.html"))
        .and_then(|file| file.take(64 * 1024).read_to_string(&mut head));
    read.ok()
        .and_then(|_| policy(&head))
        .unwrap_or_else(|| STRICT.to_owned())
}

pub(super) fn is_html(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
    })
}

/// Conditional `304 Not Modified` responses from `ServeDir` carry no
/// `Content-Type`. The request path is then the only reliable way to know
/// whether the cached representation is an HTML document that needs the
/// generated SvelteKit hashes (and inline styles) in its CSP.
pub(super) fn is_html_path(path: &str) -> bool {
    path == "/" || path.ends_with(".html")
}

// SvelteKit emits quoted attributes in the static index. This deliberately
// recognizes just that format; an unrecognized build keeps the strict policy.
fn meta_content(tag: &str) -> Option<&str> {
    let (name, mut attrs) = tag.split_once(char::is_whitespace)?;
    if !name.eq_ignore_ascii_case("meta") {
        return None;
    }
    let mut csp = false;
    let mut content = None;
    while !attrs.trim_start().is_empty() && attrs.trim() != "/" {
        let (key, rest) = attrs.trim_start().split_once('=')?;
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|&c| matches!(c, '\'' | '"'))?;
        let (value, rest) = rest[1..].split_once(quote)?;
        if key.trim_end().eq_ignore_ascii_case("http-equiv") {
            csp = value.eq_ignore_ascii_case("content-security-policy");
        } else if key.trim_end().eq_ignore_ascii_case("content") {
            content = Some(value);
        }
        attrs = rest;
    }
    if csp { content } else { None }
}

fn sha256_source(source: &str) -> bool {
    source
        .strip_prefix("'sha256-")
        .and_then(|s| s.strip_suffix("='"))
        .is_some_and(|digest| {
            digest.len() == 43
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        })
}

fn policy(html: &str) -> Option<String> {
    let meta = html
        .split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>').map(|(tag, _)| tag))
        .take_while(|tag| !tag.eq_ignore_ascii_case("/head") && !tag.starts_with("script"))
        .find_map(meta_content)?;
    // Never import origins, script unsafe-inline, or other directives from
    // the file. The header must retain protections not supported by meta CSP.
    let mut scripts = String::from("script-src 'self'");
    let mut styles = String::from("style-src 'self'");
    for directive in meta.split(';') {
        let mut tokens = directive.split_ascii_whitespace();
        let target = match tokens.next() {
            Some("script-src") => &mut scripts,
            Some("style-src") => &mut styles,
            _ => continue,
        };
        for source in tokens {
            if sha256_source(source)
                || (source == "'unsafe-inline'" && target.starts_with("style-src"))
            {
                target.push(' ');
                target.push_str(source);
            }
        }
    }
    if scripts == "script-src 'self'" {
        return None;
    }
    Some(
        STRICT
            .replace("script-src 'self'", &scripts)
            .replace("style-src 'self'", &styles),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='";

    #[test]
    fn generated_hashes_extend_only_their_own_directives() {
        let other = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='";
        let html = format!(
            r#"<head><meta charset="utf-8"><meta content="script-src 'unsafe-inline' {HASH} {other} 'unsafe-eval' https://example.test; style-src 'self' 'unsafe-inline'; frame-ancestors *" http-equiv="Content-Security-Policy" /></head>"#
        );
        let actual = policy(&html).unwrap();
        assert_eq!(
            actual,
            STRICT
                .replace(
                    "script-src 'self'",
                    &format!("script-src 'self' {HASH} {other}")
                )
                .replace("style-src 'self'", "style-src 'self' 'unsafe-inline'")
        );
    }

    #[test]
    fn missing_or_malformed_meta_does_not_relax_the_header() {
        for html in [
            "<head></head>",
            r#"<meta http-equiv="content-security-policy" content="script-src 'unsafe-inline' 'sha256-short='; style-src 'unsafe-inline'">"#,
            r#"<meta http-equiv="content-security-policy" content="script-src 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAF;0='">"#,
        ] {
            assert_eq!(policy(html), None);
        }
        let html = format!(
            r#"</head><meta http-equiv="content-security-policy" content="script-src {HASH}">"#
        );
        assert_eq!(policy(&html), None);
        assert!(is_html(Some("text/html; charset=utf-8")));
        assert!(!is_html(Some("application/json")));
    }
}
