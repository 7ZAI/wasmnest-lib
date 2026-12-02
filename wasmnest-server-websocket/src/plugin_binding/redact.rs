//! URL 脱敏：日志、错误与事件只保留 scheme、host、端口与路径
//!
//! query 值统一替换为固定 8 星；userinfo 整段抹除；fragment 丢弃。无法解析时
//! 返回固定占位，绝不原样回显。纯函数，无正则依赖。

const REDACTED: &str = "********";
const INVALID: &str = "<redacted-url>";

/// 脱敏单个 URL
pub(crate) fn redact_url(url: &str) -> String {
    let url = url.trim();
    let Some(scheme_end) = url.find("://") else {
        return INVALID.to_string();
    };
    let scheme = &url[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.'))
    {
        return INVALID.to_string();
    }
    let after = &url[scheme_end + 3..];
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..authority_end];
    let rest = &after[authority_end..];
    if authority.is_empty() {
        return INVALID.to_string();
    }
    let masked_authority = match authority.rfind('@') {
        Some(index) => {
            let host = &authority[index + 1..];
            if host.is_empty() {
                return INVALID.to_string();
            }
            format!("{REDACTED}@{host}")
        }
        None => authority.to_string(),
    };
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = &rest[..path_end];
    let tail = &rest[path_end..];
    let mut out = format!("{scheme}://{masked_authority}{path}");
    if let Some(query) = tail.strip_prefix('?') {
        let query = query.split('#').next().unwrap_or("");
        if !query.is_empty() {
            out.push('?');
            out.push_str(&mask_query(query));
        }
    }
    out
}

/// 替换文本中内嵌 URL 的敏感部分；无 URL 原样返回
pub(crate) fn redact_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(position) = rest.find("://") else {
            out.push_str(rest);
            break;
        };
        let scheme_start = rest[..position]
            .rfind(|character: char| !(character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')))
            .map(|index| index + 1)
            .unwrap_or(0);
        out.push_str(&rest[..scheme_start]);
        let candidate = &rest[scheme_start..];
        let end = candidate
            .find(|character: char| character.is_whitespace() || matches!(character, '"' | '\'' | '<' | '>'))
            .unwrap_or(candidate.len());
        let mut raw_end = end;
        while raw_end > 0
            && matches!(
                candidate.as_bytes()[raw_end - 1],
                b')' | b']' | b'}' | b',' | b';' | b'.' | b'!' | b'?'
            )
        {
            raw_end -= 1;
        }
        let raw = &candidate[..raw_end];
        out.push_str(&redact_url(raw));
        out.push_str(&candidate[raw_end..end]);
        rest = &candidate[end..];
    }
    out
}

fn mask_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| match pair.find('=') {
            Some(index) => format!("{}={REDACTED}", &pair[..index]),
            None => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_scheme_host_port_and_path() {
        assert_eq!(
            redact_url("wss://iat-api.xfyun.cn:443/v2/iat"),
            "wss://iat-api.xfyun.cn:443/v2/iat"
        );
        assert_eq!(redact_url("ws://127.0.0.1:9001/socket"), "ws://127.0.0.1:9001/socket");
    }

    #[test]
    fn masks_query_values_but_keeps_keys() {
        assert_eq!(
            redact_url("wss://host/v2/iat?host=h&date=d&authorization=a"),
            "wss://host/v2/iat?host=********&date=********&authorization=********"
        );
    }

    #[test]
    fn masks_userinfo_and_drops_fragment() {
        assert_eq!(
            redact_url("wss://user:pass@host/path?x=1#fragment"),
            "wss://********@host/path?x=********"
        );
        assert_eq!(redact_url("wss://host/path#fragment"), "wss://host/path");
    }

    #[test]
    fn unparsable_input_never_echoes() {
        assert_eq!(redact_url("not a url"), "<redacted-url>");
        assert_eq!(redact_url("wss://"), "<redacted-url>");
        assert_eq!(redact_url("wss://user:pass@/path"), "<redacted-url>");
    }

    #[test]
    fn masks_urls_embedded_in_text() {
        let text = "handshake failed: HTTP 401 for wss://user:pass@host/p?authorization=abc";
        let out = redact_urls_in_text(text);
        assert!(out.contains("wss://********@host/p?authorization=********"));
        assert!(!out.contains("user:pass"));
        assert!(!out.contains("abc"));
        assert!(out.starts_with("handshake failed: HTTP 401 for "));
    }

    #[test]
    fn punctuation_inside_query_values_is_not_a_uri_boundary() {
        for value in ["secret,rest", "secret;rest", "secret]rest", "secret}rest"] {
            let text = format!("connect failed (wss://host/p?token={value})");
            let out = redact_urls_in_text(&text);
            assert_eq!(out, "connect failed (wss://host/p?token=********)");
            assert!(!out.contains(value));
        }
    }

    #[test]
    fn trailing_sentence_punctuation_is_preserved() {
        assert_eq!(
            redact_urls_in_text("connect failed (wss://host/p?token=secret)."),
            "connect failed (wss://host/p?token=********)."
        );
    }

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            redact_urls_in_text("connection reset by peer"),
            "connection reset by peer"
        );
    }
}
