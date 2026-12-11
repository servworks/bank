use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use oath::proxy::AuthScheme;

pub fn extract_authorization_token(headers: &HeaderMap) -> Option<Result<String, ()>> {
    match oath::proxy::parse_authorization_header(headers)? {
        Ok(AuthScheme::Bearer(tok)) if !tok.is_empty() => Some(Ok(tok.to_owned())),
        Ok(AuthScheme::Basic { pass, .. }) if !pass.is_empty() => Some(Ok(pass)),
        _ => Some(Err(())),
    }
}

pub fn parse_authorization_header(authorization: &str) -> Option<String> {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_str(authorization).ok()?);
    extract_authorization_token(&headers)?.ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_authorization_header() {
        assert_eq!(
            "somepass",
            parse_authorization_header("Basic c29tZXVzZXI6c29tZXBhc3M=").unwrap(),
        );

        assert_eq!(
            "somepass",
            parse_authorization_header("baSIC c29tZXVzZXI6c29tZXBhc3M=").unwrap(),
        );

        assert_eq!(
            "some-token",
            parse_authorization_header("bearer some-token").unwrap(),
        );
    }
}
