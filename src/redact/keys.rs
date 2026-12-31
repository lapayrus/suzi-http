//! Scoring of key, header, form, parameter and element names.

/// Words that mark a field as secret-bearing.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "passcode",
    "secret",
    "token",
    "tokens",
    "credential",
    "credentials",
    "apikey",
    "accesskey",
    "accountkey",
    "privatekey",
    "secretkey",
    "sessionid",
    "csrf",
    "xsrf",
    "csrftoken",
    "xsrftoken",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "authtoken",
    "xauthtoken",
    "bearertoken",
    "xapikey",
    "proxyauthorization",
    "secretaccesskey",
    "authorization",
    "auth",
    "jwt",
    "bearer",
    "signature",
    "otp",
    "pin",
];

/// Words that turn an otherwise secret-looking name into ordinary metadata.
const CANCEL_WORDS: &[&str] = &[
    "type", "count", "max", "min", "limit", "length", "size", "expires", "expiry", "ttl", "public",
    "policy", "next", "page", "total", "num", "number", "status", "enabled", "endpoint", "url",
    "uri",
];

/// Weak nouns made secret only by a qualifying neighbour or sensitive ancestor.
const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("private", "key"),
    ("access", "key"),
    ("signing", "key"),
    ("sign", "key"),
    ("auth", "key"),
    ("client", "key"),
    ("app", "key"),
    ("secret", "key"),
    ("encryption", "key"),
    ("master", "key"),
    ("session", "id"),
    ("account", "key"),
];

fn split_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = key.chars().collect();
    for (index, ch) in chars.iter().copied().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !current.is_empty() {
            let previous = chars[index - 1];
            let next = chars.get(index + 1).copied();
            let boundary = previous.is_ascii_lowercase()
                || previous.is_ascii_digit()
                || (previous.is_ascii_uppercase()
                    && next.is_some_and(|next| next.is_ascii_lowercase()));
            if boundary {
                words.push(std::mem::take(&mut current));
            }
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

pub(crate) fn is_sensitive_key(key: &str) -> bool {
    is_sensitive_key_under(key, false)
}

/// Score a key. Weak names such as `key` need a sensitive ancestor (`credentials.key`).
pub(crate) fn is_sensitive_key_under(key: &str, parent_sensitive: bool) -> bool {
    let words = split_words(key);
    if words.is_empty()
        || words
            .iter()
            .any(|word| CANCEL_WORDS.contains(&word.as_str()))
    {
        return false;
    }
    if words
        .iter()
        .any(|word| SECRET_WORDS.contains(&word.as_str()))
    {
        return true;
    }
    if words.windows(2).any(|pair| {
        SECRET_PAIRS
            .iter()
            .any(|(left, right)| pair[0] == *left && pair[1] == *right)
    }) {
        return true;
    }
    if words.len() == 1 {
        let word = words[0].as_str();
        if word == "session"
            || [
                "token",
                "secret",
                "password",
                "passwd",
                "pwd",
                "signature",
                "sessionid",
                "apikey",
                "secretaccesskey",
                "accesskeyid",
                "accountkey",
                "secretkey",
                "credential",
                "credentials",
                "csrf",
                "xsrf",
                "auth",
            ]
            .iter()
            .any(|suffix| word.ends_with(suffix))
        {
            return true;
        }
        if word.ends_with("key")
            && ["api", "secret", "access", "private", "signing", "auth"]
                .iter()
                .any(|prefix| word.starts_with(prefix))
        {
            return true;
        }
    }
    parent_sensitive && words.iter().any(|word| word == "key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_scores_key_names() {
        for key in [
            "password",
            "db_password",
            "dbPassword",
            "DB-PASSWORD",
            "new_password",
            "userPassword",
            "pwd",
            "webhook_secret",
            "csrf_token",
            "otp",
            "pin",
            "clientSecret",
            "refresh_token",
            "access_token",
            "apiKey",
            "api_key",
            "x-api-key",
            "X-Vault-Token",
            "X-Acme-Secret",
            "X-Amz-Signature",
            "X-Amz-SessionId",
            "Authorization",
            "private_key",
            "AccountKey",
            "ACCOUNTKEY",
            "accountkey",
            "ACCOUNT_KEY",
            "credentials",
            "session_id",
            "newpassword",
            "confirmpassword",
            "resetpassword",
            "csrfmiddlewaretoken",
            "csrf",
            "xsrf",
        ] {
            assert!(is_sensitive_key(key), "{key}");
        }
        for key in [
            "key",
            "monkey",
            "sort_key",
            "token_type",
            "token_count",
            "max_tokens",
            "expires",
            "public_key",
            "password_policy",
            "next_page_token",
            "integrity",
            "order_id",
            "status",
            "authorization_endpoint",
            "token_endpoint",
            "auth_url",
            "token_url",
        ] {
            assert!(!is_sensitive_key(key), "{key}");
        }
        assert!(is_sensitive_key_under("key", true));
        assert!(is_sensitive_key("credentials"));
    }
}
