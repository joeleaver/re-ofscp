//! When the body of a route that makes it optional counts as absent (§2.5, lost-conn/ofscp#50,
//! decision 0020 *Optional request bodies*).

/// The body, or `None` when none was sent. Only a zero-length body counts
/// as none: white space alone is a body, and as it is not JSON the caller's
/// parse refuses it.
pub fn present(body: &[u8]) -> Option<&[u8]> {
    (!body.is_empty()).then_some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_zero_length_body_is_absent() {
        assert_eq!(present(b""), None);
        for body in [&b" "[..], b"\r\n", b"\t", b"\0", b"{}", b"null", b"x"] {
            assert_eq!(present(body), Some(body));
        }
    }
}
