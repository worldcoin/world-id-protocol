//! Fetching Engine Provider metadata as an RP does (WIP-201 §4.4.5).

use std::{io::Read as _, time::Duration};

use eyre::{WrapErr as _, ensure};
use reqwest::{Url, blocking::Client, redirect::Policy};
use world_id_flamingo::engine_provider::METADATA_PATH;

/// Deadline for the whole fetch, body included.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Most same-origin redirects to follow.
const MAX_REDIRECTS: usize = 5;

/// The metadata file of `iss`, at most `max_bytes` long, fetched over HTTPS without following
/// redirects to another origin.
pub fn metadata(iss: &str, max_bytes: usize) -> eyre::Result<Vec<u8>> {
    let url = metadata_url(iss)?;
    let origin = url.origin();
    let client = Client::builder()
        .https_only(true)
        .timeout(TIMEOUT)
        .redirect(Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if attempt.url().origin() == origin {
                attempt.follow()
            } else {
                attempt.error("redirect to another origin")
            }
        }))
        .build()
        .wrap_err("building the HTTP client")?;
    let context = || format!("fetching {url}");
    let response = client
        .get(url.clone())
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .wrap_err_with(context)?;
    let mut body = Vec::new();
    response
        .take(u64::try_from(max_bytes)?.saturating_add(1))
        .read_to_end(&mut body)
        .wrap_err_with(context)?;
    ensure!(
        body.len() <= max_bytes,
        "{url} is larger than {max_bytes} bytes"
    );
    Ok(body)
}

/// `<iss>/.well-known/world-id-engine.json`.
fn metadata_url(iss: &str) -> eyre::Result<Url> {
    let url = format!("{}{METADATA_PATH}", iss.trim_end_matches('/'));
    let url = Url::parse(&url).wrap_err_with(|| format!("invalid iss {iss:?}"))?;
    ensure!(url.scheme() == "https", "iss {iss:?} is not an https URL");
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_the_well_known_path_to_https_issuers_only() {
        for iss in [
            "https://engines.example.com",
            "https://engines.example.com/",
        ] {
            assert_eq!(
                metadata_url(iss).unwrap().as_str(),
                "https://engines.example.com/.well-known/world-id-engine.json"
            );
        }
        assert_eq!(
            metadata_url("https://example.com/provider")
                .unwrap()
                .as_str(),
            "https://example.com/provider/.well-known/world-id-engine.json"
        );
        assert!(metadata_url("http://engines.example.com").is_err());
        assert!(metadata_url("engines.example.com").is_err());
    }
}
