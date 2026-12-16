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
    get(&https_metadata_url(iss)?, max_bytes, true)
}

/// The `https` metadata URL of `iss`; fails for an `iss` an RP could not fetch from.
pub fn https_metadata_url(iss: &str) -> eyre::Result<Url> {
    let url = metadata_url(iss)?;
    ensure!(url.scheme() == "https", "iss {iss:?} is not an https URL");
    Ok(url)
}

/// `<iss>/.well-known/world-id-engine.json`, for an `iss` with a host and no credentials, query
/// or fragment.
fn metadata_url(iss: &str) -> eyre::Result<Url> {
    let mut url = Url::parse(iss).wrap_err_with(|| format!("invalid iss {iss:?}"))?;
    ensure!(
        url.host_str().is_some_and(|host| !host.is_empty())
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "iss {iss:?} must be a URL with a host and no credentials, query or fragment"
    );
    let path = format!("{}{METADATA_PATH}", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url)
}

/// The body at `url`, at most `max_bytes` long. Redirects stay on `url`'s origin.
fn get(url: &Url, max_bytes: usize, https_only: bool) -> eyre::Result<Vec<u8>> {
    let origin = url.origin();
    let client = Client::builder()
        .https_only(https_only)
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
        // Per request, so the deadline covers the body; the client's applies per read.
        .timeout(TIMEOUT)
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

#[cfg(test)]
#[expect(
    clippy::significant_drop_tightening,
    reason = "each mock server must outlive the requests to it"
)]
mod tests {
    use super::*;

    #[test]
    fn appends_the_well_known_path_to_the_issuer() {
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
            metadata_url("https://example.com/provider/")
                .unwrap()
                .as_str(),
            "https://example.com/provider/.well-known/world-id-engine.json"
        );
    }

    #[test]
    fn refuses_issuers_that_are_not_plain_https_urls() {
        for iss in [
            "engines.example.com",
            "https://user:pass@engines.example.com",
            "https://user@engines.example.com",
            "https://engines.example.com?x=1",
            "https://engines.example.com#x",
            "data:text/plain,x",
        ] {
            assert!(metadata(iss, 1).is_err(), "{iss}");
        }
        let error = metadata("http://engines.example.com", 1).unwrap_err();
        assert!(error.to_string().contains("not an https URL"), "{error}");
    }

    #[test]
    fn fetches_bodies_up_to_the_limit() {
        let mut server = mockito::Server::new();
        let _ok = server.mock("GET", "/ok").with_body("12345").create();
        let _missing = server.mock("GET", "/missing").with_status(404).create();
        let url = |path: &str| Url::parse(&format!("{}{path}", server.url())).unwrap();

        assert_eq!(get(&url("/ok"), 5, false).unwrap(), b"12345");
        let error = get(&url("/ok"), 4, false).unwrap_err();
        assert!(error.to_string().contains("larger than 4 bytes"), "{error}");
        assert!(get(&url("/missing"), 5, false).is_err());
    }

    #[test]
    fn follows_redirects_on_the_same_origin_only() {
        let mut server = mockito::Server::new();
        let mut other = mockito::Server::new();
        let _same = server
            .mock("GET", "/same")
            .with_status(302)
            .with_header("location", "/ok")
            .create();
        let _ok = server.mock("GET", "/ok").with_body("listed").create();
        let _cross = server
            .mock("GET", "/cross")
            .with_status(302)
            .with_header("location", &format!("{}/ok", other.url()))
            .create();
        let foreign = other
            .mock("GET", "/ok")
            .with_body("foreign")
            .expect(0)
            .create();
        let _looping = server
            .mock("GET", "/loop")
            .with_status(302)
            .with_header("location", "/loop")
            .create();
        let url = |path: &str| Url::parse(&format!("{}{path}", server.url())).unwrap();

        assert_eq!(get(&url("/same"), 64, false).unwrap(), b"listed");
        assert!(get(&url("/cross"), 64, false).is_err());
        foreign.assert();
        assert!(get(&url("/loop"), 64, false).is_err());
    }
}
