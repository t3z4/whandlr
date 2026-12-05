//! Self update for the whandlr binary (`whandlr update`).
//!
//! Mirrors the semantics of `install.sh`: resolve the latest GitHub
//! release of `t3z4/whandlr`, pick the artifact for the current Linux
//! platform, verify it against the release `SHA256SUMS`, and only then
//! replace the running binary. Any failure before the final rename
//! leaves the current binary untouched.
//!
//! Release artifacts are named `whandlr-v<version>-linux-<arch>.tar.gz`
//! with `<arch>` one of `x86_64` or `aarch64`. Only Linux artifacts
//! exist, so other platforms fail with a clear unsupported error.
//!
//! Environment overrides, mirroring `install.sh`:
//! - `WHANDLR_REPO`: GitHub repo slug (default `t3z4/whandlr`).
//! - `WHANDLR_DOWNLOAD_BASE`: base URL that directly serves the release
//!   assets (`SHA256SUMS` and the artifact). Used by tests and mirrors;
//!   when set, the GitHub API is not contacted.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{Cli, CliError, CliResult};

const DEFAULT_REPO: &str = "t3z4/whandlr";
const SUMS_NAME: &str = "SHA256SUMS";

/// Download size caps. Current release tarballs are a few MiB and
/// `SHA256SUMS` is a few KiB, so these leave generous headroom while
/// keeping a hostile or broken mirror from exhausting memory or disk:
/// 1 MiB for the small text responses, 64 MiB for the compressed
/// artifact, and 256 MiB for the decompressed archive and binary.
const MAX_SUMS_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_JSON_BYTES: u64 = 1024 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Overall HTTP deadline for one request; large enough for a 64 MiB
/// artifact on a slow link, small enough that a stalled mirror fails.
const HTTP_TIMEOUT: Duration = Duration::from_secs(300);
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A typed update failure. Every variant is reported to the user as is;
/// none of them mutate the installed binary.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UpdateError {
    /// The current platform has no release artifact.
    UnsupportedPlatform { os: String, arch: String },
    /// A version string could not be parsed as dotted numbers.
    BadVersion(String),
    /// The release response or `SHA256SUMS` did not have the expected shape.
    BadReleaseData(String),
    /// A network or HTTP failure while talking to the release host.
    Network(String),
    /// The release has no asset this platform can use.
    MissingAsset(String),
    /// The artifact bytes do not match the `SHA256SUMS` entry.
    ChecksumMismatch { expected: String, actual: String },
    /// A local filesystem failure.
    Io(String),
    /// A prerelease version was offered as an update target. A
    /// prerelease never replaces a stable install.
    PrereleaseTarget(String),
    /// A response or decompressed payload exceeded its size cap.
    TooLarge { what: String, limit: u64 },
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPlatform { os, arch } => write!(
                f,
                "self update is not available for {os}-{arch}: releases ship Linux builds (x86_64 and aarch64) only"
            ),
            Self::BadVersion(v) => write!(f, "could not parse version: {v}"),
            Self::BadReleaseData(what) => write!(f, "unexpected release data: {what}"),
            Self::Network(what) => write!(f, "network error: {what}"),
            Self::MissingAsset(what) => write!(f, "release is missing an asset: {what}"),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "checksum mismatch: expected {expected}, got {actual}; the current binary was not changed"
            ),
            Self::Io(what) => write!(f, "local error: {what}"),
            Self::PrereleaseTarget(version) => write!(
                f,
                "version {version} is a prerelease and is never an update target; the current binary was not changed"
            ),
            Self::TooLarge { what, limit } => write!(
                f,
                "{what} exceeds the size limit of {limit} bytes; the current binary was not changed"
            ),
        }
    }
}

impl std::error::Error for UpdateError {}

type UpdateResult<T> = Result<T, UpdateError>;

impl From<UpdateError> for CliError {
    fn from(err: UpdateError) -> Self {
        CliError::general(err.to_string())
    }
}

/// A parsed version: the numeric core plus whether the raw string
/// carried a prerelease suffix (`-rc.1`). The flag is kept, not
/// stripped, so callers can refuse prereleases as update targets
/// instead of silently treating them as stable. Build metadata
/// (`+build`) is not a prerelease and never sets the flag.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedVersion {
    pub parts: Vec<u64>,
    pub prerelease: bool,
}

/// Parse a version like `0.6.0` or `v0.6.0` into numeric components.
pub(crate) fn parse_version(raw: &str) -> UpdateResult<ParsedVersion> {
    let trimmed = raw.trim();
    let core = trimmed.strip_prefix('v').unwrap_or(trimmed);
    // Split build metadata off first: per semver it is not a
    // prerelease and does not affect precedence, so only a `-`
    // suffix in the part before any `+` marks a prerelease.
    let before_build = core.split('+').next().unwrap_or("");
    let (core, prerelease) = match before_build.find('-') {
        Some(idx) => (before_build.get(..idx).unwrap_or(""), true),
        None => (before_build, false),
    };
    if core.is_empty() {
        return Err(UpdateError::BadVersion(raw.to_owned()));
    }
    let mut parts = Vec::new();
    for piece in core.split('.') {
        let value: u64 = piece
            .parse()
            .map_err(|_| UpdateError::BadVersion(raw.to_owned()))?;
        parts.push(value);
    }
    Ok(ParsedVersion { parts, prerelease })
}

/// True when `latest` is strictly newer than `current`. A prerelease
/// `latest` is an error, never an update target, however large its
/// numeric core is. When the numeric cores are equal, a stable
/// `latest` still outranks a prerelease `current` (semver:
/// `1.0.0 > 1.0.0-rc.1`), so a prerelease install is offered the
/// stable release of its own core.
pub(crate) fn is_newer(current: &str, latest: &str) -> UpdateResult<bool> {
    let current_parsed = parse_version(current)?;
    let latest_parsed = parse_version(latest)?;
    if latest_parsed.prerelease {
        return Err(UpdateError::PrereleaseTarget(latest.to_owned()));
    }
    let current_parts = &current_parsed.parts;
    let latest_parts = &latest_parsed.parts;
    let len = current_parts.len().max(latest_parts.len());
    for idx in 0..len {
        let c = current_parts.get(idx).copied().unwrap_or(0);
        let l = latest_parts.get(idx).copied().unwrap_or(0);
        if l != c {
            return Ok(l > c);
        }
    }
    Ok(current_parsed.prerelease)
}

/// The artifact file name for a release tag and a Rust `ARCH` value, or
/// an unsupported platform error for anything releases do not ship.
pub(crate) fn artifact_name(tag: &str, os: &str, arch: &str) -> UpdateResult<String> {
    if os != "linux" || !matches!(arch, "x86_64" | "aarch64") {
        return Err(UpdateError::UnsupportedPlatform {
            os: os.to_owned(),
            arch: arch.to_owned(),
        });
    }
    Ok(format!("whandlr-{tag}-linux-{arch}.tar.gz"))
}

/// One parsed `SHA256SUMS` line.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SumEntry {
    pub hash: String,
    pub name: String,
}

/// Parse `SHA256SUMS` text in the `sha256sum` format install.sh reads:
/// `<hex>  <name>` or `<hex> *<name>` per line. Blank lines are skipped.
pub(crate) fn parse_sums(text: &str) -> Vec<SumEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        entries.push(SumEntry {
            hash: hash.to_ascii_lowercase(),
            name: name.strip_prefix('*').unwrap_or(name).to_owned(),
        });
    }
    entries
}

/// Compare two parsed version part lists numerically, treating a
/// missing trailing part as zero (`0.9` and `0.9.0` are equal).
fn compare_version_parts(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
    let len = left.len().max(right.len());
    for idx in 0..len {
        let l = left.get(idx).copied().unwrap_or(0);
        let r = right.get(idx).copied().unwrap_or(0);
        if l != r {
            return l.cmp(&r);
        }
    }
    std::cmp::Ordering::Equal
}

/// Find the artifact in `SHA256SUMS` for a platform suffix such as
/// `-linux-x86_64.tar.gz`. This mirrors how install.sh resolves the
/// "latest" asset name from the sums file: when the file lists
/// several stable builds for the platform, the newest stable version
/// wins, whatever order the entries appear in. Prerelease artifacts
/// are skipped: they are never the target. Only when no stable
/// artifact for the platform exists does the selection fail, with
/// `PrereleaseTarget` when prereleases were the only candidates and
/// the missing asset error when nothing matched.
pub(crate) fn select_artifact_from_sums(sums: &str, os: &str, arch: &str) -> UpdateResult<String> {
    if os != "linux" || !matches!(arch, "x86_64" | "aarch64") {
        return Err(UpdateError::UnsupportedPlatform {
            os: os.to_owned(),
            arch: arch.to_owned(),
        });
    }
    let suffix = format!("-linux-{arch}.tar.gz");
    let mut prerelease_seen: Option<String> = None;
    let mut best: Option<(Vec<u64>, String)> = None;
    for entry in parse_sums(sums) {
        if !entry.name.starts_with("whandlr-") || !entry.name.ends_with(&suffix) {
            continue;
        }
        match version_from_artifact(&entry.name, arch) {
            Ok(version) => {
                // version_from_artifact only returns Ok for a stable
                // version, so every candidate here is stable. Keep
                // the maximum by numeric parts; only a strictly
                // greater version replaces the current best, so
                // duplicate entries of one version keep the first
                // name seen.
                let Ok(parsed) = parse_version(&version) else {
                    continue;
                };
                let is_newer = match &best {
                    None => true,
                    Some((best_parts, _)) => {
                        compare_version_parts(&parsed.parts, best_parts)
                            == std::cmp::Ordering::Greater
                    }
                };
                if is_newer {
                    best = Some((parsed.parts, entry.name));
                }
            }
            Err(UpdateError::PrereleaseTarget(version)) => {
                if prerelease_seen.is_none() {
                    prerelease_seen = Some(version);
                }
            }
            Err(_) => continue,
        }
    }
    if let Some((_, name)) = best {
        return Ok(name);
    }
    if let Some(version) = prerelease_seen {
        return Err(UpdateError::PrereleaseTarget(version));
    }
    Err(UpdateError::MissingAsset(format!(
        "no whandlr build for linux-{arch} in {SUMS_NAME}"
    )))
}

/// Extract the version from an artifact name such as
/// `whandlr-v0.6.0-linux-x86_64.tar.gz`.
pub(crate) fn version_from_artifact(name: &str, arch: &str) -> UpdateResult<String> {
    let suffix = format!("-linux-{arch}.tar.gz");
    let middle = name
        .strip_prefix("whandlr-")
        .and_then(|rest| rest.strip_suffix(&suffix))
        .ok_or_else(|| UpdateError::BadReleaseData(format!("artifact name {name}")))?;
    let version = middle.strip_prefix('v').unwrap_or(middle).to_owned();
    // Validate now so a malformed name fails before any download, and
    // refuse a prerelease artifact outright: it is never a target.
    if parse_version(&version)?.prerelease {
        return Err(UpdateError::PrereleaseTarget(version));
    }
    Ok(version)
}

/// The hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Verify `bytes` against the `SHA256SUMS` entry for `artifact`.
/// Fails closed: a missing entry or a different hash is an error.
pub(crate) fn verify_checksum(sums: &str, artifact: &str, bytes: &[u8]) -> UpdateResult<()> {
    let expected = parse_sums(sums)
        .into_iter()
        .find(|entry| entry.name == artifact)
        .map(|entry| entry.hash)
        .ok_or_else(|| {
            UpdateError::MissingAsset(format!("no checksum entry for {artifact} in {SUMS_NAME}"))
        })?;
    let actual = sha256_hex(bytes);
    if actual != expected {
        return Err(UpdateError::ChecksumMismatch { expected, actual });
    }
    Ok(())
}

/// Extract the `whandlr` binary from a gzipped tar archive.
///
/// The tar reader is intentionally minimal: it walks 512 byte headers
/// and returns the first regular file whose name is `whandlr` (with or
/// without a leading `./`). Archive members are never written to disk
/// here, so a hostile archive cannot escape through paths.
pub(crate) fn extract_binary(archive: &[u8]) -> UpdateResult<Vec<u8>> {
    extract_binary_with_limit(archive, MAX_BINARY_BYTES)
}

/// [`extract_binary`] with an explicit decompressed size cap, so a
/// gzip bomb is rejected instead of being inflated in full.
fn extract_binary_with_limit(archive: &[u8], limit: u64) -> UpdateResult<Vec<u8>> {
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar_bytes = Vec::new();
    decoder
        .take(limit.saturating_add(1))
        .read_to_end(&mut tar_bytes)
        .map_err(|e| UpdateError::BadReleaseData(format!("gzip archive: {e}")))?;
    if tar_bytes.len() as u64 > limit {
        return Err(UpdateError::TooLarge {
            what: "the decompressed archive".to_owned(),
            limit,
        });
    }
    let mut offset: usize = 0;
    while offset + 512 <= tar_bytes.len() {
        let header = tar_bytes
            .get(offset..offset + 512)
            .ok_or_else(|| UpdateError::BadReleaseData("tar header out of range".to_owned()))?;
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = tar_name(header);
        let size_field = header
            .get(124..136)
            .ok_or_else(|| UpdateError::BadReleaseData("tar size field".to_owned()))?;
        let size = tar_size(size_field)?;
        let data_start = offset + 512;
        let data_end = data_start.saturating_add(size);
        if data_end > tar_bytes.len() {
            return Err(UpdateError::BadReleaseData(
                "tar entry extends past the archive".to_owned(),
            ));
        }
        let typeflag = header.get(156).copied().unwrap_or(0);
        let is_file = typeflag == b'0' || typeflag == 0;
        let clean = name.trim_start_matches("./");
        if is_file && clean == "whandlr" {
            let data = tar_bytes
                .get(data_start..data_end)
                .ok_or_else(|| UpdateError::BadReleaseData("tar data out of range".to_owned()))?;
            return Ok(data.to_vec());
        }
        let padded = size.div_ceil(512) * 512;
        offset = data_start
            .checked_add(padded)
            .ok_or_else(|| UpdateError::BadReleaseData("tar offset overflow".to_owned()))?;
    }
    Err(UpdateError::BadReleaseData(
        "the archive does not contain a whandlr binary".to_owned(),
    ))
}

fn tar_name(header: &[u8]) -> String {
    let raw = header.get(0..100).unwrap_or(&[]);
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let slice = raw.get(0..end).unwrap_or(&[]);
    String::from_utf8_lossy(slice).into_owned()
}

fn tar_size(field: &[u8]) -> UpdateResult<usize> {
    let text = String::from_utf8_lossy(field);
    let trimmed = text.trim_matches(['\0', ' ']);
    if trimmed.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(trimmed, 8)
        .map_err(|_| UpdateError::BadReleaseData("tar size field".to_owned()))
}

/// Open `path` as a brand new file. `create_new` fails instead of
/// following a symlink or truncating an existing file, so a planted
/// symlink at `path` can never redirect the write into a victim file.
fn open_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// An unpredictable sibling temp path for `replace_binary`: process
/// id, wall clock nanoseconds, and a process local counter, so no
/// attacker can pre-plant the name.
fn temp_path(dir: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(
        ".whandlr-update-{}-{nanos}-{count}",
        std::process::id()
    ))
}

/// Replace `target` with `new_binary` by writing a sibling temp file,
/// marking it executable, and renaming it over the target. The rename
/// is on the same filesystem, so it is atomic and the old binary stays
/// intact until the new one is fully written. The temp name is
/// unpredictable and created with `create_new`, and every failure
/// path after the temp file exists removes it again.
pub(crate) fn replace_binary(target: &Path, new_binary: &[u8]) -> UpdateResult<()> {
    let dir = target
        .parent()
        .ok_or_else(|| UpdateError::Io(format!("no parent directory for {}", target.display())))?;
    for _attempt in 0..16 {
        let tmp = temp_path(dir);
        let mut file = match open_new_file(&tmp) {
            Ok(file) => file,
            // The name was taken or pre-planted: never write through
            // it, just try again under a fresh unpredictable name.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(UpdateError::Io(format!(
                    "creating {}: {err}",
                    tmp.display()
                )));
            }
        };
        let written = file
            .write_all(new_binary)
            .and_then(|()| file.sync_all())
            .map_err(|e| UpdateError::Io(format!("writing {}: {e}", tmp.display())));
        drop(file);
        let outcome = written.and_then(|()| {
            set_executable(&tmp).and_then(|()| {
                std::fs::rename(&tmp, target)
                    .map_err(|e| UpdateError::Io(format!("replacing {}: {e}", target.display())))
            })
        });
        if outcome.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        return outcome;
    }
    Err(UpdateError::Io(format!(
        "could not allocate a unique temp file in {}",
        dir.display()
    )))
}

#[cfg(unix)]
fn set_executable(path: &Path) -> UpdateResult<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| UpdateError::Io(format!("chmod {}: {e}", path.display())))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> UpdateResult<()> {
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ReleaseInfo {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
}

struct ResolvedRelease {
    /// Version without the leading `v`, for example `0.6.0`.
    version: String,
    artifact: String,
    artifact_url: String,
    sums_url: String,
    /// The `SHA256SUMS` text when resolution already fetched it (the
    /// download base path), so `cmd_update` does not fetch it twice.
    sums_text: Option<String>,
}

fn http_client() -> UpdateResult<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("whandlr/", env!("CARGO_PKG_VERSION")))
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| UpdateError::Network(format!("building the HTTP client: {e}")))
}

/// Append `chunk` to `buf`, failing with a typed error once the
/// combined size would pass `limit`.
fn push_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: u64, what: &str) -> UpdateResult<()> {
    let total = (buf.len() as u64).saturating_add(chunk.len() as u64);
    if total > limit {
        return Err(UpdateError::TooLarge {
            what: what.to_owned(),
            limit,
        });
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Read a response body chunk by chunk, enforcing `limit` both from
/// the declared content length and from the bytes actually received.
async fn read_body(
    mut response: reqwest::Response,
    url: &str,
    limit: u64,
) -> UpdateResult<Vec<u8>> {
    if let Some(declared) = response.content_length() {
        if declared > limit {
            return Err(UpdateError::TooLarge {
                what: format!("the response from {url}"),
                limit,
            });
        }
    }
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| UpdateError::Network(format!("reading {url}: {e}")))?;
        let Some(chunk) = chunk else {
            return Ok(body);
        };
        push_capped(
            &mut body,
            &chunk,
            limit,
            &format!("the response from {url}"),
        )?;
    }
}

async fn get_bytes(client: &reqwest::Client, url: &str, limit: u64) -> UpdateResult<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdateError::Network(format!("GET {url}: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(UpdateError::Network(format!("GET {url}: HTTP {status}")));
    }
    read_body(response, url, limit).await
}

async fn get_text(client: &reqwest::Client, url: &str, limit: u64) -> UpdateResult<String> {
    let bytes = get_bytes(client, url, limit).await?;
    String::from_utf8(bytes)
        .map_err(|_| UpdateError::BadReleaseData(format!("{url} is not UTF-8 text")))
}

/// Resolve the latest release either through the GitHub API or, when
/// `WHANDLR_DOWNLOAD_BASE` is set, straight from that base URL (the
/// artifact name in `SHA256SUMS` carries the version, like install.sh).
async fn resolve_latest(
    client: &reqwest::Client,
    repo: &str,
    download_base: Option<&str>,
    os: &str,
    arch: &str,
) -> UpdateResult<ResolvedRelease> {
    if let Some(base) = download_base {
        let base = base.trim_end_matches('/');
        let sums_url = format!("{base}/{SUMS_NAME}");
        let sums = get_text(client, &sums_url, MAX_SUMS_BYTES).await?;
        let artifact = select_artifact_from_sums(&sums, os, arch)?;
        let version = version_from_artifact(&artifact, arch)?;
        return Ok(ResolvedRelease {
            artifact_url: format!("{base}/{artifact}"),
            version,
            artifact,
            sums_url,
            // Fetched once here and passed through, so the sums that
            // named the artifact are the exact sums the artifact is
            // verified against (no second fetch, no TOCTOU window).
            sums_text: Some(sums),
        });
    }
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let response = client
        .get(&api_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| UpdateError::Network(format!("GET {api_url}: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(UpdateError::Network(format!(
            "GET {api_url}: HTTP {status}"
        )));
    }
    let body = read_body(response, &api_url, MAX_RELEASE_JSON_BYTES).await?;
    let release: ReleaseInfo = serde_json::from_slice(&body)
        .map_err(|e| UpdateError::BadReleaseData(format!("release JSON: {e}")))?;
    // /releases/latest already skips drafts and prereleases, but do
    // not rely on that alone: refuse both here as well.
    if release.draft {
        return Err(UpdateError::BadReleaseData(
            "the latest release is a draft".to_owned(),
        ));
    }
    if release.prerelease {
        return Err(UpdateError::PrereleaseTarget(release.tag_name.clone()));
    }
    let artifact = artifact_name(&release.tag_name, os, arch)?;
    let version = release
        .tag_name
        .strip_prefix('v')
        .unwrap_or(&release.tag_name)
        .to_owned();
    if parse_version(&version)?.prerelease {
        return Err(UpdateError::PrereleaseTarget(version));
    }
    let find_url = |name: &str| {
        release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .map(|asset| asset.browser_download_url.clone())
            .ok_or_else(|| UpdateError::MissingAsset(name.to_owned()))
    };
    Ok(ResolvedRelease {
        version,
        artifact_url: find_url(&artifact)?,
        sums_url: find_url(SUMS_NAME)?,
        artifact,
        sums_text: None,
    })
}

/// The `--json` report for a finished update check, in the standard
/// CLI envelope (`{"ok":true,"data":{...}}`) every other command
/// uses. Field meanings are stable: `previous` is the version that
/// was installed when the command started, `current` is the version
/// installed when it finished, `latest` is the newest stable version
/// the release source offered, and `updated` says whether the binary
/// was replaced. `path` is present only after a successful replace.
fn update_report_json(
    previous: &str,
    current: &str,
    latest: &str,
    updated: bool,
    path: Option<&Path>,
) -> serde_json::Value {
    let mut data = serde_json::json!({
        "previous": previous,
        "current": current,
        "latest": latest,
        "updated": updated,
    });
    if let (Some(path), Some(object)) = (path, data.as_object_mut()) {
        object.insert(
            "path".to_owned(),
            serde_json::Value::String(path.display().to_string()),
        );
    }
    serde_json::json!({ "ok": true, "data": data })
}

/// Run `whandlr update`: check, download, verify, replace.
pub(crate) async fn cmd_update(cli: &Cli) -> CliResult<()> {
    let current = whandlr_core::VERSION;
    let repo = std::env::var("WHANDLR_REPO").unwrap_or_else(|_| DEFAULT_REPO.to_owned());
    let download_base = std::env::var("WHANDLR_DOWNLOAD_BASE").ok();
    let client = http_client()?;
    let release = resolve_latest(
        &client,
        &repo,
        download_base.as_deref(),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .await?;

    if !is_newer(current, &release.version)? {
        if cli.json {
            println!(
                "{}",
                update_report_json(current, current, &release.version, false, None)
            );
        } else {
            println!("whandlr {current} is already the latest version.");
        }
        return Ok(());
    }

    let sums = match release.sums_text {
        Some(sums) => sums,
        None => get_text(&client, &release.sums_url, MAX_SUMS_BYTES).await?,
    };
    let artifact_bytes = get_bytes(&client, &release.artifact_url, MAX_ARTIFACT_BYTES).await?;
    // Fail closed: nothing below runs unless the checksum matches.
    verify_checksum(&sums, &release.artifact, &artifact_bytes)?;
    let new_binary = extract_binary(&artifact_bytes)?;

    let target: PathBuf = std::env::current_exe()
        .map_err(|e| UpdateError::Io(format!("locating the running binary: {e}")))?;
    replace_binary(&target, &new_binary)?;

    if cli.json {
        println!(
            "{}",
            update_report_json(
                current,
                &release.version,
                &release.version,
                true,
                Some(&target),
            )
        );
    } else {
        println!("updated whandlr {current} -> {}", release.version);
        println!("new binary: {}", target.display());
        println!("if the daemon is running, restart it so it uses the new binary: whandlr daemon stop, then start it again");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        artifact_name, extract_binary, extract_binary_with_limit, is_newer, open_new_file,
        parse_sums, parse_version, push_capped, replace_binary, select_artifact_from_sums,
        sha256_hex, update_report_json, verify_checksum, version_from_artifact,
    };
    use std::io::Write as _;

    const SUMS: &str = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *whandlr-v0.6.0-linux-aarch64.tar.gz
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  whandlr-v0.6.0-checksums.txt
";

    #[test]
    fn newer_versions_compare_by_numeric_parts() {
        assert_eq!(is_newer("0.5.0", "0.6.0"), Ok(true));
        assert_eq!(is_newer("0.6.0", "0.6.0"), Ok(false));
        assert_eq!(is_newer("0.6.1", "0.6.0"), Ok(false));
        assert_eq!(is_newer("0.9.9", "0.10.0"), Ok(true));
        assert_eq!(is_newer("1.0", "1.0.0"), Ok(false));
        assert_eq!(is_newer("0.5.0", "v0.5.1"), Ok(true));
        assert!(is_newer("0.5.0", "not-a-version").is_err());
        assert!(is_newer("x.y", "0.6.0").is_err());
    }

    #[test]
    fn artifact_names_match_the_release_scheme() {
        assert_eq!(
            artifact_name("v0.6.0", "linux", "x86_64"),
            Ok("whandlr-v0.6.0-linux-x86_64.tar.gz".to_owned())
        );
        assert_eq!(
            artifact_name("v0.6.0", "linux", "aarch64"),
            Ok("whandlr-v0.6.0-linux-aarch64.tar.gz".to_owned())
        );
        assert!(artifact_name("v0.6.0", "macos", "aarch64").is_err());
        assert!(artifact_name("v0.6.0", "windows", "x86_64").is_err());
        assert!(artifact_name("v0.6.0", "linux", "arm").is_err());
    }

    #[test]
    fn artifact_selection_uses_the_platform_suffix() {
        assert_eq!(
            select_artifact_from_sums(SUMS, "linux", "x86_64"),
            Ok("whandlr-v0.6.0-linux-x86_64.tar.gz".to_owned())
        );
        assert_eq!(
            select_artifact_from_sums(SUMS, "linux", "aarch64"),
            Ok("whandlr-v0.6.0-linux-aarch64.tar.gz".to_owned())
        );
        assert!(select_artifact_from_sums(SUMS, "macos", "aarch64").is_err());
        let linux_only = "aaaa  whandlr-v0.6.0-linux-x86_64.tar.gz\n";
        assert!(select_artifact_from_sums(linux_only, "linux", "aarch64").is_err());
    }

    #[test]
    fn version_comes_out_of_the_artifact_name() {
        assert_eq!(
            version_from_artifact("whandlr-v0.6.0-linux-x86_64.tar.gz", "x86_64"),
            Ok("0.6.0".to_owned())
        );
        assert!(version_from_artifact("whandlr-v0.6.0-linux-aarch64.tar.gz", "x86_64").is_err());
        assert!(version_from_artifact("other.tar.gz", "x86_64").is_err());
    }

    #[test]
    fn sums_parsing_handles_binary_markers_and_blank_lines() {
        let entries = parse_sums(SUMS);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries.get(1).map(|entry| entry.name.as_str()),
            Some("whandlr-v0.6.0-linux-aarch64.tar.gz")
        );
        assert_eq!(entries.get(1).map(|entry| entry.hash.len()), Some(64));
    }

    #[test]
    fn checksum_verification_accepts_a_matching_entry() {
        let bytes = b"fake artifact bytes";
        let sums = format!(
            "{}  whandlr-v0.6.0-linux-x86_64.tar.gz\n",
            sha256_hex(bytes)
        );
        assert_eq!(
            verify_checksum(&sums, "whandlr-v0.6.0-linux-x86_64.tar.gz", bytes),
            Ok(())
        );
    }

    #[test]
    fn checksum_verification_rejects_a_mismatch() {
        let sums = format!(
            "{}  whandlr-v0.6.0-linux-x86_64.tar.gz\n",
            sha256_hex(b"different bytes")
        );
        let result = verify_checksum(&sums, "whandlr-v0.6.0-linux-x86_64.tar.gz", b"artifact");
        assert!(matches!(
            result,
            Err(super::UpdateError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn checksum_verification_fails_without_an_entry() {
        let result = verify_checksum(SUMS, "whandlr-v9.9.9-linux-x86_64.tar.gz", b"artifact");
        assert!(matches!(result, Err(super::UpdateError::MissingAsset(_))));
    }

    /// Build a one file tar.gz in memory the way a release archive
    /// looks: a single `whandlr` member.
    fn build_archive(binary: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut header = [0u8; 512];
        header[..7].copy_from_slice(b"whandlr");
        // Mode, uid, gid in octal, as GNU tar writes them.
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_field = format!("{:011o}\0", binary.len());
        header[124..136].copy_from_slice(size_field.as_bytes());
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_field.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(binary);
        let padding = (512 - (binary.len() % 512)) % 512;
        tar.extend(std::iter::repeat_n(0u8, padding));
        tar.extend(std::iter::repeat_n(0u8, 1024));
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let written = encoder.write_all(&tar);
        assert!(written.is_ok());
        encoder.finish().unwrap_or_default()
    }

    #[test]
    fn extraction_returns_the_binary_member() {
        let archive = build_archive(b"new binary bytes");
        assert_eq!(extract_binary(&archive), Ok(b"new binary bytes".to_vec()));
        assert!(extract_binary(b"not gzip data").is_err());
        assert!(extract_binary(&build_archive(b"")).is_ok());
    }

    #[test]
    fn prerelease_is_never_an_update_target() {
        // Regression: parse_version used to strip the suffix, so a
        // mirror serving 99.0.0-rc.1 replaced a stable 0.5.0 install.
        assert!(is_newer("0.5.0", "99.0.0-rc.1").is_err());
        assert_eq!(is_newer("0.5.0", "0.6.0"), Ok(true));
    }

    #[test]
    fn mixed_sums_selects_the_stable_artifact() {
        // A mirror whose SHA256SUMS lists a prerelease build before
        // the stable one must still select the stable artifact.
        let mixed = "\
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  whandlr-v0.7.0-rc.1-linux-x86_64.tar.gz
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
";
        assert_eq!(
            select_artifact_from_sums(mixed, "linux", "x86_64"),
            Ok("whandlr-v0.6.0-linux-x86_64.tar.gz".to_owned())
        );
    }

    #[test]
    fn mixed_sums_selects_the_newest_stable_artifact() {
        // A mirror whose SHA256SUMS lists two stable builds for the
        // same arch must select the newest one, whichever order the
        // entries appear in: "latest" means the newest stable.
        let oldest_first = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  whandlr-v0.9.0-linux-x86_64.tar.gz
";
        let newest_first = "\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  whandlr-v0.9.0-linux-x86_64.tar.gz
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
";
        assert_eq!(
            select_artifact_from_sums(oldest_first, "linux", "x86_64"),
            Ok("whandlr-v0.9.0-linux-x86_64.tar.gz".to_owned())
        );
        assert_eq!(
            select_artifact_from_sums(newest_first, "linux", "x86_64"),
            Ok("whandlr-v0.9.0-linux-x86_64.tar.gz".to_owned())
        );
    }

    #[test]
    fn mixed_sums_newest_stable_wins_with_a_prerelease_between() {
        // A prerelease entry between stable ones is skipped and does
        // not disturb the newest stable selection.
        let mixed = "\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  whandlr-v0.9.0-linux-x86_64.tar.gz
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  whandlr-v0.7.0-rc.1-linux-x86_64.tar.gz
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  whandlr-v0.8.0-linux-x86_64.tar.gz
";
        assert_eq!(
            select_artifact_from_sums(mixed, "linux", "x86_64"),
            Ok("whandlr-v0.9.0-linux-x86_64.tar.gz".to_owned())
        );
    }

    #[test]
    fn mixed_sums_with_only_a_prerelease_fails_as_prerelease() {
        let rc_only = "\
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  whandlr-v0.7.0-rc.1-linux-x86_64.tar.gz
";
        assert!(matches!(
            select_artifact_from_sums(rc_only, "linux", "x86_64"),
            Err(super::UpdateError::PrereleaseTarget(_))
        ));
    }

    #[test]
    fn mixed_sums_prerelease_for_another_arch_does_not_disturb_selection() {
        let other_arch_first = "\
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  whandlr-v0.7.0-rc.1-linux-aarch64.tar.gz
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  whandlr-v0.6.0-linux-x86_64.tar.gz
";
        assert_eq!(
            select_artifact_from_sums(other_arch_first, "linux", "x86_64"),
            Ok("whandlr-v0.6.0-linux-x86_64.tar.gz".to_owned())
        );
        // The aarch64 pick sees only its own prerelease and refuses.
        assert!(matches!(
            select_artifact_from_sums(other_arch_first, "linux", "aarch64"),
            Err(super::UpdateError::PrereleaseTarget(_))
        ));
    }

    #[test]
    fn prerelease_install_is_offered_the_stable_of_its_core() {
        // Semver: 1.0.0 > 1.0.0-rc.1, so a prerelease install is not
        // "already latest" when the stable of the same core ships.
        assert_eq!(is_newer("1.0.0-rc.1", "1.0.0"), Ok(true));
        assert_eq!(is_newer("1.0.0-rc.1", "1.0.1"), Ok(true));
        assert_eq!(is_newer("1.0.0-rc.1", "0.9.9"), Ok(false));
        // A prerelease target stays ineligible even for a prerelease
        // install running an earlier prerelease of the same core.
        assert!(is_newer("1.0.0-rc.1", "1.0.0-rc.2").is_err());
        assert!(is_newer("1.0.0-rc.1", "1.0.0-rc.1").is_err());
    }

    #[test]
    fn build_metadata_is_not_a_prerelease() {
        // Semver: build metadata (the `+build` suffix) is not a
        // prerelease and does not affect precedence.
        let parsed = parse_version("0.6.0+build.5");
        assert_eq!(parsed.map(|v| v.prerelease), Ok(false));
        assert_eq!(is_newer("0.5.0", "0.6.0+build.5"), Ok(true));
        assert_eq!(is_newer("0.6.0+build.5", "0.6.0"), Ok(false));
        assert_eq!(is_newer("0.6.0", "0.6.0+build.5"), Ok(false));
        assert_eq!(
            version_from_artifact("whandlr-v0.6.0+build.5-linux-x86_64.tar.gz", "x86_64"),
            Ok("0.6.0+build.5".to_owned())
        );
        // A prerelease marker before the `+` still counts.
        let parsed = parse_version("0.6.0-rc.1+build.5");
        assert_eq!(parsed.map(|v| v.prerelease), Ok(true));
        assert!(is_newer("0.5.0", "0.6.0-rc.1+build.5").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn replace_binary_does_not_write_through_a_planted_symlink() {
        // Critic PoC: a symlink planted at the old predictable temp
        // path (.whandlr-update-<pid>) made the write land in the
        // victim file and left the target as a symlink to it.
        let dir =
            std::env::temp_dir().join(format!("whandlr-update-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let target = dir.join("whandlr");
        let victim = dir.join("victim");
        assert!(std::fs::write(&target, b"old").is_ok());
        assert!(std::fs::write(&victim, b"victim").is_ok());
        let planted = dir.join(format!(".whandlr-update-{}", std::process::id()));
        assert!(std::os::unix::fs::symlink(&victim, &planted).is_ok());
        assert_eq!(replace_binary(&target, b"new"), Ok(()));
        assert_eq!(std::fs::read(&victim).ok(), Some(b"victim".to_vec()));
        assert_eq!(std::fs::read(&target).ok(), Some(b"new".to_vec()));
        assert!(std::fs::symlink_metadata(&target)
            .map(|meta| !meta.file_type().is_symlink())
            .unwrap_or(false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_new_file_refuses_a_planted_symlink() {
        let dir =
            std::env::temp_dir().join(format!("whandlr-update-opennew-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let victim = dir.join("victim");
        assert!(std::fs::write(&victim, b"victim").is_ok());
        let planted = dir.join("temp");
        assert!(std::os::unix::fs::symlink(&victim, &planted).is_ok());
        assert!(open_new_file(&planted).is_err());
        assert_eq!(std::fs::read(&victim).ok(), Some(b"victim".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_binary_failure_leaves_no_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("whandlr-update-cleanup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        // A directory as the target makes the rename fail after the
        // temp file was written; the temp file must be cleaned up.
        let target = dir.join("whandlr");
        assert!(std::fs::create_dir_all(&target).is_ok());
        assert!(replace_binary(&target, b"new").is_err());
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.starts_with(".whandlr-update-"))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(leftovers, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prerelease_artifact_names_are_rejected() {
        assert!(matches!(
            version_from_artifact("whandlr-v99.0.0-rc.1-linux-x86_64.tar.gz", "x86_64"),
            Err(super::UpdateError::PrereleaseTarget(_))
        ));
    }

    #[test]
    fn capped_pushes_stop_at_the_limit() {
        let mut buf = Vec::new();
        assert_eq!(push_capped(&mut buf, b"abcd", 4, "test"), Ok(()));
        assert!(matches!(
            push_capped(&mut buf, b"e", 4, "test"),
            Err(super::UpdateError::TooLarge { limit: 4, .. })
        ));
        assert_eq!(buf, b"abcd".to_vec());
    }

    #[test]
    fn extraction_enforces_the_decompressed_limit() {
        let archive = build_archive(b"some binary bytes");
        assert!(extract_binary_with_limit(&archive, 16).is_err());
        assert_eq!(
            extract_binary_with_limit(&archive, 1024 * 1024),
            Ok(b"some binary bytes".to_vec())
        );
    }

    #[test]
    fn update_report_uses_the_standard_envelope() {
        let field = |report: &serde_json::Value, name: &str| {
            report
                .get("data")
                .and_then(|data| data.get(name))
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        };
        let report = update_report_json("0.5.0", "0.6.0", "0.6.0", true, None);
        assert_eq!(report.get("ok"), Some(&serde_json::json!(true)));
        assert_eq!(field(&report, "previous"), serde_json::json!("0.5.0"));
        assert_eq!(field(&report, "current"), serde_json::json!("0.6.0"));
        assert_eq!(field(&report, "latest"), serde_json::json!("0.6.0"));
        assert_eq!(field(&report, "updated"), serde_json::json!(true));
        let latest = update_report_json("0.6.0", "0.6.0", "0.6.0", false, None);
        assert_eq!(field(&latest, "previous"), serde_json::json!("0.6.0"));
        assert_eq!(field(&latest, "current"), serde_json::json!("0.6.0"));
        assert_eq!(field(&latest, "updated"), serde_json::json!(false));
    }

    #[test]
    fn replace_binary_swaps_contents_and_keeps_the_target() {
        let dir = std::env::temp_dir().join(format!("whandlr-update-test-{}", std::process::id()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let target = dir.join("whandlr");
        assert!(std::fs::write(&target, b"old").is_ok());
        assert_eq!(replace_binary(&target, b"new"), Ok(()));
        assert_eq!(std::fs::read(&target).ok(), Some(b"new".to_vec()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&target).map(|meta| meta.permissions().mode() & 0o111);
            assert_eq!(mode.ok(), Some(0o111));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
