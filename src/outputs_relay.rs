//! The client of a per-job outputs relay.
//!
//! A relay is a local process that holds a job's storage credentials (the GitHub Action starts one
//! that talks to the Actions cache). stoop never sees those credentials. It names the outputs it
//! needs and a fresh directory it chose, and the relay either fills that directory with the bundle
//! or says why it could not. Frames are the same as the pass relay's: a four-byte big-endian length
//! followed by UTF-8 JSON, one request and one response per connection.
//!
//! Nothing the relay says is trusted. A hit means "files are in the directory", and the files are
//! verified against their digests before any of them enters the outputs store. A relay that is
//! absent, slow or failing therefore costs a run and never a skip.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long one fetch may take when the caller sets no lookup deadline.
const FETCH_LIMIT: Duration = Duration::from_secs(600);

#[derive(Clone, Debug)]
pub(crate) struct Client {
    socket: PathBuf,
}

#[derive(Serialize)]
struct FetchRequest<'a> {
    op: &'static str,
    content: &'a str,
    into: &'a str,
}

/// The relay owns the store and upload destinations. A peer never supplies a
/// path, a process ID, or a verdict to the command.
#[derive(Serialize)]
#[serde(tag = "op")]
enum PeerRequest<'a> {
    #[serde(rename = "pass-find")]
    Find {
        key: &'a str,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        more: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<RecordedSource<'a>>,
    },
    #[serde(rename = "pass-publish")]
    Publish { key: &'a str, proof: &'a str },
}

#[derive(Serialize)]
struct RecordedSource<'a> {
    run_id: u64,
    arch: &'a str,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum FetchResponse {
    Hit {
        #[serde(default)]
        more: bool,
    },
    Miss {
        #[serde(default)]
        more: bool,
    },
    Error {
        kind: String,
        message: String,
    },
}

pub(crate) enum Batch {
    Imported { more: bool },
    Miss { more: bool },
}

/// Why a fetch did not produce a bundle. `Miss` is the ordinary case (nothing stored, evicted or
/// expired); every other variant is a failure the caller reports differently.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FetchError {
    Miss,
    /// The relay could not be reached or reported a failure: forbidden, unavailable, timed out.
    Unavailable(String),
    /// The relay produced something it must not have: an archive stoop refuses.
    Refused(String),
    Expired,
}

impl Client {
    /// The relay named by `STOOP_OUTPUTS_RELAY`, a Unix socket path.
    pub(crate) fn configured() -> Option<Self> {
        if std::env::var("STOOP_PASS_SEALED").as_deref() == Ok("1") {
            return None;
        }
        std::env::var_os("STOOP_OUTPUTS_RELAY")
            .filter(|path| !path.is_empty())
            .map(|socket| Self {
                socket: socket.into(),
            })
    }

    /// Older output relays only understand `fetch`.
    pub(crate) fn peer() -> Option<Self> {
        if std::env::var_os("STOOP_PEER_RELAY").as_deref() == Some(std::ffi::OsStr::new("1")) {
            Self::configured()
        } else {
            None
        }
    }

    fn request(&self, request: &PeerRequest<'_>, end: Instant) -> Result<Batch, String> {
        let mut socket = crate::pass::connect_until(&self.socket, end)
            .map_err(|e| format!("cannot reach the relay: {e}"))?;
        crate::pass::write_frame_until(&mut socket, request, end)
            .map_err(|e| format!("cannot send to the relay: {e}"))?;
        match crate::pass::read_frame_until(&mut socket, end)
            .map_err(|e| format!("no answer from the relay: {e}"))?
        {
            FetchResponse::Hit { more } => Ok(Batch::Imported { more }),
            FetchResponse::Miss { more } => Ok(Batch::Miss { more }),
            FetchResponse::Error { kind, message } => Err(format!("{kind}: {message}")),
        }
    }

    /// A hit means candidates arrived. Only the ordinary lookup can admit one.
    pub(crate) fn find_pass(
        &self,
        key: &str,
        mut more: bool,
        end: Instant,
    ) -> Result<Batch, String> {
        loop {
            match self.request(
                &PeerRequest::Find {
                    key,
                    more,
                    source: None,
                },
                end,
            )? {
                // The provider can spend a batch on expired or refused artifacts.
                // Advance without repeating the local file scan for an empty batch.
                Batch::Miss { more: true } if Instant::now() < end => more = true,
                batch => return Ok(batch),
            }
        }
    }

    /// Imports candidates from one recorded workflow run and runner architecture.
    pub(crate) fn find_recorded_pass(
        &self,
        key: &str,
        mut more: bool,
        end: Instant,
        run_id: u64,
        arch: &str,
    ) -> Result<Batch, String> {
        if run_id == 0 || run_id > 9_007_199_254_740_991 || !matches!(arch, "X64" | "ARM64") {
            return Err("invalid recorded source".into());
        }
        loop {
            let source = Some(RecordedSource { run_id, arch });
            match self.request(&PeerRequest::Find { key, more, source }, end)? {
                Batch::Miss { more: true } if Instant::now() < end => more = true,
                batch => return Ok(batch),
            }
        }
    }

    pub(crate) fn publish_pass(&self, key: &str, proof: &str) -> Result<bool, String> {
        self.request(
            &PeerRequest::Publish { key, proof },
            Instant::now() + Duration::from_secs(30),
        )
        .map(|batch| matches!(batch, Batch::Imported { .. }))
    }

    #[cfg(test)]
    pub(crate) fn for_test(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The directory the relay may write bundles into: beside its socket, never inside a repository.
    pub(crate) fn incoming(&self) -> PathBuf {
        self.socket.parent().map_or_else(
            || PathBuf::from("incoming"),
            |parent| parent.join("incoming"),
        )
    }

    /// Asks the relay to put the bundle of the outputs with this content digest (64 hex digits) into `into`, which must not
    /// exist yet and must be a direct child of `incoming()`.
    pub(crate) fn fetch(
        &self,
        content: &str,
        into: &Path,
        deadline: Option<Instant>,
    ) -> Result<(), FetchError> {
        let into_text = into
            .to_str()
            .ok_or_else(|| FetchError::Unavailable("the staging path is not UTF-8".into()))?;
        let limit = Instant::now() + FETCH_LIMIT;
        let end = deadline.map_or(limit, |deadline| deadline.min(limit));
        let expired = || deadline.is_some_and(|deadline| Instant::now() >= deadline);
        let failed = |message: String| {
            if expired() {
                FetchError::Expired
            } else {
                FetchError::Unavailable(message)
            }
        };
        let mut stream = crate::pass::connect_until(&self.socket, end)
            .map_err(|error| failed(format!("cannot reach the outputs relay: {error}")))?;
        crate::pass::write_frame_until(
            &mut stream,
            &FetchRequest {
                op: "fetch",
                content,
                into: into_text,
            },
            end,
        )
        .map_err(|error| failed(format!("cannot ask the outputs relay: {error}")))?;
        let response: FetchResponse = crate::pass::read_frame_until(&mut stream, end)
            .map_err(|error| failed(format!("the outputs relay did not answer: {error}")))?;
        match response {
            FetchResponse::Hit { .. } => Ok(()),
            FetchResponse::Miss { .. } => Err(FetchError::Miss),
            FetchResponse::Error { kind, message } if kind == "refused" => {
                Err(FetchError::Refused(message))
            }
            FetchResponse::Error { kind, message } => Err(failed(format!("{kind}: {message}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    fn serve(
        dir: &Path,
        handler: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
    ) -> Client {
        let socket = dir.join("relay.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handler(stream);
        });
        Client::for_test(socket)
    }

    fn reply(mut stream: std::os::unix::net::UnixStream, body: &str) {
        let _request: serde_json::Value = crate::pass::read_frame(&mut stream).unwrap();
        let bytes = body.as_bytes();
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(bytes).unwrap();
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stoop-relay-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fetch(client: &Client) -> Result<(), FetchError> {
        client.fetch(&"a".repeat(64), Path::new("/tmp/into"), None)
    }

    #[test]
    fn hit_and_miss_are_distinct_from_each_other_and_from_failures() {
        let dir = scratch("kinds");
        let hit = serve(&dir, |stream| reply(stream, r#"{"status":"hit"}"#));
        assert_eq!(fetch(&hit), Ok(()));
        std::fs::remove_file(dir.join("relay.sock")).unwrap();
        let miss = serve(&dir, |stream| reply(stream, r#"{"status":"miss"}"#));
        assert_eq!(fetch(&miss), Err(FetchError::Miss));
        std::fs::remove_file(dir.join("relay.sock")).unwrap();
        let forbidden = serve(&dir, |stream| {
            reply(
                stream,
                r#"{"status":"error","kind":"forbidden","message":"cache read denied"}"#,
            )
        });
        assert_eq!(
            fetch(&forbidden),
            Err(FetchError::Unavailable(
                "forbidden: cache read denied".into()
            ))
        );
        std::fs::remove_file(dir.join("relay.sock")).unwrap();
        let refused = serve(&dir, |stream| {
            reply(
                stream,
                r#"{"status":"error","kind":"refused","message":"a name is not UTF-8"}"#,
            )
        });
        assert_eq!(
            fetch(&refused),
            Err(FetchError::Refused("a name is not UTF-8".into()))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nonsense_or_a_silent_relay_is_a_failure_never_a_hit() {
        let dir = scratch("nonsense");
        for body in [
            "not json",
            r#"{"status":"hit-ish"}"#,
            r#"{"status":"error"}"#,
            "{}",
        ] {
            let client = serve(&dir, move |stream| reply(stream, body));
            assert!(
                matches!(fetch(&client), Err(FetchError::Unavailable(_))),
                "{body}"
            );
            std::fs::remove_file(dir.join("relay.sock")).unwrap();
        }
        let dropped = serve(&dir, drop);
        assert!(matches!(fetch(&dropped), Err(FetchError::Unavailable(_))));
        std::fs::remove_file(dir.join("relay.sock")).unwrap();
        assert!(matches!(
            fetch(&Client::for_test(dir.join("relay.sock"))),
            Err(FetchError::Unavailable(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_relay_that_outlives_the_deadline_is_expiry_not_a_hit() {
        let dir = scratch("slow");
        let slow = serve(&dir, |stream| {
            std::thread::sleep(Duration::from_millis(600));
            drop(stream);
        });
        let result = slow.fetch(
            &"a".repeat(64),
            Path::new("/tmp/into"),
            Some(Instant::now() + Duration::from_millis(100)),
        );
        assert_eq!(result, Err(FetchError::Expired));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn peer_scan_continues_after_an_empty_batch_and_stops_at_the_first_import() {
        let dir = scratch("peer-pages");
        let socket = dir.join("relay.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = std::thread::spawn(move || {
            for (more, response) in [
                (None, r#"{"status":"miss","more":true}"#),
                (Some(true), r#"{"status":"hit","more":true}"#),
                (Some(true), r#"{"status":"miss"}"#),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let req: serde_json::Value = crate::pass::read_frame(&mut stream).unwrap();
                assert_eq!(req["op"], "pass-find");
                assert_eq!(req["key"], "k");
                assert_eq!(req["more"].as_bool(), more);
                crate::pass::write_frame_until(
                    &mut stream,
                    &serde_json::from_str::<serde_json::Value>(response).unwrap(),
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
            }
        });
        let client = Client::for_test(socket);
        let end = Instant::now() + Duration::from_secs(2);
        assert!(matches!(
            client.find_pass("k", false, end),
            Ok(Batch::Imported { more: true })
        ));
        assert!(matches!(
            client.find_pass("k", true, end),
            Ok(Batch::Miss { more: false })
        ));
        worker.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn recorded_find_serializes_only_the_selected_source() {
        let request = PeerRequest::Find {
            key: "test",
            more: true,
            source: Some(RecordedSource {
                run_id: 42,
                arch: "ARM64",
            }),
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::json!({"op": "pass-find", "key": "test", "more": true,
                "source": {"run_id": 42, "arch": "ARM64"}})
        );
        let ordinary = PeerRequest::Find {
            key: "test",
            more: false,
            source: None,
        };
        assert_eq!(
            serde_json::to_value(ordinary).unwrap(),
            serde_json::json!({"op": "pass-find", "key": "test"})
        );
    }

    #[test]
    fn frames_match_the_contract_the_action_relay_is_tested_against() {
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../action/shared/outputs-relay-frames.json"))
                .unwrap();
        let content = contract["request"]["content"].as_str().unwrap().to_owned();
        let into = contract["request"]["into"].as_str().unwrap().to_owned();
        let request = serde_json::to_value(FetchRequest {
            op: "fetch",
            content: &content,
            into: &into,
        })
        .unwrap();
        assert_eq!(request, contract["request"]);
        let dir = scratch("contract");
        for entry in contract["responses"].as_array().unwrap() {
            let frame = entry["frame"].to_string();
            let client = serve(&dir, move |stream| reply(stream, &frame));
            let result = client.fetch(&content, Path::new(&into), None);
            let expected = entry["result"].as_str().unwrap();
            let matched = matches!(
                (expected, &result),
                ("hit", Ok(()))
                    | ("miss", Err(FetchError::Miss))
                    | ("unavailable", Err(FetchError::Unavailable(_)))
                    | ("refused", Err(FetchError::Refused(_)))
            );
            assert!(matched, "{entry}: {result:?}");
            std::fs::remove_file(dir.join("relay.sock")).unwrap();
        }
        let kinds: Vec<&str> = contract["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|kind| kind.as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["forbidden", "unavailable", "timeout", "refused"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn incoming_sits_beside_the_socket() {
        let client = Client::for_test(PathBuf::from("/run/stoop/relay.sock"));
        assert_eq!(client.incoming(), PathBuf::from("/run/stoop/incoming"));
    }
}
