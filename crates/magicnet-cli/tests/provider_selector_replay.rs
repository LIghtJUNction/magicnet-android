use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Requests = Arc<Mutex<Vec<(String, String, Value)>>>;
const STORE: &str = ".config/magicnet/selector-selections.json";
const SAVED: &str = "{\n  \"hotspot\": \"proxy\", \"provider-choice\": \"NodeB\"\n}\n";

struct Fixture {
    root: PathBuf,
    api: String,
    requests: Requests,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "magicnet-provider-replay-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for relative in [".config/magicnet", ".config/sing-box", ".state/sing-box"] {
            fs::create_dir_all(root.join(relative)).unwrap();
        }
        fs::write(root.join(STORE), SAVED).unwrap();
        fs::write(root.join(".config/sing-box/config.json"), "{}").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let requests: Requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let observed = requests.clone();
        let stopping = stop.clone();
        let worker = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => respond(stream, &observed),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("accept local API request: {error}"),
                }
            }
        });
        Self {
            root,
            api,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn replay(&self, committed: Option<&str>, target: Option<&str>, pending: bool) -> Output {
        if let Some(source) = committed {
            let marker = self
                .root
                .join(".state/sing-box/subscription-work/config-source");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(marker, format!("{source}\n")).unwrap();
        }
        if pending {
            fs::create_dir(self.root.join(".state/sing-box/subscription-transaction")).unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_magicnet-cli"));
        command
            .args(["api", "replay-startup"])
            .env("MODDIR", &self.root)
            .env("MAGICNET_API", &self.api)
            .env_remove("MAGICNET_SUB_CONFIG_SOURCE")
            .env_remove("MAGICNET_OVERRIDE_BASE_GENERATION");
        if let Some(source) = target {
            command.env("MAGICNET_SUB_CONFIG_SOURCE", source);
        }
        command.output().unwrap()
    }

    fn writes(&self) -> Vec<(String, Value)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _, _)| method == "PUT")
            .map(|(_, path, body)| (path.clone(), body.clone()))
            .collect()
    }

    fn assert_saved_intent_unchanged(&self) {
        assert_eq!(fs::read(self.root.join(STORE)).unwrap(), SAVED.as_bytes());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn respond(mut stream: TcpStream, requests: &Requests) {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    if line.is_empty() {
        return;
    }
    let parts: Vec<_> = line.split_whitespace().collect();
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();
    let mut size = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                size = value.trim().parse::<usize>().unwrap();
            }
        }
    }
    assert!(size < 4096);
    let mut body = vec![0; size];
    reader.read_exact(&mut body).unwrap();
    drop(reader);
    let payload = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    requests
        .lock()
        .unwrap()
        .push((method.clone(), path, payload));
    let (status, response) = if method == "PUT" {
        ("204 No Content", String::new())
    } else {
        (
            "200 OK",
            json!({"proxies":{
                "hotspot":{"type":"Selector","now":"direct","all":["direct","proxy"]},
                "provider-choice":{"type":"Selector","now":"NodeA","all":["NodeA","NodeB"]}
            }})
            .to_string(),
        )
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
        response.len()
    )
    .unwrap();
}

#[test]
fn provider_startup_skips_legacy_hotspot_but_replays_ordinary_selectors() {
    let fixture = Fixture::new();
    let output = fixture.replay(Some("provider"), None, false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.writes(),
        vec![("/proxies/provider-choice".into(), json!({"name":"NodeB"}))]
    );
    fixture.assert_saved_intent_unchanged();
}

#[test]
fn activation_target_takes_precedence_and_legacy_magicnet_replay_remains_available() {
    for (committed, target, pending, expected_hotspot) in [
        (Some("magicnet"), Some("provider"), true, false),
        (Some("provider"), Some("magicnet"), true, true),
        (None, None, false, true),
    ] {
        let fixture = Fixture::new();
        let output = fixture.replay(committed, target, pending);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut expected = Vec::new();
        if expected_hotspot {
            expected.push(("/proxies/hotspot".into(), json!({"name":"proxy"})));
        }
        expected.push(("/proxies/provider-choice".into(), json!({"name":"NodeB"})));
        assert_eq!(fixture.writes(), expected, "{committed:?} -> {target:?}");
        fixture.assert_saved_intent_unchanged();
    }
}

#[test]
fn unknown_or_invalid_source_never_reaches_the_selector_api() {
    for (committed, target, pending) in [
        (Some("magicnet"), None, true),
        (Some("invalid"), None, false),
        (Some("magicnet"), Some("invalid"), true),
    ] {
        let fixture = Fixture::new();
        let output = fixture.replay(committed, target, pending);
        assert!(!output.status.success());
        assert!(fixture.requests.lock().unwrap().is_empty());
        fixture.assert_saved_intent_unchanged();
    }
}
