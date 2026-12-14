//! Live owner-local attach check. Supply ZWORD_GUI_TEST_SESSION_MCP,
//! ZWORD_GUI_TEST_SESSION_STORE, ZWORD_GUI_TEST_SESSION_ROOT and an isolated
//! absolute ZWORD_STATE_DIR. The import root contains a copy of a native
//! executable, named by ZWORD_GUI_TEST_SESSION_SAMPLE.
//! The fixture is imported as data and never run.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zword_gui::mcp::McpClient;
use zword_gui::mcp::client::parse_tool_result;
use zword_gui::mcp::framing::{self, Incoming};
use zword_gui::mcp::session::{SessionRole, discover_sessions, find_session};

struct Agent {
    child: Child,
    input: ChildStdin,
    output: Receiver<Incoming>,
    request_id: u64,
}

impl Agent {
    fn start(engine: &str, store: &str, import_root: &str) -> Self {
        let mut child = Command::new(engine)
            .args([
                "--store",
                store,
                "--import-root",
                import_root,
                "--session-role",
                "agent",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(Some(message)) = framing::decode_line(&line)
                    && tx.send(message).is_err()
                {
                    break;
                }
            }
        });
        let mut agent = Self {
            child,
            input,
            output,
            request_id: 0,
        };
        agent.request("initialize", framing::initialize_params("0.1"));
        agent.send(&framing::encode_notification(
            "notifications/initialized",
            None,
        ));
        agent
    }

    fn send(&mut self, line: &str) {
        self.input.write_all(line.as_bytes()).unwrap();
        self.input.flush().unwrap();
    }

    fn request(&mut self, method: &str, arguments: Value) -> Value {
        self.request_id += 1;
        self.send(&framing::encode_request(self.request_id, method, arguments));
        let started = Instant::now();
        let timeout = Duration::from_secs(10);
        loop {
            match self
                .output
                .recv_timeout(timeout.saturating_sub(started.elapsed()))
                .expect("Agent MCP response")
            {
                Incoming::Response { id, result } if id == self.request_id => {
                    return result.unwrap();
                }
                Incoming::Request { id, .. } => {
                    self.send(&framing::encode_response(&id, json!({})))
                }
                _ => {}
            }
        }
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        parse_tool_result(&self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        ))
        .unwrap()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires live fixtures, run scripts/live.rs"]
fn agent_stdio_discovers_and_notifies_gui_without_losing_its_engine() {
    let (Ok(engine), Ok(store), Ok(root), Ok(state)) = (
        std::env::var("ZWORD_GUI_TEST_SESSION_MCP"),
        std::env::var("ZWORD_GUI_TEST_SESSION_STORE"),
        std::env::var("ZWORD_GUI_TEST_SESSION_ROOT"),
        std::env::var("ZWORD_STATE_DIR"),
    ) else {
        panic!("live fixture required: supply the isolated live session test environment");
    };
    assert!(PathBuf::from(state).is_absolute());
    let mut agent = Agent::start(&engine, &store, &root);
    let status = agent.tool("session_info", json!({}));
    let session_id = status["session_id"].as_str().expect("agent session ID");
    let entry = find_session(session_id).expect("owner-local registered session");
    assert!(
        discover_sessions()
            .unwrap()
            .iter()
            .any(|candidate| candidate.session_id == session_id)
    );
    assert_eq!(entry.pid, agent.child.id());
    assert!(
        entry
            .clients
            .iter()
            .any(|client| client.role == SessionRole::Agent)
    );

    let attached = McpClient::attach(&entry).expect("GUI owner-local attach");
    assert!(attached.config().is_none());
    assert_eq!(attached.session().unwrap().session_id, session_id);
    assert_eq!(
        attached
            .call_tool("session_info", json!({}), Duration::from_secs(5))
            .unwrap()["session_id"],
        session_id
    );
    let (tx, notifications) = mpsc::sync_channel(8);
    attached.set_notification_waker(move || {
        let _ = tx.try_send(());
    });
    let sample = std::env::var("ZWORD_GUI_TEST_SESSION_SAMPLE")
        .expect("supply ZWORD_GUI_TEST_SESSION_SAMPLE");
    let imported = agent.tool("list_functions", json!({ "path": sample, "limit": 1 }));
    let binary_id = imported["binary_id"].as_str().expect("imported fixture ID");
    let address = imported["functions"][0]["address"]
        .as_str()
        .expect("first function address")
        .to_owned();
    let result = agent.tool("show_in_gui", json!({
        "binary_id": binary_id, "address": address, "view": "hex", "note": "Local transport test",
    }));
    assert_eq!(result["status"], "navigating");
    let timeout = Duration::from_secs(5);
    let notification = |method: &str| {
        let started = Instant::now();
        loop {
            notifications
                .recv_timeout(timeout.saturating_sub(started.elapsed()))
                .unwrap_or_else(|_| panic!("missing {method}"));
            if let Some(notice) = attached
                .take_notifications()
                .into_iter()
                .find(|notice| notice.method == method)
            {
                assert_eq!(notice.params["binary_id"], binary_id);
                break notice.params;
            }
        }
    };
    let navigate = notification("notifications/zword/navigate");
    assert_eq!(navigate["address"], address.as_str());
    assert_eq!(navigate["view"], "hex");

    let saved = agent.tool(
        "annotate",
        json!({
            "binary_id": binary_id, "by": "agent", "author": "transport-test",
            "edits": [{"kind":"function_name", "address":address, "value":"agent_entry"}]
        }),
    );
    assert_eq!(saved["status"], "applied", "{saved}");
    let changed = notification("notifications/zword/annotation_changed");
    assert_eq!(changed["role"], "agent");
    assert_eq!(changed["revision"], saved["revision"]);
    let query = json!({"binary_id":binary_id,"address":address,"detail":"full"});
    let visible = attached
        .call_tool("annotations", query.clone(), timeout)
        .unwrap();
    assert!(
        visible["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["by"] == "agent" && row["value"] == "agent_entry"),
        "{visible}"
    );
    let written = attached
        .call_tool(
            "annotate",
            json!({
                "binary_id": binary_id, "by": "user", "expected_revision": saved["revision"],
                "edits": [{"kind":"function_comment", "address":address, "value":"GUI comment"}]
            }),
            timeout,
        )
        .unwrap();
    assert_eq!(written["status"], "applied", "{written}");
    let seen = agent.tool("annotations", query);
    assert!(
        seen["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["by"] == "user" && row["value"] == "GUI comment"),
        "{seen}"
    );
    drop(attached);
    let started = Instant::now();
    loop {
        let after = agent.tool("session_info", json!({}));
        assert_eq!(after["session_id"], session_id);
        assert!(
            agent.child.try_wait().unwrap().is_none(),
            "GUI detach killed the agent's engine"
        );
        let clients = after["clients"].as_array().expect("session clients");
        if clients.iter().all(|client| client["role"] != "gui") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "GUI peer was not removed on detach"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
