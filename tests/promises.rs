//! What the README promises about the program itself.

use std::path::Path;

/// Without the tests, which stand at the end of a file and do write.
fn shipped(text: &str) -> String {
    text.split("#[cfg(test)]\nmod tests").next().unwrap().to_string()
}

fn sources() -> Vec<(String, String)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    std::fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.display().to_string(), shipped(&std::fs::read_to_string(p).unwrap())))
        .collect()
}

#[test]
fn it_has_no_code_for_the_network_and_starts_no_programs() {
    for (name, text) in sources() {
        for word in ["std::net", "TcpStream", "UdpSocket", "process::Command", "Command::new", "unsafe "] {
            assert!(!text.contains(word), "{name} uses {word}");
        }
    }
    // Nor do the libraries it is built from include one that talks to a server.
    let lock = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock")).unwrap();
    for library in [
        "ureq",
        "reqwest",
        "hyper",
        "curl",
        "isahc",
        "attohttpc",
        "minreq",
        "rustls",
        "native-tls",
        "openssl",
        "socket2",
        "tokio",
        "hickory-resolver",
    ] {
        assert!(!lock.contains(&format!("name = \"{library}\"\n")), "{library} is in Cargo.lock");
    }
}

/// Every write in the program, so that a new one is noticed.
#[test]
fn it_writes_only_its_plan_and_the_page() {
    let writes: Vec<String> = sources()
        .iter()
        .filter(|(_, text)| {
            [
                "File::create",
                "OpenOptions",
                "fs::write",
                "remove_file",
                "remove_dir",
                "fs::rename",
                "create_dir",
                "fs::copy",
                "set_permissions",
            ]
            .iter()
            .any(|w| text.contains(w))
        })
        .map(|(name, _)| Path::new(name).file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    let mut writes = writes;
    writes.sort();
    assert_eq!(writes, ["app.rs", "case.rs", "main.rs"]);
}
