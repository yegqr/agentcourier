//! A node with [security] store_encryption and audit_chain keeps message text out of courier.db and its WAL.
mod common;

use agentcourier::security::Key;
use agentcourier::store::{Store, StoreOptions};
use common::*;

#[test]
fn encrypted_node_keeps_message_text_out_of_courier_db() {
    let mut n = Node::new("store-crypto", "a", "[security]\nstore_encryption = true\naudit_chain = true\n");
    let marker = "QXMARK-5c1e2a";
    n.send("y", "x", &format!("secret {marker} text"));
    let got = n.recv("x", 2);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["body"], format!("secret {marker} text"));
    let grep = n.run(&["history", "--grep", &marker.to_lowercase(), "--json"]);
    assert!(grep.contains(marker), "history --grep should find the decrypted text: {grep}");
    assert!(n.log().contains("store encryption on, audit chain on"), "{}", n.log());
    n.stop();

    let home = n.home_dir();
    let mut checked = 0;
    for entry in std::fs::read_dir(&home).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().unwrap().to_string_lossy().starts_with("courier.db") {
            let bytes = std::fs::read(&path).unwrap();
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()), "{} holds the message text", path.display());
            checked += 1;
        }
    }
    assert!(checked >= 1, "no courier.db in {}", home.display());

    let key = home.join("store.key");
    assert_eq!(std::fs::read(&key).unwrap().len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // The node linked its events into the hash chain.
    let key = Key::from_bytes(&std::fs::read(&key).unwrap()).unwrap();
    let store = Store::open_with(&home.join("courier.db"), StoreOptions { cipher: Some(key), encrypt: true, chain: true }).unwrap();
    let chain = store.verify_chain().unwrap();
    assert!(chain.checked >= 1 && chain.first_bad.is_none(), "{chain:?}");
    drop(store);

    // A restart opens the store with the same key, and the message is still readable in history.
    n.start();
    let all = n.run(&["history", "--json"]);
    assert!(all.contains(marker), "{all}");
}
