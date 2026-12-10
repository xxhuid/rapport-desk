//! The device ID vectors shared with the client UI's own check
//! (`apps/client/src/deviceId.ts`, `docs/stage2-client-design.md` §7.1):
//! both sides must accept and display exactly the same IDs.

use rapport_protocol::device_id::DeviceId;

#[test]
fn shared_vectors() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/device_id.json")).expect("valid JSON");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 10);
    for c in cases {
        let input = c["input"].as_str().expect("input");
        let parsed = DeviceId::parse(input);
        if c["valid"].as_bool().expect("valid") {
            let id = parsed.unwrap_or_else(|e| panic!("{input:?}: {e}"));
            assert_eq!(
                id.as_str(),
                c["digits"].as_str().expect("digits"),
                "{input:?}"
            );
            assert_eq!(
                id.to_string(),
                c["display"].as_str().expect("display"),
                "{input:?}"
            );
        } else {
            assert!(parsed.is_err(), "{input:?} must be refused ({})", c["why"]);
        }
    }
}
