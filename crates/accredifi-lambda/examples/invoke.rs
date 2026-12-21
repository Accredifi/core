//! Local invocation helper. Reads one JSON request from stdin and writes the response.

use accredifi_lambda::handle_bytes;
use std::io::{self, Read};

fn main() {
    let mut payload = Vec::new();
    io::stdin()
        .read_to_end(&mut payload)
        .expect("failed to read stdin");
    let response = handle_bytes(&payload);
    println!(
        "{}",
        serde_json::to_string_pretty(&response).expect("response serialises")
    );
}
