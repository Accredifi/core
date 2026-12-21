//! AWS Lambda entrypoint for Accredifi Core signature verification.

#![forbid(unsafe_code)]

use accredifi_lambda::handle_value;
use lambda_runtime::{Error, LambdaEvent, run, service_fn};
use serde_json::Value;
use std::time::Instant;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .with_target(false)
        .without_time()
        .init();

    run(service_fn(handler)).await
}

async fn handler(event: LambdaEvent<Value>) -> Result<Value, Error> {
    let started = Instant::now();
    let request_id = event.context.request_id.clone();
    let operation = match event.payload.get("operation").and_then(Value::as_str) {
        Some("verify_signature") => "verify_signature",
        _ => "unknown",
    };
    let response = handle_value(&event.payload);
    info!(
        request_id = %request_id,
        operation = operation,
        status = response.status.as_str(),
        valid = response.valid,
        duration_ms = started.elapsed().as_millis() as u64,
        "verification completed"
    );
    Ok(serde_json::to_value(response)?)
}

#[cfg(test)]
mod tests {
    use super::handler;
    use lambda_runtime::{Context, LambdaEvent};
    use serde_json::json;

    #[tokio::test]
    async fn handler_processes_lambda_event() {
        let event = LambdaEvent::new(
            json!({
                "version": 1,
                "operation": "verify_signature",
                "proof": {
                    "chain": "ethereum",
                    "network": "mainnet",
                    "standard": "personal_sign",
                    "address": "0x14791697260E4c9A71f18484C9f997B308e59325",
                    "message": "hello world",
                    "signature": "0xddd0a7290af9526056b4e35a077b9a11b513aa0028ec6c9880948544508f3c63265e99e47ad31bb2cab9646c504576b3abc6939a1710afc08cbf3034d73214b81c"
                }
            }),
            Context::default(),
        );
        let output = handler(event).await.unwrap();
        assert_eq!(output["status"], "verified");
        assert_eq!(output["valid"], true);
    }
}
