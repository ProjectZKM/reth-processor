use crate::state::State;
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use eyre::eyre;
use host_executor::ExecutionHooks;
use reqwest::StatusCode;
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};
use tracing::{error, info};
use zkm_sdk::{HashableKey, ZKMVerifyingKey};

/// Time until a report that the API refused is sent again.
const REFUSED_RETRY: Duration = Duration::from_secs(3600);

#[derive(Clone)]
pub struct EthProofsClient {
    cluster_id: u64,
    endpoint: String,
    api_token: String,
    client: ClientWithMiddleware,
    state: Option<Arc<State>>,
}

impl EthProofsClient {
    pub fn new(cluster_id: u64, endpoint: String, api_token: String) -> Self {
        let retry_policy = ExponentialBackoff::builder().build_with_max_retries(3);
        let client = ClientBuilder::new(
            reqwest::Client::builder().timeout(Duration::from_secs(60)).build().unwrap(),
        )
        .with(RetryTransientMiddleware::new_with_policy(retry_policy))
        .build();

        Self { cluster_id, endpoint, api_token, client, state: None }
    }

    pub fn with_state(mut self, state: Arc<State>) -> Self {
        self.state = Some(state);
        self
    }

    /// Sends the pending reports, the oldest first.
    ///
    /// A report that the API refuses for what it holds stays pending, but steps aside for
    /// [`REFUSED_RETRY`], so that the reports after it are sent. After any other failure the
    /// same report is sent again: an outage or a wrong token stops them all alike.
    pub fn start_reporter(&self) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let Some(state) = &this.state else {
                return;
            };
            let mut held: HashMap<u64, Instant> = HashMap::new();
            loop {
                held.retain(|_, since| since.elapsed() < REFUSED_RETRY);
                match state.pending(|block| held.contains_key(&block)) {
                    Ok(Some((block, payload))) => {
                        if this.report(state, block, &payload).await {
                            held.insert(block, Instant::now());
                        }
                    }
                    Ok(None) => {}
                    Err(err) => error!(%err, "reading persistent reporting outbox failed"),
                }
                tokio::select! {
                    _ = state.report_ready() => {},
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {},
                }
            }
        })
    }

    /// Sends one report and acknowledges it when the API has it. Returns whether the API
    /// refused this report, as opposed to failing in a way that is not about the report.
    async fn report(&self, state: &State, block: u64, payload: &serde_json::Value) -> bool {
        let result = self
            .client
            .post(format!("{}/proofs/proved", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .json(payload)
            .send()
            .await;
        let status = match result {
            Ok(response) => response.status(),
            Err(err) => {
                error!(block, %err, "EthProofs report remains pending");
                return false;
            }
        };
        let duplicate = status == StatusCode::CONFLICT;
        if duplicate {
            match self.already_published(block, payload).await {
                Ok(true) => {}
                Ok(false) => {
                    error!(block, "conflicting API proof differs; report remains pending");
                    return true;
                }
                Err(err) => {
                    error!(block, %err, "duplicate proof lookup failed; report remains pending");
                    return true;
                }
            }
        } else if !status.is_success() {
            error!(block, %status, "EthProofs report remains pending");
            return matches!(
                status,
                StatusCode::BAD_REQUEST |
                    StatusCode::PAYLOAD_TOO_LARGE |
                    StatusCode::UNPROCESSABLE_ENTITY
            );
        }
        match state.acknowledge(block) {
            Ok(()) => info!(block, duplicate, "durable EthProofs report acknowledged"),
            Err(err) => {
                error!(block, %err, "report accepted but acknowledgment persistence failed")
            }
        }
        false
    }

    /// A lost local acknowledgment can turn a successful retry into HTTP 409.
    /// Only accept it after checking the cluster, block, and exact published bytes.
    async fn already_published(
        &self,
        block: u64,
        payload: &serde_json::Value,
    ) -> eyre::Result<bool> {
        let rows: serde_json::Value = self
            .client
            .get(format!("{}/proofs?block={block}&limit=100", self.endpoint))
            .header("Authorization", format!("Bearer {}", self.api_token))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let expected = STANDARD
            .decode(payload["proof"].as_str().ok_or_else(|| eyre!("missing proof bytes"))?)?;
        let proofs = rows["proofs"].as_array().ok_or_else(|| eyre!("invalid proof listing"))?;
        for proof in proofs {
            if proof["block_number"].as_u64() != Some(block) ||
                proof["proof_status"].as_str() != Some("proved") ||
                proof["cluster_version"]["cluster"]["index"].as_u64() != Some(self.cluster_id)
            {
                continue;
            }
            let id = match &proof["proof_id"] {
                serde_json::Value::Number(id) => id.to_string(),
                serde_json::Value::String(id) => id.clone(),
                _ => continue,
            };
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                continue;
            }
            let published = self
                .client
                .get(format!("{}/proofs/download/{id}", self.endpoint))
                .header("Authorization", format!("Bearer {}", self.api_token))
                .send()
                .await?
                .error_for_status()?
                .bytes()
                .await?;
            if published.as_ref() == expected.as_slice() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub async fn queued(&self, block_number: u64) {
        let json = serde_json::json!({
            "block_number": block_number,
            "cluster_id": self.cluster_id,
        });

        let this = self.clone();

        // Spawn another task to avoid retries to impact block execution
        tokio::spawn(async move {
            let response = this
                .client
                .post(format!("{}/proofs/queued", this.endpoint))
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", this.api_token))
                .json(&json)
                .send()
                .await
                .map_err(|e| eyre!(e))
                .and_then(|r| r.error_for_status().map_err(|e| eyre!(e)));

            if let Err(err) = response {
                error!("Failed to report proof queuing: {}", err)
            }
        });
    }

    pub async fn proving(&self, block_number: u64) {
        let json = serde_json::json!({
            "block_number": block_number,
            "cluster_id": self.cluster_id,
        });
        let this = self.clone();

        // Spawn another task to avoid retries to impact block execution
        tokio::spawn(async move {
            let response = this
                .client
                .post(format!("{}/proofs/proving", this.endpoint))
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", this.api_token))
                .json(&json)
                .send()
                .await
                .map_err(|e| eyre!(e))
                .and_then(|r| r.error_for_status().map_err(|e| eyre!(e)));

            if let Err(err) = response {
                error!("Failed to report proof proving: {}", err)
            }
        });
    }

    pub async fn proved(
        &self,
        proof_bytes: &[u8],
        block_number: u64,
        cycles: u64,
        elapsed: f32,
        vk: &ZKMVerifyingKey,
    ) {
        let json = serde_json::json!({
            "proof": STANDARD.encode(proof_bytes),
            "block_number": block_number,
            "proving_cycles": cycles,
            "proving_time": (elapsed * 1000.0) as u64,
            "verifier_id": vk.bytes32(),
            "cluster_id": self.cluster_id,
        });

        let this = self.clone();

        // Spawn another task to avoid retries to impact block execution
        tokio::spawn(async move {
            // Submit proof to the API

            let response = this
                .client
                .post(format!("{}/proofs/proved", this.endpoint))
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", this.api_token))
                .json(&json)
                .send()
                .await
                .map_err(|e| eyre!(e))
                .and_then(|r| r.error_for_status().map_err(|e| eyre!(e)));

            match response {
                Ok(_) => info!(
                    "Reported proved block {} to eth-proofs: {} cycles, {:.1} s",
                    block_number, cycles, elapsed
                ),
                Err(err) => error!("Failed to report proof proved: {}", err),
            }
        });
    }
}

impl ExecutionHooks for EthProofsClient {
    async fn on_execution_start(&self, block_number: u64) -> eyre::Result<()> {
        #[cfg(not(feature = "test"))]
        self.queued(block_number).await;

        Ok(())
    }

    async fn on_proving_start(&self, block_number: u64) -> eyre::Result<()> {
        #[cfg(not(feature = "test"))]
        self.proving(block_number).await;

        Ok(())
    }

    async fn on_proving_end(
        &self,
        block_number: u64,
        proof_bytes: &[u8],
        _public_values_bytes: &[u8],
        zkm_version: &str,
        vk: &ZKMVerifyingKey,
        cycles: u64,
        proving_duration: Duration,
    ) -> eyre::Result<()> {
        if let Some(state) = &self.state {
            let payload = serde_json::json!({
                "proof": STANDARD.encode(proof_bytes), "block_number": block_number,
                "proving_cycles": cycles, "proving_time": proving_duration.as_millis() as u64,
                "verifier_id": vk.bytes32(), "cluster_id": self.cluster_id,
            });
            // Commit the output and its retryable report before the cursor advances.
            state.commit(block_number, proof_bytes, _public_values_bytes, payload)?;
        } else {
            #[cfg(not(feature = "test"))]
            self.proved(proof_bytes, block_number, cycles, proving_duration.as_secs_f32(), vk)
                .await;
        }
        crate::fleet_report::write(block_number, zkm_version, cycles, proving_duration, true);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Identity;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn duplicate_lookup_requires_the_same_cluster_block_and_bytes() {
        for (cluster, block, bytes, expected) in [
            (8, 10, b"proof".as_slice(), true),
            (9, 10, b"proof".as_slice(), false),
            (8, 11, b"proof".as_slice(), false),
            (8, 10, b"different".as_slice(), false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = EthProofsClient::new(
                8,
                format!("http://{}", listener.local_addr().unwrap()),
                "test".into(),
            );
            let server = tokio::spawn(async move {
                let listing = serde_json::json!({"proofs":[{
                    "block_number":block,"proof_status":"proved","proof_id":123,
                    "cluster_version":{"cluster":{"index":cluster}}
                }]})
                .to_string();
                let count = if cluster == 8 && block == 10 { 2 } else { 1 };
                for i in 0..count {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut request = vec![0; 4096];
                    let n = socket.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..n]);
                    assert!(request.starts_with(if i == 0 {
                        "GET /proofs?block=10&limit=100 "
                    } else {
                        "GET /proofs/download/123 "
                    }));
                    let body = if i == 0 { listing.as_bytes() } else { bytes };
                    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                    socket.write_all(body).await.unwrap();
                }
            });
            let actual = tokio::time::timeout(
                Duration::from_secs(5),
                client
                    .already_published(10, &serde_json::json!({"proof":STANDARD.encode(b"proof")})),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(actual, expected);
            server.await.unwrap();
        }
    }

    /// The head and the body of one request.
    async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
        let mut request = Vec::new();
        loop {
            let mut bytes = [0; 2048];
            let n = socket.read(&mut bytes).await.unwrap();
            assert!(n > 0);
            request.extend_from_slice(&bytes[..n]);
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
                let body = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |length| length.parse::<usize>().unwrap());
                if request.len() >= end + 4 + body {
                    return String::from_utf8(request).unwrap();
                }
            }
        }
    }

    /// The API calls block 10 a duplicate and then refuses the lookup, and block 11 invalid.
    /// Block 12 is sent all the same, and the two refused reports stay pending.
    #[tokio::test]
    async fn a_refused_report_does_not_hold_up_the_next_ones() {
        let root = tempfile::tempdir().unwrap();
        let identity = Identity {
            namespace: "test".into(),
            tenant: "ethproofs".into(),
            chain_id: 1,
            cluster_id: 8,
            elf_id: "elf".into(),
            interval: 1,
            residue: 0,
        };
        let state = Arc::new(State::open(root.path(), identity, Some(10)).unwrap());
        for block in 10..13 {
            let report = serde_json::json!({"block_number": block, "proof": ""});
            state.commit(block, b"proof", b"values", report).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let client = EthProofsClient::new(8, endpoint, "test".into()).with_state(state.clone());
        let reporter = client.start_reporter();
        for (start, body, status) in [
            ("POST /proofs/proved ", "\"block_number\":10", "409 Conflict"),
            ("GET /proofs?block=10&", "", "400 Bad Request"),
            ("POST /proofs/proved ", "\"block_number\":11", "400 Bad Request"),
            ("POST /proofs/proved ", "\"block_number\":12", "200 OK"),
        ] {
            let (mut socket, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let request = read_request(&mut socket).await;
            assert!(request.starts_with(start) && request.contains(body), "{request}");
            let answer =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            socket.write_all(answer.as_bytes()).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while state.pending_count().unwrap() != 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(state.pending(|_| false).unwrap().unwrap().0, 10);
        assert_eq!(state.pending(|block| block == 10).unwrap().unwrap().0, 11);
        reporter.abort();
    }

    #[tokio::test]
    async fn report_is_retained_until_http_success() {
        let root = tempfile::tempdir().unwrap();
        let state = Arc::new(
            State::open(
                root.path(),
                Identity {
                    namespace: "test".into(),
                    tenant: "ethproofs".into(),
                    chain_id: 1,
                    cluster_id: 8,
                    elf_id: "elf".into(),
                    interval: 1,
                    residue: 0,
                },
                Some(10),
            )
            .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = EthProofsClient::new(
            8,
            format!("http://{}", listener.local_addr().unwrap()),
            "test".into(),
        )
        .with_state(state.clone());
        let reporter = client.start_reporter();
        // Let the reporter enter its idle wait, then commit a new output.
        tokio::time::sleep(Duration::from_millis(50)).await;
        state.commit(10, b"proof", b"values", serde_json::json!({"block_number":10})).unwrap();
        for status in ["401 Unauthorized", "200 OK"] {
            let timeout = if status.starts_with("401") { 1 } else { 10 };
            let (mut socket, _) =
                tokio::time::timeout(Duration::from_secs(timeout), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            let request = read_request(&mut socket).await;
            assert!(request.starts_with("POST /proofs/proved"));
            assert_eq!(state.pending_count().unwrap(), 1);
            socket
                .write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while state.pending_count().unwrap() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        reporter.abort();
        let _ = reporter.await;
        drop(client);
        drop(state);
        let restored = State::open(
            root.path(),
            Identity {
                namespace: "test".into(),
                tenant: "ethproofs".into(),
                chain_id: 1,
                cluster_id: 8,
                elf_id: "elf".into(),
                interval: 1,
                residue: 0,
            },
            None,
        )
        .unwrap();
        assert_eq!(restored.pending_count().unwrap(), 0);
    }
}
