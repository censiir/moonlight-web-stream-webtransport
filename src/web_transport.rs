use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use tokio::{
    spawn,
    sync::{Mutex, mpsc},
};
use tracing::{info, warn};
use wtransport::{Endpoint, Identity, ServerConfig};

/// Channels for one active WebTransport session.
///
/// Lifecycle:
/// 1. Stream handler creates both channel pairs and stores this entry in the session store.
/// 2. When a WT connection arrives with the matching token, the WT task clones
///    `browser_to_ipc_tx` and takes `ipc_to_wt_rx` (replacing it with None), then
///    starts proxying bytes in both directions.
pub struct WtSessionEntry {
    /// WT task sends inbound bytes (browser → IPC) here.
    pub browser_to_ipc_tx: mpsc::Sender<Bytes>,
    /// WT task takes this to receive outbound bytes (IPC → browser) from the stream handler.
    pub ipc_to_wt_rx: Option<mpsc::Receiver<Bytes>>,
}

pub type WtSessionStore = Arc<Mutex<HashMap<String, WtSessionEntry>>>;

/// Application-wide WebTransport state passed to actix-web via Data<>.
#[derive(Clone)]
pub struct WtState {
    /// SHA-256 hash bytes of the self-signed certificate leaf (for serverCertificateHashes).
    pub cert_hash: Vec<u8>,
    /// Session store keyed by hex token.
    pub sessions: WtSessionStore,
}

/// Spawn the WebTransport QUIC server in the background.
///
/// The server binds to `bind_addr` (UDP) and accepts sessions identified by
/// a `?token=<hex>` query parameter in the request path.
pub fn spawn_server(bind_addr: SocketAddr, identity: Identity, sessions: WtSessionStore) {
    spawn(async move {
        if let Err(err) = run_server(bind_addr, identity, sessions).await {
            warn!("[WT]: server error: {err}");
        }
    });
}

async fn run_server(
    bind_addr: SocketAddr,
    identity: Identity,
    sessions: WtSessionStore,
) -> Result<(), anyhow::Error> {
    let config = ServerConfig::builder()
        .with_bind_address(bind_addr)
        .with_identity(identity)
        .build();

    let server = Endpoint::server(config)?;
    info!("[WT]: WebTransport server listening on UDP {bind_addr}");

    loop {
        let incoming = server.accept().await;
        let sessions = sessions.clone();

        spawn(async move {
            if let Err(err) = handle_incoming(incoming, sessions).await {
                warn!("[WT]: session handling error: {err}");
            }
        });
    }
}

async fn handle_incoming(
    incoming: wtransport::endpoint::IncomingSession,
    sessions: WtSessionStore,
) -> Result<(), anyhow::Error> {
    let request = incoming.await?;

    // Parse token from the path query string ("/webtransport?token=<hex>")
    let path = request.path().to_string();
    let token = path
        .split_once('?')
        .and_then(|(_, query)| {
            query.split('&').find_map(|param| {
                let (k, v) = param.split_once('=')?;
                if k == "token" { Some(v.to_string()) } else { None }
            })
        });

    let Some(token) = token else {
        warn!("[WT]: rejecting session – no token in path: {path}");
        request.not_found().await;
        return Ok(());
    };

    // Look up the session and take the receiver channel.
    let (browser_to_ipc_tx, ipc_to_wt_rx): (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>) = {
        let mut store = sessions.lock().await;
        let Some(entry) = store.get_mut(&token) else {
            warn!("[WT]: no session found for token {token}");
            request.not_found().await;
            return Ok(());
        };
        let rx = match entry.ipc_to_wt_rx.take() {
            Some(rx) => rx,
            None => {
                warn!("[WT]: session {token} already has an active WT connection");
                request.forbidden().await;
                return Ok(());
            }
        };
        (entry.browser_to_ipc_tx.clone(), rx)
    };

    let connection = match request.accept().await {
        Ok(c) => c,
        Err(err) => {
            warn!("[WT]: failed to accept session: {err}");
            return Ok(());
        }
    };

    info!("[WT]: accepted session for token {token}");

    // The browser opens a single bidirectional stream after connecting.
    let (mut send, mut recv) = match connection.accept_bi().await {
        Ok(stream) => stream,
        Err(err) => {
            warn!("[WT]: failed to accept bidi stream: {err}");
            return Ok(());
        }
    };

    // Proxy IPC → browser (length-prefixed frames: u32 BE length | payload)
    let send_task = spawn(async move {
        let mut ipc_to_wt_rx = ipc_to_wt_rx;
        while let Some(data) = ipc_to_wt_rx.recv().await {
            let len = data.len() as u32;
            let len_bytes = len.to_be_bytes();
            if send.write_all(&len_bytes).await.is_err() {
                break;
            }
            if send.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    // Proxy browser → IPC (length-prefixed frames: u32 BE length | payload)
    let mut len_buf = [0u8; 4];
    loop {
        if recv.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 4 * 1024 * 1024 {
            warn!("[WT]: invalid frame length {msg_len}, dropping connection");
            break;
        }
        let mut payload = vec![0u8; msg_len];
        if recv.read_exact(&mut payload).await.is_err() {
            break;
        }
        if browser_to_ipc_tx
            .send(Bytes::from(payload))
            .await
            .is_err()
        {
            break;
        }
    }

    send_task.abort();
    info!("[WT]: session for token {token} closed");
    Ok(())
}
