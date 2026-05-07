use std::{
    process::Stdio,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use actix_web::{
    Error, HttpRequest, HttpResponse, get, post, rt as actix_rt,
    web::{Data, Json, Payload},
};
use actix_ws::{Closed, Message, Session};
use bytes::Bytes;
use common::{
    api_bindings::{
        LogMessageType, PostCancelRequest, PostCancelResponse, StreamClientMessage,
        StreamServerMessage,
    },
    ipc::{ServerIpcMessage, StreamerConfig, StreamerIpcMessage, create_child_ipc},
    serialize_json,
};
use log::{debug, error, info, warn};
use tokio::{process::Command, spawn, sync::mpsc, time::sleep};
use tracing::{Level, instrument, span};

use crate::{
    app::{
        App, AppError,
        host::{AppId, HostId},
        user::AuthenticatedUser,
    },
    web_transport::{WtSessionEntry, WtState},
};

/// Host header → authority for [`WebTransport`](https://w3.org/TR/webtransport/) URLs.
///
/// Browsers often resolve `localhost` to IPv6 `::1` for QUIC while our UDP listener uses the
/// IPv4 wildcard (`0.0.0.0`). Coercing loopback names to `127.0.0.1` keeps QUIC and the TLS
/// server certificate SANs aligned.
fn web_transport_authority(host_header: &str) -> String {
    let host_header = host_header.trim();

    if host_header.eq_ignore_ascii_case("localhost") {
        return "127.0.0.1".into();
    }

    // [::1]:port (IPv6 bracketed host)
    if let Some(rest) = host_header.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return host_header.to_string();
        };
        let ip = &rest[..close];
        let after = &rest[close + 1..];
        let port_suffix = match after.strip_prefix(':') {
            Some(port) => format!(":{port}"),
            None => String::new(),
        };
        if ip == "::1" {
            return format!("127.0.0.1{port_suffix}");
        }
        return host_header.to_string();
    }

    // localhost:8080 — pick `:` before a numeric port suffix
    if let Some((before, after)) = host_header.rsplit_once(':')
        && !after.is_empty()
        && after.chars().all(|c| c.is_ascii_digit())
        && !before.contains(':')
        && before.eq_ignore_ascii_case("localhost")
    {
        return format!("127.0.0.1:{after}");
    }

    host_header.to_string()
}

#[get("/host/stream")]
#[instrument(name = "start_host", skip(web_app, wt_state, user, payload), fields(user_id = %user.id()))]
pub async fn start_host(
    web_app: Data<App>,
    wt_state: Data<WtState>,
    mut user: AuthenticatedUser,
    request: HttpRequest,
    payload: Payload,
) -> Result<HttpResponse, Error> {
    let (response, mut session, mut stream) = actix_ws::handle(&request, payload)?;

    let client_unique_id = user.host_unique_id().await?;
    let permissions = user.role().await?.permissions().await?;

    // Derive the WebTransport URL from the incoming request's Host header.
    // The WT QUIC server listens on UDP with the same port number as the HTTP/HTTPS server.
    let wt_url_base = {
        let scheme = if request.connection_info().scheme() == "https" {
            "https"
        } else {
            // WebTransport requires HTTPS scheme even over a locally trusted cert.
            "https"
        };
        let authority = web_transport_authority(request.connection_info().host());
        format!("{scheme}://{authority}")
    };

    // Generate a random session token using openssl's CSPRNG.
    let wt_token = {
        let mut token_bytes = [0u8; 16];
        openssl::rand::rand_bytes(&mut token_bytes)
            .expect("failed to generate random token bytes");
        hex::encode(token_bytes)
    };

    // Register the WebTransport session entry.
    let (browser_to_ipc_tx, mut browser_to_ipc_rx) = mpsc::channel::<Bytes>(64);
    let (ipc_to_wt_tx, ipc_to_wt_rx) = mpsc::channel::<Bytes>(64);
    {
        let mut sessions = wt_state.sessions.lock().await;
        sessions.insert(
            wt_token.clone(),
            WtSessionEntry {
                browser_to_ipc_tx,
                ipc_to_wt_rx: Some(ipc_to_wt_rx),
            },
        );
    }

    let wt_cert_hash = wt_state.cert_hash.clone();
    let wt_url = format!("{wt_url_base}/webtransport?token={wt_token}");

    let web_app = web_app.clone();
    actix_rt::spawn(async move {
        // -- Init and Configure
        let message;
        loop {
            message = match stream.recv().await {
                Some(Ok(Message::Text(text))) => text,
                Some(Ok(Message::Binary(_))) => {
                    return;
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) => {
                    return;
                }
                None => {
                    return;
                }
            };
            break;
        }

        let message = match serde_json::from_str::<StreamClientMessage>(&message) {
            Ok(value) => value,
            Err(_) => {
                return;
            }
        };

        let StreamClientMessage::Init {
            host_id,
            app_id,
            video_frame_queue_size,
            audio_sample_queue_size,
        } = message
        else {
            let _ = session.close(None).await;

            warn!("WebSocket didn't send init as first message, closing it");
            return;
        };

        let host_id = HostId(host_id);
        let app_id = AppId(app_id);

        // -- Collect host data
        let mut host = match user.host(host_id).await {
            Ok(host) => host,
            Err(AppError::HostNotFound) => {
                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because the host was not found"
                            .to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
            Err(err) => {
                warn!("failed to start stream for host {host_id:?} (at host): {err}");

                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because of a server error".to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
        };

        let apps = match host.list_apps(&mut user).await {
            Ok(apps) => apps,
            Err(err) => {
                warn!("failed to start stream for host {host_id:?} (at list_apps): {err}");

                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because of a server error".to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
        };

        let Some(app) = apps.into_iter().find(|app| app.id == app_id) else {
            warn!("failed to start stream for host {host_id:?} because the app couldn't be found!");

            let _ = send_ws_message(
                &mut session,
                StreamServerMessage::DebugLog {
                    message: "Failed to start stream because the app was not found".to_string(),
                    ty: Some(LogMessageType::FatalDescription),
                },
            )
            .await;
            let _ = session.close(None).await;
            return;
        };

        let (address, http_port) = match host.address_port(&mut user).await {
            Ok(address_port) => address_port,
            Err(err) => {
                warn!("failed to start stream for host {host_id:?} (at get address_port): {err}");

                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because of a server error".to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
        };

        let pair_info = match host.pair_info(&mut user).await {
            Ok(pair_info) => pair_info,
            Err(err) => {
                warn!("failed to start stream for host {host_id:?} (at get pair_info): {err}");

                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because the host is not paired"
                            .to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
        };

        // -- Send App info
        let _ = send_ws_message(
            &mut session,
            StreamServerMessage::UpdateApp { app: app.into() },
        )
        .await;

        // -- Starting stage: launch streamer
        let _ = send_ws_message(
            &mut session,
            StreamServerMessage::DebugLog {
                message: "Launching streamer".to_string(),
                ty: None,
            },
        )
        .await;

        // Spawn child
        let (mut child, stdin, stdout) = match Command::new(&web_app.config().streamer_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(mut child) => {
                if let Some(stdin) = child.stdin.take()
                    && let Some(stdout) = child.stdout.take()
                {
                    (child, stdin, stdout)
                } else {
                    error!("[Stream]: streamer process didn't include a stdin or stdout");

                    let _ = send_ws_message(
                        &mut session,
                        StreamServerMessage::DebugLog {
                            message: "Failed to start stream because of a server error".to_string(),
                            ty: Some(LogMessageType::FatalDescription),
                        },
                    )
                    .await;
                    let _ = session.close(None).await;

                    if let Err(err) = child.kill().await {
                        warn!("[Stream]: failed to kill child: {err}");
                    }

                    return;
                }
            }
            Err(err) => {
                error!("[Stream]: failed to spawn streamer process: {err}");

                let _ = send_ws_message(
                    &mut session,
                    StreamServerMessage::DebugLog {
                        message: "Failed to start stream because of a server error".to_string(),
                        ty: Some(LogMessageType::FatalDescription),
                    },
                )
                .await;
                let _ = session.close(None).await;
                return;
            }
        };

        // Create ipc
        static CHILD_COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = CHILD_COUNTER.fetch_add(1, Ordering::Relaxed);
        let span = span!(Level::INFO, "ipc", child_id = id);

        let (mut ipc_sender, mut ipc_receiver) = create_child_ipc::<
            ServerIpcMessage,
            StreamerIpcMessage,
        >(span, stdin, stdout, child.stderr.take())
        .await;

        // Redirect ipc message into ws / WebTransport
        spawn({
            let mut ipc_sender = ipc_sender.clone();
            let wt_url = wt_url.clone();
            let wt_cert_hash = wt_cert_hash.clone();
            async move {
                let mut warned_closed = false;
                while let Some(message) = ipc_receiver.recv().await {
                    match message {
                        StreamerIpcMessage::WebSocket(mut message) => {
                            // Inject WebTransport URL and cert hash into the Setup message.
                            if let StreamServerMessage::Setup {
                                ref mut web_transport_url,
                                ref mut web_transport_cert_hash,
                                ..
                            } = message
                            {
                                *web_transport_url = Some(wt_url.clone());
                                *web_transport_cert_hash =
                                    Some(wt_cert_hash.clone());
                            }

                            if let Err(Closed) = send_ws_message(&mut session, message).await
                                && !warned_closed
                            {
                                warn!(
                                    "[Ipc]: Tried to send a ws message (text) but the socket is already closed"
                                );
                                ipc_sender.send(ServerIpcMessage::Stop).await;
                                warned_closed = true;
                            }
                        }
                        StreamerIpcMessage::WebSocketTransport(data) => {
                            if let Err(Closed) = session.binary(data).await
                                && !warned_closed
                            {
                                warn!(
                                    "[Ipc]: Tried to send a ws message (binary) but the socket is already closed"
                                );
                                ipc_sender.send(ServerIpcMessage::Stop).await;
                                warned_closed = true;
                            }
                        }
                        StreamerIpcMessage::WebTransportTransport(data) => {
                            // Forward to the WebTransport bidi stream via the channel.
                            if ipc_to_wt_tx.send(data).await.is_err() {
                                debug!("[Ipc]: WebTransport send channel closed");
                            }
                        }
                        StreamerIpcMessage::Stop => {
                            debug!("[Ipc]: ipc receiver stopped by streamer");
                            break;
                        }
                    }
                }
                info!("[Ipc]: ipc receiver is closed");

                // Wait for the child to shutdown
                sleep(Duration::from_secs(10)).await;

                // close the websocket when the streamer crashed / disconnected / whatever
                if let Err(err) = session.close(None).await {
                    warn!("failed to close streamer web socket: {err}");
                }

                // kill the streamer
                if let Err(err) = child.kill().await {
                    warn!("failed to kill streamer child: {err}");
                }
            }
        });

        // Forward browser→streamer WebTransport bytes to the IPC.
        spawn({
            let mut ipc_sender = ipc_sender.clone();
            async move {
                while let Some(data) = browser_to_ipc_rx.recv().await {
                    ipc_sender
                        .send(ServerIpcMessage::WebTransportTransport(data))
                        .await;
                }
            }
        });

        // Send init into ipc
        ipc_sender
            .send(ServerIpcMessage::Init {
                config: StreamerConfig {
                    webrtc: web_app.config().webrtc.clone(),
                    log_level: web_app.config().log.level_filter,
                },
                host_address: address,
                host_http_port: http_port,
                client_unique_id: Some(client_unique_id),
                client_private_key: pair_info.client_private_key,
                client_certificate: pair_info.client_certificate,
                server_certificate: pair_info.server_certificate,
                app_id: app_id.0,
                video_frame_queue_size,
                audio_sample_queue_size,
                permissions,
            })
            .await;

        // Redirect ws message into ipc
        while let Some(Ok(message)) = stream.recv().await {
            match message {
                Message::Text(text) => {
                    let Ok(message) = serde_json::from_str::<StreamClientMessage>(&text) else {
                        warn!("[Stream]: failed to deserialize from json");
                        return;
                    };

                    ipc_sender.send(ServerIpcMessage::WebSocket(message)).await;
                }
                Message::Binary(binary) => {
                    ipc_sender
                        .send(ServerIpcMessage::WebSocketTransport(binary))
                        .await;
                }
                _ => {}
            }
        }
    });

    Ok(response)
}

async fn send_ws_message(sender: &mut Session, message: StreamServerMessage) -> Result<(), Closed> {
    let Some(json) = serialize_json(&message) else {
        return Ok(());
    };

    sender.text(json).await
}

#[post("/host/cancel")]
pub async fn cancel_host(
    mut user: AuthenticatedUser,
    Json(request): Json<PostCancelRequest>,
) -> Result<Json<PostCancelResponse>, AppError> {
    let host_id = HostId(request.host_id);

    let mut host = user.host(host_id).await?;

    host.cancel_app(&mut user).await?;

    Ok(Json(PostCancelResponse { success: true }))
}
