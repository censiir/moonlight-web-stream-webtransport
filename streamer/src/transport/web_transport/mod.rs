use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    api_bindings::{StreamClientMessage, StreamerStatsUpdate, TransportChannelId},
    ipc::{ServerIpcMessage, StreamerIpcMessage},
};
use log::{trace, warn};
use moonlight_common::stream::{
    audio::{AudioConfig, OpusMultistreamConfig},
    video::{DecodeResult, FrameType, VideoDecodeUnit, VideoSetup},
};
use tokio::{
    spawn,
    sync::{
        Mutex,
        mpsc::{Receiver, Sender, channel},
    },
    time::sleep,
};

use crate::{
    buffer::ByteBuffer,
    transport::{
        InboundPacket, OutboundPacket, TransportChannel, TransportError, TransportEvent,
        TransportEvents, TransportSender,
    },
};

pub async fn new() -> Result<
    (
        WebTransportTransportSender,
        WebTransportTransportEvents,
    ),
    anyhow::Error,
> {
    let (event_sender, event_receiver) = channel::<TransportEvent>(20);

    let sender = WebTransportTransportSender {
        event_sender,
        rtt: Arc::new(Mutex::new((Instant::now(), 0))),
        needs_idr: AtomicBool::new(false),
    };

    recv_rtt(sender.rtt.clone(), sender.event_sender.clone(), 0).await;

    Ok((sender, WebTransportTransportEvents { event_receiver }))
}

pub struct WebTransportTransportEvents {
    event_receiver: Receiver<TransportEvent>,
}

#[async_trait]
impl TransportEvents for WebTransportTransportEvents {
    async fn poll_event(&mut self) -> Result<TransportEvent, TransportError> {
        trace!("Polling WebTransportEvents");
        self.event_receiver
            .recv()
            .await
            .ok_or(TransportError::Closed)
    }
}

pub struct WebTransportTransportSender {
    event_sender: Sender<TransportEvent>,
    /// Time when it was sent, sequence_number
    rtt: Arc<Mutex<(Instant, u16)>>,
    needs_idr: AtomicBool,
}

async fn send_packet(
    event_sender: &Sender<TransportEvent>,
    packet: OutboundPacket,
) -> Result<(), TransportError> {
    let mut new_buffer = Vec::new();

    let (id, mut range) = match packet.serialize(&mut new_buffer) {
        Some(packet) => packet,
        None => {
            warn!("Failed to serialize packet: {packet:?}");
            return Ok(());
        }
    };

    if range.start == 0 {
        new_buffer.resize(range.end - range.start + 1, 0);
        new_buffer.copy_within(range.clone(), range.start + 1);
        range.start += 1;
    }
    new_buffer[range.start - 1] = id.0;

    if event_sender
        .send(TransportEvent::SendIpc(
            StreamerIpcMessage::WebTransportTransport(Bytes::from(new_buffer)),
        ))
        .await
        .is_err()
    {
        return Err(TransportError::Closed);
    }

    Ok(())
}

async fn recv_rtt(
    rtt_mutex: Arc<Mutex<(Instant, u16)>>,
    event_sender: Sender<TransportEvent>,
    recv_sequence_number: u16,
) {
    let (send, mut sequence_number) = {
        let rtt = rtt_mutex.lock().await;
        *rtt
    };

    let now = Instant::now();
    if recv_sequence_number != sequence_number {
        warn!(
            "Expected rtt packet with sequence_number {sequence_number} but got {recv_sequence_number}"
        );
    }

    let rtt = now - send;

    if let Err(err) = send_packet(
        &event_sender,
        OutboundPacket::Stats(StreamerStatsUpdate::BrowserRtt {
            rtt_ms: rtt.as_secs_f64() * 1000.0,
        }),
    )
    .await
    {
        warn!("Failed to send rtt stats update for WebTransport: {err}");
    }

    sleep(Duration::from_millis(200)).await;

    sequence_number += 1;
    {
        let mut rtt = rtt_mutex.lock().await;
        *rtt = (Instant::now(), sequence_number);
    }

    if let Err(err) = send_packet(&event_sender, OutboundPacket::Rtt { sequence_number }).await {
        warn!("Failed to send WebTransport rtt packet with sequence number {sequence_number}: {err}");
    }
}

#[async_trait]
impl TransportSender for WebTransportTransportSender {
    async fn setup_video(&self, _setup: VideoSetup) -> i32 {
        0
    }

    async fn send_video_unit<'a>(
        &'a self,
        unit: VideoDecodeUnit<&'a [u8]>,
    ) -> Result<DecodeResult, TransportError> {
        let mut new_buffer = vec![0; 5];

        let mut byte_buffer = ByteBuffer::new(new_buffer.as_mut_slice());
        byte_buffer.put_u8(TransportChannelId::HOST_VIDEO);
        byte_buffer.put_u8(match unit.frame_type {
            FrameType::Idr => 1,
            FrameType::PFrame => 0,
        });
        byte_buffer.put_u8(0);
        byte_buffer.put_u32(unit.timestamp.as_micros() as u32);

        for buffer in &unit.buffers {
            new_buffer.extend_from_slice(buffer.data);
        }

        if self
            .event_sender
            .send(TransportEvent::SendIpc(
                StreamerIpcMessage::WebTransportTransport(Bytes::from(new_buffer)),
            ))
            .await
            .is_err()
        {
            return Err(TransportError::Closed);
        }

        if self
            .needs_idr
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::Relaxed)
            .is_ok()
        {
            return Ok(DecodeResult::NeedIdr);
        }

        Ok(DecodeResult::Ok)
    }

    async fn setup_audio(
        &self,
        _audio_config: AudioConfig,
        _stream_config: OpusMultistreamConfig,
    ) -> i32 {
        0
    }

    async fn send_audio_sample(&self, data: &[u8]) -> Result<(), TransportError> {
        let mut new_buffer = vec![0];

        let mut byte_buffer = ByteBuffer::new(new_buffer.as_mut_slice());
        byte_buffer.put_u8(TransportChannelId::HOST_AUDIO);

        new_buffer.extend_from_slice(data);

        if self
            .event_sender
            .send(TransportEvent::SendIpc(
                StreamerIpcMessage::WebTransportTransport(Bytes::from(new_buffer)),
            ))
            .await
            .is_err()
        {
            return Err(TransportError::Closed);
        }

        Ok(())
    }

    async fn send(&self, packet: OutboundPacket) -> Result<(), TransportError> {
        send_packet(&self.event_sender, packet).await
    }

    async fn on_ipc_message(&self, message: ServerIpcMessage) -> Result<(), TransportError> {
        match message {
            ServerIpcMessage::WebTransportTransport(message) => {
                if message.is_empty() {
                    warn!("Empty WebTransport packet received!");
                    return Ok(());
                }

                let channel_id = message[0];

                let Some(packet) =
                    InboundPacket::deserialize(TransportChannel(channel_id), &message[1..])
                else {
                    warn!("Failed to receive WebTransport packet on channel {channel_id}");
                    return Ok(());
                };

                if let InboundPacket::RequestVideoIdr = packet {
                    self.needs_idr.store(true, Ordering::Release);
                }

                if let InboundPacket::Rtt { sequence_number } = packet {
                    spawn(recv_rtt(
                        self.rtt.clone(),
                        self.event_sender.clone(),
                        sequence_number,
                    ));
                }

                if self
                    .event_sender
                    .send(TransportEvent::RecvPacket(packet))
                    .await
                    .is_err()
                {
                    return Err(TransportError::Closed);
                }
            }
            #[allow(clippy::collapsible_match)]
            ServerIpcMessage::WebSocket(StreamClientMessage::StartStream { settings }) => {
                if self
                    .event_sender
                    .send(TransportEvent::StartStream { settings })
                    .await
                    .is_err()
                {
                    warn!("Failed to send start stream event");
                    return Err(TransportError::Closed);
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn on_setup_complete(&self) {}

    async fn close(&self) -> Result<(), TransportError> {
        Ok(())
    }
}
