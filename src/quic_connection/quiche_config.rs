use std::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  path::Path,
  sync::LazyLock,
};

use lits::{bytes, duration};

use crate::mt_connections::MAX_UDP_PACKET_FRAME_SIZE;

// quiche 把 DATAGRAM 帧长度固定编码为 2 字节 varint，单帧上限 16383；
// 超过即 BufferTooShort，且 quiche 不做自动分片。
// 该值同时作为 mTCP 帧（QUIC 包）长度上限，需与 quiche 配置一致。
pub const MAX_DATAGRAM_SIZE: usize = bytes!("16 KiB") as usize - 1;

// UDP 旁路路径的 QUIC 包上限。外层 UDP payload 的 1452-byte IPv6 MTU
// 预算还要扣掉 MtConnectionsId 路由头；真正传给 quiche 的是 1436。
pub const MAX_UDP_DATAGRAM_SIZE: usize = MAX_UDP_PACKET_FRAME_SIZE;

/// Receive capacity for incoming QUIC DATAGRAM frames. Kept generous so bursts
/// already delivered over the network are not dropped awaiting poll drain.
pub const QUIC_DATAGRAM_QUEUE_CAPACITY: usize = 1024;

/// Outbound QUIC DATAGRAM queue capacity on the QomT UDP bypass. Kept tight so
/// throttled UDP paths cannot accumulate megabytes of FIFO bufferbloat; any
/// excess packets spill onto the reliable mTCP lane instead of queueing here.
pub const QUIC_DATAGRAM_SEND_QUEUE_CAPACITY: usize = 32;

/// The UDP bypass is actively kept alive by QUIC PING frames. If no packet is
/// received for this long, quiche closes the path and the QomT supervisor can
/// establish a new UDP QUIC connection. quiche may raise the effective value
/// to at least three PTOs on unusually high-latency paths.
pub const QOMT_UDP_IDLE_TIMEOUT: std::time::Duration = duration!("15s");
pub const QOMT_UDP_STREAM_ALPN: &[u8] = b"p2p-s";

pub const MAX_DATA_BUFFER_SIZE_PER_STREAM: u64 = bytes!("64 MiB");
pub const MAX_DATA_BUFFER_SIZE: u64 = MAX_DATA_BUFFER_SIZE_PER_STREAM * 8;

pub static UNSPECIFIED_SOCKET_ADDRESS: LazyLock<SocketAddr> =
  LazyLock::new(|| SocketAddr::from((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)));

fn create_common_quiche_config(pem_path: impl AsRef<Path>) -> quiche::Result<quiche::Config> {
  let pem_path = pem_path.as_ref().to_str().unwrap();

  let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;

  config.set_application_protos(&[b"p2p"])?;
  // The main QUIC-over-mTCP connection is long-lived. The UDP-specific
  // builder below overrides this with a short, actively kept-alive timeout so
  // quiche can classify a blackholed branch and trigger its supervisor.
  config.set_max_idle_timeout(duration!("1h").as_millis() as u64);
  config.set_initial_max_data(MAX_DATA_BUFFER_SIZE);
  config.set_initial_max_stream_data_bidi_local(MAX_DATA_BUFFER_SIZE_PER_STREAM);
  config.set_initial_max_stream_data_bidi_remote(MAX_DATA_BUFFER_SIZE_PER_STREAM);
  config.set_initial_max_stream_data_uni(MAX_DATA_BUFFER_SIZE_PER_STREAM);
  // 流上限取足够大的有限值：1024 曾在 DNS 故障的重试风暴中被打满（StreamLimit），
  // 而 u64::MAX 会让握手以 InvalidTransportParam 失败。
  config.set_initial_max_streams_bidi(65536);
  config.set_initial_max_streams_uni(65536);
  config.set_disable_active_migration(true);

  config.load_cert_chain_from_pem_file(pem_path)?;
  config.load_priv_key_from_pem_file(pem_path)?;
  config.load_verify_locations_from_file(pem_path)?;
  config.verify_peer(true);

  Ok(config)
}

pub fn create_quiche_config(pem_path: impl AsRef<Path>) -> quiche::Result<quiche::Config> {
  let mut config = create_common_quiche_config(pem_path)?;

  // Keep the main connection's rolling receive windows aligned with its
  // initial limits. quiche's defaults (24 MiB per connection and 16 MiB per
  // stream) delay MAX_DATA until the 512 MiB initial allowance is almost
  // exhausted. A small amount of unread data across many concurrent streams
  // can then prevent the update threshold from ever being reached and stall
  // every stream on this long-lived QomT connection.
  config.set_max_connection_window(MAX_DATA_BUFFER_SIZE);
  config.set_max_stream_window(MAX_DATA_BUFFER_SIZE_PER_STREAM);
  config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
  config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
  // 主连接使用 fork 的 BBRv2（gcongestion 移植版）。其带宽估计与 cwnd 模型
  // 由 QUIC 层维护；发送节奏仍交由底层内核 TCP BBR 控制（见下方
  // enable_pacing(false)），BBRv2 的 pacing rate 只参与 cwnd/发送量计算。
  config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
  // QomT is carried by TCP, whose kernel congestion control already paces
  // writes. QUIC pacing here would throttle the same bytes a second time and
  // prevent the main QomT connection from filling mTCP's parallel underlying
  // TCP connections.
  config.enable_pacing(false);
  // Under reliable mTCP transport, one stalling TCP path can hold an unacked
  // packet at the head of quiche's sent queue for up to TCP_USER_TIMEOUT while
  // other healthy paths keep sending thousands of packets per second. Disable
  // quiche 0.30+'s 22,000-packet cap so a single stalling path cannot tear
  // down the entire QomT tunnel with ProtocolViolation.
  config.set_max_outstanding_sent_packets(None);

  Ok(config)
}

/// UDP 旁路路径的 quiche 配置：共享证书、ALPN 与流控参数，与主连接一致使用
/// BBRv2 拥塞控制，保留真实 UDP 所需的 QUIC pacing，并把包大小限制到外层帧的
/// MTU 预算内。
pub fn create_udp_quiche_config(pem_path: impl AsRef<Path>) -> quiche::Result<quiche::Config> {
  let mut config = create_common_quiche_config(pem_path)?;

  config.set_application_protos(&[QOMT_UDP_STREAM_ALPN, b"p2p"])?;
  config.set_max_idle_timeout(QOMT_UDP_IDLE_TIMEOUT.as_millis() as u64);
  config.set_max_recv_udp_payload_size(MAX_UDP_DATAGRAM_SIZE);
  config.set_max_send_udp_payload_size(MAX_UDP_DATAGRAM_SIZE);
  config.enable_dgram(
    true,
    QUIC_DATAGRAM_QUEUE_CAPACITY,
    QUIC_DATAGRAM_SEND_QUEUE_CAPACITY,
  );
  config.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
  config.enable_pacing(true);

  Ok(config)
}
