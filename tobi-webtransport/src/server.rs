// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! WebTransport サーバー側実装
//!
//! tobi_quic + shiguredo_http3 (Sans I/O) を使い WebTransport セッションを受け付ける。
//! draft-ietf-webtrans-http3 の draft-02 / 07 / 14 / 15 / 16 / 17 に対応する。
//! draft-15 と 16 は同じ SETTINGS コードポイントを使うため、15 として扱う。
//! ドラフト判定は `Settings::webtransport_draft_pattern()`、CONNECT 拒否は `WtSessionRequest::reject()` を利用する。

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};

use shiguredo_http3::webtransport::Datagram;
use shiguredo_http3::webtransport::FlowControlLimits;
use shiguredo_http3::webtransport::capsule::Capsule;
use shiguredo_http3::webtransport::connect::DraftVersion;
use shiguredo_http3::webtransport::connect::{ConnectRequest, ConnectResponse};
use shiguredo_http3::webtransport::error::{ApplicationErrorCode, ErrorCode as WtErrorCode};
use shiguredo_http3::webtransport::stream::{
    ClassifiedUniStream, StreamHeader, StreamHeaderDecodeError, classify_uni_stream_checked,
};
use shiguredo_http3::{
    ErrorCode as H3ErrorCode, Event, ServerConnection, Setting, Settings as H3Settings,
    SettingsPayload, VarInt, WebTransportEvent,
};
use tobi_quic::connection::Connection;
use tobi_quic::stream::{ReceiveStream, SendOperation, SendStream};
use tokio::sync::Notify;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

#[path = "server/flow_control.rs"]
mod flow_control;
#[path = "server/lifecycle.rs"]
mod lifecycle;

use flow_control::SessionFlowControl;
use lifecycle::{SessionLifecycle, StreamDirections};

// ---------------------------------------------------------------------------
// エラー型
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Error {
    /// セッションが異常終了した
    ///
    /// `WT_CLOSE_SESSION` の 0 以外のアプリケーションエラーコード、
    /// CONNECT のリセット・プロトコル違反・終了書き込み失敗、または
    /// QUIC ドライバーの停止などを区別する。
    /// (draft-ietf-webtrans-http3-15 Section 6)
    SessionAborted(SessionAbort),
    /// QUIC 層のエラー
    ///
    /// 接続の終了理由を種別のまま保持する。正常終了と異常終了の区別に使う。
    Quic(tobi_quic::Error),
    /// QUIC トランスポートエラー
    Transport(String),
    /// HTTP/3 プロトコルエラー
    Http3(shiguredo_http3::Error),
    /// 接続がクローズ済み
    ConnectionClosed,
    /// セッションが終了した
    ///
    /// 正常終了を開始した後にセッションの操作を行うと返る。異常終了は
    /// [`Error::SessionAborted`] で区別する。
    SessionClosed,
    /// ストリームがクローズ済み
    StreamClosed,
    /// 無効な状態
    InvalidState(String),
    /// 内部エラー
    Internal(String),
}

impl Error {
    fn transport(e: impl std::fmt::Display) -> Self {
        Self::Transport(e.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SessionAborted(abort) => match abort {
                SessionAbort::ConnectStreamReset { error_code } => {
                    write!(f, "session aborted by CONNECT stream reset ({error_code})")
                }
                SessionAbort::SessionError {
                    error_code,
                    message,
                } => write!(f, "session aborted with code {error_code}: {message}"),
                SessionAbort::ProtocolViolation { message } => {
                    write!(f, "session aborted by protocol violation: {message}")
                }
                SessionAbort::DriverStopped => {
                    write!(f, "QUIC driver stopped without a close reason")
                }
                SessionAbort::ConnectCloseTimeout => write!(f, "timed out sending CONNECT close"),
            },
            Self::Quic(e) => write!(f, "quic error: {e}"),
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Http3(e) => write!(f, "http3 error: {e}"),
            Self::ConnectionClosed => write!(f, "connection closed"),
            Self::SessionClosed => write!(f, "session closed"),
            Self::StreamClosed => write!(f, "stream closed"),
            Self::InvalidState(msg) => write!(f, "invalid state: {msg}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<shiguredo_http3::Error> for Error {
    fn from(e: shiguredo_http3::Error) -> Self {
        Self::Http3(e)
    }
}

impl From<tobi_quic::error::Error> for Error {
    fn from(e: tobi_quic::error::Error) -> Self {
        Self::Transport(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

// ---------------------------------------------------------------------------
// タスク寿命
// ---------------------------------------------------------------------------

/// 所有している間だけタスクを生かすガード
///
/// tokio の [`JoinHandle`] は drop してもタスクを中断しない。セッションを
/// 破棄した後に受信タスクが残ると、そのタスクが保持する QUIC 接続のハンドルと
/// ストリームが解放されず、接続の終了やリソースの解放を妨げる。エラー経路でも
/// 確実に中断できるよう、ガードの drop で `abort` する。
struct TaskGuard(JoinHandle<()>);

impl TaskGuard {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(handle)
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// ストリーム開設のクレジットを、開設が確定するまで返せるようにするガード
///
/// QUIC ストリームの開設や WT ヘッダーの送信がキャンセルされた場合、ピアには
/// WT ストリームとして認識されていないため、確保したクレジットを返す。
struct StreamOpenGuard {
    flow: Option<Arc<SessionFlowControl>>,
    bidirectional: bool,
}

impl StreamOpenGuard {
    fn new(flow: Option<Arc<SessionFlowControl>>, bidirectional: bool) -> Self {
        Self {
            flow,
            bidirectional,
        }
    }

    /// 開設が確定したのでクレジットを消費したままにする
    fn commit(mut self) {
        self.flow = None;
    }
}

impl Drop for StreamOpenGuard {
    fn drop(&mut self) {
        if let Some(flow) = &self.flow {
            flow.release_stream_open(self.bidirectional);
        }
    }
}

/// 受信タスクから、CONNECT の受理時に確定するセッションを参照するスロット
///
/// CONNECT ストリーム ID と送信ストリームは単方向ストリームの受信タスクを
/// 起動した後で確定する。2xx より前に到着したストリームはフロー制御の状態が
/// 決まるまで配送せず、確定後にまとめて計上する。
struct FlowSlot {
    resolution: StdMutex<FlowResolution>,
    notify: Notify,
}

/// フロー制御の確定状態
#[derive(Clone)]
enum FlowResolution {
    /// セッション確立待ち
    Pending,
    /// フロー制御も終端処理も呼び出し側で行う
    Raw,
    /// 終了とフロー制御を自動で管理する
    Managed(u64, Arc<SessionLifecycle>),
}

impl FlowSlot {
    fn new() -> Self {
        Self {
            resolution: StdMutex::new(FlowResolution::Pending),
            notify: Notify::new(),
        }
    }

    /// フロー制御の状態を確定し、待機中のタスクを起こす
    fn resolve(&self, resolution: FlowResolution) {
        *self.resolution.lock().unwrap_or_else(|e| e.into_inner()) = resolution;
        self.notify.notify_waiters();
    }

    /// フロー制御の状態が確定するまで待つ
    async fn wait(&self) -> FlowResolution {
        loop {
            // 通知を取りこぼさないよう、future を作ってから状態を確認する。
            let notified = self.notify.notified();
            {
                let resolution = self
                    .resolution
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if !matches!(resolution, FlowResolution::Pending) {
                    return resolution;
                }
            }
            notified.await;
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP/3 接続状態 (Sans I/O ラッパー)
// ---------------------------------------------------------------------------

struct ServerConnectionState {
    h3_conn: ServerConnection,
    control_stream_id: Option<u64>,
}

impl ServerConnectionState {
    fn new(settings: H3Settings) -> Self {
        Self {
            h3_conn: ServerConnection::new(settings),
            control_stream_id: None,
        }
    }

    fn set_control_stream_id(&mut self, id: u64) {
        self.control_stream_id = Some(id);
    }

    fn process_stream_data(&mut self, id: u64, data: &[u8], fin: bool) -> Result<Vec<Event>> {
        self.h3_conn.feed_stream(id, data, fin)?;
        Ok(self.h3_conn.drain_events()?)
    }

    fn feed_stream_only(&mut self, id: u64, data: &[u8], fin: bool) -> Result<()> {
        self.h3_conn.feed_stream(id, data, fin)?;
        Ok(())
    }

    fn take_control_pending(&mut self) -> Option<Vec<u8>> {
        let id = self.control_stream_id?;
        self.h3_conn.take_stream_data(id).map(|(d, _)| d)
    }

    fn drain_events(&mut self) -> Result<Vec<Event>> {
        Ok(self.h3_conn.drain_events()?)
    }
}

// ---------------------------------------------------------------------------
// tobi_quic ReceiveStream ヘルパー
// ---------------------------------------------------------------------------

/// tobi_quic の ReceiveStream からデータを受信する
///
/// tobi_quic は `receive(&mut buf) -> StreamRead { len, fin }` を返すため、
/// FIN の後は None を返す内部形式へ変換する。
async fn recv_data(recv: &mut ReceiveStream) -> Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; 65536];
    // 接続断や RESET_STREAM は正常終了とは区別する。Ok(None) に丸めると
    // 異常終了が「ストリームが正常に閉じた」として観測される。
    // 種別を保持したまま返し、RESET_STREAM の Final Size をフロー制御の
    // 会計に使えるようにする (RFC 9000 Section 4.5)。
    let read = recv.receive(&mut buf).await.map_err(Error::Quic)?;
    if read.len == 0 && read.fin {
        Ok(None)
    } else {
        buf.truncate(read.len);
        Ok(Some(buf))
    }
}

// ---------------------------------------------------------------------------
// サーバーのフロー制御設定
// ---------------------------------------------------------------------------

/// サーバーが広告する WebTransport のフロー制御の初期値
///
/// draft-07 / 14 では最大セッション数を、draft-14 / 15 ではストリーム数と
/// データ量の初期上限を SETTINGS で通知する。
/// 最大セッション数は (draft-ietf-webtrans-http3-14 Section 9.2 /
/// draft-ietf-webtrans-http3-07 Section 3.2)、初期上限は
/// (draft-ietf-webtrans-http3-15 Section 5.5) を参照すること。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerLimits {
    /// 最大セッション数 (draft-07 / 14 で使用)
    pub max_sessions: u64,
    /// 初期の単方向ストリーム数上限 (draft-14 / 15 で使用)
    pub initial_max_streams_uni: u64,
    /// 初期の双方向ストリーム数上限 (draft-14 / 15 で使用)
    pub initial_max_streams_bidi: u64,
    /// 初期のデータ量上限 (draft-14 / 15 で使用)
    pub initial_max_data: u64,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_sessions: 100,
            initial_max_streams_uni: 100,
            initial_max_streams_bidi: 100,
            initial_max_data: 8 * 1024 * 1024,
        }
    }
}

impl ServerLimits {
    /// SETTINGS の値域を事前に検証し、利用者の設定ミスを bind や受信より前に返す。
    fn validate(self) -> Result<()> {
        // draft-ietf-webtrans-http3-17 Section 5.5 / 5.6.2。ドラフトの値域は変更され得る。
        if self.initial_max_streams_uni > 1 << 60 || self.initial_max_streams_bidi > 1 << 60 {
            return Err(Error::InvalidState(
                "WebTransport stream limit exceeds 2^60".into(),
            ));
        }
        if VarInt::new(self.max_sessions).is_err() || VarInt::new(self.initial_max_data).is_err() {
            return Err(Error::InvalidState(
                "WebTransport setting exceeds the varint range".into(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// WebTransport セッションリクエスト
// ---------------------------------------------------------------------------

/// WebTransport セッションリクエスト
///
/// accept 済み QUIC 接続から HTTP/3 CONNECT ハンドシェイクを処理する。
pub struct WtSessionRequest {
    path: String,
    authority: String,
    /// クライアントが希望するアプリケーションプロトコル (優先順)。
    available_protocols: Vec<String>,
    draft: DraftVersion,
    stream_id: u64,
    /// 受理時の応答に付ける `wt-protocol`
    protocol: Option<String>,
    /// 受理前に送る 1xx 中間レスポンスのステータス
    informational_status: Option<u16>,
    /// WebTransport のフロー制御が両端で有効か
    flow_control_enabled: bool,
    /// ローカルが広告したフロー制御の初期上限
    local_limits: FlowControlLimits,
    /// ピアが広告したフロー制御の初期上限
    remote_limits: FlowControlLimits,
    /// 旧ドラフトが初期クレジットをカプセルでも再通知するか
    allow_repeated_initial_limits: bool,
    /// ピアと信頼できるストリームリセットを交渉したか
    reliable_reset: bool,
    /// 受信タスクから参照するフロー制御のスロット
    flow_slot: Arc<FlowSlot>,
    state: Arc<StdMutex<ServerConnectionState>>,
    send_stream: SendStream,
    /// CONNECT ストリームの受信半分 (ドロップすると STOP_SENDING が送信されるため保持する)
    _recv_stream: ReceiveStream,
    connection: Connection,
    uni_rx: mpsc::Receiver<WtRecvStream>,
    /// H3 制御ストリームと QPACK ストリームの送信側
    ///
    /// タスクで保持すると、セッションを drop しても接続 driver が終了せず
    /// 接続枠と CID が解放されない。構造体のフィールドとして保持し、
    /// drop でチャネルが閉じるようにする。
    h3_streams: H3Streams,
    _uni_task: TaskGuard,
}

/// H3 制御ストリームと QPACK ストリームの送信側
///
/// 接続中は開いたままにする。フィールドとして保持しているため、セッションの
/// drop で `SendStream` が解放され、接続 driver のチャネルが閉じる。
pub struct H3Streams {
    _control: SendStream,
    _encoder: SendStream,
    _decoder: SendStream,
}

impl WtSessionRequest {
    /// QUIC 接続から WebTransport セッションリクエストを作成する
    ///
    /// クライアントの SETTINGS を先に受信し、draft バージョンを判定してから
    /// そのバージョンに合わせたサーバー SETTINGS を返す。
    ///
    /// `draft07_settings_compat` が真の場合は、draft-07 の SETTINGS ID と
    /// draft-14 の初期フロー制御の SETTINGS を併用する互換モードにする。
    pub async fn from_connection(
        connection: Connection,
        limits: ServerLimits,
        draft07_settings_compat: bool,
    ) -> Result<Self> {
        limits.validate()?;
        let (conn_handle, acceptor) = connection.split();

        // ── Phase 1: クライアントの制御ストリームを受信し SETTINGS を取得する ──

        tracing::info!("WebTransport: waiting for client control stream...");
        let mut pending_uni: Vec<(u64, ReceiveStream, Vec<u8>)> = Vec::new();
        let (client_settings, client_control_id, client_control_recv, client_control_buf) = 'find_control: {
            loop {
                let mut recv = acceptor.accept_receive_stream().await?;
                let sid = recv.id();
                tracing::debug!("WebTransport: received uni stream {} (0x{:x})", sid, sid);

                let mut buf = recv_data(&mut recv).await?.ok_or(Error::StreamClosed)?;

                // ストリームタイプの可変長整数が分割されて届くことがあるため、
                // デコードできるまで読み足す。QUIC の可変長整数は最大 8 バイトである。
                let stream_type = loop {
                    match shiguredo_http3::varint::decode(&buf) {
                        Ok((stream_type, _)) => break stream_type,
                        Err(_) if buf.len() < 8 => {
                            let more = recv_data(&mut recv).await?.ok_or(Error::StreamClosed)?;
                            buf.extend_from_slice(&more);
                        }
                        Err(_) => {
                            return Err(Error::InvalidState(
                                "uni stream type varint is malformed".into(),
                            ));
                        }
                    }
                };

                tracing::info!(
                    "WebTransport: uni stream {} type: 0x{:x}",
                    sid,
                    stream_type.get()
                );

                if stream_type != VarInt::ZERO {
                    // 制御ストリーム以外は保留する
                    tracing::info!(
                        "WebTransport: uni stream {} is not control (type=0x{:x}), pending",
                        sid,
                        stream_type.get(),
                    );
                    pending_uni.push((sid, recv, buf));
                    continue;
                }

                tracing::info!(
                    "WebTransport: found client control stream {} (0x{:x})",
                    sid,
                    sid
                );

                // H3 制御ストリーム: SETTINGS フレームを読み切る
                loop {
                    match parse_settings_from_control(&buf) {
                        Ok(settings) => break 'find_control (settings, sid, recv, buf),
                        Err(SettingsParseState::NeedMoreData) => {
                            tracing::debug!(
                                "WebTransport: control stream {}: need more data for SETTINGS ({} bytes so far)",
                                sid,
                                buf.len()
                            );
                            let more = recv_data(&mut recv).await?.ok_or(Error::StreamClosed)?;
                            buf.extend_from_slice(&more);
                        }
                        Err(SettingsParseState::Error(msg)) => {
                            return Err(Error::InvalidState(msg));
                        }
                    }
                }
            }
        };

        // shiguredo_http3 のドラフト検出
        let draft = client_settings
            .webtransport_draft_pattern()
            .unwrap_or_else(|| {
                tracing::warn!(
                    "WebTransport: no recognized draft in client SETTINGS, fallback to draft-02"
                );
                DraftVersion::Draft02
            });
        tracing::info!("WebTransport: client draft detected: {draft:?}");
        // ── Phase 2: draft に合わせたサーバー SETTINGS を構築する ──

        let server_wt = build_server_wt_settings(draft, limits, draft07_settings_compat);
        // フロー制御は両端が SETTINGS で意図を宣言した場合だけ有効になる
        // (draft-ietf-webtrans-http3-15 Section 5.1)。
        let flow_control_enabled = client_settings
            .wt_settings
            .as_ref()
            .is_some_and(|peer| server_wt.flow_control_enabled_with_peer(peer));
        let local_limits = FlowControlLimits {
            max_streams_uni: limits.initial_max_streams_uni,
            max_streams_bidi: limits.initial_max_streams_bidi,
            max_data: limits.initial_max_data,
        };
        let remote_limits = client_settings
            .wt_settings
            .as_ref()
            .map(|peer| FlowControlLimits {
                max_streams_uni: peer.wt_initial_max_streams_uni.get(),
                max_streams_bidi: peer.wt_initial_max_streams_bidi.get(),
                max_data: peer.wt_initial_max_data.get(),
            })
            .unwrap_or_default();
        let allow_repeated_initial_limits = client_settings
            .wt_settings
            .as_ref()
            .is_some_and(|wt| wt.requires_initial_capsule_flow_control_compat());
        let server_settings = H3Settings::default().enable_webtransport_server(server_wt);
        tracing::info!("WebTransport: server SETTINGS built for {draft:?}");
        let state = Arc::new(StdMutex::new(ServerConnectionState::new(server_settings)));

        // ── Phase 3: サーバー H3 ストリームを初期化して SETTINGS を送信する ──

        tracing::info!("WebTransport: initializing H3 streams...");
        let mut control_send = conn_handle.open_send_stream().await?;
        let mut encoder_send = conn_handle.open_send_stream().await?;
        let mut decoder_send = conn_handle.open_send_stream().await?;

        let init_data = {
            let mut s = state.lock().unwrap();
            let data = s.h3_conn.init_h3_streams(
                control_send.id(),
                encoder_send.id(),
                decoder_send.id(),
            )?;
            s.set_control_stream_id(control_send.id());
            data
        };

        // 制御ストリームと QPACK ストリームの初期データは、フロー制御で
        // 部分受理されることがあるため全量を送る。戻り値を捨てると残りが
        // 無言で失われ、ピアの SETTINGS 解析が止まる。
        tracing::debug!(
            "WebTransport: sending H3 stream initialization data (control={} bytes)",
            init_data.control_data.len()
        );
        control_send.send_all(&init_data.control_data).await?;
        encoder_send.send_all(&init_data.encoder_data).await?;
        decoder_send.send_all(&init_data.decoder_data).await?;
        // 送信完了を示すために FIN は送らない (制御ストリームは接続中保持する)
        tracing::info!("WebTransport: H3 streams initialized (control, encoder, decoder)");

        // QUIC transport parameter レベルの前提条件を注入する
        // tobi_quic は DATAGRAM (RFC 9221) をサポートするため max_datagram_frame_size > 0
        // reset_stream_at は draft-ietf-quic-reliable-stream-reset-11 でピアが advertise した場合のみ true
        let reset_stream_at_supported = conn_handle.peer_supports_reset_stream_at().await;
        tracing::info!("WebTransport: peer reset_stream_at support: {reset_stream_at_supported}");
        {
            let mut s = state.lock().unwrap();
            s.h3_conn
                .set_webtransport_transport_verified(true, reset_stream_at_supported)
                .map_err(|e| Error::Internal(format!("transport verify failed: {e:?}")))?;
        }
        tracing::info!("WebTransport: transport parameters verified");

        // ── Phase 4: クライアントの制御ストリームデータを H3 に注入する ──

        let delayed_control_data = {
            let mut s = state.lock().unwrap();
            s.feed_stream_only(client_control_id, &client_control_buf, false)?;
            // ピア由来のイベントをそのまま出力すると、ヘッダーや生データが
            // ログに残り得るため、件数だけを記録する。
            let events = s.drain_events()?;
            if !events.is_empty() {
                tracing::debug!(
                    event_count = events.len(),
                    "WebTransport: drained client control stream events"
                );
            }
            // サーバー SETTINGS はクライアント SETTINGS 受信後に初めてエンキューされる
            // (shiguredo_http3 の WebTransport サーバーはピアの draft を見て SETTINGS を組み立てるため)
            s.take_control_pending()
        };
        tracing::debug!("WebTransport: client control stream data injected into H3 state machine");

        if let Some(data) = delayed_control_data {
            tracing::debug!(
                "WebTransport: sending delayed server control SETTINGS ({} bytes)",
                data.len()
            );
            if !data.is_empty() {
                // 全量送る。send の戻り値を捨てると残りが無言で失われる
                control_send.send_all(&data).await?;
            }
        }

        // ── Phase 5: バックグラウンドタスクを開始する ──

        // 制御ストリームと QPACK ストリームは構造体のフィールドで保持する
        let h3_streams = H3Streams {
            _control: control_send,
            _encoder: encoder_send,
            _decoder: decoder_send,
        };

        let unblock_notify = Arc::new(Notify::new());
        let (uni_tx, uni_rx) = mpsc::channel::<WtRecvStream>(16);
        // CONNECT ストリーム ID と送信ストリームは、単方向ストリームの受信
        // タスクを起動した後で確定する。スロット経由で共有する。
        let flow_slot = Arc::new(FlowSlot::new());

        // 単方向ストリーム受信タスク
        let state_for_uni = Arc::clone(&state);
        let notify_for_uni = Arc::clone(&unblock_notify);
        let acceptor_for_uni = conn_handle.clone();
        let flow_slot_for_uni = Arc::clone(&flow_slot);
        let uni_task = TaskGuard::new(tokio::spawn(async move {
            // クライアント制御ストリームの残りデータと、新しい単方向ストリームの
            // 受け付けを同じタスクで扱う。制御ストリーム専用のタスクを分けると、
            // セッションを破棄してもそのタスクと QUIC 接続のハンドルが残る。
            let mut control_recv = Some(client_control_recv);

            // 保留中の uni ストリームを処理する
            tracing::debug!(
                "WebTransport: processing {} pending uni streams",
                pending_uni.len()
            );
            // ストリームごとのルーティングタスクは JoinSet で所有する。
            // JoinSet の drop は残りのタスクを中断するため、セッションを
            // 破棄したときに読み取りタスクが接続を保持し続けない。
            let mut routes: JoinSet<()> = JoinSet::new();
            let route_ctx = Arc::new(UniRouteContext {
                state: Arc::clone(&state_for_uni),
                notify: Arc::clone(&notify_for_uni),
                uni_tx: uni_tx.clone(),
                flow_slot: Arc::clone(&flow_slot_for_uni),
                connection: acceptor_for_uni.clone(),
            });
            for (stream_id, recv_stream, initial_data) in pending_uni {
                routes.spawn(route_uni_stream_with_initial(
                    stream_id,
                    recv_stream,
                    initial_data,
                    Arc::clone(&route_ctx),
                ));
            }

            // 新しいストリームを受け付ける
            let (_, acceptor) = acceptor_for_uni.split();
            loop {
                let control = async {
                    match control_recv.as_mut() {
                        Some(recv) => recv_data(recv).await,
                        // FIN を観測した後はこの分岐を待たない。
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    received = control => match received {
                        Ok(Some(data)) => {
                            tracing::debug!(
                                "WebTransport: client control stream {} received {} bytes",
                                client_control_id,
                                data.len()
                            );
                            let feed = {
                                let mut s = state_for_uni
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                s.feed_stream_only(client_control_id, &data, false)
                            };
                            if let Err(error) = feed {
                                tracing::warn!(
                                    "WebTransport: client control stream failed: {error}"
                                );
                                close_on_h3_error(&acceptor_for_uni, &error).await;
                                return;
                            }
                            notify_for_uni.notify_one();
                        }
                        // FIN に達したら制御ストリームの読み取りを終える。
                        Ok(None) => {
                            tracing::debug!(
                                "WebTransport: client control stream {} closed",
                                client_control_id
                            );
                            let feed = {
                                let mut s = state_for_uni
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                s.feed_stream_only(client_control_id, &[], true)
                            };
                            if let Err(error) = feed {
                                // 制御ストリームの終了は接続エラーである
                                // (RFC 9114 Section 6.2.1)。HTTP/3 層が返した
                                // エラーコードで接続を閉じる。
                                tracing::warn!(
                                    "WebTransport: client control stream closed unexpectedly: {error}"
                                );
                                close_on_h3_error(&acceptor_for_uni, &error).await;
                                return;
                            }
                            notify_for_uni.notify_one();
                            control_recv = None;
                        }
                        Err(e) => {
                            // 制御ストリームの RESET_STREAM も接続エラーである
                            // (RFC 9114 Section 6.2.1)。QUIC 接続自体が終了した
                            // 場合だけは閉じ直さない。
                            tracing::warn!(
                                "WebTransport: client control stream {} closed with an error: {e}",
                                client_control_id
                            );
                            if !is_connection_lost(&e) {
                                close_connection_with_code(
                                    &acceptor_for_uni,
                                    H3ErrorCode::ClosedCriticalStream as u64,
                                )
                                .await;
                            }
                            return;
                        }
                    },
                    accepted = acceptor.accept_receive_stream() => match accepted {
                        Ok(recv_stream) => {
                            let stream_id = recv_stream.id();
                            tracing::info!(
                                "WebTransport: new uni stream {} (0x{:x})",
                                stream_id,
                                stream_id
                            );
                            routes.spawn(route_uni_stream(
                                stream_id,
                                recv_stream,
                                Arc::clone(&route_ctx),
                            ));
                        }
                        Err(_) => break,
                    },
                    // 完了したルーティングタスクを回収する。回収しないと
                    // JoinSet にタスクが溜まり続ける。
                    _ = routes.join_next(), if !routes.is_empty() => {}
                }
            }
            tracing::debug!("WebTransport: uni stream acceptor closed");
        }));

        // ── Phase 6: 最初の双方向ストリーム (CONNECT リクエスト) を受け付ける ──

        tracing::info!("WebTransport: waiting for CONNECT bidi stream...");
        let stream = conn_handle.accept_bidirectional_stream().await?;

        let connect_stream_id = stream.id();
        tracing::info!(
            "WebTransport: received CONNECT bidi stream {} (0x{:x})",
            connect_stream_id,
            connect_stream_id
        );
        let (send_stream, mut recv_stream) = stream.split();

        {
            let mut s = state.lock().unwrap();
            let _ = s.h3_conn.feed_stream(connect_stream_id, &[], false);
            let events = s.drain_events()?;
            if !events.is_empty() {
                tracing::debug!(
                    event_count = events.len(),
                    "WebTransport: drained CONNECT stream initialization events"
                );
            }
        }

        // CONNECT リクエストには認証情報が含まれ得るため、ヘッダー名・値や
        // 受信データの内容はログに出さない。
        let mut collected_headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut headers_complete = false;

        tracing::info!("WebTransport: waiting for CONNECT headers...");
        while !headers_complete {
            {
                let events = state.lock().unwrap().drain_events()?;
                for event in events {
                    match event {
                        Event::Header { name, value, .. } => {
                            collected_headers.push((name, value));
                        }
                        Event::HeadersEnd { .. } => {
                            tracing::info!("WebTransport: CONNECT headers complete");
                            headers_complete = true;
                        }
                        _ => {}
                    }
                }
                if headers_complete {
                    break;
                }
            }

            tokio::select! {
                received = recv_data(&mut recv_stream) => {
                    let (data, fin) = match received {
                        Ok(Some(data)) => {
                            tracing::info!(
                                "WebTransport: received {} bytes on CONNECT stream",
                                data.len()
                            );
                            (data, false)
                        }
                        Ok(None) => {
                            tracing::debug!("WebTransport: CONNECT stream ended (FIN)");
                            (vec![], true)
                        }
                        Err(e) => {
                            tracing::error!(
                                "WebTransport: CONNECT stream receive error: {e:?}"
                            );
                            return Err(e);
                        }
                    };
                    let events = {
                        let mut s = state.lock().unwrap();
                        s.process_stream_data(connect_stream_id, &data, fin)?
                    };
                    for event in events {
                        match event {
                            Event::Header { name, value, .. } => {
                                collected_headers.push((name, value));
                            }
                            Event::HeadersEnd { .. } => {
                                tracing::info!("WebTransport: CONNECT headers complete");
                                headers_complete = true;
                            }
                            _ => {}
                        }
                    }
                    if fin { break; }
                }
                _ = unblock_notify.notified() => {}
                _ = tokio::time::sleep(std::time::Duration::from_millis(10)) => {}
            }
        }

        // ConnectRequest::from_headers() で検証付きパースする
        let header_refs: Vec<(&[u8], &[u8])> = collected_headers
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        let connect_request = ConnectRequest::from_headers(&header_refs)
            .map_err(|e| Error::Internal(format!("invalid CONNECT request: {e}")))?;

        tracing::info!("WebTransport: CONNECT request parsed");

        Ok(Self {
            path: connect_request.path,
            authority: connect_request.authority,
            available_protocols: connect_request.available_protocols,
            draft,
            stream_id: connect_stream_id,
            protocol: None,
            informational_status: None,
            flow_control_enabled,
            local_limits,
            remote_limits,
            allow_repeated_initial_limits,
            reliable_reset: reset_stream_at_supported,
            flow_slot,
            state,
            send_stream,
            _recv_stream: recv_stream,
            connection: conn_handle,
            uni_rx,
            h3_streams,
            _uni_task: uni_task,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// クライアントが提示したアプリケーションプロトコルを優先順に返す。
    pub fn available_protocols(&self) -> &[String] {
        &self.available_protocols
    }

    pub fn draft(&self) -> DraftVersion {
        self.draft
    }

    /// 受理済み QUIC 接続のハンドルを返す
    ///
    /// 2xx を返さずに接続の終了を待つなど、ハンドシェイクを完了せずに
    /// 接続状態を観測する用途に使う。
    pub fn connection(&self) -> Connection {
        self.connection.clone()
    }

    /// 受理時の応答に付ける `wt-protocol` を設定する
    ///
    /// クライアントが `wt-available-protocols` を送っている場合だけ指定できる。
    /// (draft-ietf-webtrans-http3-15 Section 3.3)
    pub fn with_protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = Some(protocol.into());
        self
    }

    /// 最終レスポンスの前に送る 1xx 中間レスポンスのステータスを設定する
    ///
    /// (RFC 9114 Section 4.1)
    pub fn with_informational_status(mut self, status: u16) -> Self {
        self.informational_status = Some(status);
        self
    }

    /// リクエストを受理し、CONNECT とデータストリームを自動で管理する。
    pub async fn accept(mut self) -> Result<WtSession> {
        let events = self.send_accept_response().await?;
        self.into_accepted_session(events).await
    }

    /// リクエストを受理し、CONNECT とデータストリームを最初から手動で管理する。
    ///
    /// フロー制御、セッション終了と関連方向の中断は呼び出し側の責任になる。
    /// 受理までに到着した CONNECT カプセルは戻り値の `initial_events` から取り出す。
    pub async fn accept_raw(mut self) -> Result<WtSessionParts> {
        let events = self.send_accept_response().await?;
        Ok(self.into_accepted_parts(events))
    }

    /// 受理応答と旧ドラフト用の初期カプセルを送る。
    async fn send_accept_response(&mut self) -> Result<Vec<Event>> {
        // 1xx の中間レスポンスを先に送る (RFC 9114 Section 4.1)
        if let Some(status) = self.informational_status {
            tracing::info!("WebTransport: sending {status} informational response for CONNECT");
            let interim_headers = ConnectResponse::new(status).to_headers().map_err(|e| {
                Error::InvalidState(format!("interim response headers failed: {e}"))
            })?;
            let interim_data = {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                s.h3_conn
                    .send_response(self.stream_id, &interim_headers, false)?;
                let mut all_data = Vec::new();
                while let Some((chunk, _fin)) = s.h3_conn.take_stream_data(self.stream_id) {
                    all_data.extend_from_slice(&chunk);
                }
                all_data
            };
            // 1xx 中間レスポンスもフロー制御で部分受理され得るため全量を送る。
            self.send_stream
                .send_all(&interim_data)
                .await
                .map_err(Error::transport)?;
        }

        tracing::info!("WebTransport: sending 200 response for CONNECT...");
        let mut response = ConnectResponse::new(200);
        if let Some(protocol) = &self.protocol {
            response = response.with_protocol(protocol.clone());
        }
        let response_headers = response
            .to_headers()
            .map_err(|e| Error::InvalidState(format!("CONNECT response headers failed: {e}")))?;

        let data = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.h3_conn
                .send_response(self.stream_id, &response_headers, false)?;
            let mut all_data = Vec::new();
            while let Some((chunk, _fin)) = s.h3_conn.take_stream_data(self.stream_id) {
                all_data.extend_from_slice(&chunk);
            }
            all_data
        };

        self.send_stream
            .send_all(&data)
            .await
            .map_err(Error::transport)?;
        tracing::info!("WebTransport: session accepted (200 response sent)");

        // draft-07 の SETTINGS ID と draft-14 の初期フロー制御を併用する
        // クライアントは、SETTINGS で初期上限を通知しても相手が draft-14 用の
        // ID を解釈しない場合に備え、H3 層が初期フロー制御カプセルを保留して
        // いる場合は CONNECT ストリームへ送る
        // (draft-ietf-webtrans-http3-14 Section 5)。
        let (pending_capsules, events) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // 2xx の生成時に HTTP/3 が保留カプセルをイベントにする。次の CONNECT
            // 受信まで残すと、ピアがクレジットだけを送りデータを待つ場合に進まない。
            // draft-ietf-webtrans-http3-17 Section 3.2 (将来変更される可能性がある)。
            (
                s.h3_conn.take_wt_pending_capsules(self.stream_id),
                s.drain_events()?,
            )
        };
        if !pending_capsules.is_empty() {
            let mut buf = Vec::new();
            for capsule in pending_capsules {
                capsule.encode_as_data_frame(&mut buf);
            }
            tracing::info!(
                "WebTransport: sending initial flow control capsules ({} bytes)",
                buf.len()
            );
            self.send_stream
                .send_all(&buf)
                .await
                .map_err(Error::transport)?;
        }

        Ok(events)
    }

    /// 受理済みの送信ストリームからセッションを組み立てる
    async fn into_accepted_session(self, initial_events: Vec<Event>) -> Result<WtSession> {
        let flow = self.flow_control_enabled.then(|| {
            Arc::new(SessionFlowControl::new(
                self.stream_id,
                self.local_limits,
                self.remote_limits,
                self.allow_repeated_initial_limits,
            ))
        });
        let lifecycle = Arc::new(SessionLifecycle::new(
            self.connection.clone(),
            flow,
            self.reliable_reset,
        ));
        self.flow_slot.resolve(FlowResolution::Managed(
            self.stream_id,
            Arc::clone(&lifecycle),
        ));
        let (connect_task_tx, commands) = mpsc::channel(8);
        let (initialized, ready) = oneshot::channel();
        let (owner, owner_dropped) = watch::channel(());
        let task = ConnectTask {
            session_id: self.stream_id,
            recv: self._recv_stream,
            send: self.send_stream,
            state: self.state,
            lifecycle: Arc::clone(&lifecycle),
            connection: self.connection.clone(),
            commands,
            owner_dropped,
            peer_stop_pending: false,
        };
        let connect_task = tokio::spawn(task.run(initial_events, initialized));
        ready.await.map_err(|_| {
            Error::Internal("CONNECT task stopped during session initialization".into())
        })?;
        let (bidi_task, bidi_rx) = spawn_bidi_router(
            self.connection.clone(),
            self.stream_id,
            Arc::clone(&lifecycle),
        );
        Ok(WtSession {
            session_id: self.stream_id,
            draft: self.draft,
            connection: self.connection,
            bidi_rx,
            _bidi_task: bidi_task,
            lifecycle,
            connect_task_tx,
            connect_task: Some(connect_task),
            owner: Some(owner),
            runtime: tokio::runtime::Handle::current(),
            uni_rx: self.uni_rx,
            h3_streams: Some(self.h3_streams),
            uni_task: Some(self._uni_task),
        })
    }

    fn into_accepted_parts(self, initial_events: Vec<Event>) -> WtSessionParts {
        self.flow_slot.resolve(FlowResolution::Raw);
        WtSessionParts {
            session_id: self.stream_id,
            draft: self.draft,
            connection: self.connection,
            uni_rx: self.uni_rx,
            initial_events,
            flow_control_enabled: self.flow_control_enabled,
            local_limits: self.local_limits,
            remote_limits: self.remote_limits,
            _connect_send: Arc::new(AsyncMutex::new(self.send_stream)),
            _connect_recv: self._recv_stream,
            _h3_streams: self.h3_streams,
            _uni_task: self._uni_task,
        }
    }

    /// セッションリクエストの拒否応答 (4xx / 5xx) と FIN を送信キューへ積む。
    ///
    /// 成功しても、ピアが応答を受信したことは保証しない。接続の終了を観測するか、
    /// 自ら終了を開始するまで戻り値を保持すること。直後に破棄すると HTTP/3 の
    /// クリティカルストリームがリセットされ、ピアが拒否応答を処理する前に
    /// 接続エラーになることがある。
    ///
    /// ステータスが 4xx / 5xx でない場合や、応答をキューへ積めなかった場合は、
    /// クリティカルストリームを保持したまま接続の終了開始を試み、元のエラーを返す。
    /// すでに接続が終了を開始していれば、その終了理由は上書きしない。
    ///
    /// この future を完了前に破棄すると、拒否応答の送信や明示的な接続の終了は
    /// 保証されず、クリティカルストリームが先に破棄され得る。
    pub async fn reject(mut self, status: u16) -> Result<WtRejectedRequest> {
        if let Err(error) = self.send_rejection(status).await {
            // この API は失敗してもリクエストを消費する。HTTP/3 の制御ストリームと
            // QPACK ストリームを先に破棄せず、接続終了の開始を試みてから元のエラーを返す
            // (RFC 9114 Section 6.2.1、RFC 9204 Section 4.2)。
            if let Err(close_error) = self
                .connection
                .close_application(H3ErrorCode::NoError as u64, b"")
                .await
            {
                tracing::warn!(
                    "Failed to close WebTransport connection after rejection: {close_error}"
                );
            }
            return Err(error);
        }
        // 要求の残りを読まない場合は H3_NO_ERROR で停止を要求する
        // (RFC 9114 Section 4.1)。
        self._recv_stream
            .set_drop_error_code(H3ErrorCode::NoError as u64);
        Ok(WtRejectedRequest {
            connection: self.connection,
            _h3_streams: self.h3_streams,
            _uni_task: self._uni_task,
        })
    }

    /// 拒否応答全体と FIN を CONNECT ストリームに積む。
    async fn send_rejection(&mut self, status: u16) -> Result<()> {
        if !(400..=599).contains(&status) {
            return Err(Error::InvalidState(format!(
                "reject status must be 4xx or 5xx, got {status}"
            )));
        }
        let response_headers = ConnectResponse::new(status)
            .to_headers()
            .map_err(|e| Error::InvalidState(format!("CONNECT response headers failed: {e}")))?;
        let data = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.h3_conn
                .send_response(self.stream_id, &response_headers, true)?;
            let mut all_data = Vec::new();
            while let Some((chunk, _fin)) = s.h3_conn.take_stream_data(self.stream_id) {
                all_data.extend_from_slice(&chunk);
            }
            all_data
        };
        // ピアは最終ステータスを読み取った時点で接続を閉じ得る。最後のバイトと
        // FIN を同じ操作でキューに積み、部分受理されたときだけ残りを送る。
        tobi_http3::io::write_all_fin(&mut self.send_stream, &data)
            .await
            .map_err(|error| match error {
                tobi_http3::Error::Quic(error) => Error::transport(error),
                error => Error::Internal(error.to_string()),
            })
    }
}

/// 拒否応答をキューに積んだ接続のクリティカルストリームを保持する。
///
/// HTTP/3 の制御ストリーム (RFC 9114 Section 6.2.1) と QPACK の encoder / decoder
/// ストリーム (RFC 9204 Section 4.2) は接続中に閉じてはならない。
/// [`Connection::closed`] は接続の終了開始またはドライバー停止を通知するが、
/// 応答の配送は保証せず、接続も駆動しない。他に接続を駆動する処理がなければ
/// [`Connection::enable_background_driver`] でバックグラウンド駆動を有効にする。
/// 期限内にピアが接続を閉じなければ、この値を保持したまま
/// [`Connection::close_application`] を `H3_NO_ERROR` (RFC 9114 Section 8.1) で
/// 呼び出し、終了を開始した後にこの値を解放する。
#[must_use = "Keep the rejected request alive until the connection closes"]
pub struct WtRejectedRequest {
    connection: Connection,
    _h3_streams: H3Streams,
    /// クライアントの QPACK ストリームを読み続ける受信タスク
    ///
    /// ここで保持しないと、拒否応答を返した直後に受信タスクが中断され、
    /// クライアントの QPACK ストリームへ STOP_SENDING が送られる。クライアントは
    /// 自身のクリティカルストリームの停止として接続を閉じるため、拒否応答を
    /// 読む前に H3_CLOSED_CRITICAL_STREAM になる。
    _uni_task: TaskGuard,
}

impl WtRejectedRequest {
    /// 拒否応答をキューに積んだ QUIC 接続のハンドルを返す。
    ///
    /// ハンドルを取得してもクリティカルストリームの所有権はこの値に残る。
    pub fn connection(&self) -> Connection {
        self.connection.clone()
    }
}

// ---------------------------------------------------------------------------
// WebTransport セッション
// ---------------------------------------------------------------------------

/// CONNECT と関連するデータストリームを管理する WebTransport セッション。
pub struct WtSession {
    session_id: u64,
    draft: DraftVersion,
    connection: Connection,
    /// 分類を終えたピア起点双方向ストリーム
    bidi_rx: mpsc::Receiver<Result<WtBiStream>>,
    _bidi_task: TaskGuard,
    lifecycle: Arc<SessionLifecycle>,
    /// CONNECT 読み取りタスクへの操作チャネル
    connect_task_tx: mpsc::Sender<ConnectTaskCommand>,
    /// 所有者が破棄されても CONNECT タスクを中断せず、関連方向を終了させる。
    connect_task: Option<JoinHandle<()>>,
    owner: Option<watch::Sender<()>>,
    runtime: tokio::runtime::Handle,
    uni_rx: mpsc::Receiver<WtRecvStream>,
    /// H3 制御ストリームと QPACK ストリームの送信側
    ///
    /// セッションの生存中と、所有者の破棄に伴う終了処理中は開いたままにする。
    h3_streams: Option<H3Streams>,
    /// 単方向ストリーム受信タスク
    ///
    /// CONNECT の終了処理後に中断し、タスクが保持する QUIC ハンドルを解放する。
    uni_task: Option<TaskGuard>,
}

impl Drop for WtSession {
    fn drop(&mut self) {
        // 終了処理の送信が終わる前に H3 の制御ストリームをリセットしない。
        // drop の呼び出し元ではなく、セッションを受理した runtime で待つ。
        let task = self.connect_task.take();
        let h3_streams = self.h3_streams.take();
        let uni_task = self.uni_task.take();
        self.lifecycle.request_drop();
        drop(self.owner.take());
        if let Some(task) = task {
            self.runtime.spawn(async move {
                let _ = task.await;
                drop(uni_task);
                drop(h3_streams);
            });
        }
    }
}

/// CONNECT 読み取りタスクへの操作
struct ConnectTaskCommand {
    /// WT_CLOSE_SESSION を送って FIN し、完了を通知する
    code: u32,
    reason: String,
    reply: oneshot::Sender<Result<()>>,
}

/// ピアからの終了を処理するときに CONNECT へ返す終端。
#[derive(Clone, Copy)]
enum ConnectEnd {
    Finish,
    Reset(u64),
    ConnectionGone,
}

/// 終了カプセルの書き込みや、先着した STOP_SENDING に続く通知を待つ上限。
const CONNECT_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

impl ConnectEnd {
    fn after_pending_write(self, output: &ConnectOutput) -> Self {
        if matches!(self, Self::Finish) && output.may_have_partial_frame() {
            Self::Reset(WtErrorCode::SessionGone as u64)
        } else {
            self
        }
    }
}

/// CONNECT へ書き込み中の制御カプセル。
///
/// 実際に受理された位置を保持し、書き込みが進まない間も反対方向を読む。
#[derive(Default)]
struct ConnectOutput {
    bytes: Vec<u8>,
    offset: usize,
    frame_ends: Vec<usize>,
    pending: Option<SendOperation>,
}

impl ConnectOutput {
    fn is_pending(&self) -> bool {
        self.offset < self.bytes.len()
    }

    fn may_have_partial_frame(&self) -> bool {
        // 未回収の書き込みはドライバーにまだ受理され得るため、安全側で判断する。
        self.pending.is_some()
            || (self.offset != 0 && self.frame_ends.binary_search(&self.offset).is_err())
    }

    fn enqueue(&mut self, capsules: &[Capsule]) {
        debug_assert!(!self.is_pending());
        self.bytes.clear();
        self.frame_ends.clear();
        self.offset = 0;
        for capsule in capsules {
            capsule.encode_as_data_frame(&mut self.bytes);
            self.frame_ends.push(self.bytes.len());
        }
    }

    async fn advance(&mut self, send: &mut SendStream) -> Result<()> {
        let operation = self
            .pending
            .get_or_insert_with(|| send.start_send(&self.bytes[self.offset..]));
        let result = operation.await.map_err(Error::Quic);
        self.pending = None;
        let written = result?;
        if written == 0 {
            return Err(Error::Internal(
                "CONNECT wrote no pending capsule bytes".into(),
            ));
        }
        self.offset += written;
        Ok(())
    }
}

/// CONNECT 読み取りタスクが所有する状態
struct ConnectTask {
    session_id: u64,
    recv: ReceiveStream,
    send: SendStream,
    state: Arc<StdMutex<ServerConnectionState>>,
    lifecycle: Arc<SessionLifecycle>,
    connection: Connection,
    commands: mpsc::Receiver<ConnectTaskCommand>,
    owner_dropped: watch::Receiver<()>,
    /// WT_SESSION_GONE の STOP_SENDING が先着し、ピアの終了情報を待っている。
    peer_stop_pending: bool,
}

impl ConnectTask {
    /// CONNECT ストリームを読み続け、セッションの終了とピアのフロー制御を反映する
    ///
    /// セッション API の呼び出しに依存せず CONNECT を読み続けることで、ピアから
    /// 届く WT_MAX_DATA / WT_MAX_STREAMS を常に反映し、送信側のクレジット待ちを
    /// 解除できる。(draft-ietf-webtrans-http3-15 Section 5.6)
    async fn run(mut self, initial_events: Vec<Event>, initialized: oneshot::Sender<()>) {
        self.send
            .set_drop_error_code(WtErrorCode::SessionGone as u64);
        self.recv
            .set_drop_error_code(WtErrorCode::SessionGone as u64);
        if let Some((end, response)) = self.handle_events(initial_events) {
            self.terminate(end, response).await;
            if matches!(response, ConnectEnd::Reset(_)) {
                let _ = initialized.send(());
                return;
            }
        }
        let _ = initialized.send(());
        let stopped = self.send.stopped();
        tokio::pin!(stopped);
        let mut watch_stop = true;
        let mut output = ConnectOutput::default();
        let peer_stop_timeout = tokio::time::sleep(CONNECT_CLOSE_TIMEOUT);
        tokio::pin!(peer_stop_timeout);
        let mut buffer = [0u8; 4096];
        loop {
            let flow_change = async {
                match &self.lifecycle.flow {
                    Some(flow) => flow.wait_flow_change().await,
                    None => std::future::pending().await,
                }
            };
            let flow_abort = async {
                match &self.lifecycle.flow {
                    Some(flow) => flow.wait_abort().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = self.owner_dropped.changed() => {
                    self.on_owner_dropped().await;
                    break;
                }
                command = self.commands.recv() => match command {
                    Some(ConnectTaskCommand { code, reason, reply }) => {
                        let _ = reply.send(self.write_close(code, &reason, &mut output).await);
                    }
                    // コマンド送信側と所有者通知は同じ WtSession が保持する。
                    None => {
                        self.on_owner_dropped().await;
                        break;
                    }
                },
                _ = &mut peer_stop_timeout, if self.peer_stop_pending => {
                    // 終了を示す STOP_SENDING だけ届いても、通知を無期限に保留しない。
                    self.lifecycle.settle();
                    break;
                }
                _ = flow_change, if !self.lifecycle.is_closing() && !output.is_pending() => {
                    if let Some(abort) = self.lifecycle.flow.as_ref().and_then(|flow| flow.abort_reason()) {
                        self.terminate(SessionEnd::Aborted(abort), ConnectEnd::Reset(WtErrorCode::FlowControlError as u64)).await;
                        break;
                    }
                    if let Some(flow) = &self.lifecycle.flow {
                        output.enqueue(&flow.take_pending_capsules());
                    }
                }
                abort = flow_abort, if !self.lifecycle.is_closing() && output.is_pending() => {
                    self.terminate(SessionEnd::Aborted(abort), ConnectEnd::Reset(WtErrorCode::FlowControlError as u64)).await;
                    break;
                }
                result = output.advance(&mut self.send), if !self.lifecycle.is_closing() && output.is_pending() => {
                    if let Err(error) = result {
                        // 書き込みが部分的に受理された場合、次のフレームを続けない。
                        tracing::debug!("WebTransport: failed to send flow control capsules: {error}");
                        if let Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::Stopped { error_code })) = error
                            && error_code == WtErrorCode::SessionGone as u64
                        {
                            self.on_peer_stop().await;
                            peer_stop_timeout.as_mut().reset(tokio::time::Instant::now() + CONNECT_CLOSE_TIMEOUT);
                            continue;
                        }
                        let (end, response) = session_end_from_io_error(error);
                        self.terminate(end, response).await;
                        break;
                    }
                }
                reason = self.connection.closed() => {
                    self.terminate(session_end_from_connection(reason), ConnectEnd::ConnectionGone).await;
                    break;
                }
                result = &mut stopped, if watch_stop => {
                    watch_stop = false;
                    if let Ok(Some(error_code)) = result
                        && !self.lifecycle.is_closing()
                    {
                        if error_code == WtErrorCode::SessionGone as u64 {
                            self.on_peer_stop().await;
                            peer_stop_timeout.as_mut().reset(tokio::time::Instant::now() + CONNECT_CLOSE_TIMEOUT);
                        } else {
                            self.terminate(
                                SessionEnd::Aborted(SessionAbort::ConnectStreamReset { error_code }),
                                ConnectEnd::Reset(error_code),
                            ).await;
                            break;
                        }
                    }
                }
                received = self.recv.receive(&mut buffer) => match received {
                    Ok(read) => {
                        if let Some((end, response)) = self.handle_connect_data(&buffer[..read.len], read.fin) {
                            // 途中まで書いた DATA フレームを FIN で終えると、不正な
                            // HTTP/3 フレームになるため、代わりに CONNECT をリセットする。
                            let response = response.after_pending_write(&output);
                            self.terminate(end, response).await;
                            if matches!(response, ConnectEnd::Reset(_)) {
                                break;
                            }
                        }
                        if read.fin {
                            // FIN だけでも正常終了。終了の応答を積んでから受信を止める。
                            self.terminate(SessionEnd::Closed(normal_close_info()), ConnectEnd::Finish.after_pending_write(&output)).await;
                            break;
                        }
                    }
                    Err(tobi_quic::Error::Stream(tobi_quic::StreamError::Reset {
                        error_code, ..
                    })) => {
                        if self.peer_stop_pending && error_code == WtErrorCode::SessionGone as u64 {
                            self.lifecycle.settle();
                        } else if !self.lifecycle.is_closing() || self.peer_stop_pending {
                            self.terminate(
                                SessionEnd::Aborted(SessionAbort::ConnectStreamReset { error_code }),
                                ConnectEnd::Reset(WtErrorCode::SessionGone as u64),
                            ).await;
                        }
                        break;
                    }
                    Err(error) => {
                        // 接続終了は本来 connection.closed() でも観測できるが、
                        // 受信 API が即座にエラーを返し続けて空回りしないよう
                        // ここで終了させる。
                        let (end, response) = session_end_from_io_error(Error::Quic(error));
                        self.terminate(end, response).await;
                        break;
                    }
                }
            }
        }
    }

    async fn on_owner_dropped(&mut self) {
        if self.peer_stop_pending {
            self.lifecycle.settle();
        } else if !self.lifecycle.is_closing() {
            self.terminate(
                SessionEnd::Closed(normal_close_info()),
                ConnectEnd::Reset(WtErrorCode::SessionGone as u64),
            )
            .await;
        }
    }

    /// 終了通知に先行し得る STOP_SENDING でも、新規操作とデータ方向は直ちに止める。
    /// 終了理由を得るためだけにピアからの CONNECT を読み続ける。
    /// (draft-ietf-webtrans-http3-17 Section 6、将来変更される可能性がある)
    async fn on_peer_stop(&mut self) {
        let mut info = normal_close_info();
        info.transport_error_code = Some(WtErrorCode::SessionGone as u64);
        if let Some(streams) = self.lifecycle.begin_close(SessionEnd::Closed(info)) {
            self.peer_stop_pending = true;
            self.lifecycle.stop_streams(streams).await;
        }
    }

    /// WT_CLOSE_SESSION の DATA フレームを送り、CONNECT ストリームを FIN する
    async fn write_close(
        &mut self,
        code: u32,
        reason: &str,
        output: &mut ConnectOutput,
    ) -> Result<()> {
        if self.lifecycle.is_closing() {
            return self.lifecycle.check_active();
        }
        if let Some(abort) = self
            .lifecycle
            .flow
            .as_ref()
            .and_then(|flow| flow.abort_reason())
        {
            self.terminate(
                SessionEnd::Aborted(abort.clone()),
                ConnectEnd::Reset(WtErrorCode::FlowControlError as u64),
            )
            .await;
            return Err(Error::SessionAborted(abort));
        }
        let Some(streams) = self.lifecycle.begin_close(SessionEnd::Closed(CloseInfo {
            error_code: code,
            message: reason.to_string(),
            transport_error_code: None,
        })) else {
            return Err(Error::SessionClosed);
        };
        // クローズ理由はアプリケーション由来の文字列であり、ログに残さない。
        tracing::info!("WebTransport: closing session (code={code})");
        let capsule = Capsule::CloseSession {
            error_code: code,
            message: reason.to_string(),
        };
        let mut buf = Vec::new();
        capsule.encode_as_data_frame(&mut buf);
        // まだ QUIC に提出していない制御カプセルは、終了の送信より優先しない。
        if output.offset == 0 && output.pending.is_none() {
            output.bytes.clear();
        }
        // CONNECT が QUIC のクレジットを待つ場合でも、既存のデータ方向を残さない。
        self.lifecycle.stop_streams(streams).await;
        let write = async {
            while output.is_pending() {
                output.advance(&mut self.send).await?;
            }
            self.send.send_all(&buf).await.map_err(Error::Quic)?;
            self.send.finish().await.map_err(Error::Quic)
        };
        let result = tokio::select! {
            _ = self.owner_dropped.changed() => {
                // カプセルが一部だけ送られた可能性があるため、FIN ではなく RESET。
                Err(Error::SessionClosed)
            }
            result = tokio::time::timeout(CONNECT_CLOSE_TIMEOUT, write) => {
                result.unwrap_or(Err(Error::SessionAborted(SessionAbort::ConnectCloseTimeout)))
            },
            (end, response) = read_peer_end(&mut self.recv, &self.state, self.session_id, &self.lifecycle) => {
                // 部分的に書いた終了カプセルを FIN で締めると不正なフレームになる。
                let response = match response {
                    ConnectEnd::Finish => ConnectEnd::Reset(WtErrorCode::SessionGone as u64),
                    response => response,
                };
                self.terminate(end.clone(), response).await;
                let result = session_end_result(end.clone()).map(|_| ());
                self.lifecycle.settle_with(Some(end));
                return result;
            },
        };
        if let Err(error) = result {
            let (end, response) = if is_session_gone_stop(&error) {
                // 同時にクローズした場合は STOP がピアの正常終了カプセルに先行し得る。
                let peer_result = tokio::time::timeout(
                    CONNECT_CLOSE_TIMEOUT,
                    read_peer_end(
                        &mut self.recv,
                        &self.state,
                        self.session_id,
                        &self.lifecycle,
                    ),
                )
                .await;
                match peer_result {
                    Ok((SessionEnd::Closed(_), _)) => {
                        self.lifecycle.settle();
                        return Ok(());
                    }
                    Ok(end) => end,
                    Err(_) => session_end_from_io_error(error),
                }
            } else {
                session_end_from_io_error(error)
            };
            self.terminate(end.clone(), response.after_pending_write(output))
                .await;
            let error = session_end_as_receive_error(end.clone());
            self.lifecycle.settle_with(Some(end));
            return Err(error);
        }
        self.lifecycle.settle();
        Ok(())
    }

    /// CONNECT の相手側に応答し、登録済みの関連方向を中断する。
    async fn terminate(&mut self, end: SessionEnd, response: ConnectEnd) {
        let provisional = std::mem::take(&mut self.peer_stop_pending);
        let streams = if provisional {
            None
        } else {
            self.lifecycle.begin_close(end.clone())
        };
        match response {
            ConnectEnd::Finish if streams.is_some() => {
                if let Err(error) = self.send.finish().await {
                    tracing::debug!("WebTransport: CONNECT FIN could not be queued: {error}");
                }
            }
            ConnectEnd::Reset(code) => {
                // 終了カプセルの後にさらに受信した場合も、H3_MESSAGE_ERROR で応答する。
                // draft-ietf-webtrans-http3-17 Section 6 (将来変更される可能性がある)。
                if let Err(error) = self.send.reset_stream(code).await {
                    tracing::debug!("WebTransport: CONNECT reset could not be queued: {error}");
                }
                let _ = self.recv.stop_sending(code).await;
            }
            _ => {}
        }
        if let Some(streams) = streams {
            if !matches!(response, ConnectEnd::ConnectionGone) {
                self.lifecycle.stop_streams(streams).await;
            }
            self.lifecycle.settle();
        } else if provisional {
            self.lifecycle.settle_with(Some(end));
        }
    }

    /// CONNECT ストリームのデータを H3 層へ渡し、終了とピアのカプセルを処理する
    fn handle_connect_data(&mut self, data: &[u8], fin: bool) -> Option<(SessionEnd, ConnectEnd)> {
        handle_connect_data(&self.state, self.session_id, &self.lifecycle, data, fin)
    }

    /// 受理直後と後続受信で同じ順序でイベントを反映する。
    fn handle_events(&self, events: Vec<Event>) -> Option<(SessionEnd, ConnectEnd)> {
        handle_connect_events(self.session_id, &self.lifecycle, events)
    }
}

fn handle_connect_data(
    state: &StdMutex<ServerConnectionState>,
    session_id: u64,
    lifecycle: &SessionLifecycle,
    data: &[u8],
    fin: bool,
) -> Option<(SessionEnd, ConnectEnd)> {
    let events = state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .process_stream_data(session_id, data, fin);
    match events {
        Ok(events) => handle_connect_events(session_id, lifecycle, events),
        Err(error) => Some((
            SessionEnd::Aborted(SessionAbort::ProtocolViolation {
                message: format!("invalid CONNECT stream data: {error}"),
            }),
            ConnectEnd::Reset(H3ErrorCode::MessageError as u64),
        )),
    }
}

fn handle_connect_events(
    expected_session: u64,
    lifecycle: &SessionLifecycle,
    events: Vec<Event>,
) -> Option<(SessionEnd, ConnectEnd)> {
    let mut end = None;
    for event in events {
        match event {
            Event::WebTransport(WebTransportEvent::SessionClosed {
                session_id,
                error_code,
                close_error_code,
                close_message,
                ..
            }) if session_id == expected_session => {
                let response = if error_code == WtErrorCode::SessionGone as u64 {
                    ConnectEnd::Finish
                } else {
                    ConnectEnd::Reset(error_code)
                };
                end = Some((
                    session_end_from_closed(error_code, close_error_code, close_message),
                    response,
                ));
            }
            Event::WebTransport(WebTransportEvent::Capsule {
                session_id,
                capsule,
            }) if session_id == expected_session && !lifecycle.is_closing() => {
                if let Some(flow) = &lifecycle.flow
                    && let Err(abort) = flow.process_peer_capsule(&capsule)
                {
                    return Some((
                        SessionEnd::Aborted(abort),
                        ConnectEnd::Reset(WtErrorCode::FlowControlError as u64),
                    ));
                }
            }
            _ => {}
        }
    }
    end
}

/// ローカルの終了送信が詰まっていても、ピアの FIN / RESET を見逃さない。
async fn read_peer_end(
    recv: &mut ReceiveStream,
    state: &StdMutex<ServerConnectionState>,
    session_id: u64,
    lifecycle: &SessionLifecycle,
) -> (SessionEnd, ConnectEnd) {
    let mut buffer = [0u8; 4096];
    loop {
        match recv.receive(&mut buffer).await {
            Ok(read) => {
                if let Some(end) =
                    handle_connect_data(state, session_id, lifecycle, &buffer[..read.len], read.fin)
                {
                    return end;
                }
                if read.fin {
                    return (SessionEnd::Closed(normal_close_info()), ConnectEnd::Finish);
                }
            }
            Err(tobi_quic::Error::Stream(tobi_quic::StreamError::Reset { error_code, .. })) => {
                return (
                    SessionEnd::Aborted(SessionAbort::ConnectStreamReset { error_code }),
                    ConnectEnd::Reset(error_code),
                );
            }
            Err(error) => return session_end_from_io_error(Error::Quic(error)),
        }
    }
}

fn is_session_gone_stop(error: &Error) -> bool {
    matches!(error, Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::Stopped { error_code }))
        if *error_code == WtErrorCode::SessionGone as u64)
}

fn session_end_from_io_error(error: Error) -> (SessionEnd, ConnectEnd) {
    match error {
        Error::SessionAborted(abort) => (
            SessionEnd::Aborted(abort),
            ConnectEnd::Reset(WtErrorCode::SessionGone as u64),
        ),
        Error::Quic(
            tobi_quic::Error::Connection(reason)
            | tobi_quic::Error::Stream(tobi_quic::StreamError::ConnectionLost(reason)),
        ) => (
            session_end_from_connection(Some(reason)),
            ConnectEnd::ConnectionGone,
        ),
        Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::Stopped { error_code })) => (
            SessionEnd::Aborted(SessionAbort::ConnectStreamReset { error_code }),
            ConnectEnd::Reset(error_code),
        ),
        Error::Quic(tobi_quic::Error::Internal(_)) => (
            SessionEnd::Aborted(SessionAbort::DriverStopped),
            ConnectEnd::ConnectionGone,
        ),
        other => (
            SessionEnd::Aborted(SessionAbort::ProtocolViolation {
                message: format!("CONNECT stream closed with an error: {other}"),
            }),
            ConnectEnd::Reset(WtErrorCode::SessionGone as u64),
        ),
    }
}

/// H3 層の `SessionClosed` をサーバー側の終了表現へ変換する
///
/// トランスポート側の終了コードが `WT_SESSION_GONE` ならピアの
/// `WT_CLOSE_SESSION` による終了である。それ以外はフロー制御違反などの
/// セッションエラーであり、アプリケーションの正常終了ではない。
/// (draft-ietf-webtrans-http3-15 Section 6 / 9.5)
fn session_end_from_closed(
    error_code: u64,
    close_error_code: u32,
    close_message: String,
) -> SessionEnd {
    if error_code != WtErrorCode::SessionGone as u64 {
        return SessionEnd::Aborted(SessionAbort::ProtocolViolation {
            message: format!("session closed with transport error code {error_code:#x}"),
        });
    }
    if close_error_code != 0 {
        return SessionEnd::Aborted(SessionAbort::SessionError {
            error_code: close_error_code,
            message: close_message,
        });
    }
    SessionEnd::Closed(CloseInfo {
        error_code: 0,
        message: close_message,
        transport_error_code: None,
    })
}

/// QUIC 接続の終了理由をセッションの終了表現へ変換する
fn session_end_from_connection(reason: Option<tobi_quic::ConnectionError>) -> SessionEnd {
    match reason {
        None => SessionEnd::Aborted(SessionAbort::DriverStopped),
        Some(reason) => {
            let error = tobi_quic::Error::Connection(reason.clone());
            if normal_session_close(&error) {
                SessionEnd::Closed(normal_close_info())
            } else {
                SessionEnd::Transport(reason)
            }
        }
    }
}

/// ピアが開始した単方向ストリームを受け付ける
///
/// 別セッション宛てのストリームは破棄する。ブラウザーは同じ接続で複数の
/// セッションを扱うため、他セッション宛てのストリームが届いてもセッションを
/// 閉じない (draft-ietf-webtrans-http3-15 Section 4.2)。
async fn accept_uni_stream(
    uni_rx: &mut mpsc::Receiver<WtRecvStream>,
    session_id: u64,
) -> Result<WtRecvStream> {
    loop {
        let stream = uni_rx.recv().await.ok_or(Error::StreamClosed)?;
        if stream.session_id() != session_id {
            tracing::debug!(
                "WebTransport: discarding uni stream {} for another session ({} != {})",
                stream.stream_id(),
                stream.session_id(),
                session_id
            );
            continue;
        }
        tracing::debug!(
            "WebTransport: accepted uni recv stream {} (0x{:x})",
            stream.stream_id(),
            stream.stream_id()
        );
        return Ok(stream);
    }
}

/// アプリの受理待ちとは独立に WT ヘッダーを読み、所属を確定する。
/// 終了後に所属が判明した方向も、この経路でピアへ中断を通知する。
fn spawn_bidi_router(
    connection: Connection,
    session_id: u64,
    lifecycle: Arc<SessionLifecycle>,
) -> (TaskGuard, mpsc::Receiver<Result<WtBiStream>>) {
    let (tx, rx) = mpsc::channel(MAX_PENDING_BIDI_HEADERS);
    let task = tokio::spawn(async move {
        let mut headers = JoinSet::new();
        loop {
            let result = tokio::select! {
                biased;
                () = tx.closed() => break,
                finished = headers.join_next(), if !headers.is_empty() => {
                    match finished {
                        Some(Ok(Ok(Some(stream)))) => Ok(stream),
                        Some(Ok(Err(error))) => Err(error),
                        Some(Err(error)) => Err(Error::Internal(error.to_string())),
                        Some(Ok(Ok(None))) | None => continue,
                    }
                }
                accepted = connection.accept_bidirectional_stream(),
                    if headers.len() < MAX_PENDING_BIDI_HEADERS => {
                    match accepted {
                        Ok(stream) => {
                            headers.spawn(read_bidi_header(stream, session_id, Arc::clone(&lifecycle)));
                            continue;
                        }
                        Err(error) => {
                            let _ = lifecycle.while_active(async {
                                tx.send(Err(Error::Quic(error))).await.map_err(|_| Error::SessionClosed)
                            }).await;
                            break;
                        }
                    }
                }
            };
            let _ = lifecycle
                .while_active(async { tx.send(result).await.map_err(|_| Error::SessionClosed) })
                .await;
        }
    });
    (TaskGuard::new(task), rx)
}

async fn receive_bidi_stream(rx: &mut mpsc::Receiver<Result<WtBiStream>>) -> Result<WtBiStream> {
    rx.recv().await.ok_or(Error::ConnectionClosed)?
}

/// 双方向ストリームの WT ヘッダーを読み、アプリケーションのペイロードを取り出す
///
/// 別セッション宛てのストリームは `Ok(None)` を返して破棄する。
async fn read_bidi_header(
    stream: tobi_quic::BidirectionalStream,
    session_id: u64,
    lifecycle: Arc<SessionLifecycle>,
) -> Result<Option<WtBiStream>> {
    let stream_id = stream.id();
    let (mut send, mut recv) = stream.split();

    let mut header_buf: Vec<u8> = Vec::new();
    let (header_len, pending, fin) = loop {
        let mut buf = vec![0u8; 65536];
        let read = recv.receive(&mut buf).await.map_err(Error::Quic)?;
        if read.len == 0 && read.fin {
            return Err(Error::StreamClosed);
        }
        header_buf.extend_from_slice(&buf[..read.len]);
        match StreamHeader::decode_bidirectional_checked(&header_buf) {
            Ok((parsed, consumed)) => {
                if parsed.session_id() != session_id {
                    tracing::debug!(
                        "WebTransport: discarding bidi stream {} for another session \
                         ({} != {})",
                        stream_id,
                        parsed.session_id(),
                        session_id
                    );
                    return Ok(None);
                }
                break (consumed as u64, header_buf.split_off(consumed), read.fin);
            }
            Err(StreamHeaderDecodeError::BufferTooShort) => continue,
            Err(e) => {
                return Err(Error::Internal(format!("bidi header decode error: {e:?}")));
            }
        }
    };

    tracing::debug!(
        "WebTransport: accepted bidi stream {} (0x{:x})",
        stream_id,
        stream_id
    );

    send.set_drop_error_code(WtErrorCode::SessionGone as u64);
    recv.set_drop_error_code(WtErrorCode::SessionGone as u64);
    if lifecycle.reliable_reset {
        // ピアが開始したストリームのローカル送信方向にヘッダーはない。
        send.set_reliable_reset_prefix(0)
            .await
            .map_err(Error::Quic)?;
    }
    let directions = StreamDirections::peer(true);
    if let Err(error) = lifecycle.register(stream_id, directions) {
        lifecycle.stop_stream(stream_id, directions).await;
        return Err(error);
    }
    let send_stream = WtSendStream::managed(send, Arc::clone(&lifecycle), true);
    let recv_stream = WtRecvStream::with_session(
        recv,
        session_id,
        pending,
        header_len,
        fin,
        Some(Arc::clone(&lifecycle)),
    );
    if let Some(flow) = &lifecycle.flow {
        // WT ヘッダーを除いた本文だけをデータ枠に計上する。
        flow.on_peer_stream_opened(true, recv_stream.pending.len())
            .map_err(Error::SessionAborted)?;
    }
    Ok(Some(WtBiStream {
        stream_id,
        send: send_stream,
        recv: recv_stream,
    }))
}

/// このセッション宛ての DATAGRAM を 1 件受信する
///
/// 別セッション宛ての DATAGRAM は読み捨てる
/// (draft-ietf-webtrans-http3-15 Section 4.5)。
async fn receive_session_datagram(connection: &Connection, session_id: u64) -> Result<Vec<u8>> {
    loop {
        let raw = connection.receive_datagram().await.map_err(Error::Quic)?;
        let (datagram, _) = Datagram::decode(&raw)
            .map_err(|error| Error::InvalidState(format!("invalid DATAGRAM payload: {error:?}")))?;
        if datagram.session_id == session_id {
            return Ok(datagram.payload);
        }
        tracing::debug!(
            "WebTransport: discarding DATAGRAM for another session ({} != {})",
            datagram.session_id,
            session_id
        );
    }
}

/// WT ヘッダーの読み込みを並行して進める双方向ストリームの上限
///
/// 悪意あるピアがヘッダーを送らないまま大量のストリームを開いても、
/// タスクとメモリが増え続けないようにする。
const MAX_PENDING_BIDI_HEADERS: usize = 32;

/// サーバー側のセッションへ到着したデータまたはピアが開始したストリーム
pub enum Incoming {
    /// ピアが開始した双方向ストリーム。
    ///
    /// WT ヘッダーは受信済みで、アプリケーションのペイロードから読み出せる。
    Bidirectional(WtBiStream),
    /// ピアが開始した単方向ストリーム。
    Unidirectional(WtRecvStream),
    /// このセッション宛ての DATAGRAM のペイロード。
    Datagram(Vec<u8>),
}

/// サーバー側で観測したセッションのクローズ情報
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseInfo {
    /// アプリケーションが指定したクローズコード
    ///
    /// ピアが `WT_CLOSE_SESSION` を送らずに CONNECT ストリームを正常に閉じた
    /// 場合は 0 になる。これはクローズコード 0・理由が空の
    /// `WT_CLOSE_SESSION` と等価である (draft-ietf-webtrans-http3-15 Section 6)。
    pub error_code: u32,
    /// アプリケーションが指定したクローズ理由
    pub message: String,
    /// セッション終了時に使われたトランスポート側のエラーコード
    pub transport_error_code: Option<u64>,
}

/// クローズコード 0・理由が空のクローズ情報を作る
///
/// `WT_CLOSE_SESSION` を受け取らずに CONNECT ストリームが終了した場合も、
/// これと同じ扱いになる (draft-ietf-webtrans-http3-15 Section 6)。
fn normal_close_info() -> CloseInfo {
    CloseInfo {
        error_code: 0,
        message: String::new(),
        transport_error_code: None,
    }
}

/// 正常な QUIC 終了かどうかを判定する
///
/// アプリケーションエラーコード `0x100` は WebTransport のセッション終了を
/// 伝えるために使う (draft-ietf-webtrans-http3-15 Section 9.5)。
/// HTTP/3 のエラーコードや、それ以外のアプリケーションエラーは異常終了として
/// 扱う。
fn normal_session_close(error: &tobi_quic::Error) -> bool {
    let reason = match error {
        tobi_quic::Error::Connection(reason)
        | tobi_quic::Error::Stream(tobi_quic::StreamError::ConnectionLost(reason)) => reason,
        _ => return false,
    };
    matches!(
        reason,
        tobi_quic::ConnectionError::Closed
            | tobi_quic::ConnectionError::Application { code: 0x100, .. }
    )
}

/// サーバー側でセッションが異常終了した理由
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAbort {
    /// ピアが `WT_CLOSE_SESSION` 以外の方法で CONNECT ストリームを終了した
    ///
    /// RESET_STREAM のアプリケーションエラーコードを保持する。こちらから
    /// 正常終了を開始した後に届いた `WT_SESSION_GONE` のリセットは、終了への
    /// 応答であるためこの理由にならない。
    ConnectStreamReset {
        /// RESET_STREAM のアプリケーションエラーコード
        error_code: u64,
    },
    /// `WT_CLOSE_SESSION` に 0 以外のアプリケーションエラーコードが付いていた
    SessionError {
        /// `WT_CLOSE_SESSION` のアプリケーションエラーコード
        error_code: u32,
        /// アプリケーションが指定したクローズ理由
        message: String,
    },
    /// CONNECT ストリームのデータが WebTransport のカプセルとして解釈できない
    ProtocolViolation {
        /// 観測したエラーの説明
        message: String,
    },
    /// QUIC ドライバーが接続の終了理由を通知せずに停止した。
    DriverStopped,
    /// CONNECT への終了カプセルの書き込みを期限内に完了できなかった。
    ConnectCloseTimeout,
}

/// セッションの終了状態
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    /// 正常に終了した
    Closed(CloseInfo),
    /// 異常終了した
    Aborted(SessionAbort),
    /// QUIC 接続が終了した
    Transport(tobi_quic::ConnectionError),
}

/// [`WtSessionRequest::accept_raw`] で受理したセッションの構成要素。
pub struct WtSessionParts {
    /// CONNECT ストリームの ID。
    pub session_id: u64,
    /// ピアが使用したドラフト。
    pub draft: DraftVersion,
    /// HTTP/3 の下で使用する QUIC 接続。
    pub connection: Connection,
    /// 分類済みの WebTransport 単方向ストリーム。自動のクレジット会計は行わない。
    pub uni_rx: mpsc::Receiver<WtRecvStream>,
    /// CONNECT 受理までに HTTP/3 が生成したイベント。
    pub initial_events: Vec<Event>,
    /// WebTransport のセッション単位のフロー制御が両端で有効になったか。
    pub flow_control_enabled: bool,
    /// ローカルが広告した初期上限。
    pub local_limits: FlowControlLimits,
    /// ピアが広告した初期上限。
    pub remote_limits: FlowControlLimits,
    /// CONNECT ストリームの送信側。
    ///
    /// 自動の書き込みタスクはない。破棄すると未終端の送信側はリセットされる。
    pub _connect_send: Arc<AsyncMutex<SendStream>>,
    /// CONNECT ストリームの受信側 (ドロップ防止のため保持する)
    pub _connect_recv: ReceiveStream,
    /// H3 制御ストリームと QPACK ストリームの送信側 (ドロップ防止のため保持する)
    pub _h3_streams: H3Streams,
    // 単方向ストリーム受信タスク (ドロップ時に中断する)
    _uni_task: TaskGuard,
}

impl WtSession {
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn draft(&self) -> DraftVersion {
        self.draft
    }

    /// 受理済み QUIC 接続のハンドルを返す。
    ///
    /// 接続状態の参照や接続の終了に使う。このハンドルで直接ストリームや
    /// DATAGRAM を操作すると、セッションの自動管理を通らない。
    pub fn connection(&self) -> Connection {
        self.connection.clone()
    }

    /// 単方向送信ストリームを開く。
    pub async fn open_uni_stream(&mut self) -> Result<WtSendStream> {
        let lifecycle = &self.lifecycle;
        lifecycle
            .while_active(async {
                let guard = self.reserve_stream_open(false).await?;
                let mut send = self
                    .connection
                    .open_send_stream()
                    .await
                    .map_err(Error::Quic)?;
                guard.commit();
                self.write_data_header(&mut send, false).await?;
                Ok(WtSendStream::managed(send, Arc::clone(lifecycle), false))
            })
            .await
    }

    /// 単方向受信ストリームを受け付ける。
    pub async fn accept_uni_stream(&mut self) -> Result<WtRecvStream> {
        self.lifecycle
            .while_active(accept_uni_stream(&mut self.uni_rx, self.session_id))
            .await
    }

    /// 双方向ストリームを受け付ける。
    pub async fn accept_bi_stream(&mut self) -> Result<WtBiStream> {
        self.lifecycle
            .while_active(receive_bidi_stream(&mut self.bidi_rx))
            .await
    }

    /// 双方向ストリームを開く。
    pub async fn open_bi_stream(&mut self) -> Result<WtBiStream> {
        let lifecycle = &self.lifecycle;
        lifecycle
            .while_active(async {
                let guard = self.reserve_stream_open(true).await?;
                let stream = self
                    .connection
                    .open_bidirectional_stream()
                    .await
                    .map_err(Error::Quic)?;
                guard.commit();
                let stream_id = stream.id();
                let (mut send, mut recv) = stream.split();
                recv.set_drop_error_code(WtErrorCode::SessionGone as u64);
                self.write_data_header(&mut send, true).await?;
                Ok(WtBiStream {
                    stream_id,
                    send: WtSendStream::managed(send, Arc::clone(lifecycle), false),
                    // ローカル起点の受信方向にヘッダーはない。
                    recv: WtRecvStream::with_session(
                        recv,
                        self.session_id,
                        Vec::new(),
                        0,
                        false,
                        Some(Arc::clone(lifecycle)),
                    ),
                })
            })
            .await
    }

    async fn reserve_stream_open(&self, bidirectional: bool) -> Result<StreamOpenGuard> {
        if let Some(flow) = &self.lifecycle.flow {
            flow.reserve_stream_open(bidirectional)
                .await
                .map_err(Error::SessionAborted)?;
        }
        Ok(StreamOpenGuard::new(
            self.lifecycle.flow.clone(),
            bidirectional,
        ))
    }

    /// ヘッダーを送信し、セッションに関連付ける。
    async fn write_data_header(&self, send: &mut SendStream, bidirectional: bool) -> Result<()> {
        let header = StreamHeader::new(self.session_id)
            .expect("session_id must be a client-initiated bidirectional stream id");
        let mut bytes = Vec::new();
        if bidirectional {
            header.encode_bidirectional(&mut bytes);
        } else {
            header.encode_unidirectional(&mut bytes);
        }
        let header_len = bytes.len() as u64;
        // 関連付けより先に送信がキャンセルされても、ピアが識別できる部分は保つ。
        send.set_drop_error_code(WtErrorCode::SessionGone as u64);
        if self.lifecycle.reliable_reset {
            send.set_reliable_reset_prefix(header_len)
                .await
                .map_err(Error::Quic)?;
        }
        send.send_all(&bytes).await.map_err(Error::Quic)?;
        let directions = StreamDirections::local(header_len, bidirectional);
        if let Err(error) = self.lifecycle.register(send.id(), directions) {
            self.lifecycle.stop_stream(send.id(), directions).await;
            return Err(error);
        }
        Ok(())
    }

    /// このセッション宛ての DATAGRAM を送信する
    ///
    /// HTTP Datagram のセッション ID の付与はこの API が行うため、利用側は
    /// ペイロードだけを渡す。送信は接続の送信キューを待つため `&mut self` を
    /// 要求する。エンコード後のサイズが
    /// `Connection::max_datagram_size` を超える場合はエラーを返す。
    /// (draft-ietf-webtrans-http3-15 Section 4.5)
    ///
    /// # エラー
    ///
    /// ピアが DATAGRAM に対応していない場合、ペイロードが大きすぎる場合、
    /// セッションが終了している場合はエラーを返す。
    pub async fn send_datagram(&mut self, payload: &[u8]) -> Result<()> {
        self.lifecycle
            .while_active(async {
                let mut data = Vec::new();
                Datagram::new(self.session_id, payload.to_vec())
                    .map_err(|error| Error::InvalidState(format!("invalid DATAGRAM: {error:?}")))?
                    .encode(&mut data);
                self.connection
                    .send_datagram_wait(data)
                    .await
                    .map_err(Error::Quic)
            })
            .await
    }

    /// このセッション宛ての DATAGRAM を 1 件受信する。
    ///
    /// 他セッション宛ては読み捨てる。セッションまたは QUIC 接続の終了後はエラーを返す。
    pub async fn receive_datagram(&mut self) -> Result<Vec<u8>> {
        self.lifecycle
            .while_active(receive_session_datagram(&self.connection, self.session_id))
            .await
    }

    /// 関連するストリームの終端を送信キューへ積むまで待つ。ピアの受領は待たない。
    ///
    /// 正常終了やローカルからの正常な終了ではクローズ情報を返す。ピアからの予期しない
    /// CONNECT リセット、非ゼロの終了コード、終了書き込みの失敗は [`Error::SessionAborted`]、
    /// QUIC の異常終了は理由を保持した [`Error::Quic`] を返す。
    pub async fn wait_closed(&mut self) -> Result<CloseInfo> {
        session_end_result(self.lifecycle.wait_end(true).await)
    }

    /// 到着した双方向ストリーム、単方向ストリーム、DATAGRAM のいずれかを返す
    ///
    /// 受信種別が分からないアプリケーションで、複数の受信を同時に待つために使う。
    /// 別セッション宛てのストリームと DATAGRAM は読み捨て、このセッション宛ての
    /// ものだけを返す。
    ///
    /// ピアがセッションを終了した場合と、QUIC 接続が正常に終了した場合は
    /// [`Error::SessionClosed`] を返す。異常終了は
    /// [`Error::SessionAborted`] または [`Error::Quic`] を返す。
    /// (draft-ietf-webtrans-http3-15 Section 6)
    ///
    /// # キャンセルの安全性
    ///
    /// 同じ `WtSession` を保持したまま、完了前の future だけを破棄して `receive` を
    /// 呼び直しても、キャンセルそのものによってこのセッション宛ての未返却のストリームや
    /// DATAGRAM を失うことはない。すでに進んだ受理や解析は巻き戻さない。
    ///
    /// この保証は、返却順序、次の呼び出しでの特定の項目の返却、待機の完了には及ばない。
    /// セッション終了後の未返却項目の取り出しと、キューの上限やネットワーク損失による
    /// DATAGRAM の欠落防止も対象外である。別の受信処理が同じ QUIC 接続から先に項目を
    /// 取り出す場合や、呼び出し側が返り値を破棄する場合も対象外である。
    ///
    /// # エラー
    ///
    /// セッションの終了、または QUIC 接続の異常終了でエラーを返す。
    pub async fn receive(&mut self) -> Result<Incoming> {
        let lifecycle = Arc::clone(&self.lifecycle);
        let connection = &self.connection;
        let session_id = self.session_id;
        let uni_rx = &mut self.uni_rx;
        let bidi_rx = &mut self.bidi_rx;
        lifecycle
            .while_active(async {
                tokio::select! {
                    accepted = receive_bidi_stream(bidi_rx) => {
                        accepted.map(Incoming::Bidirectional)
                    }
                    accepted = accept_uni_stream(uni_rx, session_id) => {
                        accepted.map(Incoming::Unidirectional)
                    }
                    payload = receive_session_datagram(connection, session_id) => {
                        payload.map(Incoming::Datagram)
                    }
                }
            })
            .await
    }

    /// セッションをクローズする
    ///
    /// `WT_CLOSE_SESSION` を DATA フレームに載せて送信し、CONNECT ストリームを
    /// FIN で閉じる。セッション終了時は両端が CONNECT ストリームを閉じる必要が
    /// ある (draft-ietf-webtrans-http3-15 Section 6)。
    ///
    /// クローズ理由は 1024 バイトを超える場合、UTF-8 の文字境界で切り詰める
    /// (draft-ietf-webtrans-http3-15 Section 6)。
    ///
    /// CONNECT ストリームへの書き込みは専用タスクが行う。この future を
    /// キャンセルしても、タスク側で終了処理を続ける。ピアの正常終了との競合は
    /// 成功として扱う。書き込みが進まない場合は RESET で終了を通知する。
    pub async fn close(&mut self, code: u32, reason: &str) -> Result<()> {
        if self.lifecycle.is_closing() {
            return self.wait_closed().await.map(|_| ());
        }
        let (reply, response) = oneshot::channel();
        let submitted = self
            .connect_task_tx
            .send(ConnectTaskCommand {
                code,
                reason: reason[..reason.floor_char_boundary(1024)].to_string(),
                reply,
            })
            .await;
        if submitted.is_ok()
            && let Ok(result) = response.await
            && !matches!(result, Err(Error::SessionClosed))
        {
            return result;
        }
        if self.lifecycle.is_closing() {
            self.wait_closed().await.map(|_| ())
        } else {
            Err(Error::ConnectionClosed)
        }
    }
}

/// セッション終了を `wait_closed` の戻り値へ変換する
fn session_end_result(end: SessionEnd) -> Result<CloseInfo> {
    match end {
        SessionEnd::Closed(info) => Ok(info),
        SessionEnd::Aborted(abort) => Err(Error::SessionAborted(abort)),
        SessionEnd::Transport(reason) => Err(Error::Quic(tobi_quic::Error::Connection(reason))),
    }
}

/// セッション終了を `receive` のエラーへ変換する
fn session_end_as_receive_error(end: SessionEnd) -> Error {
    match end {
        SessionEnd::Closed(_) => Error::SessionClosed,
        SessionEnd::Aborted(abort) => Error::SessionAborted(abort),
        SessionEnd::Transport(reason) => Error::Quic(tobi_quic::Error::Connection(reason)),
    }
}

// ---------------------------------------------------------------------------
// ストリーム型
// ---------------------------------------------------------------------------

/// WebTransport データストリームの送信側。
pub struct WtSendStream {
    stream_id: u64,
    send: SendStream,
    lifecycle: Option<Arc<SessionLifecycle>>,
    pending_send: Option<JoinHandle<Result<u64>>>,
    // ピア起点の送信側はアプリが送信を呼んでいない間も STOP を会計する。
    _stop_monitor: Option<TaskGuard>,
}

impl WtSendStream {
    /// 自動の終了管理とクレジット会計を行わない送信ストリームを構築する。
    pub fn new(stream_id: u64, send: SendStream) -> Self {
        Self {
            stream_id,
            send,
            lifecycle: None,
            pending_send: None,
            _stop_monitor: None,
        }
    }

    fn managed(
        mut send: SendStream,
        lifecycle: Arc<SessionLifecycle>,
        peer_initiated: bool,
    ) -> Self {
        let stream_id = send.id();
        send.set_drop_error_code(ApplicationErrorCode::FIRST);
        let stop_monitor = (peer_initiated && lifecycle.flow.is_some()).then(|| {
            let stopped = send.stopped();
            let lifecycle = Arc::clone(&lifecycle);
            TaskGuard::new(tokio::spawn(async move {
                if stopped.await.is_ok() {
                    lifecycle.mark_send_ended(stream_id);
                }
            }))
        });
        Self {
            stream_id,
            send,
            lifecycle: Some(lifecycle),
            pending_send: None,
            _stop_monitor: stop_monitor,
        }
    }

    /// ピアのクレジットを待ちながら全量を送る。送信側の停止またはセッション終了で失敗する。
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        let lifecycle = self.lifecycle.as_ref();
        let sending = send_with_credit(
            self.stream_id,
            &mut self.send,
            lifecycle.and_then(|state| state.flow.as_ref()),
            &mut self.pending_send,
            data,
        );
        let Some(lifecycle) = lifecycle else {
            return sending.await;
        };
        let result = lifecycle.while_active(sending).await;
        if result.as_ref().is_err_and(send_ended) {
            lifecycle.mark_send_ended(self.stream_id);
        }
        result
    }

    /// 進行中の送信の受理を待ち、送信側を FIN する。
    pub async fn finish(&mut self) -> Result<()> {
        let finishing = async {
            wait_pending_send(&mut self.pending_send).await?;
            self.send.finish().await.map_err(Error::Quic)
        };
        let Some(lifecycle) = &self.lifecycle else {
            return finishing.await;
        };
        let result = lifecycle.while_active(finishing).await;
        if result.is_ok() || result.as_ref().is_err_and(send_ended) {
            lifecycle.mark_send_ended(self.stream_id);
        }
        result
    }

    /// QUIC ストリームの ID を返す。
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

impl Drop for WtSendStream {
    fn drop(&mut self) {
        if let Some(lifecycle) = &self.lifecycle
            && lifecycle.mark_send_ended(self.stream_id)
        {
            // 終了とハンドル破棄が重なっても、別のコードで中断しない。
            self.send
                .set_drop_error_code(WtErrorCode::SessionGone as u64);
        }
    }
}

fn send_ended(error: &Error) -> bool {
    matches!(
        error,
        Error::StreamClosed
            | Error::Quic(tobi_quic::Error::Stream(
                tobi_quic::StreamError::Stopped { .. } | tobi_quic::StreamError::FinishedSending
            ))
    )
}

/// 送信操作を、キャンセルされても完走するタスクで実行する
///
/// `SendStream::start_send` の受理量ハンドルは、呼び出し側の future が
/// キャンセルされても更新され続ける。タスクで操作を所有することで、未受理分の
/// WT_MAX_DATA クレジットを確実に返す。
async fn send_with_credit(
    stream_id: u64,
    send: &mut SendStream,
    flow: Option<&Arc<SessionFlowControl>>,
    pending: &mut Option<JoinHandle<Result<u64>>>,
    data: &[u8],
) -> Result<()> {
    wait_pending_send(pending).await?;
    let Some(flow) = flow else {
        return send.send_all(data).await.map_err(Error::Quic);
    };
    let mut rest = data;
    while !rest.is_empty() {
        let granted = tokio::select! {
            biased;
            stopped = send.stopped() => {
                return match stopped.map_err(Error::Quic)? {
                    Some(error_code) => Err(Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::Stopped { error_code }))),
                    None => Err(Error::StreamClosed),
                };
            }
            grant = flow.reserve_send_data(rest.len() as u64) => grant.map_err(Error::SessionAborted)? as usize,
        };
        let operation = send.start_send(&rest[..granted]);
        let accepted = operation.accepted_handle();
        let flow_for_task = Arc::clone(flow);
        let granted_bytes = granted as u64;
        *pending = Some(tokio::spawn(async move {
            let result = operation.await;
            let accepted_bytes = accepted.load(Ordering::Acquire) as u64;
            flow_for_task.release_send_data(granted_bytes.saturating_sub(accepted_bytes));
            result.map(|accepted| accepted as u64).map_err(Error::Quic)
        }));
        let joined = {
            let handle = pending.as_mut().expect("pending send must exist");
            (&mut *handle).await
        };
        *pending = None;
        let accepted_bytes =
            joined.map_err(|error| Error::Internal(format!("send task failed: {error}")))?;
        let accepted_bytes = accepted_bytes?;
        if accepted_bytes == 0 {
            return Err(Error::Internal(
                "stream send completed without accepting data".into(),
            ));
        }
        tracing::trace!(
            "WebTransport: sent {accepted_bytes} bytes on stream {stream_id} (granted {granted})"
        );
        rest = &rest[accepted_bytes as usize..];
    }
    Ok(())
}

/// 進行中の送信操作が終わるまで待つ
async fn wait_pending_send(pending: &mut Option<JoinHandle<Result<u64>>>) -> Result<()> {
    if let Some(handle) = pending.as_mut() {
        let result = (&mut *handle).await;
        // JoinError でも必ず消費済みのハンドルを外す。残すと次の poll で
        // 完了済み JoinHandle を poll して panic する。
        *pending = None;
        result.map_err(|error| Error::Internal(format!("send task failed: {error}")))??;
    }
    Ok(())
}

/// ピアが開始した単方向ストリーム、または双方向ストリームの受信側。
///
/// FIN またはリセットまで読むと、消費量とストリーム枠を会計する。途中で破棄した
/// 場合は `STOP_SENDING` を送り、最終サイズを知らないまま枠を増やさない。
pub struct WtRecvStream {
    stream_id: u64,
    session_id: u64,
    recv: ReceiveStream,
    pending: Vec<u8>,
    pending_fin: bool,
    lifecycle: Option<Arc<SessionLifecycle>>,
    header_len: u64,
    received: u64,
    accounted_end: bool,
}

impl WtRecvStream {
    /// 自動の終了管理とクレジット会計を行わない受信ストリームを構築する。
    pub fn new(stream_id: u64, session_id: u64, recv: ReceiveStream, pending: Vec<u8>) -> Self {
        let mut stream = Self::with_session(recv, session_id, pending, 0, false, None);
        stream.stream_id = stream_id;
        stream
    }

    fn with_session(
        mut recv: ReceiveStream,
        session_id: u64,
        pending: Vec<u8>,
        header_len: u64,
        pending_fin: bool,
        lifecycle: Option<Arc<SessionLifecycle>>,
    ) -> Self {
        if lifecycle.is_some() {
            recv.set_drop_error_code(ApplicationErrorCode::FIRST);
        }
        Self {
            stream_id: recv.id(),
            session_id,
            received: pending.len() as u64,
            recv,
            pending,
            pending_fin,
            lifecycle,
            header_len,
            accounted_end: false,
        }
    }

    /// このストリームが属するセッション ID を返す。
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// 本文を読み取る。FIN 後は [`Error::StreamClosed`] を返す。
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        if let Some(lifecycle) = self.lifecycle.clone() {
            lifecycle.while_active(self.recv_active()).await
        } else {
            self.recv_active().await
        }
    }

    async fn recv_active(&mut self) -> Result<Vec<u8>> {
        let flow = self
            .lifecycle
            .as_ref()
            .and_then(|state| state.flow.as_ref());
        if let Some(abort) = flow.and_then(|flow| flow.abort_reason()) {
            return Err(Error::SessionAborted(abort));
        }
        if !self.pending.is_empty() || self.pending_fin {
            let data = std::mem::take(&mut self.pending);
            if let Some(flow) = flow {
                flow.consume_pending_data(data.len());
            }
            if std::mem::take(&mut self.pending_fin) {
                self.close_flow(None)?;
            }
            return if data.is_empty() {
                Err(Error::StreamClosed)
            } else {
                Ok(data)
            };
        }
        match self.recv.receive_vec(64 * 1024).await {
            Ok(chunk) => {
                if let Some(flow) = flow {
                    flow.deliver_data(chunk.data.len())
                        .map_err(Error::SessionAborted)?;
                }
                self.received += chunk.data.len() as u64;
                if chunk.fin {
                    // データと FIN が同時に届いても、次回の recv を待たずに枠を返す。
                    self.close_flow(None)?;
                }
                if chunk.data.is_empty() {
                    Err(Error::StreamClosed)
                } else {
                    Ok(chunk.data)
                }
            }
            Err(
                error @ tobi_quic::Error::Stream(tobi_quic::StreamError::Reset {
                    final_size, ..
                }),
            ) => {
                self.close_flow(Some(final_size))?;
                Err(Error::Quic(error))
            }
            Err(error) => Err(Error::Quic(error)),
        }
    }

    fn close_flow(&mut self, final_size: Option<u64>) -> Result<()> {
        if self.accounted_end {
            return Ok(());
        }
        if let Some(lifecycle) = &self.lifecycle {
            if let Some(flow) = &lifecycle.flow {
                flow.on_stream_data_end(self.header_len, final_size, self.received)
                    .map_err(Error::SessionAborted)?;
            }
            lifecycle.mark_recv_ended(self.stream_id, true);
        }
        self.accounted_end = true;
        Ok(())
    }

    /// QUIC ストリームの ID を返す。
    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

impl Drop for WtRecvStream {
    fn drop(&mut self) {
        if !self.accounted_end
            && let Some(lifecycle) = &self.lifecycle
            && lifecycle.mark_recv_ended(self.stream_id, false)
        {
            self.recv
                .set_drop_error_code(WtErrorCode::SessionGone as u64);
        }
    }
}

/// ピアが開始した、またはローカルが開いた双方向ストリーム
///
/// 送信側と受信側の薄いラッパーである。`into_parts` で分割しても、両半分は
/// フロー制御と終了状態を共有する。
pub struct WtBiStream {
    stream_id: u64,
    send: WtSendStream,
    recv: WtRecvStream,
}

impl WtBiStream {
    /// 送信と受信のストリームから双方向ストリームを構築する
    pub fn from_parts(send: WtSendStream, recv: WtRecvStream) -> Self {
        Self {
            stream_id: send.stream_id,
            send,
            recv,
        }
    }

    /// 双方向ストリームを送信側と受信側に分解する
    ///
    /// 分解後も両半分はフロー制御と双方の終了状態を共有する。
    pub fn into_parts(self) -> (WtSendStream, WtRecvStream) {
        (self.send, self.recv)
    }

    /// データを全量送信する
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        self.send.send(data).await
    }

    /// データを 1 チャンク受信する
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        self.recv.recv().await
    }

    /// 送信側を終了する
    ///
    /// ピアの送信方向が既に終了していれば、双方向ストリームが完全に閉じた
    /// ものとして WT_MAX_STREAMS の枠を返す。
    pub async fn finish(&mut self) -> Result<()> {
        self.send.finish().await
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

// ---------------------------------------------------------------------------
// SETTINGS パースと draft 判定
// ---------------------------------------------------------------------------

/// SETTINGS パース中間状態
#[derive(Debug)]
enum SettingsParseState {
    NeedMoreData,
    Error(String),
}

/// ピアの SETTINGS ペイロードの上限 (バイト)
///
/// SETTINGS フレームの Length はピアが自由に宣言できる。上限を検証せずに
/// 宣言された長さまで受信を続けると、数バイトの宣言だけでメモリを消費させられる。
/// RFC 9114 Section 7.2.4 は SETTINGS のサイズ上限を定めていないため、
/// 現在定義されている項目 (最大でも数十バイト) に対して十分な余裕を持たせた
/// 実装上の防御的制限として設ける。
const MAX_SETTINGS_PAYLOAD: usize = 64 * 1024;

/// H3 制御ストリームのバッファから SETTINGS をパースする
///
/// フレームが分割されて届いた場合は [`SettingsParseState::NeedMoreData`] を返し、
/// 呼び出し側に受信の継続を促す。宣言されたペイロード長が
/// [`MAX_SETTINGS_PAYLOAD`] を超える場合は、実際の受信を待たずにエラーにする。
fn parse_settings_from_control(buf: &[u8]) -> std::result::Result<H3Settings, SettingsParseState> {
    // ストリームタイプバイト (0x00) をスキップする
    let (stream_type, type_len) =
        shiguredo_http3::varint::decode(buf).map_err(|_| SettingsParseState::NeedMoreData)?;
    if stream_type != VarInt::ZERO {
        return Err(SettingsParseState::Error(format!(
            "expected control stream type 0x00, got {:#x}",
            stream_type.get()
        )));
    }
    let rest = &buf[type_len..];

    // フレームタイプを読む
    let (frame_type, ft_len) =
        shiguredo_http3::varint::decode(rest).map_err(|_| SettingsParseState::NeedMoreData)?;
    if frame_type != VarInt::from_static(0x04) {
        return Err(SettingsParseState::Error(format!(
            "expected SETTINGS frame type 0x04, got {:#x}",
            frame_type.get()
        )));
    }

    // フレーム長を読む
    let (payload_len, pl_len) = shiguredo_http3::varint::decode(&rest[ft_len..])
        .map_err(|_| SettingsParseState::NeedMoreData)?;
    // VarInt の値をそのまま usize へ変換すると、32 bit 環境では切り詰められる。
    // 変換と加算の両方を検査し、宣言された長さだけで受信バッファを増やさない。
    let payload_len = usize::try_from(payload_len.get()).map_err(|_| {
        SettingsParseState::Error("SETTINGS payload length exceeds addressable size".into())
    })?;
    if payload_len > MAX_SETTINGS_PAYLOAD {
        return Err(SettingsParseState::Error(format!(
            "SETTINGS payload length {payload_len} exceeds the {MAX_SETTINGS_PAYLOAD} byte limit"
        )));
    }
    let payload_start = ft_len
        .checked_add(pl_len)
        .ok_or_else(|| SettingsParseState::Error("SETTINGS payload offset overflow".into()))?;
    let payload_end = payload_start
        .checked_add(payload_len)
        .ok_or_else(|| SettingsParseState::Error("SETTINGS payload end offset overflow".into()))?;
    if rest.len() < payload_end {
        return Err(SettingsParseState::NeedMoreData);
    }

    // SETTINGS ペイロードをパースする
    let payload_buf = &rest[payload_start..payload_end];
    let mut payload = SettingsPayload::new();
    let mut pos = 0;
    while pos < payload_buf.len() {
        let (id, id_len) = shiguredo_http3::varint::decode(&payload_buf[pos..])
            .map_err(|_| SettingsParseState::Error("settings id decode error".into()))?;
        pos += id_len;
        let (value, value_len) = shiguredo_http3::varint::decode(&payload_buf[pos..])
            .map_err(|_| SettingsParseState::Error("settings value decode error".into()))?;
        pos += value_len;
        let setting = Setting::from_wire(id, value)
            .map_err(|e| SettingsParseState::Error(format!("settings wire error: {e}")))?;
        payload
            .add(setting)
            .map_err(|e| SettingsParseState::Error(format!("settings add error: {e}")))?;
    }

    let settings = H3Settings::from_payload(&payload);
    tracing::debug!("WebTransport: client SETTINGS parsed");
    Ok(settings)
}

/// draft バージョンに合わせたサーバー WT 設定を構築する
///
/// フロー制御の初期値は draft-14 / 15 / 17 では SETTINGS で通知する。
/// draft-02 / 07 にはフロー制御の仕組みがないため、最大セッション数だけを
/// 通知する (draft-ietf-webtrans-http3-15 Section 5.1 / 5.5)。
/// draft-17 は SETTINGS_WT_ENABLED のコードポイントが draft-15 / 16 と異なる
/// (draft-ietf-webtrans-http3-17 Section 3.1)。
/// `draft07_settings_compat` を指定すると、draft-07 用の最大セッション数と
/// draft-14 用の初期フロー制御上限を併せて通知する。
fn build_server_wt_settings(
    draft: DraftVersion,
    limits: ServerLimits,
    draft07_settings_compat: bool,
) -> shiguredo_http3::webtransport::Settings {
    tracing::info!("WebTransport: building server settings for {draft:?}");
    // SETTINGS の値は VarInt で表現できる必要がある
    let varint = |value: u64| VarInt::new(value).expect("settings value fits in VarInt");
    if draft07_settings_compat {
        // draft-07 の SETTINGS ID で WebTransport を表明しつつ、
        // draft-14 用の ID で初期フロー制御の上限を広告する
        return shiguredo_http3::webtransport::Settings::new()
            .webtransport_max_sessions_draft07(varint(limits.max_sessions))
            .wt_initial_max_streams_uni(varint(limits.initial_max_streams_uni))
            .wt_initial_max_streams_bidi(varint(limits.initial_max_streams_bidi))
            .wt_initial_max_data(varint(limits.initial_max_data));
    }
    match draft {
        DraftVersion::Draft17 => shiguredo_http3::webtransport::Settings::new()
            .wt_enabled_draft17(VarInt::from_static(1))
            .wt_initial_max_streams_uni(varint(limits.initial_max_streams_uni))
            .wt_initial_max_streams_bidi(varint(limits.initial_max_streams_bidi))
            .wt_initial_max_data(varint(limits.initial_max_data)),
        DraftVersion::Draft15 => shiguredo_http3::webtransport::Settings::new()
            .wt_enabled(VarInt::from_static(1))
            .wt_initial_max_streams_uni(varint(limits.initial_max_streams_uni))
            .wt_initial_max_streams_bidi(varint(limits.initial_max_streams_bidi))
            .wt_initial_max_data(varint(limits.initial_max_data)),
        // draft-07 判定のクライアントは draft-14 用の SETTINGS ID を
        // 解釈しないため、draft-07 用の ID も併せて返す。
        // draft-14 のクライアントは draft-07 用の ID を無視するだけなので
        // 両方返しても問題ない。
        DraftVersion::Draft14 => shiguredo_http3::webtransport::Settings::new()
            .wt_max_sessions_draft14(varint(limits.max_sessions))
            .webtransport_max_sessions_draft07(varint(limits.max_sessions))
            .wt_initial_max_streams_uni(varint(limits.initial_max_streams_uni))
            .wt_initial_max_streams_bidi(varint(limits.initial_max_streams_bidi))
            .wt_initial_max_data(varint(limits.initial_max_data)),
        DraftVersion::Draft07 => shiguredo_http3::webtransport::Settings::new()
            .webtransport_max_sessions_draft07(varint(limits.max_sessions)),
        DraftVersion::Draft02 => {
            shiguredo_http3::webtransport::Settings::new().enable_webtransport_draft02(true)
        }
    }
}

// ---------------------------------------------------------------------------
// 単方向ストリームルーティング
// ---------------------------------------------------------------------------

/// HTTP/3 の接続エラーで QUIC 接続を閉じる
///
/// 制御ストリームと QPACK ストリームの終了は接続エラーであり、HTTP/3 層が
/// 該当するエラーコードを返す (RFC 9114 Section 6.2.1、RFC 9204 Section 4.2)。
/// HTTP/3 の状態機械には QUIC 接続を閉じる入出力がないため、ここで閉じる。
async fn close_on_h3_error(connection: &Connection, error: &Error) {
    // 接続自体が終了している場合は、接続エラーを送り直さない
    if is_connection_lost(error) {
        return;
    }
    let code = match error {
        Error::Http3(shiguredo_http3::Error::ConnectionError(code)) => *code as u64,
        _ => H3ErrorCode::InternalError as u64,
    };
    close_connection_with_code(connection, code).await;
}

/// 接続自体の終了に起因するストリームエラーかを返す
///
/// 接続が閉じた後にストリーム API が返すエラーは、クリティカルストリームの
/// 終了ではない。接続を閉じ直すと、ピアが観測する終了理由を上書きし得る。
fn is_connection_lost(error: &Error) -> bool {
    matches!(
        error,
        Error::Quic(
            tobi_quic::Error::Connection(_)
                | tobi_quic::Error::Stream(tobi_quic::StreamError::ConnectionLost(_))
        )
    )
}

/// 指定したアプリケーションエラーコードで QUIC 接続を閉じる
async fn close_connection_with_code(connection: &Connection, code: u64) {
    let _ = connection.close_application(code, b"").await;
}

/// 単方向ストリームのルーティングタスクが共有する状態
struct UniRouteContext {
    state: Arc<StdMutex<ServerConnectionState>>,
    notify: Arc<Notify>,
    uni_tx: mpsc::Sender<WtRecvStream>,
    flow_slot: Arc<FlowSlot>,
    /// HTTP/3 の接続エラーで QUIC 接続を閉じるためのハンドル
    connection: Connection,
}

/// 初期データ付きの単方向ストリームルーティング
async fn route_uni_stream_with_initial(
    stream_id: u64,
    mut recv_stream: ReceiveStream,
    initial_data: Vec<u8>,
    ctx: Arc<UniRouteContext>,
) {
    let mut type_buf = initial_data;
    let mut fin = false;

    let classified = loop {
        match classify_uni_stream_checked(&type_buf) {
            Ok(result) => break Some(result),
            Err(StreamHeaderDecodeError::BufferTooShort) => {}
            Err(e) => {
                tracing::warn!(
                    "WebTransport: uni stream {} classification error: {e:?}",
                    stream_id
                );
                return;
            }
        }
        if fin {
            return;
        }
        match recv_stream.receive_vec(64 * 1024).await {
            Ok(chunk) => {
                type_buf.extend_from_slice(&chunk.data);
                fin = chunk.fin;
            }
            Err(_) => return,
        }
    };

    route_classified_stream(stream_id, recv_stream, type_buf, classified, fin, ctx).await;
}

async fn route_uni_stream(stream_id: u64, recv_stream: ReceiveStream, ctx: Arc<UniRouteContext>) {
    route_uni_stream_with_initial(stream_id, recv_stream, Vec::new(), ctx).await;
}

/// 分類済みストリームを処理する共通関数
async fn route_classified_stream(
    stream_id: u64,
    mut recv_stream: ReceiveStream,
    type_buf: Vec<u8>,
    classified: Option<ClassifiedUniStream>,
    fin: bool,
    ctx: Arc<UniRouteContext>,
) {
    match classified {
        Some(ClassifiedUniStream::WebTransport {
            session_id,
            data_offset,
        }) => {
            // 別セッション宛てのストリームは受け付けない
            // (draft-ietf-webtrans-http3-15 Section 4.2)。ブラウザーは複数の
            // セッションを同じ接続で扱うため、他セッション宛てのストリームが
            // 届いてもセッションを閉じずに破棄する。セッション ID の照合は
            // 受信側の `WtSession` が受け持つため、ここでは配送する。
            tracing::info!(
                "WebTransport: uni stream {} classified as WebTransport \
                 (session_id={}, data_offset={})",
                stream_id,
                session_id,
                data_offset
            );
            let pending = type_buf[data_offset..].to_vec();
            // このセッションのフロー制御が有効な場合だけ、ストリームの開設と
            // 受信済みデータを計上する。別セッション宛てのストリームは
            // このセッションの枠を消費しない。
            //
            // 2xx より前に到着したストリームは、フロー制御の状態が確定するまで
            // 待ってから計上する。確定前に配送すると、後続のデータで枠を
            // 超過しても検出できない。
            let lifecycle = match ctx.flow_slot.wait().await {
                FlowResolution::Managed(id, lifecycle) if id == session_id => Some(lifecycle),
                FlowResolution::Managed(_, _) => return,
                _ => None,
            };
            if let Some(lifecycle) = &lifecycle {
                recv_stream.set_drop_error_code(WtErrorCode::SessionGone as u64);
                let directions = StreamDirections::peer(false);
                if lifecycle.register(stream_id, directions).is_err() {
                    lifecycle.stop_stream(stream_id, directions).await;
                    return;
                }
                if let Some(flow) = &lifecycle.flow
                    && flow.on_peer_stream_opened(false, pending.len()).is_err()
                {
                    // CONNECT タスクによる終了まで、ピアにはセッション終了で応答する。
                    return;
                }
            }
            let wt_recv = WtRecvStream::with_session(
                recv_stream,
                session_id,
                pending,
                data_offset as u64,
                fin,
                lifecycle.clone(),
            );
            if let Some(lifecycle) = lifecycle {
                let _ = lifecycle
                    .while_active(async {
                        ctx.uni_tx
                            .send(wt_recv)
                            .await
                            .map_err(|_| Error::SessionClosed)
                    })
                    .await;
            } else {
                let _ = ctx.uni_tx.send(wt_recv).await;
            }
        }
        _ => {
            tracing::info!(
                "WebTransport: uni stream {} classified as H3 stream ({} bytes buffered)",
                stream_id,
                type_buf.len()
            );
            let feed = {
                let mut s = ctx
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                s.feed_stream_only(stream_id, &type_buf, fin)
            };
            if let Err(error) = feed {
                tracing::warn!("WebTransport: H3 uni stream {stream_id} failed: {error}");
                close_on_h3_error(&ctx.connection, &error).await;
                return;
            }
            ctx.notify.notify_one();
            if fin {
                return;
            }
            loop {
                let data = match recv_data(&mut recv_stream).await {
                    Ok(Some(data)) => data,
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!(
                            "WebTransport: uni stream {stream_id} closed with an error: {e}"
                        );
                        break;
                    }
                };
                let feed = {
                    let mut s = ctx
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    s.feed_stream_only(stream_id, &data, false)
                };
                if let Err(error) = feed {
                    tracing::warn!("WebTransport: H3 uni stream {stream_id} failed: {error}");
                    close_on_h3_error(&ctx.connection, &error).await;
                    return;
                }
                ctx.notify.notify_one();
            }
            // QPACK ストリームの FIN は接続エラーである (RFC 9204 Section 4.2)
            let feed = {
                let mut s = ctx
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                s.feed_stream_only(stream_id, &[], true)
            };
            if let Err(error) = feed {
                tracing::warn!(
                    "WebTransport: H3 uni stream {stream_id} closed unexpectedly: {error}"
                );
                close_on_h3_error(&ctx.connection, &error).await;
                return;
            }
            ctx.notify.notify_one();
        }
    }
}
