// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! tobi-http3 — tobi-quic を使った HTTP/3 のクライアント / サーバー結線。
//!
//! ALPN が `h3` の QUIC 接続を受け取り、`shiguredo_http3` の Sans I/O 実装へ
//! ストリームを対応付ける。HTTP のヘッダーとイベントは `shiguredo_http3` の型を使う。
//! 接続は 1 タスクで所有し、受信タスクとの間は上限付きチャネルで通信する。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use shiguredo_http3::{ClientConnection, Event, H3InitData, Header, ServerConnection, Settings};
use tobi_quic::{ReceiveStream, SendStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub mod io;

/// HTTP/3 と QUIC の結線で発生するエラー。
pub enum Error {
    /// QUIC の接続またはストリーム操作が失敗した。
    Quic(tobi_quic::Error),
    /// HTTP/3 の状態機械がエラーを検出した。
    Http3(shiguredo_http3::Error),
    /// HTTP/3 の状態機械がストリームエラーを検出した。
    ///
    /// 対象ストリームは破棄され、送信方向が未終端なら RESET_STREAM、
    /// 受信方向には STOP_SENDING を送る。接続は閉じないため、同じ接続で
    /// [`Connection::next_event`] を続けられる。破棄したストリームの後続データは
    /// 状態機械へ渡さず、同じエラーを繰り返さない。QPACK でブロックされた
    /// ヘッダーブロックが後から復号されて返るストリームエラーも、状態機械が
    /// 対象ストリーム ID を返すためこの variant になる。
    Http3StreamError {
        /// エラーを検出した QUIC ストリーム ID。
        stream_id: u64,
        /// 状態機械が返したストリームエラー。
        error: shiguredo_http3::Error,
    },
    /// ALPN が h3 ではない。
    InvalidAlpn,
    /// 操作に必要なクライアント / サーバーの役割と一致しない。
    InvalidRole,
    /// QUIC と HTTP/3 が割り当てたストリーム ID が一致しない。
    StreamIdMismatch,
    /// 送信ストリームがデータを受け付けなかった。
    Closed(String),
    /// 接続が閉じた (ピアまたはローカル)。正常終了か障害かは
    /// [`is_graceful_close`] で判定する。
    PeerClosed(tobi_quic::ConnectionError),
    /// 受信ストリームの読み取りが失敗した。
    Reader(String),
    /// 要求ストリームの開設タスクが失敗した。
    ///
    /// 開設タスクの panic などで返る。接続は閉じず、次回の
    /// [`Connection::send_request`] は新しい開設タスクを起動する。
    Opener(String),
    /// 送信ワーカーが失敗した。
    ///
    /// 要求 / 応答ストリームの STOP_SENDING による停止はこのエラーではなく、
    /// [`Event::StopSending`] として返る。クリティカルストリームの停止は
    /// [`Error::Http3`] の H3_CLOSED_CRITICAL_STREAM になる。このエラーは
    /// 停止以外の送信エラーと、送信ワーカータスクの異常終了 (パニックなど) で返る。
    /// 送信ワーカーのキャンセルは接続の失敗ではないため返さない。接続は閉じないが、
    /// 失敗したストリームの以後の送信データは破棄される。
    Writer(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quic(error) => {
                formatter.write_str("QUIC error: ")?;
                write_quic_error_display(formatter, error)
            }
            Self::Http3(error) => write!(formatter, "HTTP/3 error: {error}"),
            Self::Http3StreamError { stream_id, error } => {
                write!(
                    formatter,
                    "HTTP/3 stream error on stream {stream_id}: {error}"
                )
            }
            Self::InvalidAlpn => formatter.write_str("expected h3 ALPN"),
            Self::InvalidRole => {
                formatter.write_str("HTTP/3 operation does not match the connection role")
            }
            Self::StreamIdMismatch => formatter.write_str("QUIC and HTTP/3 stream IDs differ"),
            Self::Closed(reason) => {
                write!(
                    formatter,
                    "HTTP/3 send stream did not accept data: {reason}"
                )
            }
            Self::PeerClosed(reason) => {
                formatter.write_str("HTTP/3 peer closed: ")?;
                write_connection_error_display(formatter, reason)
            }
            Self::Reader(reason) => write!(formatter, "HTTP/3 stream reader failed: {reason}"),
            Self::Opener(reason) => {
                write!(formatter, "HTTP/3 request stream opener failed: {reason}")
            }
            Self::Writer(reason) => write!(
                formatter,
                "HTTP/3 stream writer failed: {}",
                sanitize_reason_for_log(reason.as_bytes())
            ),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Quic(error) => {
                formatter.write_str("Quic(")?;
                write_quic_error_debug(formatter, error)?;
                formatter.write_str(")")
            }
            Self::Http3(error) => write!(formatter, "Http3({error:?})"),
            Self::Http3StreamError { stream_id, error } => write!(
                formatter,
                "Http3StreamError {{ stream_id: {stream_id}, error: {error:?} }}"
            ),
            Self::InvalidAlpn => formatter.write_str("InvalidAlpn"),
            Self::InvalidRole => formatter.write_str("InvalidRole"),
            Self::StreamIdMismatch => formatter.write_str("StreamIdMismatch"),
            Self::Closed(reason) => write!(formatter, "Closed({reason:?})"),
            Self::PeerClosed(reason) => {
                formatter.write_str("PeerClosed(")?;
                write_connection_error_debug(formatter, reason)?;
                formatter.write_str(")")
            }
            Self::Reader(reason) => write!(formatter, "Reader({reason:?})"),
            Self::Opener(reason) => write!(formatter, "Opener({reason:?})"),
            Self::Writer(reason) => write!(
                formatter,
                "Writer({:?})",
                sanitize_reason_for_log(reason.as_bytes())
            ),
        }
    }
}

/// ログ出力用に reason phrase を整形する
///
/// ピアが送る reason phrase は任意のバイト列であり、改行や制御文字を含み得る
/// (RFC 9000 Section 19.19。UTF-8 符号化は SHOULD にとどまる)。そのまま
/// ログへ出すとログ行が分裂し、ログ注入や過大なログ行の原因になる。
/// UTF-8 として不正なバイトは置換し、制御文字は空白または `.` に置き換え、
/// 256 文字を超えたら `...` を付けて切り詰める。
///
/// 同じ方針の処理を tobi-platform もクレート内部に持つ。公開 API を増やさないため、
/// このクレート内にも同じ処理を置く。
fn sanitize_reason_for_log(reason: &[u8]) -> String {
    /// ログに載せる reason phrase の最大文字数
    const MAX_LOG_REASON_LEN: usize = 256;
    let mut out = String::new();
    for (count, c) in String::from_utf8_lossy(reason).chars().enumerate() {
        if count >= MAX_LOG_REASON_LEN {
            out.push_str("...");
            break;
        }
        let c = if c == '\n' || c == '\r' || c == '\t' {
            ' '
        } else if c.is_control() {
            '.'
        } else {
            c
        };
        out.push(c);
    }
    out
}

/// 接続エラーを、ピア由来の reason を整形して表示する
///
/// `ConnectionError` の `Display` と同じ文言を保ち、reason 部分だけを
/// [`sanitize_reason_for_log`] で整形する。整形するのは reason を持つ
/// `Transport` と `Application` だけであり、それ以外の variant は
/// ローカル由来の表示をそのまま使う。
fn write_connection_error_display(
    formatter: &mut fmt::Formatter<'_>,
    error: &tobi_quic::ConnectionError,
) -> fmt::Result {
    match error {
        tobi_quic::ConnectionError::Closed => formatter.write_str("connection closed"),
        tobi_quic::ConnectionError::Transport { code, reason } => write!(
            formatter,
            "transport error: code={code:#x}, reason={}",
            sanitize_reason_for_log(reason.as_bytes())
        ),
        tobi_quic::ConnectionError::Application { code, reason } => write!(
            formatter,
            "application error: code={code:#x}, reason={}",
            sanitize_reason_for_log(reason)
        ),
        tobi_quic::ConnectionError::TimedOut => formatter.write_str("connection timed out"),
        tobi_quic::ConnectionError::Internal(message) => {
            write!(formatter, "internal error: {message}")
        }
    }
}

/// 接続エラーを、variant 構造を保って表示する
///
/// reason を持つ `Transport` と `Application` の reason だけを
/// [`sanitize_reason_for_log`] で整形した文字列に置き換え、それ以外は
/// derive 相当の表示を保つ。
fn write_connection_error_debug(
    formatter: &mut fmt::Formatter<'_>,
    error: &tobi_quic::ConnectionError,
) -> fmt::Result {
    match error {
        tobi_quic::ConnectionError::Closed => formatter.write_str("Closed"),
        tobi_quic::ConnectionError::Transport { code, reason } => write!(
            formatter,
            "Transport {{ code: {code}, reason: {:?} }}",
            sanitize_reason_for_log(reason.as_bytes())
        ),
        tobi_quic::ConnectionError::Application { code, reason } => write!(
            formatter,
            "Application {{ code: {code}, reason: {:?} }}",
            sanitize_reason_for_log(reason)
        ),
        tobi_quic::ConnectionError::TimedOut => formatter.write_str("TimedOut"),
        tobi_quic::ConnectionError::Internal(message) => write!(formatter, "Internal({message:?})"),
    }
}

/// QUIC エラーを、ピア由来の reason を整形して表示する
///
/// `ConnectionError` を含む `Connection` と `Stream(ConnectionLost)` だけを
/// 組み立て直し、それ以外は `tobi_quic::Error` の `Display` に委ねる。
fn write_quic_error_display(
    formatter: &mut fmt::Formatter<'_>,
    error: &tobi_quic::Error,
) -> fmt::Result {
    match error {
        tobi_quic::Error::Connection(reason) => {
            formatter.write_str("connection error: ")?;
            write_connection_error_display(formatter, reason)
        }
        tobi_quic::Error::Stream(tobi_quic::StreamError::ConnectionLost(reason)) => {
            // StreamError::ConnectionLost の表示と同じ文言を組み立てる。
            formatter.write_str("stream error: connection lost: ")?;
            write_connection_error_display(formatter, reason)
        }
        error => write!(formatter, "{error}"),
    }
}

/// QUIC エラーを、variant 構造を保って表示する
///
/// `ConnectionError` を含む `Connection` と `Stream(ConnectionLost)` だけを
/// 組み立て直し、それ以外は derive 相当の `Debug` に委ねる。
fn write_quic_error_debug(
    formatter: &mut fmt::Formatter<'_>,
    error: &tobi_quic::Error,
) -> fmt::Result {
    match error {
        tobi_quic::Error::Connection(reason) => {
            formatter.write_str("Connection(")?;
            write_connection_error_debug(formatter, reason)?;
            formatter.write_str(")")
        }
        tobi_quic::Error::Stream(tobi_quic::StreamError::ConnectionLost(reason)) => {
            formatter.write_str("Stream(ConnectionLost(")?;
            write_connection_error_debug(formatter, reason)?;
            formatter.write_str("))")
        }
        error => write!(formatter, "{error:?}"),
    }
}

/// QUIC の接続終了を、接続終了として扱うエラーに分ける。
fn connection_error(error: tobi_quic::Error) -> Error {
    match error {
        tobi_quic::Error::Connection(reason) => Error::PeerClosed(reason),
        // ドライバータスクが理由を残さずに停止した場合。`closed()` の写像と
        // 揃えて、受理と接続終了のどちらを先に観測しても同じ分類にする。
        tobi_quic::Error::Internal(message) => {
            Error::PeerClosed(tobi_quic::ConnectionError::Internal(message))
        }
        error => Error::Quic(error),
    }
}

/// 接続終了の理由を、ドライバ停止時は異常終了として返す。
///
/// `closed()` はドライバータスクが終了理由を残さずに停止した場合に `None` を
/// 返す。これを正常終了 (`Closed`) として扱うと、接続障害が正常終了に見え、
/// 未完了の要求が処理済みとして扱われる。そのため `Internal` へ写像する。
fn closed_connection_error(
    reason: Option<tobi_quic::ConnectionError>,
) -> tobi_quic::ConnectionError {
    reason.unwrap_or_else(|| {
        tobi_quic::ConnectionError::Internal("connection driver stopped".to_owned())
    })
}

/// ALPN が h3 かを検査する。
///
/// `Ok(None)` は ALPN が確定していないこと、`Err` はドライバ停止などで
/// 取得できなかったことを表す。取得できなかった場合は ALPN の不整合ではない
/// ため、接続終了系のエラーを返す。
fn check_h3_alpn(protocol: Result<Option<Vec<u8>>, tobi_quic::Error>) -> Result<(), Error> {
    match protocol {
        Ok(Some(protocol)) if protocol.as_slice() == b"h3" => Ok(()),
        Ok(_) => Err(Error::InvalidAlpn),
        Err(error) => Err(Error::Quic(error)),
    }
}

/// 利用者が指定した受信ボディ上限を、状態機械へ渡す値に解決する。
///
/// `None` は状態機械の既定値 (16 MiB) を明示的に設定することを表す。
fn resolve_max_received_body_size(size: Option<u64>) -> u64 {
    size.unwrap_or(shiguredo_http3::limits::DEFAULT_MAX_RECEIVED_BODY_SIZE)
}

/// 接続が正常終了として閉じられたかを返す。
///
/// HTTP/3 は H3_NO_ERROR (0x100)、QUIC のトランスポートは error code 0 を
/// 正常終了に使う。それ以外の終了は接続の失敗として扱う。ドライバータスクが
/// 理由を残さずに停止した場合は [`tobi_quic::ConnectionError::Internal`] に
/// 写像されるため、正常終了にはならない。
pub fn is_graceful_close(reason: &tobi_quic::ConnectionError) -> bool {
    matches!(
        reason,
        tobi_quic::ConnectionError::Closed
            | tobi_quic::ConnectionError::Application { code: 0x100, .. }
    )
}

impl std::error::Error for Error {}
impl From<tobi_quic::Error> for Error {
    fn from(error: tobi_quic::Error) -> Self {
        Self::Quic(error)
    }
}
impl From<shiguredo_http3::Error> for Error {
    fn from(error: shiguredo_http3::Error) -> Self {
        Self::Http3(error)
    }
}

/// 接続の役割に応じた Sans I/O の状態機械。
enum Protocol {
    Client(ClientConnection),
    Server(ServerConnection),
}

impl Protocol {
    fn init(&mut self, ids: [u64; 3]) -> Result<H3InitData, Error> {
        Ok(match self {
            Self::Client(state) => state.init_h3_streams(ids[0], ids[1], ids[2])?,
            Self::Server(state) => state.init_h3_streams(ids[0], ids[1], ids[2])?,
        })
    }

    fn feed(&mut self, input: io::ReadEvent) -> Result<(), Error> {
        let (id, data, fin) = match input {
            io::ReadEvent::Data { stream_id, data } => (stream_id, data, false),
            io::ReadEvent::Fin { stream_id } => (stream_id, Vec::new(), true),
            io::ReadEvent::Reset {
                stream_id,
                error_code,
                final_size,
            } => {
                match self {
                    Self::Client(state) => state.stream_reset(stream_id, error_code, final_size)?,
                    Self::Server(state) => state.stream_reset(stream_id, error_code, final_size)?,
                }
                return Ok(());
            }
            io::ReadEvent::ConnectionClosed { reason, .. } => {
                return Err(Error::PeerClosed(reason));
            }
            io::ReadEvent::Failed { message, .. } => return Err(Error::Reader(message)),
        };
        let result = match self {
            Self::Client(state) => state.feed_stream(id, &data, fin),
            Self::Server(state) => state.feed_stream(id, &data, fin),
        };
        result.map_err(|error| match error {
            // ストリームエラーは対象ストリームを特定できるよう、ストリーム ID を
            // 付けて返す。接続エラーなどは従来どおり `Error::Http3` で返す。
            error @ shiguredo_http3::Error::StreamError(_) => Error::Http3StreamError {
                stream_id: id,
                error,
            },
            error => Error::Http3(error),
        })
    }

    /// 状態機械のストリームを破棄する。
    ///
    /// ピアの RESET_STREAM を受けた場合と同じ経路を使う。QPACK の Stream
    /// Cancellation の送信と `Event::StreamReset` の発火は状態機械が行う。
    /// 要求 / 応答ストリームでは `final_size` を使わないため 0 を渡す。
    fn stream_reset(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        match self {
            Self::Client(state) => state.stream_reset(stream_id, error_code, 0)?,
            Self::Server(state) => state.stream_reset(stream_id, error_code, 0)?,
        }
        Ok(())
    }

    fn stop_sending(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        match self {
            Self::Client(state) => state.stop_sending(stream_id, error_code)?,
            Self::Server(state) => state.stop_sending(stream_id, error_code)?,
        }
        Ok(())
    }

    fn event(&mut self) -> Result<Option<Event>, Error> {
        let result = match self {
            Self::Client(state) => state.poll_event(),
            Self::Server(state) => state.poll_event(),
        };
        result.map_err(|error| match error {
            // QPACK のブロック解除で検出したストリームエラーは、状態機械が
            // 対象ストリーム ID も返す。`feed` の経路と同じ形にそろえ、
            // 呼び出し側が対象ストリームを破棄できるようにする。
            shiguredo_http3::Error::StreamErrorWithId {
                stream_id,
                error_code,
            } => Error::Http3StreamError {
                stream_id,
                error: shiguredo_http3::Error::StreamError(error_code),
            },
            // 接続エラーなどは従来どおり `Error::Http3` で返す。
            error => Error::Http3(error),
        })
    }

    fn writable(&self) -> Vec<u64> {
        match self {
            Self::Client(state) => state.writable_streams().collect(),
            Self::Server(state) => state.writable_streams().collect(),
        }
    }

    fn take_data(&mut self, id: u64) -> Option<(Vec<u8>, bool)> {
        let (mut data, mut fin) = self.take_chunk(id)?;
        // Sans I/O は全データを交付した次の呼び出しで空の FIN を返す。
        // 既に生成済みの終端を取り出し、QUIC の最後のデータと一緒に渡す。
        if !fin && let Some((remaining, final_fin)) = self.take_chunk(id) {
            data.extend_from_slice(&remaining);
            fin = final_fin;
        }
        Some((data, fin))
    }

    fn take_chunk(&mut self, id: u64) -> Option<(Vec<u8>, bool)> {
        match self {
            Self::Client(state) => state.take_stream_data(id),
            Self::Server(state) => state.take_stream_data(id),
        }
    }
}

/// キャンセル後も未送信データを保持する。
struct PendingSend {
    id: u64,
    data: Vec<u8>,
    fin: bool,
}

/// 送信ワーカーへの操作口。
///
/// 送信待ち (`tx`) とリセット命令 (`reset`) を別のチャネルにし、ワーカーが
/// リセット命令を送信待ちより優先して処理できるようにする。ワーカーの失敗などで
/// `outgoing` に残る場合もあるため、有無は送信方向の終端を厳密には表さない。
struct WriterHandle {
    /// 送信待ちを渡す口
    tx: mpsc::Sender<PendingSend>,
    /// リセット命令 (QUIC アプリケーションエラーコード) を渡す口
    ///
    /// 送信待ちと違い、キューに空きを待たずに渡せる必要があるため上限なしにする。
    reset: mpsc::UnboundedSender<u64>,
}

/// 送信ワーカーが次に行うこと。
enum WriterCommand {
    /// キューにある送信待ちを送る。
    Send(PendingSend),
    /// ストリームをリセットして、ワーカーを終了する。
    Reset(u64),
    /// 送信を終了する。
    Finish,
}

/// 送信中の書き込みが完了したか、リセット命令で中断したか。
enum WriteOutcome {
    /// 書き込みが完了した。
    Done(Result<(), Error>),
    /// リセット命令を受け取った。
    Reset(u64),
}

/// 書き込みの完了かリセット命令の到着かを待つ。
///
/// フロー制御で書き込みが止まっていても、リセット命令が届けば書き込みを
/// 中断してリセットを選ぶ。
async fn write_with_reset<F>(write: F, resets: &mut mpsc::UnboundedReceiver<u64>) -> WriteOutcome
where
    F: std::future::Future<Output = Result<(), Error>>,
{
    tokio::pin!(write);
    tokio::select! {
        biased;
        Some(error_code) = resets.recv() => WriteOutcome::Reset(error_code),
        result = &mut write => WriteOutcome::Done(result),
    }
}

/// 送信ワーカーが次に行うことを、リセット命令を優先して選ぶ。
///
/// 送信待ちとリセット命令の両方が届いていても、リセット命令を先に返す。
/// リセット命令の送信口だけが閉じている場合は、キューに残っている送信待ちを
/// 処理する。送信口が閉じたことをリセットと同じ扱いにしない。
async fn next_writer_command(
    sends: &mut mpsc::Receiver<PendingSend>,
    resets: &mut mpsc::UnboundedReceiver<u64>,
) -> WriterCommand {
    tokio::select! {
        biased;
        // 送信口が閉じた場合はパターンに一致せず、この分岐を無効にして
        // 送信待ちを待つ。
        Some(error_code) = resets.recv() => WriterCommand::Reset(error_code),
        send = sends.recv() => match send {
            Some(send) => WriterCommand::Send(send),
            None => WriterCommand::Finish,
        },
    }
}

/// 上限付きでストリーム ID を覚えておく集合。
///
/// 上限を超えた分は古いものから忘れる。ストリームエラーで破棄したストリームの
/// 記録に使う。忘れたストリームの後続データは、再び状態機械へ渡る。
#[derive(Default)]
struct BoundedStreamIds {
    ids: HashSet<u64>,
    order: VecDeque<u64>,
}

impl BoundedStreamIds {
    /// 記録し、新しく記録した場合だけ true を返す。
    fn insert(&mut self, stream_id: u64) -> bool {
        if !self.ids.insert(stream_id) {
            return false;
        }
        self.order.push_back(stream_id);
        if self.order.len() > MAX_DISCARDED_STREAMS
            && let Some(expired) = self.order.pop_front()
        {
            self.ids.remove(&expired);
        }
        true
    }

    fn contains(&self, stream_id: u64) -> bool {
        self.ids.contains(&stream_id)
    }
}

/// HTTP/3 の接続。
///
/// 要求 / 応答をキューへ追加し、[`Self::next_event`] で送受信を進める。
/// ボディはイベント単位で受け取るため、アプリケーションが保持する量は
/// アプリケーション側で管理できる。
///
/// 受信ボディのサイズ上限はストリームごとに状態機械が適用する。既定は
/// `shiguredo_http3::limits::DEFAULT_MAX_RECEIVED_BODY_SIZE` の 16 MiB で、
/// [`Self::client`] / [`Self::server`] の `max_received_body_size` に
/// `Some(size)` を渡すと変更できる。`None` は既定値を使うことを表す。
/// 上限を超えるボディを受信すると、状態機械は H3_EXCESSIVE_LOAD の接続エラーを
/// 返し、tobi-http3 が CONNECTION_CLOSE で接続を閉じる
/// (RFC 9114 Section 8.1)。
///
/// 上限はストリーム単位である。サーバーでは既定の transport parameter で
/// 同時に 100 本の双方向ストリームを広告するため、受信ボディとして累積する量は
/// 最大 1.6 GiB になり得る。ピークメモリは次段落の DATA フレーム長にも依存する。
/// サーバーでメモリ使用量を抑えたい場合は `Some(size)` で上限を下げるか、
/// `ConnectionConfig` の `transport_params.initial_max_streams_bidi` を下げる。
/// クライアントではピアが広告する同時ストリーム数と、アプリが同時に開く要求数で
/// 決まる。
///
/// この上限は状態機械の `recv_body` に適用され、DATA フレーム全体をデコードした
/// 後に判定される。単一の DATA フレームの宣言長が上限を超える場合、状態機械は
/// そのフレーム全体を受信バッファに保持し得る。QUIC の受信ウィンドウを制限して
/// も、アプリケーションが `next_event` を呼び続ける限り受信データが状態機械へ
/// 渡るため、この保持量は制限されない。厳密なメモリ上限には受信側状態機械での
/// フレーム長検査が必要である。plain CONNECT の DATA もこの上限の対象になる。
/// WebTransport CONNECT は対象外である。
///
/// 状態機械は受信したボディをストリームごとに `recv_body` に累積しながら
/// [`Event::Data`] でも交付する。このためアプリケーションが [`Event::Data`] の
/// データを保持すると、状態機械の保持分と合わせて同じボディを二重に保持する。
///
/// ドロップすると受信タスクと要求ストリームの開設タスクを中止する。
/// QUIC の終了は [`Self::close`] で明示する。
pub struct Connection {
    quic: tobi_quic::Connection,
    /// [`Self::close`] を完了したか
    ///
    /// close 後は close 前に残ったイベントや送信データを返さず、
    /// [`Self::next_event`] が QUIC の接続終了理由を返す。
    closing: bool,
    protocol: Protocol,
    /// 送信ワーカーへの操作口
    ///
    /// FIN の送信完了を通知したストリーム、または停止したストリームは削除する。
    /// ワーカーの失敗などで残っている場合もあるため、有無は送信方向の終端を
    /// 厳密に表さない。
    outgoing: HashMap<u64, WriterHandle>,
    input: mpsc::Receiver<io::ReadEvent>,
    sender: mpsc::Sender<io::ReadEvent>,
    readers: HashMap<u64, tokio::task::JoinHandle<()>>,
    writers: JoinSet<()>,
    pending: Option<PendingSend>,
    /// 制御 / QPACK encoder / decoder の送信ストリーム ID
    ///
    /// これらへの STOP_SENDING は接続エラーであるため (RFC 9114 Section 6.2.1、
    /// RFC 9204 Section 4.2)、送信ワーカーが待機していても観測できるよう
    /// `accept_stop_sending` でも受ける。仕様の改訂で扱いが変わる可能性がある。
    critical_stream_ids: [u64; 3],
    /// 送信ワーカーの終了イベントを送る側
    ///
    /// `Connection` が sender を保持するため、接続の生存中は `writer_events` の
    /// `recv()` が `None` を返さない。
    writer_sender: mpsc::Sender<io::WriteEvent>,
    /// 送信ワーカーの終了イベントを受け取る側
    ///
    /// 送信ワーカーは STOP_SENDING による停止、FIN の送信完了、または送信失敗で
    /// 終了したときだけ `Stopped` / `Finished` / `Failed` を 1 回送る。
    /// タスクの中断では送らない。
    writer_events: mpsc::Receiver<io::WriteEvent>,
    /// HTTP/3 状態機械が認識しているストリーム ID
    ///
    /// STOP_SENDING を状態機械へ適用できるかを判定する。上限を超えた分は古い
    /// ものから忘れる。
    known_streams: HashSet<u64>,
    /// `known_streams` の登録順
    known_stream_order: VecDeque<u64>,
    /// 状態機械がまだ認識していないストリームに届いた停止
    ///
    /// ストリームを状態機械へ渡した時点で適用する。上限を超えた分は古いものから
    /// 破棄する。
    deferred_stops: VecDeque<(u64, u64)>,
    /// 停止を処理済みのストリーム ID
    ///
    /// `accept_stop_sending` と送信ワーカーの両方が同じ停止を観測しても、
    /// 状態機械へ 2 回適用しないために使う。上限を超えた分は古いものから忘れる。
    stopped_streams: HashSet<u64>,
    /// `stopped_streams` の登録順
    stopped_stream_order: VecDeque<u64>,
    /// ストリームエラーで破棄したストリーム ID
    ///
    /// 状態機械は後続データを受けるとストリームを作り直すため、記録した
    /// ストリームの読み取りイベントは状態機械へ渡さない。上限を超えた分は
    /// 古いものから忘れる。
    discarded_streams: BoundedStreamIds,
    /// 開設済みで未使用の要求ストリームを受け取る側
    ///
    /// 開設タスクが `SendStream` / `ReceiveStream` を送る。呼び出し側が
    /// キャンセルしても結果はチャネルに残る。
    request_streams: mpsc::Receiver<Result<(SendStream, ReceiveStream), tobi_quic::Error>>,
    /// 開設タスクの結果をチャネルへ入れる側
    ///
    /// `Connection` も clone を保持し、チャネルを閉じない。
    request_stream_sender: mpsc::Sender<Result<(SendStream, ReceiveStream), tobi_quic::Error>>,
    /// 直近の要求ストリーム開設タスク
    ///
    /// `Connection` の drop と [`Self::close`] で abort し、QUIC 接続の clone を
    /// 残さない。
    request_stream_opener: Option<tokio::task::JoinHandle<()>>,
}

/// 状態機械がまだ認識していない停止を保持する上限
const MAX_DEFERRED_STOPS: usize = 128;

/// 状態機械が認識したストリーム ID を覚えておく上限
const MAX_KNOWN_STREAMS: usize = 512;

/// 停止を処理済みのストリーム ID を覚えておく上限
const MAX_STOPPED_STREAMS: usize = 512;

/// ストリームエラーで破棄したストリーム ID を覚えておく上限
const MAX_DISCARDED_STREAMS: usize = 512;

impl Connection {
    /// 確立済みの QUIC 接続を HTTP/3 クライアントとして初期化する。
    ///
    /// `max_received_body_size` はストリームごとの受信ボディ上限をバイト単位で
    /// 指定する。`None` は [`Connection`] の doc に記載した既定値を使うことを
    /// 表す。`Some(0)` は非空のボディをすべて拒否する。
    ///
    /// この接続で HTTP/3 の要求ストリームをまだ開いていないことを前提とする。
    /// ALPN が h3 でない場合や、初期制御ストリームを開けない場合はエラーを返す。
    pub async fn client(
        quic: tobi_quic::Connection,
        settings: Settings,
        max_received_body_size: Option<u64>,
    ) -> Result<Self, Error> {
        // 状態機械を Protocol へ包む前に上限を設定する。
        let mut state = ClientConnection::new(settings);
        state.set_max_received_body_size(resolve_max_received_body_size(max_received_body_size));
        Self::start(quic, Protocol::Client(state)).await
    }

    /// 受理済みの QUIC 接続を HTTP/3 サーバーとして初期化する。
    ///
    /// `max_received_body_size` はストリームごとの受信ボディ上限をバイト単位で
    /// 指定する。`None` は [`Connection`] の doc に記載した既定値を使うことを
    /// 表す。`Some(0)` は非空のボディをすべて拒否する。
    ///
    /// ALPN が h3 でない場合や、初期制御ストリームを開けない場合はエラーを返す。
    pub async fn server(
        quic: tobi_quic::Connection,
        settings: Settings,
        max_received_body_size: Option<u64>,
    ) -> Result<Self, Error> {
        // 状態機械を Protocol へ包む前に上限を設定する。
        let mut state = ServerConnection::new(settings);
        state.set_max_received_body_size(resolve_max_received_body_size(max_received_body_size));
        Self::start(quic, Protocol::Server(state)).await
    }

    async fn start(quic: tobi_quic::Connection, mut protocol: Protocol) -> Result<Self, Error> {
        check_h3_alpn(quic.application_protocol().await)?;
        let mut streams = io::ControlStreams::open(&quic).await?;
        let ids = streams.ids();
        let init = protocol.init(ids)?;
        streams.send_initial(&init).await?;
        let (sender, input) = mpsc::channel(16);
        let (writer_sender, writer_events) = mpsc::channel(16);
        let (request_stream_sender, request_streams) = mpsc::channel(1);
        let mut connection = Self {
            quic,
            closing: false,
            protocol,
            outgoing: HashMap::new(),
            input,
            sender,
            readers: HashMap::new(),
            writers: JoinSet::new(),
            pending: None,
            critical_stream_ids: ids,
            writer_sender,
            writer_events,
            known_streams: HashSet::new(),
            known_stream_order: VecDeque::new(),
            deferred_stops: VecDeque::new(),
            stopped_streams: HashSet::new(),
            stopped_stream_order: VecDeque::new(),
            discarded_streams: BoundedStreamIds::default(),
            request_streams,
            request_stream_sender,
            request_stream_opener: None,
        };
        for stream in streams.into_streams() {
            connection.write_stream(stream);
        }
        Ok(connection)
    }

    /// 要求ヘッダーを送信キューへ追加し、QUIC ストリーム ID を返す。
    ///
    /// ボディを送る場合は fin を false にし、続けて [`Self::send_body`] を使う。
    /// サーバー接続で呼んだ場合や、ヘッダーが不正な場合はエラーを返す。
    /// 送信は [`Self::next_event`] の呼び出しで進む。
    ///
    /// QUIC のストリーム開設を待つ間は、待機をキャンセルしてもよい。開設は
    /// 専用のタスクが続けるため、H3 の ID を取得する前の開設待ちのキャンセルで
    /// H3 のストリーム ID は消費されない。次回の呼び出しは、まだ開設中のタスクの
    /// 完了を待つことがある。ヘッダーの検証はストリームを確保した後に行うため、
    /// この開設待ちの間は検証エラーを返せない。
    ///
    /// 以前の要求が H3 のストリーム ID だけを消費してエラーになった場合は、
    /// QUIC ストリームを開き直して ID を合わせる。この開き直しの開設待ちを
    /// キャンセルすると、この呼び出しで送ろうとしている要求の H3 の ID は消費済みの
    /// ままで要求は送信されず、次回の呼び出しでは開き直しのためにストリーム枠を
    /// 消費する。開設済みの
    /// ストリームを再利用しなくても、QUIC のストリーム枠はストリームを閉じただけ
    /// では戻らない。許可数は累積値であり、より大きい MAX_STREAMS を受信すると
    /// 増える (RFC 9000 Section 4.6)。
    pub async fn send_request(&mut self, headers: &[Header], fin: bool) -> Result<u64, Error> {
        if !matches!(&self.protocol, Protocol::Client(_)) {
            return Err(Error::InvalidRole);
        }
        let (mut send, mut recv) = self.take_or_open_request_stream().await?;
        let id = match &mut self.protocol {
            Protocol::Client(state) => match state.send_request(headers, fin) {
                Ok(id) => id,
                Err(error) => {
                    // 開設済みストリームは次回の要求に残す。
                    self.return_request_stream(send, recv);
                    return Err(error.into());
                }
            },
            // 早期の役割チェックで Client に限定しているため到達しない。
            // match の網羅性のために残し、ストリームは次回に返す。
            Protocol::Server(_) => {
                self.return_request_stream(send, recv);
                return Err(Error::InvalidRole);
            }
        };
        // 以前の要求が H3 の ID だけを消費してエラーになった場合、
        // 確保済みの QUIC ストリームを捨てて H3 の ID に追いつかせる。
        while send.id() < id {
            // drop で RESET_STREAM / STOP_SENDING の送信を開始する。
            // 未使用の要求ストリームなので H3_REQUEST_CANCELLED を付ける。
            send.set_drop_error_code(shiguredo_http3::ErrorCode::RequestCancelled as u64);
            recv.set_drop_error_code(shiguredo_http3::ErrorCode::RequestCancelled as u64);
            drop(send);
            drop(recv);
            let (next_send, next_recv) = self.take_or_open_request_stream().await?;
            send = next_send;
            recv = next_recv;
        }
        if send.id() > id {
            // H3 の ID より QUIC の ID が大きい場合は、この呼び出しの要求を
            // 送信できない。開設済みストリームは次回の要求に残し、次回以降に
            // H3 の ID が追いつくまで `Error::StreamIdMismatch` を返す。
            // 利用側が QUIC のハンドルを clone してストリームを開くなど、
            // サポート外の使い方でしか到達しない。
            self.return_request_stream(send, recv);
            return Err(Error::StreamIdMismatch);
        }
        self.mark_known(id);
        self.write_stream(send);
        self.read_stream(recv);
        self.flush_deferred_stop(id).await?;
        Ok(id)
    }

    /// 開設済みの要求ストリームを取り出す。無ければ開設タスクを起動して待つ。
    ///
    /// 待機をキャンセルしても結果はチャネルに残り、開設タスクは継続する。
    async fn take_or_open_request_stream(&mut self) -> Result<(SendStream, ReceiveStream), Error> {
        loop {
            match self.request_streams.try_recv() {
                Ok(result) => {
                    self.request_stream_opener = None;
                    return result.map_err(Error::Quic);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    // `Connection` が sender を保持するため通常は到達しない。
                    self.request_stream_opener = None;
                    return Err(Error::Opener(
                        "request stream channel disconnected".to_string(),
                    ));
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
            if self.request_stream_opener.is_none() {
                self.request_stream_opener = Some(self.spawn_request_stream_opener());
            }
            let mut opener_error = None;
            let outcome = {
                let receiver = &mut self.request_streams;
                let opener = self
                    .request_stream_opener
                    .as_mut()
                    .expect("the request stream opener is started above");
                tokio::select! {
                    result = receiver.recv() => result,
                    outcome = opener => match outcome {
                        Ok(()) => None,
                        Err(error) => {
                            opener_error = Some(error);
                            None
                        }
                    },
                }
            };
            // 完了した JoinHandle を残すと、次回の select で再 poll して panic する。
            self.request_stream_opener = None;
            if let Some(error) = opener_error {
                return Err(Error::Opener(error.to_string()));
            }
            match outcome {
                Some(result) => return result.map_err(Error::Quic),
                // タスクが結果を残さずに終了した。結果がチャネルに残っている
                // 可能性もあるため、先頭からやり直す。
                None => continue,
            }
        }
    }

    /// 開設済みストリームを次回の要求用に戻す。
    fn return_request_stream(&self, send: SendStream, recv: ReceiveStream) {
        self.request_stream_sender
            .try_send(Ok((send, recv)))
            .expect("the request stream channel has room for the returned stream");
    }

    /// 要求ストリームの開設タスクを起動する。
    fn spawn_request_stream_opener(&self) -> tokio::task::JoinHandle<()> {
        let quic = self.quic.clone();
        let sender = self.request_stream_sender.clone();
        tokio::spawn(async move {
            let result = quic
                .open_bidirectional_stream_wait()
                .await
                .map(|stream| stream.split());
            let _ = sender.send(result).await;
        })
    }

    /// 受信した要求の応答ヘッダーを送信キューへ追加する。
    ///
    /// クライアント接続で呼んだ場合や、要求 ID / ヘッダーが不正な場合はエラーを返す。
    /// 送信は [`Self::next_event`] の呼び出しで進む。
    pub fn send_response(&mut self, id: u64, headers: &[Header], fin: bool) -> Result<(), Error> {
        let Protocol::Server(state) = &mut self.protocol else {
            return Err(Error::InvalidRole);
        };
        state.send_response(id, headers, fin)?;
        Ok(())
    }

    /// 指定した要求 / 応答のボディを送信キューへ追加する。
    ///
    /// 一度に保持するボディ量は呼び出し側で管理する。終了済みや未知の ID はエラーになる。
    /// fin が true ならボディの後に FIN を送る。送信は [`Self::next_event`] で進む。
    pub fn send_body(&mut self, id: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        match &mut self.protocol {
            Protocol::Client(state) => state.send_body(id, data, fin)?,
            Protocol::Server(state) => state.send_body(id, data, fin)?,
        }
        Ok(())
    }

    /// 送受信を進め、次の HTTP/3 イベントを返す。
    ///
    /// 制御 / QPACK / 要求の各ストリームを並行して受信する。切断や不正な HTTP/3 は
    /// エラーを返す。待機をキャンセルしても受信済みの入力はチャネルに残る。
    ///
    /// [`Self::close`] の後は、close 前に残ったイベントや送信データを返さず、
    /// close で指定した終了理由を [`Error::PeerClosed`] で返す。
    ///
    /// STOP_SENDING は、状態機械がストリームを認識していれば、その時点で
    /// [`Event::StopSending`] として返す。まだ認識していないストリームの停止は、
    /// 状態機械へそのストリームを渡した時点で反映する。クリティカルストリーム
    /// (制御 / QPACK encoder / decoder) への STOP_SENDING は
    /// H3_CLOSED_CRITICAL_STREAM の接続エラーとして扱い、接続を閉じる
    /// (RFC 9114 Section 6.2.1、RFC 9204 Section 4.2)。仕様の改訂で扱いが
    /// 変わる可能性がある。transport が停止後にストリームを破棄して停止コードを
    /// 取得できない場合は、[`Event::StopSending`] のコードに
    /// H3_REQUEST_CANCELLED を使う。送信側が既に終端しているストリームでは
    /// transport が通知を生成しないため、すべての STOP_SENDING がイベントに
    /// なるわけではない。停止を通知したストリームへの以後の送信データは破棄される。
    ///
    /// 状態機械がストリームエラー (malformed な要求 / 応答など) を検出すると、
    /// [`Error::Http3StreamError`] を 1 度だけ返す。対象ストリームは破棄し、
    /// 送信方向には RESET_STREAM、受信方向には STOP_SENDING を送る。送信方向が
    /// 既に終端している場合は RESET_STREAM を送らない。接続は閉じず、
    /// 破棄したストリームの後続データは状態機械へ渡さない。同じエラーを
    /// 繰り返さないのは破棄記録の上限 (512 本) までである。破棄したストリームの
    /// [`Event::StreamReset`] は 1 度だけ通知し、ほかのストリームのイベントは
    /// そのまま返す。QPACK でブロックされたヘッダーブロックが後から復号されて
    /// 返るストリームエラーも、状態機械が対象ストリーム ID を返すため同じ経路で
    /// 破棄する。
    pub async fn next_event(&mut self) -> Result<Event, Error> {
        loop {
            if self.closing {
                // close 後は close 前に残ったイベントや送信データを返さない。
                // 残存データを返すと、利用者が close 後にも要求 / 応答を処理してしまう。
                let reason = closed_connection_error(self.quic.closed().await);
                return Err(Error::PeerClosed(reason));
            }
            while let Some(completed) = self.writers.try_join_next() {
                match completed {
                    Ok(()) => {}
                    // close によるキャンセルは接続の失敗ではない。
                    Err(error) if error.is_cancelled() => {}
                    Err(error) => return Err(Error::Writer(error.to_string())),
                }
            }
            match self.protocol.event() {
                Ok(Some(event)) => return Ok(event),
                Ok(None) => {}
                Err(Error::Http3StreamError { stream_id, error }) => {
                    // QPACK のブロック解除で検出したストリームエラーを 1 度だけ
                    // 返す。`feed` の経路と同じく、対象ストリームを破棄して
                    // RESET_STREAM / STOP_SENDING を送る。
                    //
                    // `discard_error_stream` は `await` を 1 つも含まない。
                    // ここから return までに待機点を作らないことで、キャンセル
                    // されてもエラーと RESET_STREAM を返し切る。
                    let shiguredo_http3::Error::StreamError(code) = &error else {
                        // `Protocol::event` はストリームエラーのときだけ
                        // このバリアントを返す。
                        return Err(Error::Http3(error));
                    };
                    if let Err(error) = self.discard_error_stream(stream_id, *code as u64) {
                        return Err(self.close_on_connection_error(error).await);
                    }
                    return Err(Error::Http3StreamError { stream_id, error });
                }
                Err(error) => return Err(self.close_on_connection_error(error).await),
            }
            if self.pending.is_none() {
                self.pending = self.protocol.writable().into_iter().find_map(|id| {
                    self.protocol
                        .take_data(id)
                        .map(|(data, fin)| PendingSend { id, data, fin })
                });
            }
            let has_pending = self.pending.is_some();
            tokio::select! {
                stop = self.quic.accept_stop_sending() => {
                    let (stream_id, error_code) = stop.map_err(connection_error)?;
                    if self.critical_stream_ids.contains(&stream_id)
                        || self.known_streams.contains(&stream_id)
                    {
                        self.handle_send_stopped(stream_id, error_code).await?;
                    } else {
                        // 状態機械がストリームを知る前の停止は、知った時点で
                        // 反映する (受理前の `stop_sending` はストリーム状態を
                        // 変えないため)。
                        self.defer_stop(stream_id, error_code);
                    }
                }
                Some(event) = self.writer_events.recv() => {
                    match event {
                        io::WriteEvent::Stopped { stream_id, error_code } => {
                            // 停止の通知を先に処理したストリームでは、送信ワーカーの
                            // 終了イベントを無視する。`handle_send_stopped` が
                            // 処理済みかを判定する。
                            self.handle_send_stopped(stream_id, error_code).await?;
                        }
                        io::WriteEvent::Finished { stream_id } => {
                            // FIN の送信が完了したストリームは、以後のリセット
                            // 命令を送る必要がないため送信ワーカーの管理から外す。
                            self.outgoing.remove(&stream_id);
                        }
                        io::WriteEvent::Failed { stream_id, message } => {
                            if self.stopped_streams.contains(&stream_id) {
                                continue;
                            }
                            discard_pending_for(&mut self.pending, stream_id);
                            // `outgoing` は削除しない。停止ではない失敗の後に
                            // 状態機械が同じストリームを writable として報告しても、
                            // `queue_pending` が送信待ちを捨てて継続できる。
                            return Err(Error::Writer(format!(
                                "stream {stream_id}: {message}"
                            )));
                        }
                    }
                }
                _ = queue_pending(&mut self.pending, &mut self.outgoing), if has_pending => {},
                Some(input) = self.input.recv() => {
                    let fed_stream = match &input {
                        io::ReadEvent::Data { stream_id, .. }
                        | io::ReadEvent::Fin { stream_id } => Some(*stream_id),
                        _ => None,
                    };
                    match &input {
                        io::ReadEvent::Fin { stream_id }
                        | io::ReadEvent::Reset { stream_id, .. }
                        | io::ReadEvent::ConnectionClosed { stream_id, .. }
                        | io::ReadEvent::Failed { stream_id, .. } => {
                            self.readers.remove(stream_id);
                        }
                        _ => {},
                    }
                    // ストリームエラーで破棄したストリームの後続データは状態機械へ
                    // 渡さない。状態機械は渡されたデータでストリームを作り直し、
                    // 同じエラーを繰り返す。
                    if is_discarded_stream_input(&input, &self.discarded_streams) {
                        continue;
                    }
                    match self.protocol.feed(input) {
                        Ok(()) => {
                            if let Some(stream_id) = fed_stream {
                                self.mark_known(stream_id);
                                self.flush_deferred_stop(stream_id).await?;
                            }
                        }
                        Err(Error::Http3StreamError { stream_id, error }) => {
                            // 検出したストリームエラーを 1 度だけ返す。ストリームを
                            // 破棄し、接続とほかのストリームの処理は続ける。
                            //
                            // `discard_error_stream` は `await` を 1 つも含まない。
                            // 状態機械はこの入力 (`feed`) を消費済みで、次回の
                            // `next_event` は同じエラーを検出し直さない。そのため
                            // 破棄を `await` すると、キャンセルされたときにエラーも
                            // RESET_STREAM も失われる。ここから return までに待機点を
                            // 作らないことで、キャンセルされてもエラーを返し切る。
                            let shiguredo_http3::Error::StreamError(code) = &error else {
                                // `Protocol::feed` はストリームエラーのときだけ
                                // このバリアントを返す。
                                return Err(Error::Http3(error));
                            };
                            if let Err(error) = self.discard_error_stream(stream_id, *code as u64)
                            {
                                return Err(self.close_on_connection_error(error).await);
                            }
                            return Err(Error::Http3StreamError { stream_id, error });
                        }
                        Err(error) => {
                            return Err(self.close_on_connection_error(error).await);
                        }
                    }
                }
                // 接続終了と受理のどちらが先に観測されても、同じ終了として扱う。
                stream = self.quic.accept_receive_stream() => {
                    match stream {
                        Ok(stream) => self.read_stream(stream),
                        Err(error) => return Err(connection_error(error)),
                    }
                }
                stream = self.quic.accept_bidirectional_stream() => {
                    match stream {
                        Ok(stream) => {
                            let (send, recv) = stream.split();
                            self.write_stream(send);
                            self.read_stream(recv);
                        }
                        Err(error) => return Err(connection_error(error)),
                    }
                }
                reason = self.quic.closed() => {
                    // driver が理由を残さずに停止した場合も、切断として扱う。
                    // 理由なしを正常終了と混同しない。
                    let reason = closed_connection_error(reason);
                    return Err(Error::PeerClosed(reason));
                }
            }
        }
    }

    /// HTTP/3 の接続エラーを検出したら、QUIC の CONNECTION_CLOSE で対向へ通知する。
    ///
    /// RFC 9114 Section 8 は接続エラーを CONNECTION_CLOSE で閉じることを要求する。
    /// 通知しなければ、対向は接続がエラーで終了したことを判断できない。
    async fn close_on_connection_error(&mut self, error: Error) -> Error {
        if let Error::Http3(shiguredo_http3::Error::ConnectionError(code)) = &error {
            let reason = code.to_string();
            // 対向が既に閉じている場合など、通知できないこと自体は新しい誤りではない。
            let _ = self.close(code.code(), reason.as_bytes()).await;
        }
        error
    }

    /// ストリームエラーを検出したストリームを破棄する。
    ///
    /// 送信方向には RESET_STREAM を、受信方向には STOP_SENDING を送る。
    /// 送信ワーカーが残っていればリセット命令で書き込みを中断し、ワーカーが
    /// 無くても接続経由でリセットを試みる。送信方向が既に終端している場合は
    /// transport が拒否するため、その失敗は無視する (RFC 9000 Section 2.4 /
    /// Section 3.3)。状態機械のストリームも破棄し、以後の読み取りイベントは
    /// 状態機械へ渡さない。接続は閉じない。
    ///
    /// `await` を 1 つも含まない。状態機械はストリームエラーの入力を受け付け
    /// 済みで、次回の [`Self::next_event`] は同じエラーを検出し直さない。
    /// 破棄を待機すると、その間に呼び出しをキャンセルされたときにエラーも
    /// RESET_STREAM も失われるため、RESET_STREAM は送信ワーカーへ命令を渡して
    /// 非同期に送らせ、STOP_SENDING も専用タスクで送らせる。
    fn discard_error_stream(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        // 状態機械は後続データでストリームを作り直すため、記録して捨てる。
        self.discarded_streams.insert(stream_id);
        // 状態機械が知らないストリームへの停止として保留し続けないよう、
        // 認識済みかつ停止を処理済みとして記録する。破棄後に届く停止と送信
        // ワーカーの終了通知は、二重に処理しない。
        self.mark_known(stream_id);
        self.mark_stopped(stream_id);
        // 破棄したストリームに保留していた停止は適用しない。
        self.deferred_stops.retain(|(id, _)| *id != stream_id);
        // 破棄したストリームの送信待ちを捨てる。
        discard_pending_for(&mut self.pending, stream_id);
        // RESET_STREAM は送信ワーカー経由と接続経由の両方で試みる。ワーカーが
        // 残っていれば送信中の書き込みを中断してリセット命令を優先し、ワーカーが
        // 既に FIN を受理して終了していても、QUIC のストリーム状態が終端する
        // までは接続経由でリセットできる。終端済みの場合は transport が拒否する
        // ため、失敗は無視する。
        if let Some(writer) = self.outgoing.remove(&stream_id) {
            // 送信ワーカーが既に終了していても、エラーにはしない。
            let _ = writer.reset.send(error_code);
        }
        // 送信ワーカーが FIN の受理後に終了していても、QUIC のストリーム状態が
        // 終端するまでは RESET_STREAM を送れる。送信方向が既に終端している
        // 場合は transport が拒否するため、失敗は無視する。
        let quic = self.quic.clone();
        tokio::spawn(async move {
            let _ = quic.reset_stream(stream_id, error_code).await;
        });
        // 受信方向を止める。ピアが既に FIN を送っている場合など、transport が
        // STOP_SENDING を送れないことがある。その場合もローカルでは破棄を
        // 続けるため、ここでの失敗は無視する。接続の終了は `next_event` の
        // ほかの経路で観測される。
        let quic = self.quic.clone();
        tokio::spawn(async move {
            let _ = quic.stop_sending(stream_id, error_code).await;
        });
        // 状態機械のストリームを破棄する。QPACK Stream Cancellation の送信と
        // `Event::StreamReset` の発火は状態機械が行う。
        self.protocol.stream_reset(stream_id, error_code)
    }

    /// 停止を処理済みとして記録する。既に記録済みなら false を返す。
    fn mark_stopped(&mut self, stream_id: u64) -> bool {
        if !self.stopped_streams.insert(stream_id) {
            return false;
        }
        self.stopped_stream_order.push_back(stream_id);
        if self.stopped_stream_order.len() > MAX_STOPPED_STREAMS
            && let Some(expired) = self.stopped_stream_order.pop_front()
        {
            self.stopped_streams.remove(&expired);
        }
        true
    }

    /// 状態機械へ渡した (feed に成功した) ストリーム ID を記録する。
    ///
    /// 先頭の varint の分割受信などで状態機械がストリームをまだ作っていない
    /// 場合も含む。上限を超えた分は古いものから忘れ、忘れたストリームへの停止は
    /// 保留される (届かないこともある)。
    fn mark_known(&mut self, stream_id: u64) {
        if !self.known_streams.insert(stream_id) {
            return;
        }
        self.known_stream_order.push_back(stream_id);
        if self.known_stream_order.len() > MAX_KNOWN_STREAMS
            && let Some(expired) = self.known_stream_order.pop_front()
        {
            self.known_streams.remove(&expired);
        }
    }

    /// 状態機械がまだ知らないストリームの停止を保持する。
    fn defer_stop(&mut self, stream_id: u64, error_code: u64) {
        if self.deferred_stops.iter().any(|(id, _)| *id == stream_id) {
            return;
        }
        if self.deferred_stops.len() >= MAX_DEFERRED_STOPS {
            self.deferred_stops.pop_front();
        }
        self.deferred_stops.push_back((stream_id, error_code));
    }

    /// 状態機械がストリームを知った時点で、保留していた停止を適用する。
    async fn flush_deferred_stop(&mut self, stream_id: u64) -> Result<(), Error> {
        let Some(position) = self
            .deferred_stops
            .iter()
            .position(|(id, _)| *id == stream_id)
        else {
            return Ok(());
        };
        if let Some((_, error_code)) = self.deferred_stops.remove(position) {
            self.handle_send_stopped(stream_id, error_code).await?;
        }
        Ok(())
    }

    /// 送信の停止を状態機械へ伝播し、送信ワーカーの後始末をする。
    ///
    /// 状態機械がストリームを認識していれば、`Protocol::stop_sending` は送信方向を
    /// 閉じて送信バッファを破棄するため、以後そのストリームの送信データは交付され
    /// ない。`outgoing` と `pending` を同時に片付けられるのはこのためである。
    ///
    /// クリティカルストリームの停止では `Protocol::stop_sending` が接続エラーを
    /// 返すため、CONNECTION_CLOSE を送って接続を終了する。
    async fn handle_send_stopped(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        if !self.mark_stopped(stream_id) {
            return Ok(());
        }
        discard_pending_for(&mut self.pending, stream_id);
        self.outgoing.remove(&stream_id);
        match self.protocol.stop_sending(stream_id, error_code) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.close_on_connection_error(error).await),
        }
    }

    /// HTTP/3 のアプリケーションエラーコードで QUIC 接続を閉じる。
    ///
    /// 受信タスクと送信ワーカーを中止し、未送信のデータと未処理のイベントを
    /// 破棄する。close 後の [`Self::next_event`] は、close に渡した終了コードの
    /// [`Error::PeerClosed`] を返す。
    pub async fn close(&mut self, code: u64, reason: &[u8]) -> Result<(), Error> {
        for task in self.readers.values() {
            task.abort();
        }
        self.writers.abort_all();
        self.abort_request_stream_opener();
        // 開設済みで未使用のストリームは、close 後の要求に使わないよう破棄する。
        // drop すると RESET_STREAM / STOP_SENDING が送られる。
        while self.request_streams.try_recv().is_ok() {}
        // 送信ワーカーへの送信口と送信待ちを閉じる。close 後に閉じたキューへ
        // 書き込もうとしない。
        self.outgoing.clear();
        self.pending = None;
        self.quic.close_application(code, reason).await?;
        // close が完了した後は、残ったイベントや送信データではなく close の
        // 終了理由を返す。
        self.closing = true;
        Ok(())
    }

    fn read_stream(&mut self, recv: ReceiveStream) {
        let id = recv.id();
        // 読み取り中断は H3_REQUEST_CANCELLED として通知する。
        self.readers
            .insert(id, io::spawn_reader(recv, self.sender.clone(), 0x10c));
    }

    /// 専用タスクで部分書き込みを完了させる。
    ///
    /// 送信ワーカーはリセット命令を送信待ちより優先して処理し、リセット後は
    /// 終了する。フロー制御で書き込みが止まっている間もリセット命令を選び、
    /// 書き込みを中断して RESET_STREAM を送る。リセット命令はストリームエラーを
    /// 検出した接続から届く。
    fn write_stream(&mut self, mut stream: SendStream) {
        let (sender, mut receiver) = mpsc::channel::<PendingSend>(8);
        let (reset_sender, mut reset_receiver) = mpsc::unbounded_channel::<u64>();
        self.outgoing.insert(
            stream.id(),
            WriterHandle {
                tx: sender,
                reset: reset_sender,
            },
        );
        let events = self.writer_sender.clone();
        self.writers.spawn(async move {
            loop {
                match next_writer_command(&mut receiver, &mut reset_receiver).await {
                    WriterCommand::Send(input) => {
                        let stream_id = input.id;
                        let fin = input.fin;
                        // 送信中もリセット命令を選べるようにする。フロー制御の
                        // 更新を待っている間にリセットが届いても、書き込みを
                        // 中断して RESET_STREAM を送る。
                        let outcome = {
                            let write = async {
                                if fin {
                                    io::write_all_fin(&mut stream, &input.data).await
                                } else {
                                    io::write_all(&mut stream, &input.data).await
                                }
                            };
                            write_with_reset(write, &mut reset_receiver).await
                        };
                        match outcome {
                            WriteOutcome::Reset(error_code) => {
                                // 送信方向が既に終端している場合などは失敗するが、
                                // その場合もワーカーは終了する。接続の終了は
                                // `next_event` のほかの経路で観測される。
                                let _ = stream.reset_stream(error_code).await;
                                return;
                            }
                            WriteOutcome::Done(Err(error)) => {
                                let event = classify_write_error(stream_id, &error);
                                let _ = events.send(event).await;
                                return;
                            }
                            WriteOutcome::Done(Ok(())) => {}
                        }
                        if fin {
                            let _ = events.send(io::WriteEvent::Finished { stream_id }).await;
                            return;
                        }
                    }
                    WriterCommand::Reset(error_code) => {
                        // 送信方向が既に終端している場合などは失敗するが、
                        // その場合もワーカーは終了する。接続の終了は
                        // `next_event` のほかの経路で観測される。
                        let _ = stream.reset_stream(error_code).await;
                        return;
                    }
                    WriterCommand::Finish => return,
                }
            }
        });
    }
}

// ストリームの破棄は待機点を持たない同期関数でなければならない。
// `next_event` は状態機械の入力を `feed` で消費した後に破棄するため、破棄の
// 途中で待機してキャンセルされると、検出済みのストリームエラーも
// RESET_STREAM も返せなくなる。`async fn` に変更されないよう型で固定する。
const _: fn(&mut Connection, u64, u64) -> Result<(), Error> = Connection::discard_error_stream;

impl Drop for Connection {
    fn drop(&mut self) {
        for task in self.readers.values() {
            task.abort();
        }
        self.abort_request_stream_opener();
    }
}

impl Connection {
    /// 要求ストリームの開設タスクを中止する。
    fn abort_request_stream_opener(&mut self) {
        if let Some(opener) = self.request_stream_opener.take() {
            opener.abort();
        }
    }
}

/// 送信ワーカーのエラーを、待機側へ渡すイベントに分類する。
///
/// ピアの停止は停止イベントとして返し、状態機械への伝播は呼び出し側が行う。
/// transport が停止後にストリームを破棄すると停止コードを取得できないため、
/// `FinishedSending` は H3_REQUEST_CANCELLED として扱う。
fn classify_write_error(stream_id: u64, error: &Error) -> io::WriteEvent {
    match error {
        Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::Stopped { error_code })) => {
            io::WriteEvent::Stopped {
                stream_id,
                error_code: *error_code,
            }
        }
        Error::Quic(tobi_quic::Error::Stream(tobi_quic::StreamError::FinishedSending)) => {
            io::WriteEvent::Stopped {
                stream_id,
                error_code: shiguredo_http3::ErrorCode::RequestCancelled as u64,
            }
        }
        _ => io::WriteEvent::Failed {
            stream_id,
            message: error.to_string(),
        },
    }
}

/// 破棄したストリームの読み取りイベントかを返す。
///
/// 状態機械は破棄したストリームの後続データを受けるとストリームを作り直し、
/// 同じストリームエラーを繰り返す。`Data` / `Fin` / `Reset` は状態機械へ
/// 渡さない。接続全体の通知 (`ConnectionClosed` / `Failed`) は渡す。
fn is_discarded_stream_input(input: &io::ReadEvent, discarded: &BoundedStreamIds) -> bool {
    match input {
        io::ReadEvent::Data { stream_id, .. }
        | io::ReadEvent::Fin { stream_id }
        | io::ReadEvent::Reset { stream_id, .. } => discarded.contains(*stream_id),
        _ => false,
    }
}

/// 送信待ちが指定したストリームなら破棄する。
fn discard_pending_for(pending: &mut Option<PendingSend>, stream_id: u64) {
    if pending
        .as_ref()
        .is_some_and(|pending| pending.id == stream_id)
    {
        *pending = None;
    }
}

/// キューへ送信待ちを渡す。
///
/// キューの空きを待つ reserve はキャンセルしてもバイト列を消費しない。
/// 送信ワーカーが既に無い場合や reserve に失敗した場合は、その送信待ちを
/// 破棄して戻る (接続は終了しない)。
async fn queue_pending(
    pending: &mut Option<PendingSend>,
    outgoing: &mut HashMap<u64, WriterHandle>,
) {
    let Some(item) = pending.as_ref() else {
        return;
    };
    let Some(handle) = outgoing.get(&item.id) else {
        // 送信ワーカーが既に無いストリームの送信待ちは捨てる。
        *pending = None;
        return;
    };
    let sender = handle.tx.clone();
    let Ok(permit) = sender.reserve_owned().await else {
        // 送信ワーカーが終了している。接続は終了せず、送信待ちだけを破棄して
        // イベントの処理を続ける。
        *pending = None;
        return;
    };
    if let Some(item) = pending.take() {
        // FIN の完了は送信ワーカーが `WriteEvent::Finished` で通知する。
        // ここで先に管理から外すと、FIN 送信前のストリームエラーで
        // RESET_STREAM を送れなくなる。
        permit.send(item);
    }
}
