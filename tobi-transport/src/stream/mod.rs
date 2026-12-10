// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! ストリーム管理 (RFC 9000 Section 2, 3)
//!
//! 双方向/単方向ストリームの開閉、状態マシン、送受信バッファ、
//! フロー制御を管理する。

pub mod buffer;
pub mod state;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::Bound;
use std::sync::{Arc, OnceLock};

use tobi_core::error::{Error, TransportErrorCode};
use tobi_core::frame;
use tobi_core::role::Role;
use tobi_core::time::{Duration, Timestamp};
use tobi_core::transport_params::{MAX_STREAMS_PROTOCOL_LIMIT, TransportParams};

use buffer::{RecvBuffer, RetransmitInfo, RetxMeta, SendBuffer};
use state::{RecvState, SendState};
use tobi_core::varint::VarInt;

/// ストリームタイプ (RFC 9000 Section 2.1)
///
/// ストリーム ID の下位 2 ビットで識別される。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamType {
    ClientBidi = 0x00,
    ServerBidi = 0x01,
    ClientUni = 0x02,
    ServerUni = 0x03,
}

impl StreamType {
    /// ストリーム ID からストリームタイプを取得する
    pub fn from_id(id: u64) -> Self {
        match id & 0x03 {
            0x00 => Self::ClientBidi,
            0x01 => Self::ServerBidi,
            0x02 => Self::ClientUni,
            0x03 => Self::ServerUni,
            _ => unreachable!(),
        }
    }

    /// 双方向ストリームか
    pub fn is_bidirectional(self) -> bool {
        matches!(self, Self::ClientBidi | Self::ServerBidi)
    }

    /// 単方向ストリームか
    pub fn is_unidirectional(self) -> bool {
        !self.is_bidirectional()
    }

    /// クライアント起動か
    pub fn is_client_initiated(self) -> bool {
        matches!(self, Self::ClientBidi | Self::ClientUni)
    }

    /// サーバー起動か
    pub fn is_server_initiated(self) -> bool {
        !self.is_client_initiated()
    }
}

/// ストリーム ID からシーケンス番号を取得する
pub fn stream_sequence(id: u64) -> u64 {
    id >> 2
}

/// ストリームタイプとシーケンス番号からストリーム ID を生成する
pub fn make_stream_id(stream_type: StreamType, sequence: u64) -> u64 {
    stream_type as u64 + 4 * sequence
}

/// フレームが対象とするストリーム ID を返す
///
/// GC 済みストリーム宛の送信待ちフレームを検出するために使う。
fn frame_stream_id(frame: &frame::Frame) -> Option<u64> {
    match frame {
        frame::Frame::Stream(f) => Some(f.stream_id.as_u64()),
        frame::Frame::ResetStream(f) => Some(f.stream_id.as_u64()),
        frame::Frame::ResetStreamAt(f) => Some(f.stream_id.as_u64()),
        frame::Frame::StopSending(f) => Some(f.stream_id.as_u64()),
        frame::Frame::MaxStreamData(f) => Some(f.stream_id.as_u64()),
        frame::Frame::StreamDataBlocked(f) => Some(f.stream_id.as_u64()),
        _ => None,
    }
}

/// クライアント起動のストリームか
pub fn is_client_initiated(id: u64) -> bool {
    id & 0x01 == 0
}

/// 双方向ストリームか
pub fn is_bidirectional(id: u64) -> bool {
    id & 0x02 == 0
}

/// 次の受信ウィンドウを決める
///
/// 前回の前進から RTT の 2 倍未満に次の前進が必要になった場合だけ、
/// ウィンドウを 2 倍にする。上限に達している場合、RTT が未計測の場合、
/// 前回の前進がない場合は変化させない。上限が初期値を下回る場合は
/// `window >= max` が成立するため、拡大も縮小もしない。
fn next_receive_window(
    window: u64,
    last_update: Option<Timestamp>,
    now: Timestamp,
    rtt: Option<Duration>,
    max: u64,
) -> u64 {
    if window >= max {
        return window;
    }
    let (Some(rtt), Some(last_update)) = (rtt, last_update) else {
        return window;
    };
    if now.saturating_duration_since(last_update) < rtt.mul(2) {
        window.saturating_mul(2).min(max)
    } else {
        window
    }
}

/// QUIC ハンドルと共有する、送信側の終端結果。
///
/// 送信停止のコードは transport のストリームが回収されても保持する。
/// transport が唯一の書き込み元であり、I/O 層は結果の参照と待機だけを行う。
#[derive(Debug, Clone, Default)]
pub struct SendStreamStopStatus(Arc<OnceLock<Option<u64>>>);

impl SendStreamStopStatus {
    /// 未確定なら `None`、停止が今後届かないなら `Some(None)`、
    /// STOP_SENDING を受けたなら `Some(Some(code))` を返す。
    pub fn result(&self) -> Option<Option<u64>> {
        self.0.get().copied()
    }

    fn record_stop(&self, code: u64) {
        let _ = self.0.set(Some(code));
    }

    fn record_finished(&self) {
        // STOP のコードは RESET の ACK や GC で上書きしない。
        let _ = self.0.set(None);
    }
}

/// オフセットの区間集合
///
/// 受信を放棄したストリームの受信済み区間と、実体化を遅延したストリーム ID の
/// 範囲に使う。区間は開始値の昇順で保持し、隣接・重複する区間は併合する。
/// 受信区間では、RFC 9000 Section 2.2 により STREAM フレームの境界が再送で
/// 変わるため、境界が接する区間も併合する。
#[derive(Debug, Default)]
struct RangeSet {
    /// 開始値 → 終了値 (exclusive)
    ranges: BTreeMap<u64, u64>,
}

impl RangeSet {
    /// 区間を追加し、隣接・重複する区間を併合する
    fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;
        // 直前の区間と接する場合は取り込む。
        let previous = self
            .ranges
            .range(..=start)
            .next_back()
            .map(|(&offset, &range_end)| (offset, range_end));
        if let Some((previous_start, previous_end)) = previous
            && previous_end >= start
        {
            merged_start = previous_start;
            merged_end = merged_end.max(previous_end);
            self.ranges.remove(&previous_start);
        }
        // 併合後の終端以下で始まる後続の区間を取り込む。
        let mut overlapped = Vec::new();
        for (&offset, &range_end) in self.ranges.range(merged_start..) {
            if offset > merged_end {
                break;
            }
            merged_end = merged_end.max(range_end);
            overlapped.push(offset);
        }
        for offset in overlapped {
            self.ranges.remove(&offset);
        }
        self.ranges.insert(merged_start, merged_end);
    }

    /// `start` から `end` までがすべて受信済みか
    fn covers(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        self.ranges
            .range(..=start)
            .next_back()
            .is_some_and(|(&range_start, &range_end)| range_start <= start && range_end >= end)
    }

    /// 指定した値を含むか
    fn contains(&self, value: u64) -> bool {
        self.ranges
            .range(..=value)
            .next_back()
            .is_some_and(|(&start, &end)| start <= value && value < end)
    }

    /// 指定した値を区間から取り除く
    ///
    /// 値を含む区間がなければ `false` を返す。含む場合は前後に分割して `true` を
    /// 返す。実体化を遅延したストリームを 1 本だけ作成するときに使う。
    fn remove(&mut self, value: u64) -> bool {
        let Some((&start, &end)) = self.ranges.range(..=value).next_back() else {
            return false;
        };
        if value >= end {
            return false;
        }
        self.ranges.remove(&start);
        if start < value {
            self.ranges.insert(start, value);
        }
        if value.saturating_add(1) < end {
            self.ranges.insert(value + 1, end);
        }
        true
    }
}

/// 個別ストリーム
#[derive(Debug)]
pub struct Stream {
    pub id: u64,
    /// 送信状態 (None: 受信専用ストリーム)
    pub send_state: Option<SendState>,
    /// 受信状態 (None: 送信専用ストリーム)
    pub recv_state: Option<RecvState>,
    /// 送信バッファ
    pub send_buf: Option<SendBuffer>,
    /// 受信バッファ
    pub recv_buf: Option<RecvBuffer>,
    /// ピアが許可した送信上限 (絶対バイトオフセット)
    pub send_max_data: u64,
    /// ローカルが許可した受信上限 (絶対バイトオフセット)
    pub recv_max_data: u64,
    /// 現在の受信ウィンドウサイズ (バイト)
    ///
    /// 前進のしきい値と前進後の広告値に使う。前回の前進から RTT の 2 倍未満に
    /// 次の前進が必要になった場合は 2 倍にする。
    recv_window: u64,
    /// 最後に受信ウィンドウを前進させた時刻
    ///
    /// ストリームごとに保持する。接続全体の時刻を共有すると、ほかのストリームの
    /// 前進がこのストリームの初回判定に影響してしまう。
    recv_window_last_update: Option<Timestamp>,
    /// 最後に STREAM_DATA_BLOCKED を送信した上限値 (重複送信防止)
    last_stream_data_blocked_at: Option<u64>,

    // --- 送信側の終端遷移判定 (RFC 9000 Section 3.1) ---
    /// パケット化済みで I/O へまだ渡していないフレーム数
    send_queued_count: u32,

    // --- RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11) ---
    /// 送信側: RESET_STREAM_AT で宣言した reliable_size
    pub reset_at_reliable_size: Option<u64>,
    /// 送信側: RESET_STREAM_AT の error_code
    pub reset_at_error_code: Option<u64>,
    /// 送信側: RESET_STREAM_AT の final_size
    pub reset_at_final_size: Option<u64>,
    /// 送信側: 現在の RELIABLE_SIZE を持つ RESET_STREAM_AT が送信キューに残っているか
    ///
    /// 送信済みで ACK 待ちの状態と区別する。Data Recvd への遷移は、現在の
    /// Reliable Size を持つフレームが送信済みかつ ACK 済みであることを要求する
    /// (draft-ietf-quic-reliable-stream-reset-11 Section 5.3)。
    pub reset_at_frame_queued: bool,
    /// 送信側: 現在のリセット情報 (RESET_STREAM / RESET_STREAM_AT) が ACK されたか
    ///
    /// RESET_STREAM_AT では現在の最小 Reliable Size を持つフレームの ACK で
    /// 真になる (draft-ietf-quic-reliable-stream-reset-11 Section 5.3)。
    /// RESET_STREAM は Reliable Size 0 相当であるため、ResetSent 中の ACK で
    /// 真になる。Data Recvd / Reset Recvd への遷移条件に使う。
    pub reset_at_frame_acked: bool,
    /// 受信側: ピアが宣言した reliable_size (減少のみ許可)
    pub recv_reliable_size: Option<u64>,
    /// 受信側: RESET_STREAM_AT 由来の Reliable Size
    ///
    /// `RESET_STREAM` は Reliable Size 0 相当であり `recv_reliable_size` が
    /// `Some(0)` になるため、`recv_reliable_size` だけでは RESET_STREAM_AT
    /// 由来かを区別できない (draft-ietf-quic-reliable-stream-reset-11
    /// Section 4 / Section 5)。このフィールドは有効な RESET_STREAM_AT を
    /// 受信したときだけ設定し、RESET_STREAM を受信したときは `None` に戻す。
    /// 増加扱いで無視するフレーム、重複フレーム、終端後のフレームでは更新しない。
    pub recv_reset_at_reliable_size: Option<u64>,
    /// 受信側: ピアの RESET_STREAM_AT error_code
    pub recv_reset_error_code: Option<u64>,
    /// 受信側: RESET_STREAM_AT のリセットイベントを通知済みか
    ///
    /// 保証データの到着前には通知せず、Data Recvd へ遷移した時点で 1 回だけ
    /// 通知する (draft-ietf-quic-reliable-stream-reset-11 Section 1 / 5.3)。
    pub recv_reset_event_emitted: bool,
    /// アプリケーションが受信を放棄したか
    ///
    /// 受信ハンドルを読まずに破棄した場合に真になる。明示的な STOP_SENDING とは
    /// 異なり、未読データを破棄し、RESET_STREAM / FIN の到着でアプリの読み取りを
    /// 待たずに受信側を終端する。受信したデータは保持せず、到着した時点で
    /// 消費済みとして扱うが、フロー制御の計上対象には残す
    /// (RFC 9000 Section 3.5)。
    pub recv_abandoned: bool,
    /// 受信を放棄したストリームの受信済み区間
    ///
    /// データを保持しないため、FIN までのデータが揃ったかを判定するために使う。
    /// 放棄したときだけ作成し、通常のストリームでは保持しない。
    recv_abandoned_ranges: Option<RangeSet>,
    /// 明示的な STOP_SENDING を送信済みか
    ///
    /// 受信の放棄でも STOP_SENDING を送るが、明示 API で既に送っている場合は
    /// ハンドル破棄に伴う放棄で同じフレームを二重に積まない。
    recv_stop_sending_sent: bool,
    /// 送信側: ピアが STOP_SENDING で通知した error_code
    pub peer_stop_sending_error_code: Option<u64>,
    /// イベントキューを経由せず送信ハンドルへ終端を伝える。
    send_stop_status: Option<SendStreamStopStatus>,
    /// STOP_SENDING への応答やハンドル破棄時も配送する、先頭のバイト数。
    reliable_reset_prefix: Option<u64>,
}

impl Stream {
    /// ローカルが起動した双方向ストリームを作成する
    fn new_local_bidi(id: u64, peer_max_stream_data: u64, local_max_stream_data: u64) -> Self {
        Self {
            id,
            send_state: Some(SendState::Ready),
            recv_state: Some(RecvState::Recv),
            send_buf: Some(SendBuffer::new()),
            recv_buf: Some(RecvBuffer::new()),
            send_max_data: peer_max_stream_data,
            recv_max_data: local_max_stream_data,
            recv_window: local_max_stream_data,
            recv_window_last_update: None,
            last_stream_data_blocked_at: None,
            send_queued_count: 0,
            reset_at_reliable_size: None,
            reset_at_error_code: None,
            reset_at_final_size: None,
            reset_at_frame_queued: false,
            reset_at_frame_acked: false,
            recv_reliable_size: None,
            recv_reset_at_reliable_size: None,
            recv_reset_error_code: None,
            recv_reset_event_emitted: false,
            recv_abandoned: false,
            recv_abandoned_ranges: None,
            recv_stop_sending_sent: false,
            peer_stop_sending_error_code: None,
            send_stop_status: Some(SendStreamStopStatus::default()),
            reliable_reset_prefix: None,
        }
    }

    /// ローカルが起動した単方向ストリームを作成する
    fn new_local_uni(id: u64, peer_max_stream_data: u64) -> Self {
        Self {
            id,
            send_state: Some(SendState::Ready),
            recv_state: None,
            send_buf: Some(SendBuffer::new()),
            recv_buf: None,
            send_max_data: peer_max_stream_data,
            recv_max_data: 0,
            recv_window: 0,
            recv_window_last_update: None,
            last_stream_data_blocked_at: None,
            send_queued_count: 0,
            reset_at_reliable_size: None,
            reset_at_error_code: None,
            reset_at_final_size: None,
            reset_at_frame_queued: false,
            reset_at_frame_acked: false,
            recv_reliable_size: None,
            recv_reset_at_reliable_size: None,
            recv_reset_error_code: None,
            recv_reset_event_emitted: false,
            recv_abandoned: false,
            recv_abandoned_ranges: None,
            recv_stop_sending_sent: false,
            peer_stop_sending_error_code: None,
            send_stop_status: Some(SendStreamStopStatus::default()),
            reliable_reset_prefix: None,
        }
    }

    /// ピアが起動した双方向ストリームを作成する
    fn new_peer_bidi(id: u64, peer_max_stream_data: u64, local_max_stream_data: u64) -> Self {
        Self {
            id,
            send_state: Some(SendState::Ready),
            recv_state: Some(RecvState::Recv),
            send_buf: Some(SendBuffer::new()),
            recv_buf: Some(RecvBuffer::new()),
            send_max_data: peer_max_stream_data,
            recv_max_data: local_max_stream_data,
            recv_window: local_max_stream_data,
            recv_window_last_update: None,
            last_stream_data_blocked_at: None,
            send_queued_count: 0,
            reset_at_reliable_size: None,
            reset_at_error_code: None,
            reset_at_final_size: None,
            reset_at_frame_queued: false,
            reset_at_frame_acked: false,
            recv_reliable_size: None,
            recv_reset_at_reliable_size: None,
            recv_reset_error_code: None,
            recv_reset_event_emitted: false,
            recv_abandoned: false,
            recv_abandoned_ranges: None,
            recv_stop_sending_sent: false,
            peer_stop_sending_error_code: None,
            send_stop_status: Some(SendStreamStopStatus::default()),
            reliable_reset_prefix: None,
        }
    }

    /// ピアが起動した単方向ストリームを作成する
    fn new_peer_uni(id: u64, local_max_stream_data: u64) -> Self {
        Self {
            id,
            send_state: None,
            recv_state: Some(RecvState::Recv),
            send_buf: None,
            recv_buf: Some(RecvBuffer::new()),
            send_max_data: 0,
            recv_max_data: local_max_stream_data,
            recv_window: local_max_stream_data,
            recv_window_last_update: None,
            last_stream_data_blocked_at: None,
            send_queued_count: 0,
            reset_at_reliable_size: None,
            reset_at_error_code: None,
            reset_at_final_size: None,
            reset_at_frame_queued: false,
            reset_at_frame_acked: false,
            recv_reliable_size: None,
            recv_reset_at_reliable_size: None,
            recv_reset_error_code: None,
            recv_reset_event_emitted: false,
            recv_abandoned: false,
            recv_abandoned_ranges: None,
            recv_stop_sending_sent: false,
            peer_stop_sending_error_code: None,
            send_stop_status: None,
            reliable_reset_prefix: None,
        }
    }

    /// 送信と受信の両方が終端状態か (ストリーム完了)
    pub fn is_finished(&self) -> bool {
        let send_done = self.send_state.is_none_or(|s| s.is_terminal());
        let recv_done = self.recv_state.is_none_or(|s| s.is_terminal());
        send_done && recv_done
    }

    /// RESET_STREAM_AT をキューに積むときに、対応する送信状態を更新する。
    fn apply_reset_stream_at(&mut self, reset: &frame::reset_stream_at::ResetStreamAt) {
        self.reset_at_reliable_size = Some(reset.reliable_size.as_u64());
        self.reset_at_error_code = Some(reset.application_protocol_error_code.as_u64());
        self.reset_at_final_size = Some(reset.final_size.as_u64());
        // 最小の Reliable Size を運ぶフレームとデータの ACK が揃うまで待つ。
        self.reset_at_frame_queued = true;
        self.reset_at_frame_acked = false;
        if let Some(send_buf) = self.send_buf.as_mut() {
            send_buf.trim_retransmit_for_reliable_size(reset.reliable_size.as_u64());
        }
        // draft-ietf-quic-reliable-stream-reset-11 Section 5.3: FIN と同じ状態へ移る。
        self.send_state = Some(SendState::DataSent);
    }
}

/// ストリームイベント
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// 新しいストリームがピアから開かれた
    NewStream { stream_id: u64 },
    /// ストリームにデータが到着し、読み取り可能になった
    StreamReadable { stream_id: u64 },
    /// ストリームの送信フロー制御が更新され、書き込み可能になった
    StreamWritable { stream_id: u64 },
    /// ピアがストリームをリセットした
    StreamReset { stream_id: u64, error_code: u64 },
    /// ピアが STOP_SENDING を送信した
    StreamStopSending { stream_id: u64, error_code: u64 },
}

/// ストリームマネージャ
///
/// 接続内の全ストリームを管理する。
/// PathManager パターンに従い、Connection から独立した構造体。
#[derive(Debug)]
pub struct StreamManager {
    /// 全ストリーム
    streams: HashMap<u64, Stream>,
    /// 未送信データを持つストリーム ID の昇順索引
    ///
    /// `has_unsent_data` と `write_new_data_frames` が全ストリームを走査・
    /// ソートしないようにする。更新は `update_send_indexes` に集約する。
    unsent_streams: BTreeSet<u64>,
    /// 再送待ちを持つストリーム ID の昇順索引
    ///
    /// `next_retransmit` が全ストリーム ID を集めてソートしないようにする。
    /// 更新は `update_send_indexes` に集約する。
    retransmit_streams: BTreeSet<u64>,
    /// 新規データを最後にフレーム化したストリーム。次回はその次から巡回する。
    last_new_data_stream: Option<u64>,
    /// 回収候補のストリーム ID
    ///
    /// 送受信とも終端した時点で積む。全ストリームを走査せず、候補だけを
    /// 調べて回収する。候補は削除条件を満たさない間は残し、次の機会に再試行する。
    /// ストリームは ID 順ではなく個体単位で回収できるため、同じ種別の先頭が
    /// 長寿命でも後続を回収できる。
    finished_candidates: BTreeSet<u64>,
    /// ロール
    role: Role,

    // --- ストリーム ID シーケンス ---
    /// ローカル起動の双方向ストリームの次のシーケンス番号
    next_local_bidi_seq: u64,
    /// ローカル起動の単方向ストリームの次のシーケンス番号
    next_local_uni_seq: u64,
    /// ピア起動の双方向ストリームの次のシーケンス番号
    next_peer_bidi_seq: u64,
    /// ピア起動の単方向ストリームの次のシーケンス番号
    next_peer_uni_seq: u64,
    /// 実体化を遅延したピア起動の双方向ストリームのシーケンス番号範囲
    ///
    /// 累計の広告値が大きく、1 フレームで下位のストリームをすべて作成すると
    /// メモリを枯渇させられる場合に使う。範囲内の ID のフレームが届いた時点で
    /// そのストリームだけを実体化する。
    implicit_peer_bidi: RangeSet,
    /// 実体化を遅延したピア起動の単方向ストリームのシーケンス番号範囲
    implicit_peer_uni: RangeSet,

    // --- ストリーム数制限 ---
    /// ローカルが許可するピア起動の双方向ストリーム数上限
    local_max_streams_bidi: u64,
    /// ローカルが許可するピア起動の単方向ストリーム数上限
    local_max_streams_uni: u64,
    /// ピアが許可するローカル起動の双方向ストリーム数上限
    peer_max_streams_bidi: u64,
    /// ピアが許可するローカル起動の単方向ストリーム数上限
    peer_max_streams_uni: u64,
    /// 実際に広告したピア起動の双方向ストリーム数の最大値
    ///
    /// 受信側の上限検証はこの値で行う。送信待ちに積んだだけの値では緩めない。
    /// 初期値は transport parameter で通知した値であり、ピアは接続開始時から
    /// この範囲でストリームを開ける。手動設定 API は呼び出し時点で確定させ、
    /// 自動補充は MAX_STREAMS をパケットへ書いた時点で更新する。
    advertised_max_streams_bidi: u64,
    /// 実際に広告したピア起動の単方向ストリーム数の最大値
    advertised_max_streams_uni: u64,
    /// ピア起動の双方向ストリームを同時に保持する上限
    ///
    /// 初期値は transport parameter の `initial_max_streams_bidi` であり、
    /// `TransportParams::validate_local` が 2^60 以下に検証している。
    /// 自動補充だけを使う場合、回収した分だけ累計の広告値を増やしても、
    /// 未回収で保持する本数はこの値を超えない。手動の `set_local_max_streams_*`
    /// を併用した場合は、未回収で保持できる本数は広告した上限までになり得る。
    concurrent_peer_cap_bidi: u64,
    /// ピア起動の単方向ストリームを同時に保持する上限
    concurrent_peer_cap_uni: u64,
    /// 回収したピア起動の双方向ストリームの累計
    reclaimed_peer_bidi: u64,
    /// 回収したピア起動の単方向ストリームの累計
    reclaimed_peer_uni: u64,
    /// 回収した全ストリームの累計
    reclaimed_total: u64,

    // --- 接続レベルフロー制御 ---
    /// ピアが許可した送信上限 (接続レベル)
    pub send_max_data: u64,
    /// 全ストリームで送信したバイト数の合計
    send_data_total: u64,
    /// ローカルが許可した受信上限 (接続レベル)
    recv_max_data: u64,
    /// 現在の接続レベルの受信ウィンドウサイズ (バイト)
    conn_window: u64,
    /// 最後に接続レベルの受信ウィンドウを前進させた時刻
    conn_window_last_update: Option<Timestamp>,
    /// 全ストリームで受信したバイト数の合計
    recv_data_total: u64,
    /// 全ストリームでアプリケーションが消費 (または消費不能として信用付与) した
    /// バイト数の合計。接続レベルウィンドウ (MAX_DATA) の前進基準に使う。
    /// 不変条件として `consumed_total <= recv_data_total <= recv_max_data` を保つ。
    consumed_total: u64,

    // --- ストリームごとの初期フロー制御上限 ---
    /// ローカルが許可する双方向ストリーム (ローカル起動) のデータ上限
    local_initial_max_stream_data_bidi_local: u64,
    /// ローカルが許可する双方向ストリーム (ピア起動) のデータ上限
    local_initial_max_stream_data_bidi_remote: u64,
    /// ローカルが許可する単方向ストリームのデータ上限
    local_initial_max_stream_data_uni: u64,
    /// ピアが許可する双方向ストリーム (ローカル起動) のデータ上限
    peer_initial_max_stream_data_bidi_local: u64,
    /// ピアが許可する双方向ストリーム (ピア起動) のデータ上限
    peer_initial_max_stream_data_bidi_remote: u64,
    /// ピアが許可する単方向ストリームのデータ上限
    peer_initial_max_stream_data_uni: u64,

    // --- 受信クレジット自動更新用 ---
    /// 受信ストリームウィンドウの上限 (バイト)
    max_stream_receive_window: u64,
    /// 受信接続ウィンドウの上限 (バイト)
    max_connection_receive_window: u64,
    /// 自動拡大の判定に使う現在時刻
    autotune_now: Timestamp,
    /// 自動拡大の判定に使う平滑化 RTT (未計測は `None`)
    autotune_rtt: Option<Duration>,

    // --- ブロック通知の重複送信防止 ---
    /// 最後に DATA_BLOCKED を送信した上限値
    last_data_blocked_at: Option<u64>,
    /// 最後に STREAMS_BLOCKED (bidi) を送信した上限値
    last_streams_blocked_bidi_at: Option<u64>,
    /// 最後に STREAMS_BLOCKED (uni) を送信した上限値
    last_streams_blocked_uni_at: Option<u64>,

    // --- RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset-11) ---
    /// ピアが RESET_STREAM_AT をサポートするか
    peer_supports_reset_stream_at: bool,

    // --- 送信待ちフレーム ---
    pub pending_frames: VecDeque<frame::Frame>,

    // --- イベントキュー ---
    /// アプリケーションへ通知するストリームイベント
    ///
    /// `Connection` がフレーム処理のたびに `poll_event` で取り出して
    /// `ConnectionEvent` へ変換する。イベントを保持するのは次の drain までであり、
    /// 1 フレームで生成される件数は `local_max_streams_*` で抑えられる。
    events: VecDeque<StreamEvent>,
}

/// 送信状態が未送信データの送信対象になり得るかを判定する
fn stream_allows_unsent_data(stream: &Stream) -> bool {
    let Some(send_state) = stream.send_state else {
        return false;
    };
    let Some(send_buf) = stream.send_buf.as_ref() else {
        return false;
    };
    // RESET_STREAM_AT 送信後は DataSent でも Reliable Size までの
    // 未送信データが残りうる (draft-ietf-quic-reliable-stream-reset-11
    // Section 5 MUST)。
    let reset_at_pending_data = send_state == SendState::DataSent
        && stream
            .reset_at_reliable_size
            .is_some_and(|reliable| send_buf.send_offset() < reliable);
    matches!(send_state, SendState::Ready | SendState::Send) || reset_at_pending_data
}

/// 未送信データを持つストリームかを判定する
fn stream_has_unsent_data(stream: &Stream) -> bool {
    if !stream_allows_unsent_data(stream) {
        return false;
    }
    let Some(send_buf) = stream.send_buf.as_ref() else {
        return false;
    };
    // max_len に上限を渡さず、フロー制御バジェットを無視して
    // 未送信バイトまたは未送信 FIN の有無だけを見る。
    send_buf.pending_data(usize::MAX).is_some()
}

impl StreamManager {
    /// 新しい StreamManager を作成する
    ///
    /// `initial_max_streams_*` は、ピア起動ストリームを同時に保持する予算として
    /// 使う。値は呼び出し側が `TransportParams::validate_local` で 2^60 以下に
    /// 検証しておくこと。`StreamManager` を直接構築する場合も同じ契約である。
    /// 累計の広告値は回収に応じて増えるため、この予算は累計の上限ではない。
    pub fn new(role: Role, local_params: &TransportParams) -> Self {
        Self {
            streams: HashMap::new(),
            unsent_streams: BTreeSet::new(),
            retransmit_streams: BTreeSet::new(),
            last_new_data_stream: None,
            finished_candidates: BTreeSet::new(),
            role,
            next_local_bidi_seq: 0,
            next_local_uni_seq: 0,
            next_peer_bidi_seq: 0,
            next_peer_uni_seq: 0,
            implicit_peer_bidi: RangeSet::default(),
            implicit_peer_uni: RangeSet::default(),
            local_max_streams_bidi: local_params.initial_max_streams_bidi,
            local_max_streams_uni: local_params.initial_max_streams_uni,
            peer_max_streams_bidi: 0,
            peer_max_streams_uni: 0,
            advertised_max_streams_bidi: local_params.initial_max_streams_bidi,
            advertised_max_streams_uni: local_params.initial_max_streams_uni,
            concurrent_peer_cap_bidi: local_params.initial_max_streams_bidi,
            concurrent_peer_cap_uni: local_params.initial_max_streams_uni,
            reclaimed_peer_bidi: 0,
            reclaimed_peer_uni: 0,
            reclaimed_total: 0,
            send_max_data: 0,
            send_data_total: 0,
            recv_max_data: local_params.initial_max_data,
            conn_window: local_params.initial_max_data,
            conn_window_last_update: None,
            recv_data_total: 0,
            consumed_total: 0,
            local_initial_max_stream_data_bidi_local: local_params
                .initial_max_stream_data_bidi_local,
            local_initial_max_stream_data_bidi_remote: local_params
                .initial_max_stream_data_bidi_remote,
            local_initial_max_stream_data_uni: local_params.initial_max_stream_data_uni,
            peer_initial_max_stream_data_bidi_local: 0,
            peer_initial_max_stream_data_bidi_remote: 0,
            peer_initial_max_stream_data_uni: 0,
            // `Connection` の生成時に `ConnectionConfig` の値で上書きする。
            // `StreamManager` を直接使う場合の既定値は `ConnectionConfig` と同じ定数を使う。
            max_stream_receive_window: tobi_core::connection::DEFAULT_MAX_STREAM_RECEIVE_WINDOW,
            max_connection_receive_window:
                tobi_core::connection::DEFAULT_MAX_CONNECTION_RECEIVE_WINDOW,
            autotune_now: Timestamp::from_micros(0),
            autotune_rtt: None,
            last_data_blocked_at: None,
            last_streams_blocked_bidi_at: None,
            last_streams_blocked_uni_at: None,
            peer_supports_reset_stream_at: false,
            pending_frames: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// ピアのトランスポートパラメータを適用する
    pub fn apply_peer_params(&mut self, peer_params: &TransportParams) {
        self.peer_max_streams_bidi = peer_params.initial_max_streams_bidi;
        self.peer_max_streams_uni = peer_params.initial_max_streams_uni;
        self.send_max_data = peer_params.initial_max_data;
        self.peer_initial_max_stream_data_bidi_local =
            peer_params.initial_max_stream_data_bidi_local;
        self.peer_initial_max_stream_data_bidi_remote =
            peer_params.initial_max_stream_data_bidi_remote;
        self.peer_initial_max_stream_data_uni = peer_params.initial_max_stream_data_uni;
        self.peer_supports_reset_stream_at = peer_params.reset_stream_at;

        // Handshake 前後に生成済みの stream にも、確定した peer transport parameter
        // を反映する。これをしないと、peer params 適用前に作られた stream の
        // send_max_data が 0 のまま残り、受信はできても送信できない。
        for (&stream_id, stream) in &mut self.streams {
            if stream.send_state.is_none() {
                continue;
            }

            let stream_type = StreamType::from_id(stream_id);
            let is_local_initiated = match self.role {
                Role::Client => stream_type.is_client_initiated(),
                Role::Server => stream_type.is_server_initiated(),
            };

            // 送信側を持つストリームだけがここに残る。上のループ先頭で
            // `send_state.is_none()` を除外しており、送信側を持たないのは
            // ピア起動の単方向ストリームだけである (受信専用)。
            stream.send_max_data = match (stream_type.is_bidirectional(), is_local_initiated) {
                (true, true) => self.peer_initial_max_stream_data_bidi_remote,
                (true, false) => self.peer_initial_max_stream_data_bidi_local,
                // 送信側を持つ単方向ストリームはローカル起動のみ
                (false, _) => self.peer_initial_max_stream_data_uni,
            };
        }
    }

    /// ピアが `reset_stream_at` transport parameter を広告したかを返す
    ///
    /// 0-RTT では前回セッションの記憶値、ハンドシェイク完了後は確定値になる。
    pub fn peer_supports_reset_stream_at(&self) -> bool {
        self.peer_supports_reset_stream_at
    }

    /// イベントを取り出す
    pub fn poll_event(&mut self) -> Option<StreamEvent> {
        self.events.pop_front()
    }

    /// 終端済みストリームを回収する
    ///
    /// 送受信とも終端した時点で回収候補に積んだ
    /// ストリームだけを調べ、未消費のイベントと送信待ちフレームが無いものを
    /// 削除する。ストリーム ID の連続性に依存しないため、同じ種別の先頭が
    /// 長寿命でも後続を回収できる。回収済みの判定は作成済み範囲とマップの
    /// 有無で行い、ID ごとの墓標を持たない。
    ///
    /// `conn_event_pending` は Connection 側のイベントキューにそのストリームの
    /// イベントが残っているかを返す。イベントを消費する前に削除すると、
    /// アプリケーションが終端やデータ到着を観測できなくなる。
    ///
    /// ピア起動ストリームを回収したら、同時保持上限を保ったまま累計の広告値を
    /// 増やし、必要なら MAX_STREAMS を送信待ちに積む。保持量は同時保持上限と
    /// 各ストリームの受信ウィンドウの積で上限が決まる。
    pub fn gc_finished_streams<F>(&mut self, conn_event_pending: F)
    where
        F: Fn(u64) -> bool,
    {
        let candidates: Vec<u64> = self.finished_candidates.iter().copied().collect();
        for stream_id in candidates {
            let removable = match self.streams.get(&stream_id) {
                Some(stream) => {
                    stream.is_finished()
                        && !self.stream_has_pending_event(stream_id)
                        && !conn_event_pending(stream_id)
                        && !self.stream_has_pending_frame(stream_id)
                }
                // 既に回収済みの候補は捨てる。
                None => true,
            };
            if !removable {
                continue;
            }
            self.finished_candidates.remove(&stream_id);
            if self.streams.remove(&stream_id).is_none() {
                continue;
            }
            self.reclaimed_total = self.reclaimed_total.saturating_add(1);
            self.refresh_send_indexes(stream_id);
            if self.is_peer_initiated_stream(stream_id) {
                if StreamType::from_id(stream_id).is_bidirectional() {
                    self.reclaimed_peer_bidi = self.reclaimed_peer_bidi.saturating_add(1);
                } else {
                    self.reclaimed_peer_uni = self.reclaimed_peer_uni.saturating_add(1);
                }
            }
        }
        self.maybe_queue_max_streams();
    }

    /// 終端へ遷移したストリームを回収候補へ積む
    ///
    /// 送信側の終端は `try_transition_send_terminal`、受信側の終端は `recv` で
    /// だけ起きる。両方の遷移が終わった時点で呼ぶ。
    fn mark_finished_candidate(&mut self, stream_id: u64) {
        let finished = self
            .streams
            .get(&stream_id)
            .is_some_and(Stream::is_finished);
        if finished {
            self.finished_candidates.insert(stream_id);
        }
    }

    /// 指定 ID のストリームがピア起動か
    fn is_peer_initiated_stream(&self, stream_id: u64) -> bool {
        let stream_type = StreamType::from_id(stream_id);
        match self.role {
            Role::Client => stream_type.is_server_initiated(),
            Role::Server => stream_type.is_client_initiated(),
        }
    }

    /// 実際に広告した双方向ストリームの累計上限を返す
    ///
    /// 受信側の上限検証に使う値であり、送信待ちに積んだだけの値は含まない。
    /// 初期値は transport parameter で通知した値である。
    pub fn advertised_max_streams_bidi(&self) -> u64 {
        self.advertised_max_streams_bidi
    }

    /// 実際に広告した単方向ストリームの累計上限を返す
    ///
    /// `advertised_max_streams_bidi` の単方向版。
    pub fn advertised_max_streams_uni(&self) -> u64 {
        self.advertised_max_streams_uni
    }

    /// 指定 ID のストリームが現在保持されているか
    pub fn contains_stream(&self, stream_id: u64) -> bool {
        self.streams.contains_key(&stream_id)
    }

    /// 現在保持しているストリーム数
    ///
    /// ローカル起動とピア起動の合計であり、回収済みのストリームは含まない。
    /// 統計の `streams_retained` に使う。
    pub fn retained_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// 回収したストリームの累計
    ///
    /// ローカル起動とピア起動の合計であり、統計の `streams_reclaimed` に使う。
    pub fn reclaimed_stream_count(&self) -> u64 {
        self.reclaimed_total
    }

    /// 指定 ID のストリームが回収済みか
    ///
    /// true の場合、そのストリーム宛の遅延フレームは無視する。作成済みの
    /// 範囲内でマップに無い ID は回収済みである。ただし、累計の広告値が大きく
    /// 実体化を遅延したストリームは、まだ作成していないだけで回収済みではない。
    /// その場合は `implicit_peer_*` に含まれるため false を返し、フレームの到着時に
    /// 実体化する。
    pub fn is_gc_closed(&self, stream_id: u64) -> bool {
        if self.streams.contains_key(&stream_id) {
            return false;
        }
        if !self.stream_ever_created(stream_id) {
            return false;
        }
        let stream_type = StreamType::from_id(stream_id);
        let is_local = match self.role {
            Role::Client => stream_type.is_client_initiated(),
            Role::Server => stream_type.is_server_initiated(),
        };
        if is_local {
            return true;
        }
        let implicit = if stream_type.is_bidirectional() {
            &self.implicit_peer_bidi
        } else {
            &self.implicit_peer_uni
        };
        !implicit.contains(stream_sequence(stream_id))
    }

    /// 指定 ID のストリームがこれまでに作成されたか
    fn stream_ever_created(&self, stream_id: u64) -> bool {
        let stream_type = StreamType::from_id(stream_id);
        let seq = stream_sequence(stream_id);
        let is_local = match self.role {
            Role::Client => stream_type.is_client_initiated(),
            Role::Server => stream_type.is_server_initiated(),
        };
        let next_seq = if is_local {
            if stream_type.is_bidirectional() {
                self.next_local_bidi_seq
            } else {
                self.next_local_uni_seq
            }
        } else if stream_type.is_bidirectional() {
            self.next_peer_bidi_seq
        } else {
            self.next_peer_uni_seq
        };
        seq < next_seq
    }

    /// 指定 ID のストリームのイベントが未消費で残っているか
    fn stream_has_pending_event(&self, stream_id: u64) -> bool {
        self.events.iter().any(|event| match event {
            StreamEvent::NewStream { stream_id: id }
            | StreamEvent::StreamReadable { stream_id: id }
            | StreamEvent::StreamWritable { stream_id: id }
            | StreamEvent::StreamReset { stream_id: id, .. }
            | StreamEvent::StreamStopSending { stream_id: id, .. } => *id == stream_id,
        })
    }

    /// 指定 ID のストリームの送信待ちフレームが残っているか
    fn stream_has_pending_frame(&self, stream_id: u64) -> bool {
        self.pending_frames
            .iter()
            .any(|frame| frame_stream_id(frame) == Some(stream_id))
    }

    // --- ストリーム開閉 ---

    /// ロストした DATA_BLOCKED を現在の上限で再送待ちへ戻す
    ///
    /// RFC 9000 Section 13.3: 最新の DATA_BLOCKED を含むパケットがロストした
    /// 場合、まだブロック中なら現在の上限値を含む新しいフレームを送る。
    /// ブロックが解消していれば再送しない。戻り値は再送待ちへ積んだかどうか。
    pub(crate) fn requeue_data_blocked(&mut self) -> bool {
        if self.send_data_total < self.send_max_data {
            return false;
        }
        let limit = self.send_max_data;
        self.last_data_blocked_at = Some(limit);
        self.pending_frames.push_back(frame::Frame::DataBlocked(
            frame::data_blocked::DataBlocked {
                maximum_data: VarInt::new(limit).expect("value fits in 62-bit varint"),
            },
        ));
        true
    }

    /// ロストした STREAM_DATA_BLOCKED を現在の上限で再送待ちへ戻す
    ///
    /// 対象ストリームが存在しない場合、送信が完了している場合、または
    /// 現在の上限に達していない場合は再送しない (RFC 9000 Section 13.3)。
    pub(crate) fn requeue_stream_data_blocked(&mut self, stream_id: u64) -> bool {
        if self.send_finished(stream_id) {
            return false;
        }
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let Some(send_buf) = stream.send_buf.as_ref() else {
            return false;
        };
        if send_buf.write_offset() < stream.send_max_data {
            return false;
        }
        let limit = stream.send_max_data;
        stream.last_stream_data_blocked_at = Some(limit);
        self.pending_frames
            .push_back(frame::Frame::StreamDataBlocked(
                frame::stream_data_blocked::StreamDataBlocked {
                    stream_id: VarInt::new(stream_id).expect("value fits in 62-bit varint"),
                    maximum_stream_data: VarInt::new(limit).expect("value fits in 62-bit varint"),
                },
            ));
        true
    }

    /// ロストした STREAMS_BLOCKED を現在の上限で再送待ちへ戻す
    ///
    /// 残枠がある場合は再送しない (RFC 9000 Section 13.3)。
    pub(crate) fn requeue_streams_blocked(&mut self, bidirectional: bool) -> bool {
        let remaining = if bidirectional {
            self.remaining_bidi_streams()
        } else {
            self.remaining_uni_streams()
        };
        if remaining > 0 {
            return false;
        }
        let limit = if bidirectional {
            self.last_streams_blocked_bidi_at = Some(self.peer_max_streams_bidi);
            self.peer_max_streams_bidi
        } else {
            self.last_streams_blocked_uni_at = Some(self.peer_max_streams_uni);
            self.peer_max_streams_uni
        };
        self.pending_frames.push_back(frame::Frame::StreamsBlocked(
            frame::streams_blocked::StreamsBlocked {
                bidirectional,
                maximum_streams: VarInt::new(limit).expect("value fits in 62-bit varint"),
            },
        ));
        true
    }

    /// ピアが許可した双方向ストリームの残枠を返す
    ///
    /// ピアの累積許可数から、ローカルが既に開いた数を引いた値を返す。ピアの
    /// 許可数は接続の生存期間における累積値であり、ストリームを閉じても残枠は
    /// 戻らない (RFC 9000 Section 19.11)。ピアからより大きい MAX_STREAMS を
    /// 受信すると増える。
    ///
    /// 返り値は参照時点の値であり、後続の [`Self::open_bidi`] に対する予約では
    /// ない。同じ値を参照した後に別の呼び出しがストリームを開くと、残枠は
    /// その分だけ減る。
    pub fn remaining_bidi_streams(&self) -> u64 {
        self.peer_max_streams_bidi
            .saturating_sub(self.next_local_bidi_seq)
    }

    /// ピアが許可した単方向ストリームの残枠を返す
    ///
    /// [`Self::remaining_bidi_streams`] の単方向版。残枠の意味と、返り値が
    /// 参照時点の値であることは同じ。
    pub fn remaining_uni_streams(&self) -> u64 {
        self.peer_max_streams_uni
            .saturating_sub(self.next_local_uni_seq)
    }

    /// ピアが起動できる双方向ストリームの累積上限を引き上げる
    ///
    /// ピアへ送る MAX_STREAMS を送信待ちフレームに積む。現在の上限以下の値は
    /// 広告しても効果がないため無視する (RFC 9000 Section 4.6 / Section 19.11)。
    /// その場合も `Ok` を返し、フレームを送らない。現在の上限は
    /// [`Self::local_max_streams_bidi`] で取得できる。
    ///
    /// 上限は累計値であり、固定の実用上限は設けない。2^60 までの値を受け付ける
    /// (RFC 9000 Section 19.11)。1 フレームで大量のストリームを実体化させない
    /// 防御は、累計値ではなく `ensure_peer_stream` の遅延実体化で行う。
    /// 2^60 を超える値はストリーム ID を表現できないため `InvalidData` を返す。
    ///
    /// 設定した値は呼び出し側が直後に接続を flush する前提で、その時点の
    /// 広告値として扱う。
    pub fn set_local_max_streams_bidi(&mut self, maximum_streams: u64) -> Result<(), Error> {
        self.set_local_max_streams(maximum_streams, true)
    }

    /// ピアが起動できる単方向ストリームの累積上限を引き上げる
    ///
    /// [`Self::set_local_max_streams_bidi`] の単方向版。現在の上限以下の値を
    /// 無視して `Ok` を返す点も同じ。
    pub fn set_local_max_streams_uni(&mut self, maximum_streams: u64) -> Result<(), Error> {
        self.set_local_max_streams(maximum_streams, false)
    }

    /// ピアが起動できるストリームの累積上限を引き上げる
    ///
    /// 双方向と単方向で処理が同じため、公開ラッパーから共通化している。
    /// `bidirectional` は引き上げる上限の種別を表す。
    fn set_local_max_streams(
        &mut self,
        maximum_streams: u64,
        bidirectional: bool,
    ) -> Result<(), Error> {
        let stream_type = if bidirectional {
            "bidirectional"
        } else {
            "unidirectional"
        };
        // RFC 9000 Section 19.11: 累計の上限は 2^60 まで表現できる。
        // 2^60 を超える値はストリーム ID を作れないため拒否する。
        if maximum_streams > MAX_STREAMS_PROTOCOL_LIMIT {
            return Err(Error::InvalidData(format!(
                "max streams {stream_type} {maximum_streams} exceeds 2^60"
            )));
        }
        let current = if bidirectional {
            self.local_max_streams_bidi
        } else {
            self.local_max_streams_uni
        };
        if maximum_streams <= current {
            return Ok(());
        }
        if bidirectional {
            self.local_max_streams_bidi = maximum_streams;
            // 手動設定は呼び出し側が直後に flush する前提であり、ピアはこの値を
            // 受け取れる。自動補充と違い、送信待ちに積んだ時点で検証値を進める。
            self.advertised_max_streams_bidi =
                self.advertised_max_streams_bidi.max(maximum_streams);
        } else {
            self.local_max_streams_uni = maximum_streams;
            self.advertised_max_streams_uni = self.advertised_max_streams_uni.max(maximum_streams);
        }
        self.pending_frames
            .push_back(frame::Frame::MaxStreams(frame::max_streams::MaxStreams {
                bidirectional,
                maximum_streams: VarInt::new(maximum_streams).expect("value fits in 62-bit varint"),
            }));
        Ok(())
    }

    /// 回収した分を累計の広告値へ反映し、必要なら MAX_STREAMS を積む
    ///
    /// 同時保持上限 (`concurrent_peer_cap_*`) を目標に、回収済み累計を足した
    /// 値を広告する。しきい値は同時保持上限の 10 分の 1 (最低 1) とする。
    /// しきい値未満でもピアの残枠が尽きていれば、しきい値を待たずに積む。
    /// RFC 9000 Section 4.6 は、STREAMS_BLOCKED の受信を待ってから credit を
    /// 広告することを禁止している (MUST NOT wait)。その受信は条件にしない。
    fn maybe_queue_max_streams(&mut self) {
        self.maybe_queue_max_streams_for(true);
        self.maybe_queue_max_streams_for(false);
    }

    /// [`Self::maybe_queue_max_streams`] の種別ごとの処理
    fn maybe_queue_max_streams_for(&mut self, bidirectional: bool) {
        let (reclaimed, cap, local, advertised, next_peer_seq) = if bidirectional {
            (
                self.reclaimed_peer_bidi,
                self.concurrent_peer_cap_bidi,
                self.local_max_streams_bidi,
                self.advertised_max_streams_bidi,
                self.next_peer_bidi_seq,
            )
        } else {
            (
                self.reclaimed_peer_uni,
                self.concurrent_peer_cap_uni,
                self.local_max_streams_uni,
                self.advertised_max_streams_uni,
                self.next_peer_uni_seq,
            )
        };
        // 同時保持上限が 0 のときはピアがストリームを開けないため、自動では増やさない。
        if cap == 0 {
            return;
        }
        let target = reclaimed
            .saturating_add(cap)
            .min(MAX_STREAMS_PROTOCOL_LIMIT);
        if target <= local {
            return;
        }
        // 送信待ちに積んだ値は local に反映済みであり、積んだだけでは検証値を
        // 広げない。ここでは未反映の回収分だけを数える。
        let committed_reclaimed = local.saturating_sub(cap);
        let pending = reclaimed.saturating_sub(committed_reclaimed);
        let threshold = (cap / 10).max(1);
        let peer_blocked = next_peer_seq >= advertised;
        if pending < threshold && !(peer_blocked && pending > 0) {
            return;
        }
        if bidirectional {
            self.local_max_streams_bidi = target;
        } else {
            self.local_max_streams_uni = target;
        }
        self.pending_frames
            .push_back(frame::Frame::MaxStreams(frame::max_streams::MaxStreams {
                bidirectional,
                maximum_streams: VarInt::new(target).expect("value fits in 62-bit varint"),
            }));
    }

    /// MAX_STREAMS をパケットへ書いたことを記録する
    ///
    /// 受信側の上限検証は「実際に広告した値」を基準にするため、書き込み経路
    /// から呼ぶ。送信待ちに積んだだけでは検証値を広げない。
    pub fn on_max_streams_sent(&mut self, bidirectional: bool, maximum_streams: u64) {
        if bidirectional {
            self.advertised_max_streams_bidi =
                self.advertised_max_streams_bidi.max(maximum_streams);
        } else {
            self.advertised_max_streams_uni = self.advertised_max_streams_uni.max(maximum_streams);
        }
    }

    /// 双方向ストリームを開く
    ///
    /// ピアが許可した上限に達している場合は STREAMS_BLOCKED を送信待ちに積み、
    /// [`Error::StreamLimitReached`] を返す。これは接続を閉じるエラーではない。
    pub fn open_bidi(&mut self) -> Result<u64, Error> {
        if self.next_local_bidi_seq >= self.peer_max_streams_bidi {
            // STREAMS_BLOCKED を送信 (RFC 9000 Section 4.6 SHOULD)
            let limit = self.peer_max_streams_bidi;
            if self.last_streams_blocked_bidi_at != Some(limit) {
                self.last_streams_blocked_bidi_at = Some(limit);
                self.pending_frames.push_back(frame::Frame::StreamsBlocked(
                    frame::streams_blocked::StreamsBlocked {
                        bidirectional: true,
                        maximum_streams: VarInt::new(limit).expect("value fits in 62-bit varint"),
                    },
                ));
            }
            return Err(Error::StreamLimitReached {
                bidirectional: true,
                maximum_streams: limit,
            });
        }

        let stream_type = match self.role {
            Role::Client => StreamType::ClientBidi,
            Role::Server => StreamType::ServerBidi,
        };
        let id = make_stream_id(stream_type, self.next_local_bidi_seq);
        self.next_local_bidi_seq += 1;

        // ピアの initial_max_stream_data_bidi_remote がローカルの送信上限
        // ローカルの initial_max_stream_data_bidi_local が受信上限
        let stream = Stream::new_local_bidi(
            id,
            self.peer_initial_max_stream_data_bidi_remote,
            self.local_initial_max_stream_data_bidi_local,
        );
        self.streams.insert(id, stream);

        Ok(id)
    }

    /// 単方向ストリームを開く
    ///
    /// ピアが許可した上限に達している場合は STREAMS_BLOCKED を送信待ちに積み、
    /// [`Error::StreamLimitReached`] を返す。これは接続を閉じるエラーではない。
    pub fn open_uni(&mut self) -> Result<u64, Error> {
        if self.next_local_uni_seq >= self.peer_max_streams_uni {
            // STREAMS_BLOCKED を送信 (RFC 9000 Section 4.6 SHOULD)
            let limit = self.peer_max_streams_uni;
            if self.last_streams_blocked_uni_at != Some(limit) {
                self.last_streams_blocked_uni_at = Some(limit);
                self.pending_frames.push_back(frame::Frame::StreamsBlocked(
                    frame::streams_blocked::StreamsBlocked {
                        bidirectional: false,
                        maximum_streams: VarInt::new(limit).expect("value fits in 62-bit varint"),
                    },
                ));
            }
            return Err(Error::StreamLimitReached {
                bidirectional: false,
                maximum_streams: limit,
            });
        }

        let stream_type = match self.role {
            Role::Client => StreamType::ClientUni,
            Role::Server => StreamType::ServerUni,
        };
        let id = make_stream_id(stream_type, self.next_local_uni_seq);
        self.next_local_uni_seq += 1;

        let stream = Stream::new_local_uni(id, self.peer_initial_max_stream_data_uni);
        self.streams.insert(id, stream);

        Ok(id)
    }

    /// ピアからのストリームを暗黙的に開く (RFC 9000 Section 2.1)
    ///
    /// 通常は stream_id 以下の未作成のストリームも全て作成する。ただし、seq と
    /// 作成済み範囲の差が同時保持予算 (`concurrent_peer_cap_*`) 以上の場合、
    /// 下位の ID は範囲だけ記録して実体化を遅延し、その ID のフレームが届いた
    /// 時点で作成する。累計の MAX_STREAMS は 2^60 まで広告できるため、累計と
    /// メモリ使用量を切り離すための防御である。
    ///
    /// ローカル起動ストリームは作成しない。未作成のローカル起動ストリーム宛の
    /// フレームは STREAM_STATE_ERROR で接続を閉じる (RFC 9000 Section 19.8 / 19.5)。
    /// この契約により呼び出し元は、本関数の成功後に `streams` から該当ストリームを
    /// 必ず取得できる。遅延実体化の対象になった下位 ID は、その ID のフレームが
    /// 届くまで作成されない。削除済みストリーム宛の遅延フレーム
    /// (RFC 9000 Section 3) は無視する。
    fn ensure_peer_stream(&mut self, stream_id: u64) -> Result<(), Error> {
        let st = StreamType::from_id(stream_id);
        let seq = stream_sequence(stream_id);

        // ローカル起動のストリームはここでは作成しない
        let is_peer_initiated = match self.role {
            Role::Client => st.is_server_initiated(),
            Role::Server => st.is_client_initiated(),
        };
        if !is_peer_initiated {
            // ローカル起動ストリームは open_bidi / open_uni が連番で作成するため、
            // 作成済みのシーケンス番号は [0, next_local_*_seq) に隙間なく並ぶ。
            // よって閾値比較だけで未作成を判定できる。
            //
            // RFC 9000 Section 19.8 (STREAM) / 19.5 (STOP_SENDING) は、未作成の
            // ローカル起動ストリーム宛フレームの受信を STREAM_STATE_ERROR として
            // 接続を閉じることを MUST で規定する。RESET_STREAM / RESET_STREAM_AT は
            // 明文の規定がないが、Section 20.1 の STREAM_STATE_ERROR の定義と
            // Section 19.8 の対称性から同じ扱いにする。
            let next_local_seq = if st.is_bidirectional() {
                self.next_local_bidi_seq
            } else {
                self.next_local_uni_seq
            };
            if seq >= next_local_seq {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!(
                        "locally initiated stream {stream_id} has not yet been created"
                    ),
                });
            }
            return Ok(());
        }

        // ストリーム数制限チェック
        //
        // 実際に広告した値と比較する。自動補充で送信待ちに積んだだけの値では
        // 広げない。広告していない ID を受理すると、ピアの上限違反を検出できない。
        let (next_seq, max_streams, concurrent_cap) = if st.is_bidirectional() {
            (
                self.next_peer_bidi_seq,
                self.advertised_max_streams_bidi,
                self.concurrent_peer_cap_bidi,
            )
        } else {
            (
                self.next_peer_uni_seq,
                self.advertised_max_streams_uni,
                self.concurrent_peer_cap_uni,
            )
        };

        if seq >= max_streams {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_LIMIT_ERROR,
                reason: format!(
                    "peer exceeded stream limit: stream {stream_id} (seq {seq}) >= max {max_streams}"
                ),
            });
        }

        // 既に作成済み、または実体化を遅延した範囲に含まれる ID を処理する。
        if seq < next_seq {
            if self.streams.contains_key(&stream_id) {
                return Ok(());
            }
            let materialized = if st.is_bidirectional() {
                self.implicit_peer_bidi.remove(seq)
            } else {
                self.implicit_peer_uni.remove(seq)
            };
            if materialized {
                self.create_peer_stream(st, seq);
            }
            // 実体化済みで回収されたストリーム宛の遅延フレームは無視する。
            return Ok(());
        }

        // 未作成のストリームを実体化する。seq が作成済み範囲から大きく離れており、
        // 同時保持予算を超える場合は、下位の ID をすべて作らずに範囲だけを記録し、
        // フレームが届いた ID を後から実体化する。累計の広告値とメモリ使用量を
        // 切り離すための防御である。
        let gap = seq - next_seq;
        if gap >= concurrent_cap {
            if st.is_bidirectional() {
                self.implicit_peer_bidi.insert(next_seq, seq);
                self.next_peer_bidi_seq = seq + 1;
            } else {
                self.implicit_peer_uni.insert(next_seq, seq);
                self.next_peer_uni_seq = seq + 1;
            }
            self.create_peer_stream(st, seq);
            return Ok(());
        }

        // 予算内のギャップは従来どおり下位のストリームもすべて作成する。
        for new_seq in next_seq..=seq {
            self.create_peer_stream(st, new_seq);
        }
        if st.is_bidirectional() {
            self.next_peer_bidi_seq = seq + 1;
        } else {
            self.next_peer_uni_seq = seq + 1;
        }

        Ok(())
    }

    /// ピア起動ストリームを 1 本作成して NewStream を通知する
    ///
    /// 作成済みの ID では何もしない。遅延実体化の範囲から取り除いた ID と、
    /// 予算内で一括作成する ID の両方から呼ぶ。
    fn create_peer_stream(&mut self, st: StreamType, seq: u64) {
        let new_id = make_stream_id(st, seq);
        if self.streams.contains_key(&new_id) {
            return;
        }
        let stream = if st.is_bidirectional() {
            // ピア起動の双方向ストリーム
            // ピアの initial_max_stream_data_bidi_local がローカルの送信上限
            // ローカルの initial_max_stream_data_bidi_remote が受信上限
            Stream::new_peer_bidi(
                new_id,
                self.peer_initial_max_stream_data_bidi_local,
                self.local_initial_max_stream_data_bidi_remote,
            )
        } else {
            // ピア起動の単方向ストリーム (受信のみ)
            Stream::new_peer_uni(new_id, self.local_initial_max_stream_data_uni)
        };
        self.streams.insert(new_id, stream);
        self.events
            .push_back(StreamEvent::NewStream { stream_id: new_id });
    }

    // --- データ送受信 ---

    /// ストリームにデータを書き込む
    pub fn send(&mut self, stream_id: u64, data: &[u8], fin: bool) -> Result<usize, Error> {
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let send_state = stream.send_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is receive-only"),
        })?;

        // 送信可能な状態か確認
        match send_state {
            SendState::Ready | SendState::Send => {}
            _ => {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!("stream {stream_id} send state is {send_state:?}"),
                });
            }
        }

        let send_buf = stream
            .send_buf
            .as_mut()
            .expect("send state implies a send buffer");

        // FIN を設定した後にデータを積むと、final size より後ろのデータを
        // 送ってしまう。RFC 9000 Section 4.5 は final size 以上のデータの
        // 送信を MUST NOT とするため、状態として拒否する。
        if send_buf.has_fin() {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!("stream {stream_id} has already sent FIN"),
            });
        }

        // フロー制御: ストリームレベル
        let stream_budget = stream.send_max_data.saturating_sub(send_buf.write_offset());
        // フロー制御: 接続レベル
        let conn_budget = self.send_max_data.saturating_sub(self.send_data_total);
        let max_len = (stream_budget.min(conn_budget) as usize).min(data.len());
        // フロー制御でブロックされている場合
        if max_len == 0 && !data.is_empty() {
            // ブロック通知フレームを生成
            if stream_budget == 0 {
                let limit = stream.send_max_data;
                if stream.last_stream_data_blocked_at != Some(limit) {
                    stream.last_stream_data_blocked_at = Some(limit);
                    self.pending_frames
                        .push_back(frame::Frame::StreamDataBlocked(
                            frame::stream_data_blocked::StreamDataBlocked {
                                stream_id: VarInt::new(stream_id)
                                    .expect("value fits in 62-bit varint"),
                                maximum_stream_data: VarInt::new(limit)
                                    .expect("value fits in 62-bit varint"),
                            },
                        ));
                }
            }
            if conn_budget == 0 {
                let limit = self.send_max_data;
                if self.last_data_blocked_at != Some(limit) {
                    self.last_data_blocked_at = Some(limit);
                    self.pending_frames.push_back(frame::Frame::DataBlocked(
                        frame::data_blocked::DataBlocked {
                            maximum_data: VarInt::new(limit).expect("value fits in 62-bit varint"),
                        },
                    ));
                }
            }
            // FIN のみの場合は 0 バイトでも送信できる
            if !fin {
                return Ok(0);
            }
        }

        let actual_data = &data[..max_len];
        let written = send_buf.write(actual_data, fin && max_len == data.len());

        // 接続レベルの送信済みバイト数を更新
        self.send_data_total += written as u64;

        // 状態遷移
        if send_state == SendState::Ready && (written > 0 || fin) {
            stream.send_state = Some(send_state.transition_to_send()?);
        }

        self.refresh_send_indexes(stream_id);
        Ok(written)
    }

    /// ストリームからデータを読み取る
    /// (読み取りバイト数, FIN 到達フラグ) を返す
    pub fn recv(&mut self, stream_id: u64, buf: &mut [u8]) -> Result<(usize, bool), Error> {
        self.recv_into(stream_id, buf.is_empty(), |recv_buf| recv_buf.read(buf))
    }

    /// 連続して受信できるデータを `max_len` バイトまで読み、所有バッファで返す
    ///
    /// FIN 到達とリセットの判定は [`Self::recv`] と同じである。
    pub fn recv_vec(&mut self, stream_id: u64, max_len: usize) -> Result<(Vec<u8>, bool), Error> {
        let mut data = Vec::new();
        let (_, fin) = self.recv_into(stream_id, max_len == 0, |recv_buf| {
            let (bytes, fin) = recv_buf.read_vec(max_len);
            data = bytes;
            (data.len(), fin)
        })?;
        Ok((data, fin))
    }

    /// 非 0 長の読み取りを待ち直しても進まないことが明らかな場合だけ `true` を返す。
    ///
    /// データを消費しない。リセット、終端、不明なストリームなどは、正確な結果を
    /// [`Self::recv_vec`] に委ねるため `false` を返す。
    pub(crate) fn read_waits_for_progress(&self, stream_id: u64) -> bool {
        self.streams.get(&stream_id).is_some_and(|stream| {
            // 普通の空読みだけを抑止する。終端遷移や回収の候補になる場合は
            // 実際の読み取りを試し、リセットの通知と順序をそちらに任せる。
            matches!(
                stream.recv_state,
                Some(RecvState::Recv | RecvState::SizeKnown)
            ) && stream.recv_reset_error_code.is_none()
                && stream.recv_reliable_size.is_none()
                && stream
                    .recv_buf
                    .as_ref()
                    .is_some_and(RecvBuffer::starts_with_unread_gap)
        })
    }

    /// バッファの形式に関わらず、終端とフロー制御を同じ順序で処理する
    fn recv_into(
        &mut self,
        stream_id: u64,
        empty: bool,
        read: impl FnOnce(&mut RecvBuffer) -> (usize, bool),
    ) -> Result<(usize, bool), Error> {
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let recv_state = stream.recv_state.ok_or_else(|| Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is send-only"),
        })?;

        // RESET_STREAM_AT 受信済みストリームは、Reliable Size までのデータを
        // 読み切った時点でリセットを報告する。RESET_STREAM (reliable_size = 0)
        // と同じく、読み切るまではバッファ済みデータを返す
        // (draft-ietf-quic-reliable-stream-reset-11 Section 1 / Section 5)。
        if !empty
            && matches!(recv_state, RecvState::SizeKnown | RecvState::DataRecvd)
            && let Some(reliable_size) = stream.recv_reliable_size
            && let Some(error_code) = stream.recv_reset_error_code
        {
            let recv_buf = stream
                .recv_buf
                .as_ref()
                .expect("stream with a receive state must have a receive buffer");
            if recv_buf.read_offset() >= reliable_size {
                stream.recv_state = Some(RecvState::ResetRead);
                // 受信側の終端も回収候補へ積む。この経路は RESET_STREAM_AT の
                // Reliable Size に到達したときだけ通り、関数末尾の
                // mark_finished_candidate には到達しない。
                self.mark_finished_candidate(stream_id);
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!(
                        "stream {stream_id} was reset by peer (error_code={error_code})"
                    ),
                });
            }
        }

        match recv_state {
            RecvState::Recv | RecvState::SizeKnown | RecvState::DataRecvd => {}
            RecvState::ResetRecvd => {
                // RFC 9000 Section 3.2: リセット前に受信してバッファ済みの連続
                // データはアプリへ渡す。読み切った後にリセットを報告する。
                if empty {
                    return Ok((0, false));
                }
                let recv_buf = stream
                    .recv_buf
                    .as_ref()
                    .expect("stream with a receive state must have a receive buffer");
                if recv_buf.read_offset() >= recv_buf.contiguous_offset() {
                    // バッファ済みデータを読み切った。以後は終端状態として
                    // リセットを報告する。
                    stream.recv_state = Some(recv_state.transition_to_reset_read()?);
                    let error_code = stream
                        .recv_reset_error_code
                        .expect("reset state must have an error code");
                    self.mark_finished_candidate(stream_id);
                    return Err(Error::Protocol {
                        code: TransportErrorCode::STREAM_STATE_ERROR,
                        reason: format!(
                            "stream {stream_id} was reset by peer (error_code={error_code})"
                        ),
                    });
                }
            }
            // 終端状態でも長さ 0 の要求には読み取り完了状態を返す。長さ 0 では
            // データを消費しないため状態を変えずに fin だけを観測できる。
            // ここでエラーにすると、呼び出し側が would-block と区別できず
            // 再試行を繰り返して戻らなくなる。
            _ if empty => {
                let recv_buf = stream
                    .recv_buf
                    .as_ref()
                    .expect("stream with a receive state must have a receive buffer");
                // リセット済みのストリームは FIN で終端したわけではないため、
                // 読み取り完了状態でも fin は偽とする。
                let fin = stream.recv_reset_error_code.is_none() && recv_buf.is_fully_read();
                return Ok((0, fin));
            }
            _ => {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!("stream {stream_id} recv state is {recv_state:?}"),
                });
            }
        }

        // RESET_STREAM_AT 受信済みのストリームでは、Reliable Size までの
        // データを読み切った後の呼び出しでリセットを報告する。それまでは
        // バッファ済みデータを返し、fin は常に偽とする。
        let reset_at_received = stream.recv_reliable_size.is_some();
        let recv_buf = stream
            .recv_buf
            .as_mut()
            .expect("stream with a receive state must have a receive buffer");
        let (n, mut fin) = read(recv_buf);

        // リセット済みストリームの読み出しでは FIN 相当の終端フラグを立てない
        // (FIN で終端したわけではないため)。読み切った後のリセット報告は
        // 次回の recv() が行う。
        if recv_state == RecvState::ResetRecvd || reset_at_received {
            fin = false;
        }

        // 状態遷移: 全データ読み取り完了
        if fin && recv_state == RecvState::DataRecvd {
            stream.recv_state = Some(recv_state.transition_to_data_read()?);
        }

        // ストリームレベルのクレジット自動更新 (RFC 9000 Section 4.1)
        // Recv 状態でのみ MAX_STREAM_DATA を送信する
        // SizeKnown 以降は最終サイズ確定済みなので不要
        if n > 0 && matches!(stream.recv_state, Some(RecvState::Recv)) {
            let read_offset = recv_buf.read_offset();
            // 不変条件: read_offset <= recv_max_data
            // (on_stream_frame / RESET 経路のフロー制御検査で保証される)
            debug_assert!(stream.recv_max_data >= read_offset);
            let remaining = stream.recv_max_data - read_offset;
            if remaining <= stream.recv_window / 2 {
                // 回線に追いつけていない場合はウィンドウを 2 倍にする
                stream.recv_window = next_receive_window(
                    stream.recv_window,
                    stream.recv_window_last_update,
                    self.autotune_now,
                    self.autotune_rtt,
                    self.max_stream_receive_window,
                );
                stream.recv_window_last_update = Some(self.autotune_now);
                // 消費分だけクレジットを追加
                // 設定上限 (max_stream_receive_window) で実用的な範囲に
                // 制限しているが、加算結果が varint の最大値を超えないよう
                // 飽和させる。
                stream.recv_max_data = read_offset
                    .saturating_add(stream.recv_window)
                    .min(tobi_core::varint::MAX_VALUE);
                self.pending_frames.push_back(frame::Frame::MaxStreamData(
                    frame::max_stream_data::MaxStreamData {
                        stream_id: VarInt::new(stream_id).expect("value fits in 62-bit varint"),
                        maximum_stream_data: VarInt::new(stream.recv_max_data)
                            .expect("value fits in 62-bit varint"),
                    },
                ));
            }
        }

        // 接続レベルのクレジット自動更新
        if n > 0 {
            self.consumed_total += n as u64;
            self.maybe_advance_conn_window();
        }

        // 受信側が終端し、送信側も終端していれば回収候補へ積む。
        self.mark_finished_candidate(stream_id);

        Ok((n, fin))
    }

    /// RESET_STREAM / RESET_STREAM_AT のリセットイベントを 1 回だけ通知する
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 1: QUIC 実装は
    /// Reliable Size までのデータを提供した後にリセットを通知する。
    /// Section 5.3: 受信側は最小 Reliable Size までのデータが揃った時点で
    /// Data Recvd へ遷移する。到着前に通知すると、イベント駆動のアプリが
    /// 保証データを読まずにストリームを閉じうるため、Data Recvd 到達まで待つ。
    fn emit_reset_event_if_ready(&mut self, stream_id: u64) {
        let Some(stream) = self.streams.get(&stream_id) else {
            return;
        };
        if stream.recv_reset_event_emitted {
            return;
        }
        let Some(error_code) = stream.recv_reset_error_code else {
            return;
        };
        let Some(reliable_size) = stream.recv_reliable_size else {
            return;
        };
        let Some(recv_buf) = stream.recv_buf.as_ref() else {
            return;
        };
        if recv_buf.contiguous_offset() < reliable_size {
            return;
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.recv_reset_event_emitted = true;
        }
        self.events.push_back(StreamEvent::StreamReset {
            stream_id,
            error_code,
        });
    }

    /// 接続レベルウィンドウ (MAX_DATA) を消費済み総量基準で前進させる
    ///
    /// RFC 9000 Section 4.1 は接続レベル上限を「全ストリームの消費済みバイト合計」を
    /// 基準に advertise してもよい (could) と述べる (非規範)。本実装はこれを採用する。
    /// 受信済み総量 (recv_data_total) を基準にすると、アプリがほとんど読まなくても
    /// ウィンドウが広がり続け、受信バッファが積み上がるメモリ枯渇 DoS になるため。
    /// ストリームレベルの read_offset 基準の前進と対称になる。
    ///
    /// recv() での通常消費と、RESET_STREAM / RESET_STREAM_AT での信用付与の両方から
    /// 呼ぶ。リセットだけでも解放したウィンドウをピアへ通知しないと、接続ウィンドウを
    /// 使い切った直後に全ストリームをリセットされた場合に MAX_DATA が送出されず、送信
    /// 側が接続レベルで恒久的にブロックされてストールする。
    ///
    /// 残量計算は生の減算を使う (recv() 既存実装と同じ)。`saturating_sub` にすると
    /// recv_data_total が上限を超える不正入力時に残量 0 と誤認してウィンドウを再前進
    /// させ、違反した相手にクレジットを再広告する fail-open になるため使わない。
    /// この不正入力の遮断は RESET 経路のフロー制御検査の責務であり本メソッドの範囲外。
    fn maybe_advance_conn_window(&mut self) {
        let conn_remaining = self.recv_max_data - self.consumed_total;
        if conn_remaining <= self.conn_window / 2 {
            // 接続レベルも同じ条件でウィンドウを 2 倍にする。前回の前進時刻は
            // 接続レベルで別に保持するため、ストリームの前進とは独立に判定する。
            self.conn_window = next_receive_window(
                self.conn_window,
                self.conn_window_last_update,
                self.autotune_now,
                self.autotune_rtt,
                self.max_connection_receive_window,
            );
            self.conn_window_last_update = Some(self.autotune_now);
            // 加算結果が varint の最大値を超えないよう飽和させる
            self.recv_max_data = self
                .consumed_total
                .saturating_add(self.conn_window)
                .min(tobi_core::varint::MAX_VALUE);
            self.pending_frames
                .push_back(frame::Frame::MaxData(frame::max_data::MaxData {
                    maximum_data: VarInt::new(self.recv_max_data)
                        .expect("value fits in 62-bit varint"),
                }));
        }
    }

    /// ストリームをリセットする
    pub fn reset_stream(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        // RFC 9000 Section 16: フレームの値フィールドは 62 ビット varint に
        // 収まる必要がある。アプリケーション由来の値を構築前に検証し、
        // encode 時の panic ではなく Result のエラーとして扱う。
        let error_code = VarInt::try_from(error_code)
            .map_err(|e| Error::InvalidData(format!("invalid application error code: {e}")))?;
        let stream_id_varint = VarInt::try_from(stream_id)
            .map_err(|e| Error::InvalidData(format!("invalid stream id: {e}")))?;
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let send_state = stream.send_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is receive-only"),
        })?;

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // 後続の RESET_STREAM_AT / RESET_STREAM で Application Error Code を
        // 変更してはならない (MUST NOT)。既にリセットを送っている場合は
        // 同じコードのみ受理する。
        if let Some(existing) = stream.reset_at_error_code
            && existing != error_code.as_u64()
        {
            return Err(Error::InvalidData(format!(
                "application error code cannot change from {existing} to {} for stream {stream_id}",
                error_code.as_u64()
            )));
        }

        let final_size = stream.send_buf.as_ref().map_or(0, |b| b.write_offset());
        // RFC 9000 Section 19.4 / draft-ietf-quic-reliable-stream-reset-11 Section 4:
        // RESET_STREAM の Final Size もストリーム・接続のフロー制御上限に
        // 収まらなければならない。0-RTT 拒否後に上限が縮小した場合は
        // 送信せずエラーとしてアプリケーションへ通知する。
        if final_size > stream.send_max_data {
            return Err(Error::InvalidData(format!(
                "final_size {final_size} exceeds stream flow control limit {} for stream {stream_id}",
                stream.send_max_data
            )));
        }
        if self.send_data_total > self.send_max_data {
            return Err(Error::InvalidData(format!(
                "final_size {final_size} exceeds connection flow control limit {} for stream {stream_id}",
                self.send_max_data
            )));
        }

        let new_state = send_state.transition_to_reset_sent()?;
        stream.send_state = Some(new_state);
        if let Some(status) = &stream.send_stop_status {
            status.record_finished();
        }
        // RESET_STREAM は Reliable Size 0 の RESET_STREAM_AT と等価である
        // (draft-ietf-quic-reliable-stream-reset-11 Section 5)。再送待ちの
        // ストリームデータは配信義務がないため破棄し、Reliable Size 0 として扱う。
        if let Some(send_buf) = stream.send_buf.as_mut() {
            send_buf.trim_retransmit_for_reliable_size(0);
        }
        stream.reset_at_error_code = Some(error_code.as_u64());
        stream.reset_at_reliable_size = Some(0);
        stream.reset_at_frame_queued = false;
        stream.reset_at_frame_acked = false;

        let final_size = VarInt::try_from(final_size)
            .map_err(|e| Error::InvalidData(format!("invalid final size: {e}")))?;
        self.pending_frames.push_back(frame::Frame::ResetStream(
            frame::reset_stream::ResetStream {
                stream_id: stream_id_varint,
                application_protocol_error_code: error_code,
                final_size,
            },
        ));
        self.refresh_send_indexes(stream_id);

        Ok(())
    }

    /// reliable_size までのデータ配信を保証しつつストリームをリセットする
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 5。
    /// ピアが `reset_stream_at` transport parameter を広告していない場合は
    /// `Err(Error::InvalidData)` を返す (Section 3 の MUST)。
    /// `reliable_size > final_size` の場合も `Err(Error::InvalidData)` を返す。
    /// `reliable_size` が以前の値より大きい場合は Section 5.2 に従い無視する
    /// (戻り値は `Ok`)。既にリセットを送信済みで Application Error Code が
    /// 異なる場合は `Err(Error::InvalidData)` を返す (Section 5.2 MUST NOT)。
    pub fn reset_stream_at(
        &mut self,
        stream_id: u64,
        error_code: u64,
        reliable_size: u64,
    ) -> Result<(), Error> {
        // RFC 9000 Section 16: アプリケーション由来の値域を構築前に検証する。
        let error_code_varint = VarInt::try_from(error_code)
            .map_err(|e| Error::InvalidData(format!("invalid application error code: {e}")))?;
        let stream_id_varint = VarInt::try_from(stream_id)
            .map_err(|e| Error::InvalidData(format!("invalid stream id: {e}")))?;
        let reliable_size_varint = VarInt::try_from(reliable_size)
            .map_err(|e| Error::InvalidData(format!("invalid reliable size: {e}")))?;
        // draft-ietf-quic-reliable-stream-reset-11 Section 3:
        // "An endpoint MUST NOT send a RESET_STREAM_AT frame unless the peer
        //  advertised support using the reset_stream_at transport parameter."
        // ピアの広告は 0-RTT では前回セッションで記憶した値を
        // apply_peer_params 経由で参照する。
        if !self.peer_supports_reset_stream_at {
            return Err(Error::InvalidData(
                "peer does not support reset_stream_at".to_string(),
            ));
        }

        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let send_state = stream.send_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is receive-only"),
        })?;

        // Ready, Send, DataSent からのみ遷移可能
        match send_state {
            SendState::Ready | SendState::Send | SendState::DataSent => {}
            _ => {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!(
                        "cannot reset_stream_at in state {send_state:?} for stream {stream_id}"
                    ),
                });
            }
        }

        let final_size = stream.send_buf.as_ref().map_or(0, |b| b.write_offset());

        // draft-ietf-quic-reliable-stream-reset-11 Section 4:
        // "Final Size is subject to stream and connection-level flow control.
        //  An endpoint MUST NOT send a RESET_STREAM_AT frame that exceeds the
        //  largest maximum stream data value advertised by the receiver for the
        //  stream, or that violates the receiver's maximum data limit."
        //
        // 通常時は `send()` がストリーム (send_max_data - write_offset) と接続
        // (send_max_data - send_data_total) の両予算内でのみ書き込むため、
        // final_size は両方の上限に収まる。しかし 0-RTT 拒否後は確定した
        // peer transport parameter が記憶値より小さくなりうる (RFC 9000
        // Section 7.4.1)。その場合は Section 4 の MUST NOT を守るため、
        // 送信延期ではなくエラーとしてアプリケーションへ通知する。
        if final_size > stream.send_max_data {
            return Err(Error::InvalidData(format!(
                "final_size {final_size} exceeds stream flow control limit {} for stream {stream_id}",
                stream.send_max_data
            )));
        }
        if self.send_data_total > self.send_max_data {
            return Err(Error::InvalidData(format!(
                "final_size {final_size} exceeds connection flow control limit {} for stream {stream_id}",
                self.send_max_data
            )));
        }

        if reliable_size > final_size {
            return Err(Error::InvalidData(format!(
                "reliable_size {reliable_size} exceeds final_size {final_size} for stream {stream_id}"
            )));
        }

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // 後続の RESET_STREAM_AT / RESET_STREAM で Application Error Code を
        // 変更してはならない (MUST NOT)。Reliable Size の増加を無視する場合も
        // コードの一致は検証する。
        if let Some(existing) = stream.reset_at_error_code
            && existing != error_code
        {
            return Err(Error::InvalidData(format!(
                "application error code cannot change from {existing} to {error_code} for stream {stream_id}"
            )));
        }

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // reliable_size の減少のみ許可する (増加は無視)
        if let Some(existing) = stream.reset_at_reliable_size
            && reliable_size > existing
        {
            return Ok(());
        }

        let final_size_varint = VarInt::try_from(final_size)
            .map_err(|e| Error::InvalidData(format!("invalid final size: {e}")))?;
        let reset = frame::reset_stream_at::ResetStreamAt {
            stream_id: stream_id_varint,
            application_protocol_error_code: error_code_varint,
            final_size: final_size_varint,
            reliable_size: reliable_size_varint,
        };
        stream.apply_reset_stream_at(&reset);
        self.pending_frames
            .push_back(frame::Frame::ResetStreamAt(reset));
        self.refresh_send_indexes(stream_id);

        Ok(())
    }

    /// 自動の STOP_SENDING 応答と送信ハンドルの破棄に使用する Reliable Size を設定する。
    ///
    /// ピアが `reset_stream_at` を広告している場合に限り、`size = 0` でも
    /// RESET_STREAM_AT を選択する。処理済みの終端には遡って適用しない。
    pub fn set_reliable_reset_prefix(&mut self, stream_id: u64, size: u64) -> Result<(), Error> {
        VarInt::try_from(size)
            .map_err(|e| Error::InvalidData(format!("invalid reliable reset prefix: {e}")))?;
        if !self.peer_supports_reset_stream_at {
            return Err(Error::InvalidData(
                "peer does not support reset_stream_at".to_string(),
            ));
        }
        if self.is_gc_closed(stream_id) {
            // 受理直後でも、受信半分が最後まで読まれていれば回収され得る。
            return Ok(());
        }
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;
        if stream.send_state.is_none() {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!("stream {stream_id} is receive-only"),
            });
        }
        stream.reliable_reset_prefix = Some(size);
        Ok(())
    }

    /// 送信ハンドルの破棄に伴うリセットを送信する。
    ///
    /// 信頼プレフィックスが有効なら、実際の書き込み位置を超えない範囲を
    /// RESET_STREAM_AT で保証する。この場合、すでに始まったリセットは変更しない。
    pub fn reset_stream_on_drop(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return self.reset_stream(stream_id, error_code);
        };
        let Some(prefix) = stream.reliable_reset_prefix else {
            return self.reset_stream(stream_id, error_code);
        };
        if stream.reset_at_error_code.is_some() {
            return Ok(());
        }
        if !self.peer_supports_reset_stream_at {
            // 0-RTT 後にピアの確定した transport parameter が未広告の場合がある。
            return self.reset_stream(stream_id, error_code);
        }
        let final_size = stream.send_buf.as_ref().map_or(0, |b| b.write_offset());
        self.reset_stream_at(stream_id, error_code, prefix.min(final_size))
    }

    /// ピアに送信停止を要求する
    pub fn stop_sending(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        // RFC 9000 Section 16: アプリケーション由来の値域を構築前に検証する。
        let error_code = VarInt::try_from(error_code)
            .map_err(|e| Error::InvalidData(format!("invalid application error code: {e}")))?;
        let stream_id_varint = VarInt::try_from(stream_id)
            .map_err(|e| Error::InvalidData(format!("invalid stream id: {e}")))?;
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let recv_state = stream.recv_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is send-only"),
        })?;

        // ResetRecvd, ResetRead 状態では STOP_SENDING を送信しない
        match recv_state {
            RecvState::Recv | RecvState::SizeKnown | RecvState::DataRecvd => {}
            _ => {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!("stream {stream_id} recv state is {recv_state:?}"),
                });
            }
        }
        stream.recv_stop_sending_sent = true;

        self.pending_frames.push_back(frame::Frame::StopSending(
            frame::stop_sending::StopSending {
                stream_id: stream_id_varint,
                application_protocol_error_code: error_code,
            },
        ));

        Ok(())
    }

    /// アプリケーションが受信を放棄したことを記録し、必要なら STOP_SENDING を送る
    ///
    /// 明示的な [`Self::stop_sending`] と違い、未読データを配信しない。受信途中で
    /// ハンドルを破棄した場合に使う。未読データは破棄し、破棄したバイト数を
    /// `consumed_total` に計上して接続レベルウィンドウ (`MAX_DATA`) を前進させる。
    ///
    /// 受信状態に応じて、アプリケーションの読み取りを待たずに受信側を終端する。
    ///
    /// - リセット受信済み (`ResetRecvd`)、または RESET_STREAM_AT 受信済み:
    ///   `ResetRead` へ遷移する
    /// - 全データ受信済み (`DataRecvd`): `DataRead` へ遷移する
    /// - FIN 受信済みで未受信区間がある場合 (`SizeKnown`)、または受信途中
    ///   (`Recv`): `STOP_SENDING` を送信待ちに積み、リセットまたは残りの
    ///   データの到着を待つ。受信済み区間だけを保持し、全データが揃った時点で
    ///   `DataRead` へ遷移する
    ///
    /// 放棄後も受信したデータと最終サイズはストリーム・接続のフロー制御に
    /// 計上する (RFC 9000 Section 3.5)。ただしデータは保持せず、到着した時点で
    /// 消費済みとして扱う。既に受信側が終端している場合は何もしない。
    ///
    /// # エラー
    ///
    /// - ストリームが存在しない場合、または受信側を持たない場合は `Error`
    /// - アプリケーションエラーコードが 62 ビット varint を超える場合は
    ///   `Error::InvalidData`
    pub fn abandon_receive(&mut self, stream_id: u64, error_code: u64) -> Result<(), Error> {
        // RFC 9000 Section 16: アプリケーション由来の値域を構築前に検証する。
        let error_code = VarInt::try_from(error_code)
            .map_err(|e| Error::InvalidData(format!("invalid application error code: {e}")))?;
        let stream_id_varint = VarInt::try_from(stream_id)
            .map_err(|e| Error::InvalidData(format!("invalid stream id: {e}")))?;
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidData(format!("unknown stream {stream_id}")))?;

        let recv_state = stream.recv_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {stream_id} is send-only"),
        })?;
        if recv_state.is_terminal() {
            return Ok(());
        }
        // 同じストリームの放棄を繰り返しても、未読データの破棄と受信済み区間の
        // 記録を二重に行わない。ハンドルの破棄と明示的な API 呼び出しが重なった
        // 場合に備える。
        if stream.recv_abandoned {
            return Ok(());
        }

        stream.recv_abandoned = true;
        // リセットの到着状況と最終サイズを、チャンクを破棄する前に取り出す。
        let recv_reset_at_reliable_size = stream.recv_reset_at_reliable_size;
        let reset_received =
            stream.recv_reset_error_code.is_some() || recv_state == RecvState::ResetRecvd;
        let final_size = stream.recv_buf.as_ref().and_then(|buf| buf.final_size());

        // データを破棄した後も FIN までの到達を判定できるよう、受信済み区間だけを
        // 残す。読み取り済みの範囲と連続受信済みの範囲は受信済みとして扱う。
        let mut received_ranges = RangeSet::default();
        {
            let recv_buf = stream
                .recv_buf
                .as_ref()
                .expect("stream with a receive state must have a receive buffer");
            received_ranges.insert(0, recv_buf.contiguous_offset());
            for (start, end) in recv_buf.received_intervals() {
                received_ranges.insert(start, end);
            }
        }

        // 未読データを破棄して、消費済みとして計上する。接続レベルのフロー制御は
        // 最大受信オフセットを基準に計上しているため、到着済みの範囲は放棄した
        // 時点で消費済みにして二重計上を避ける。
        let discarded = {
            let recv_buf = stream
                .recv_buf
                .as_mut()
                .expect("stream with a receive state must have a receive buffer");
            if reset_received {
                // リセット受信済みの場合は、リセット経路で配信対象外とした領域が
                // 既に信用付与済みである。残る配信対象の未読分だけを計上する。
                if let Some(reliable_size) = recv_reset_at_reliable_size {
                    recv_buf.discard_unread_until(reliable_size)
                } else {
                    recv_buf.discard_contiguous_unread()
                }
            } else {
                match recv_state {
                    RecvState::Recv => {
                        let max_recv_offset = recv_buf.max_recv_offset();
                        recv_buf.discard_unread_until(max_recv_offset)
                    }
                    RecvState::SizeKnown | RecvState::DataRecvd => {
                        let end = final_size.unwrap_or_else(|| recv_buf.read_offset());
                        recv_buf.discard_unread_until(end)
                    }
                    _ => 0,
                }
            }
        };
        self.consumed_total = self.consumed_total.saturating_add(discarded);

        // 受信状態を決める。RESET_STREAM 受信済みなら ResetRead、FIN まで受信済み
        // なら DataRead へ進める。FIN を受信済みでも未受信区間があれば、全データが
        // 揃うまで SizeKnown に留まる (RFC 9000 Section 3.2)。
        let wait_for_terminal = if reset_received {
            stream.recv_state = Some(RecvState::ResetRead);
            false
        } else {
            match recv_state {
                RecvState::DataRecvd => {
                    stream.recv_state = Some(RecvState::DataRead);
                    false
                }
                RecvState::SizeKnown
                    if final_size.is_some_and(|end| received_ranges.covers(0, end)) =>
                {
                    stream.recv_state = Some(RecvState::DataRead);
                    false
                }
                _ => true,
            }
        };

        if wait_for_terminal {
            stream.recv_abandoned_ranges = Some(received_ranges);
            // RFC 9000 Section 3.5: 受信を中止したストリームには STOP_SENDING を
            // 送り、逆方向の終端を促す。Recv と SizeKnown のどちらでも送るが、
            // 明示的な stop_sending で既に送っている場合は重複させない。
            if !stream.recv_stop_sending_sent {
                self.pending_frames.push_back(frame::Frame::StopSending(
                    frame::stop_sending::StopSending {
                        stream_id: stream_id_varint,
                        application_protocol_error_code: error_code,
                    },
                ));
            }
        }

        if discarded > 0 {
            self.maybe_advance_conn_window();
        }
        self.mark_finished_candidate(stream_id);

        Ok(())
    }

    // --- フレーム受信処理 ---

    /// STREAM フレームを処理する (互換用)
    ///
    /// クレート内の本番の受信経路は所有権を受け取る `on_stream_frame_owned` を
    /// 使う。このメソッドは `f.data` を複製してから owned 経路に委譲するため、
    /// owned 経路より複製が 1 回多い。owned 経路は move 条件を満たさない場合、
    /// これとは別に未受信区間の個数分を複製する。クレート外から
    /// `StreamManager` に所有権を渡す経路はなく、複製を避けられるのは
    /// クレート内の `on_stream_frame_owned` だけである。
    pub fn on_stream_frame(&mut self, f: &frame::stream::Stream) -> Result<(), Error> {
        self.on_stream_frame_inner(f.clone())
    }

    /// STREAM フレームを処理する
    ///
    /// `f.data` の所有権を受け取り、通常経路では受信バッファへ move する。
    pub(crate) fn on_stream_frame_owned(&mut self, f: frame::stream::Stream) -> Result<(), Error> {
        self.on_stream_frame_inner(f)
    }

    /// STREAM フレームの処理本体
    fn on_stream_frame_inner(&mut self, f: frame::stream::Stream) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        self.ensure_peer_stream(f.stream_id.as_u64())?;

        // ensure_peer_stream 成功後はストリームの存在が保証される。
        // streams に削除経路 (GC 等) を導入する場合は、削除済みストリーム宛の
        // 遅延フレーム (RFC 9000 Section 3) の扱いも定義すること。
        let stream = self
            .streams
            .get_mut(&f.stream_id.as_u64())
            .expect("stream must exist after ensure_peer_stream; None is an implementation bug");

        let recv_state = stream.recv_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {} has no receive side", f.stream_id),
        })?;

        let end_offset = f.offset + f.data.len() as u64;
        // 終端状態でも final_size の整合性だけは検査する。FIN 付き STREAM の
        // final_size 変更は draft-ietf-quic-reliable-stream-reset-11 Section 5.2
        // が MUST、FIN なし STREAM の超過は RFC 9000 Section 4.5 が SHOULD と
        // する。同じ final_size の重複フレームはロス再送として無視する。
        if recv_state.is_terminal() {
            let final_size = stream
                .recv_buf
                .as_ref()
                .and_then(|buf| buf.final_size())
                .ok_or_else(|| Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!("stream {} terminal receive has no final size", f.stream_id),
                })?;
            let changed = if f.fin {
                end_offset != final_size
            } else {
                end_offset > final_size
            };
            if changed {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "STREAM final_size {} violated terminal final size {} for stream {}",
                        end_offset, final_size, f.stream_id
                    ),
                });
            }
            return Ok(());
        }

        // アプリケーションが受信を放棄したストリームは、データを保持せず
        // 到着した時点で消費済みとして扱う。フロー制御の計上対象には残す
        // (RFC 9000 Section 3.5)。
        if stream.recv_abandoned {
            return self.on_abandoned_stream_frame(&f);
        }

        let recv_buf = stream
            .recv_buf
            .as_mut()
            .expect("stream with a receive state must have a receive buffer");

        // フロー制御チェック: ストリームレベル
        if end_offset > stream.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "stream {} flow control violation: {} > {}",
                    f.stream_id, end_offset, stream.recv_max_data
                ),
            });
        }

        // フロー制御チェック: 接続レベル
        let new_bytes = end_offset.saturating_sub(recv_buf.max_recv_offset());
        if self.recv_data_total + new_bytes > self.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "connection flow control violation: {} + {} > {}",
                    self.recv_data_total, new_bytes, self.recv_max_data
                ),
            });
        }

        // 接続レベルの受信カウンタを更新
        self.recv_data_total += new_bytes;

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // RESET_STREAM / RESET_STREAM_AT を先に受信済みのストリームで、
        // STREAM-FIN の final_size (= end_offset) が既設 final_size と異なる場合は
        // FINAL_SIZE_ERROR で接続を閉じる。同節は Application Error Code の変更に
        // STREAM_STATE_ERROR、Final Size の変更に FINAL_SIZE_ERROR をそれぞれ MUST で
        // 要求する (RFC 9000 Section 4.5 と一致)。
        if f.fin
            && stream.recv_reliable_size.is_some()
            && let Some(existing) = recv_buf.final_size()
            && existing != end_offset
        {
            return Err(Error::Protocol {
                code: TransportErrorCode::FINAL_SIZE_ERROR,
                reason: format!(
                    "STREAM FIN final_size changed from {} to {} for stream {} after RESET_STREAM_AT/RESET_STREAM",
                    existing, end_offset, f.stream_id
                ),
            });
        }

        // データをバッファに格納する。
        // リセット済み (RESET_STREAM / RESET_STREAM_AT 受信済み) のストリームでは、
        // reliable_size を超える部分は配信されないため格納しない。格納すると、リセットで
        // 切り詰めた領域がリオーダした STREAM フレームで再バッファされ、recv() で再消費
        // されて consumed_total を二重計上してしまう
        // (draft-ietf-quic-reliable-stream-reset-11 Section 5.2: 受信側は reliable_size
        //  までのデータを提供すれば足りる)。
        match stream.recv_reliable_size {
            Some(reliable) if end_offset > reliable => {
                // final_size を超えるデータは RFC 9000 Section 4.5 の FINAL_SIZE_ERROR を
                // 維持する。reliable_size で切り詰めると receive() 内の超過検査に届かない
                // ため、格納前に明示的に検出する。
                if let Some(fs) = recv_buf.final_size()
                    && end_offset > fs
                {
                    return Err(Error::Protocol {
                        code: TransportErrorCode::FINAL_SIZE_ERROR,
                        reason: format!(
                            "stream {} data exceeds final size: {} > {}",
                            f.stream_id, end_offset, fs
                        ),
                    });
                }
                if f.offset < reliable {
                    let keep = (reliable - f.offset) as usize;
                    // reliable_size を超える末尾を落とすため fin は伝えない
                    // (final_size は既にリセットで確定済み)。
                    recv_buf.receive(f.offset.as_u64(), &f.data[..keep], false)?;
                }
                // offset >= reliable_size のデータは全て配信対象外のため格納しない。
            }
            _ => {
                recv_buf.receive_owned(f.offset.as_u64(), f.data, f.fin)?;
            }
        }

        // 状態遷移
        match recv_state {
            RecvState::Recv if f.fin => {
                stream.recv_state = Some(recv_state.transition_to_size_known()?);
                if recv_buf.is_complete() {
                    stream.recv_state = Some(RecvState::SizeKnown.transition_to_data_recvd()?);
                }
            }
            RecvState::SizeKnown => {
                // draft-ietf-quic-reliable-stream-reset-11 Section 5.3:
                // RESET_STREAM_AT の場合は reliable_size までのデータで DataRecvd へ遷移
                let complete = if let Some(reliable_size) = stream.recv_reliable_size {
                    recv_buf.contiguous_offset() >= reliable_size
                } else {
                    recv_buf.is_complete()
                };
                if complete {
                    stream.recv_state = Some(recv_state.transition_to_data_recvd()?);
                }
            }
            _ => {}
        }

        // Reliable Size までのデータが揃ったらリセットを通知する
        self.emit_reset_event_if_ready(f.stream_id.as_u64());

        self.events.push_back(StreamEvent::StreamReadable {
            stream_id: f.stream_id.as_u64(),
        });

        Ok(())
    }

    /// 受信を放棄したストリームの STREAM フレームを処理する
    ///
    /// データは保持せず、フロー制御の計上と受信済み区間の記録だけを行う。
    /// FIN までのデータが揃った時点で `DataRead` へ遷移する。接続レベルの
    /// フロー制御は最大受信オフセットを基準に計上しており、到着した範囲は
    /// その場で消費済みとして扱う。
    fn on_abandoned_stream_frame(&mut self, f: &frame::stream::Stream) -> Result<(), Error> {
        let stream_id = f.stream_id.as_u64();
        let end_offset = f.offset + f.data.len() as u64;
        let stream = self
            .streams
            .get_mut(&stream_id)
            .expect("abandoned stream must exist; None is an implementation bug");

        // フロー制御チェック: ストリームレベル
        if end_offset > stream.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "stream {} flow control violation: {} > {}",
                    f.stream_id, end_offset, stream.recv_max_data
                ),
            });
        }

        let recv_buf = stream
            .recv_buf
            .as_mut()
            .expect("stream with a receive state must have a receive buffer");

        // 確定済みの最終サイズを変更するフレームと、最終サイズを超えるデータは
        // 放棄後も FINAL_SIZE_ERROR にする (RFC 9000 Section 4.5)。
        if f.fin {
            if end_offset < recv_buf.max_recv_offset() {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "final size {end_offset} is below received offset {} for stream {}",
                        recv_buf.max_recv_offset(),
                        f.stream_id
                    ),
                });
            }
            recv_buf.set_final_size(end_offset)?;
        } else if let Some(final_size) = recv_buf.final_size()
            && end_offset > final_size
        {
            return Err(Error::Protocol {
                code: TransportErrorCode::FINAL_SIZE_ERROR,
                reason: format!(
                    "stream {} data exceeds final size: {} > {}",
                    f.stream_id, end_offset, final_size
                ),
            });
        }

        // フロー制御チェック: 接続レベル。最大受信オフセットの前進分だけを
        // 計上し、同じ範囲を二重に数えない。
        let new_bytes = end_offset.saturating_sub(recv_buf.max_recv_offset());
        if self.recv_data_total + new_bytes > self.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "connection flow control violation: {} + {} > {}",
                    self.recv_data_total, new_bytes, self.recv_max_data
                ),
            });
        }
        self.recv_data_total += new_bytes;
        recv_buf.advance_max_recv_offset(end_offset);

        // 受信済み区間を記録する。データを保持しないため、FIN までのデータが
        // 揃ったかはこの区間だけで判定する。
        let recv_state = stream
            .recv_state
            .expect("abandoned stream must have a receive state");
        let ranges = stream
            .recv_abandoned_ranges
            .as_mut()
            .expect("abandoned stream must track received ranges");
        ranges.insert(f.offset.as_u64(), end_offset);

        // 到着した範囲は消費済みとして計上する。放棄時に最大受信オフセットまでを
        // 計上済みであり、FIN を受信済みなら最終サイズまでを計上済みであるため、
        // ここでは最大受信オフセットの前進分だけを足す。
        self.consumed_total = self.consumed_total.saturating_add(new_bytes);

        let final_size = recv_buf.final_size();
        let complete = final_size.is_some_and(|end| ranges.covers(0, end));
        if f.fin && !complete {
            // FIN を受信したが未受信区間が残る。データを保持しないだけで、
            // 状態は RFC 9000 Section 3.2 の SizeKnown に従う。
            stream.recv_state = Some(RecvState::SizeKnown);
        }
        if complete && matches!(recv_state, RecvState::Recv | RecvState::SizeKnown) {
            if let Some(final_size) = final_size {
                // 読み取りオフセットを最終サイズへ進める。データは既に破棄して
                // おり、返り値のバイト数は consumed_total に計上済みである。
                let _ = recv_buf.discard_unread_until(final_size);
            }
            stream.recv_state = Some(RecvState::DataRead);
            stream.recv_abandoned_ranges = None;
            self.mark_finished_candidate(stream_id);
        }

        if new_bytes > 0 {
            self.maybe_advance_conn_window();
        }
        Ok(())
    }

    /// RESET_STREAM フレームを処理する
    pub fn on_reset_stream(&mut self, f: &frame::reset_stream::ResetStream) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        self.ensure_peer_stream(f.stream_id.as_u64())?;

        // ensure_peer_stream 成功後はストリームの存在が保証される。
        // streams に削除経路 (GC 等) を導入する場合は、削除済みストリーム宛の
        // 遅延フレーム (RFC 9000 Section 3) の扱いも定義すること。
        let stream = self
            .streams
            .get_mut(&f.stream_id.as_u64())
            .expect("stream must exist after ensure_peer_stream; None is an implementation bug");

        let recv_state = stream.recv_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {} has no receive side", f.stream_id),
        })?;

        // 終端状態でも final_size だけは検査する。RESET_STREAM の final_size
        // 変更は draft-ietf-quic-reliable-stream-reset-11 Section 5.2 が MUST と
        // する。同じ final_size の重複は無視する。
        if recv_state.is_terminal() {
            let final_size = stream
                .recv_buf
                .as_ref()
                .and_then(|buf| buf.final_size())
                .ok_or_else(|| Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!("stream {} terminal receive has no final size", f.stream_id),
                })?;
            if final_size != f.final_size {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "RESET_STREAM final_size changed from {} to {} for stream {}",
                        final_size, f.final_size, f.stream_id
                    ),
                });
            }
            return Ok(());
        }

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // RESET_STREAM は reliable_size = 0 の RESET_STREAM_AT と等価
        // error_code の変更を検出する
        if let Some(existing_error) = stream.recv_reset_error_code
            && existing_error != f.application_protocol_error_code
        {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!(
                    "RESET_STREAM error_code changed from {} to {} for stream {}",
                    existing_error, f.application_protocol_error_code, f.stream_id
                ),
            });
        }

        // 最終サイズの整合性チェック
        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // 同一ストリームの後続フレームで final_size が変わった場合は FINAL_SIZE_ERROR
        // で接続を閉じる (MUST)。RESET_STREAM は reliable_size = 0 の RESET_STREAM_AT と
        // 等価のため同節が適用される (RFC 9000 Section 4.5 と一致)。
        // 信用付与の増分計算で使う前回の信用下限を、recv_buf を借用する前に取得する。
        let old_reliable = stream.recv_reliable_size;
        // RFC 9000 Section 4.5 / 19.9: final_size のフロー制御検査 (ストリームレベル)
        // 超過は FLOW_CONTROL_ERROR で接続を閉じる (MUST)
        if f.final_size > stream.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "stream {} final_size {} exceeds stream flow control limit {}",
                    f.stream_id, f.final_size, stream.recv_max_data
                ),
            });
        }
        if let Some(recv_buf) = &mut stream.recv_buf {
            if let Some(existing) = recv_buf.final_size()
                && existing != f.final_size
            {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "RESET_STREAM final_size changed from {} to {} for stream {}",
                        existing, f.final_size, f.stream_id
                    ),
                });
            }

            // 既に RESET_STREAM 受信済み (ResetRecvd) のストリームへの同一パラメータの
            // RESET_STREAM はピアのロス再送であるため冪等に無視する。
            // error_code / final_size の整合性検査を通過した後に判定するため、矛盾する
            // 重複フレームは上の検査で FINAL_SIZE_ERROR / STREAM_STATE_ERROR のままとなる。
            // ここで早期 return することで状態遷移を重複させず、StreamReset イベントも
            // 再発行しない。RESET_STREAM_AT の重複が状態遷移パスで Ok になるのと対称の
            // 扱いになる。
            if recv_state == RecvState::ResetRecvd {
                return Ok(());
            }

            // 接続レベルフロー制御: 最終サイズ分を計上 (RFC 9000 Section 4.5 / 19.9)
            let new_bytes = f.final_size.saturating_sub(recv_buf.max_recv_offset());
            if self.recv_data_total.saturating_add(new_bytes) > self.recv_max_data {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FLOW_CONTROL_ERROR,
                    reason: format!(
                        "connection flow control violation: {} + {} > {}",
                        self.recv_data_total, new_bytes, self.recv_max_data
                    ),
                });
            }
            // RFC 9000 Section 4.5: 最終サイズより大きいデータを受信済みだった
            // 場合は FINAL_SIZE_ERROR で接続を閉じる。受信側は final_size の
            // 検証結果を、リセットによるストリーム終端より優先する
            // (接続エラーはストリーム状態に依存しない)。
            if recv_buf.max_recv_offset() > f.final_size {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "RESET_STREAM final_size {} is smaller than data already received {} for stream {}",
                        f.final_size,
                        recv_buf.max_recv_offset(),
                        f.stream_id
                    ),
                });
            }
            recv_buf.set_final_size(f.final_size.as_u64())?;
            self.recv_data_total += new_bytes;
            // 計上済みオフセットを final_size まで進める。
            // これにより同一 final_size の複数リセットやリオーダした STREAM フレームで
            // 同じ領域を二重計上しない。
            recv_buf.advance_max_recv_offset(f.final_size.as_u64());

            // RFC 9000 Section 3.2: リセット前に受信してバッファ済みの連続データは
            // アプリへ渡すため保持する。配信されないのはバッファ済みデータより後の
            // 領域だけなので、その領域のみを消費済みとして信用付与する。バッファ済み
            // データは recv() で読み出した時に消費済みとして計上される (二重計上しない)。
            // 前回の信用下限 (old_floor) は RESET_STREAM_AT で既に信用付与した領域を
            // 示すため、その領域を含めないようにする。アプリがデータを読み切るまで
            // 接続レベルウィンドウは回復しないため、読み切るか破棄する必要がある。
            let read_offset = recv_buf.read_offset();
            let deliverable_end = recv_buf.contiguous_offset();
            let old_floor = old_reliable.unwrap_or(f.final_size.as_u64());
            let credit_lo = read_offset.max(deliverable_end.min(old_floor));
            let credit_hi = read_offset.max(old_floor).min(f.final_size.as_u64());
            self.consumed_total += credit_hi.saturating_sub(credit_lo);
            // 配信しない領域 (連続データより後) のチャンクは保持しない。
            // 受信バッファ構造体自体は保持し、後続の遅延 STREAM フレームの
            // final_size 整合性検査を引き続き機能させる。
            recv_buf.truncate(deliverable_end.max(old_floor).min(f.final_size.as_u64()));
        }

        // RESET_STREAM は reliable_size = 0 に相当する
        stream.recv_reliable_size = Some(0);
        // RESET_STREAM は Reliable Size 0 相当のため、後着の RESET_STREAM_AT は
        // すべて増加として無視される。このストリームが RESET_STREAM_AT 由来に
        // なることはない。
        stream.recv_reset_at_reliable_size = None;
        stream.recv_reset_error_code = Some(f.application_protocol_error_code.as_u64());

        if stream.recv_abandoned {
            // アプリケーションが受信を放棄している場合は、バッファ済みデータを
            // アプリへ渡さず、読み取りを待たずに終端する。ここまでの信用付与で
            // 配信対象外の領域は計上済みであり、残るバッファ済みデータを破棄して
            // 消費済みにすると、このストリームの消費は最終サイズに一致する。
            let discarded = stream
                .recv_buf
                .as_mut()
                .map_or(0, RecvBuffer::discard_contiguous_unread);
            self.consumed_total = self.consumed_total.saturating_add(discarded);
            stream.recv_abandoned_ranges = None;
            stream.recv_state = Some(RecvState::ResetRead);
        } else {
            stream.recv_state = Some(recv_state.transition_to_reset_recvd()?);
        }
        let abandoned = stream.recv_abandoned;

        // RESET_STREAM は Reliable Size 0 相当のため、保証データの到着を
        // 待たずにリセットを通知できる。重複フレームでは再通知しない。
        if !abandoned {
            self.emit_reset_event_if_ready(f.stream_id.as_u64());
        }

        // 信用付与で解放したウィンドウをピアへ通知する (リセットだけでもストールを防ぐ)。
        self.maybe_advance_conn_window();
        if abandoned {
            self.mark_finished_candidate(f.stream_id.as_u64());
        }

        Ok(())
    }

    /// RESET_STREAM_AT フレームを処理する
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 5
    pub fn on_reset_stream_at(
        &mut self,
        f: &frame::reset_stream_at::ResetStreamAt,
    ) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        self.ensure_peer_stream(f.stream_id.as_u64())?;

        // ensure_peer_stream 成功後はストリームの存在が保証される。
        // streams に削除経路 (GC 等) を導入する場合は、削除済みストリーム宛の
        // 遅延フレーム (RFC 9000 Section 3) の扱いも定義すること。
        let stream = self
            .streams
            .get_mut(&f.stream_id.as_u64())
            .expect("stream must exist after ensure_peer_stream; None is an implementation bug");

        let recv_state = stream.recv_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {} has no receive side", f.stream_id),
        })?;

        // 終端状態でも final_size だけは検査する。RESET_STREAM_AT の final_size
        // 変更は draft-ietf-quic-reliable-stream-reset-11 Section 5.2 が MUST と
        // する。同じ final_size の重複は無視する。
        if recv_state.is_terminal() {
            let final_size = stream
                .recv_buf
                .as_ref()
                .and_then(|buf| buf.final_size())
                .ok_or_else(|| Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!("stream {} terminal receive has no final size", f.stream_id),
                })?;
            if final_size != f.final_size {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "RESET_STREAM_AT final_size changed from {} to {} for stream {}",
                        final_size, f.final_size, f.stream_id
                    ),
                });
            }
            return Ok(());
        }

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // error_code の変更は STREAM_STATE_ERROR
        if let Some(existing_error) = stream.recv_reset_error_code
            && existing_error != f.application_protocol_error_code
        {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!(
                    "RESET_STREAM_AT error_code changed from {} to {} for stream {}",
                    existing_error, f.application_protocol_error_code, f.stream_id
                ),
            });
        }

        // final_size の整合性チェック
        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // 同一ストリームの後続フレームで final_size が変わった場合は FINAL_SIZE_ERROR
        // で接続を閉じる (MUST) (RFC 9000 Section 4.5 と一致)。
        if let Some(recv_buf) = &stream.recv_buf
            && let Some(existing) = recv_buf.final_size()
            && existing != f.final_size
        {
            return Err(Error::Protocol {
                code: TransportErrorCode::FINAL_SIZE_ERROR,
                reason: format!(
                    "RESET_STREAM_AT final_size changed from {} to {} for stream {}",
                    existing, f.final_size, f.stream_id
                ),
            });
        }

        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // reliable_size の増加は無視する。加えて、同じ Reliable Size を持つ
        // フレームの重複 (ピアのロス再送) も状態・イベント・バッファ・信用の
        // いずれも変更せず無視する。整合性検査の後・計上とフロー制御検査の
        // 前に判定することで、無視するフレームで recv_data_total を加算しない。
        if let Some(existing_reliable) = stream.recv_reliable_size
            && existing_reliable <= f.reliable_size.as_u64()
        {
            return Ok(());
        }

        // RFC 9000 Section 4.5 / 19.9: final_size のフロー制御検査 (ストリームレベル)
        // 超過は FLOW_CONTROL_ERROR で接続を閉じる (MUST)
        if f.final_size > stream.recv_max_data {
            return Err(Error::Protocol {
                code: TransportErrorCode::FLOW_CONTROL_ERROR,
                reason: format!(
                    "stream {} final_size {} exceeds stream flow control limit {}",
                    f.stream_id, f.final_size, stream.recv_max_data
                ),
            });
        }

        if let Some(recv_buf) = &mut stream.recv_buf {
            // 接続レベルフロー制御: final_size 分を計上 (RFC 9000 Section 4.5 / 19.9)
            let new_bytes = f.final_size.saturating_sub(recv_buf.max_recv_offset());
            if self.recv_data_total.saturating_add(new_bytes) > self.recv_max_data {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FLOW_CONTROL_ERROR,
                    reason: format!(
                        "connection flow control violation: {} + {} > {}",
                        self.recv_data_total, new_bytes, self.recv_max_data
                    ),
                });
            }
            // RFC 9000 Section 4.5 / FINAL_SIZE_ERROR の定義 (2):
            // 既受信データより小さい final_size は FINAL_SIZE_ERROR として扱う。
            // RESET_STREAM 経路 (on_reset_stream) と対称にする。
            if recv_buf.max_recv_offset() > f.final_size.as_u64() {
                return Err(Error::Protocol {
                    code: TransportErrorCode::FINAL_SIZE_ERROR,
                    reason: format!(
                        "RESET_STREAM_AT final_size {} is smaller than data already received {} for stream {}",
                        f.final_size,
                        recv_buf.max_recv_offset(),
                        f.stream_id
                    ),
                });
            }
            recv_buf.set_final_size(f.final_size.as_u64())?;
            self.recv_data_total += new_bytes;
            // 計上済みオフセットを final_size まで進める。
            // これにより同一 final_size の複数リセットやリオーダした STREAM フレームで
            // 同じ領域を二重計上しない。
            recv_buf.advance_max_recv_offset(f.final_size.as_u64());
        }

        // reliable_size を超える配信されない部分を消費済みとして信用付与し、その領域の
        // バッファを切り詰めてメモリを返す。reliable tail (reliable_size まで) は保持し、
        // 後続の recv() で消費される。reliable_size は減少方向のみ受理するため、前回の
        // 信用下限 (old_floor) から今回の reliable_size (new_floor) までの、新たに配信
        // 不能になった領域だけを増分で信用付与する。各バイトは「recv() で読まれる
        // (下限未満)」か「信用付与される (下限以上)」のどちらか一方にちょうど 1 回だけ
        // 計上され、このストリームの consumed 寄与は最終的に final_size に一致する
        // (consumed_total <= recv_data_total の不変条件を構造的に保つ)。
        let old_reliable = stream.recv_reliable_size;
        if let Some(recv_buf) = &mut stream.recv_buf
            && let Some(final_size) = recv_buf.final_size()
        {
            let read_offset = recv_buf.read_offset();
            let old_floor = old_reliable.unwrap_or(final_size);
            let new_floor = f.reliable_size.min(old_floor);
            let credit_lo = read_offset.max(new_floor);
            let credit_hi = read_offset.max(old_floor).min(final_size);
            recv_buf.truncate(credit_lo);
            self.consumed_total += credit_hi.saturating_sub(credit_lo);
        }

        stream.recv_reliable_size = Some(f.reliable_size.as_u64());
        stream.recv_reset_at_reliable_size = Some(f.reliable_size.as_u64());
        stream.recv_reset_error_code = Some(f.application_protocol_error_code.as_u64());

        let abandoned = stream.recv_abandoned;
        if abandoned {
            // アプリケーションが受信を放棄している場合は、Reliable Size までの
            // 配信対象も破棄し、読み取りを待たずに ResetRead へ進める。ここまでの
            // 信用付与で配信対象外の領域は計上済みであり、残る Reliable Size までの
            // 未読分を破棄して消費済みにすると、最終サイズに一致する。
            let discarded = stream
                .recv_buf
                .as_mut()
                .map_or(0, |buf| buf.discard_unread_until(f.reliable_size.as_u64()));
            self.consumed_total = self.consumed_total.saturating_add(discarded);
            stream.recv_abandoned_ranges = None;
            stream.recv_state = Some(RecvState::ResetRead);
        } else {
            // draft-ietf-quic-reliable-stream-reset-11 Section 5.3:
            // 状態遷移は FIN と同じパス (SizeKnown へ)
            match recv_state {
                RecvState::Recv => {
                    stream.recv_state = Some(RecvState::SizeKnown);
                    // reliable_size までのデータが既に揃っていれば DataRecvd へ
                    if let Some(recv_buf) = &stream.recv_buf
                        && recv_buf.contiguous_offset() >= f.reliable_size
                    {
                        stream.recv_state = Some(RecvState::DataRecvd);
                    }
                }
                RecvState::SizeKnown => {
                    // 既に SizeKnown (FIN を先に受信した場合)
                    // reliable_size までのデータが揃っていれば DataRecvd へ
                    if let Some(recv_buf) = &stream.recv_buf
                        && recv_buf.contiguous_offset() >= f.reliable_size
                    {
                        stream.recv_state = Some(RecvState::DataRecvd);
                    }
                }
                RecvState::DataRecvd => {
                    // 既にデータ受信完了、何もしない
                }
                _ => {}
            }
        }

        // 保証データが揃った時点でリセットイベントを 1 回だけ通知する。
        // 到着前に通知すると、イベント駆動のアプリが保証データを読まずに
        // ストリームを閉じうる (draft-ietf-quic-reliable-stream-reset-11
        // Section 1: 保証データを提供した後にリセットを通知する)。
        if !abandoned {
            self.emit_reset_event_if_ready(f.stream_id.as_u64());
        }

        // 信用付与で解放したウィンドウをピアへ通知する (リセットだけでもストールを防ぐ)。
        self.maybe_advance_conn_window();
        if abandoned {
            self.mark_finished_candidate(f.stream_id.as_u64());
        }

        Ok(())
    }

    /// STOP_SENDING フレームを処理する
    pub fn on_stop_sending(&mut self, f: &frame::stop_sending::StopSending) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        self.ensure_peer_stream(f.stream_id.as_u64())?;

        // ensure_peer_stream 成功後はストリームの存在が保証される。
        // streams に削除経路 (GC 等) を導入する場合は、削除済みストリーム宛の
        // 遅延フレーム (RFC 9000 Section 3) の扱いも定義すること。
        let stream = self
            .streams
            .get_mut(&f.stream_id.as_u64())
            .expect("stream must exist after ensure_peer_stream; None is an implementation bug");

        let send_state = stream.send_state.ok_or(Error::Protocol {
            code: TransportErrorCode::STREAM_STATE_ERROR,
            reason: format!("stream {} has no send side", f.stream_id),
        })?;

        // 終端状態や ResetSent では無視。RESET_STREAM_AT で応答する場合は
        // DataSent に留まるため、受信済みの STOP_SENDING も個別に判定する。
        match send_state {
            SendState::Ready | SendState::Send | SendState::DataSent => {}
            _ => return Ok(()),
        }
        if stream.peer_stop_sending_error_code.is_some() {
            return Ok(());
        }

        // RFC 9000 Section 3.5: STOP_SENDING を受信したら RESET_STREAM で応答する。
        //
        // draft-ietf-quic-reliable-stream-reset-11 Section 5.4:
        // "If it sends a RESET_STREAM_AT frame in response, it SHOULD set the
        //  Reliable Size to zero, since the peer has indicated that it does not
        //  intend to process further stream data."
        // 既定は Reliable Size 0 相当の RESET_STREAM とする。ただし上位層が
        // draft-ietf-webtrans-http3-17 Section 4.4 などに従って信頼プレフィックスを
        // 登録した場合は、配送が必要な先頭部分を RESET_STREAM_AT で保証する。
        // これらのドラフトは改訂で扱いが変わる可能性がある。
        // draft-ietf-quic-reliable-stream-reset-11 Section 5.2:
        // 既に RESET_STREAM_AT / RESET_STREAM を送っている場合、Application
        // Error Code を変更してはならない (MUST NOT)。応答には既存のコードを
        // 使い、未送信の場合のみピアが指定したコードを採用する。
        let stop_code = f.application_protocol_error_code.as_u64();
        let error_code = stream.reset_at_error_code.unwrap_or(stop_code);
        let final_size = stream.send_buf.as_ref().map_or(0, |b| b.write_offset());
        let application_protocol_error_code =
            VarInt::new(error_code).expect("value fits in 62-bit varint");
        let final_size_field = VarInt::new(final_size).expect("value fits in 62-bit varint");
        if let Some(prefix) = stream.reliable_reset_prefix
            && self.peer_supports_reset_stream_at
        {
            let reliable_size = prefix
                .min(final_size)
                .min(stream.reset_at_reliable_size.unwrap_or(final_size));
            // 既に同じサイズのリセットが進行中なら、同じ情報を再度キューへ積まない。
            if stream.reset_at_reliable_size != Some(reliable_size) {
                let reset = frame::reset_stream_at::ResetStreamAt {
                    stream_id: f.stream_id,
                    application_protocol_error_code,
                    final_size: final_size_field,
                    reliable_size: VarInt::new(reliable_size).expect("value fits in 62-bit varint"),
                };
                stream.apply_reset_stream_at(&reset);
                self.pending_frames
                    .push_back(frame::Frame::ResetStreamAt(reset));
            }
        } else {
            stream.send_state = Some(send_state.transition_to_reset_sent()?);
            stream.reset_at_error_code = Some(error_code);
            // RESET_STREAM は Reliable Size 0 相当である。
            stream.reset_at_reliable_size = Some(0);
            stream.reset_at_frame_queued = false;
            stream.reset_at_frame_acked = false;
            if let Some(send_buf) = stream.send_buf.as_mut() {
                send_buf.trim_retransmit_for_reliable_size(0);
            }
            self.pending_frames.push_back(frame::Frame::ResetStream(
                frame::reset_stream::ResetStream {
                    stream_id: f.stream_id,
                    application_protocol_error_code,
                    final_size: final_size_field,
                },
            ));
        }
        stream.peer_stop_sending_error_code = Some(stop_code);
        if let Some(status) = &stream.send_stop_status {
            status.record_stop(stop_code);
        }
        self.refresh_send_indexes(f.stream_id.as_u64());

        self.events.push_back(StreamEvent::StreamStopSending {
            stream_id: f.stream_id.as_u64(),
            error_code: stop_code,
        });

        Ok(())
    }

    /// MAX_STREAM_DATA フレームを処理する
    pub fn on_max_stream_data(
        &mut self,
        f: &frame::max_stream_data::MaxStreamData,
    ) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        // RFC 9000 Section 19.10: 未作成のローカル起動ストリーム宛 MAX_STREAM_DATA の
        // 受信は STREAM_STATE_ERROR で接続を閉じる MUST。ensure_peer_stream と同じ
        // 導出でローカル起動かを判定し、未作成ならエラーにする。共通化を待たず
        // 本ハンドラ単独で完結させる (判定式は複製してよい)。
        let stream_type = StreamType::from_id(f.stream_id.as_u64());
        let is_peer_initiated = match self.role {
            Role::Client => stream_type.is_server_initiated(),
            Role::Server => stream_type.is_client_initiated(),
        };
        if !is_peer_initiated {
            // ローカル起動ストリームは open_bidi / open_uni が連番で作成するため、
            // 作成済みのシーケンス番号は [0, next_local_*_seq) に隙間なく並ぶ。
            // よって閾値比較だけで未作成を判定できる。
            let next_local_seq = if stream_type.is_bidirectional() {
                self.next_local_bidi_seq
            } else {
                self.next_local_uni_seq
            };
            if stream_sequence(f.stream_id.as_u64()) >= next_local_seq {
                return Err(Error::Protocol {
                    code: TransportErrorCode::STREAM_STATE_ERROR,
                    reason: format!(
                        "MAX_STREAM_DATA for locally initiated stream {} that has not yet been created",
                        f.stream_id
                    ),
                });
            }
        }

        // RFC 9000 Section 3: 未作成のピア起動 bidi ストリーム宛 MAX_STREAM_DATA の
        // 受信は受信側がストリームを開く。ピア起動 uni もここで生成し、後段の
        // receive-only 判定で STREAM_STATE_ERROR にする (未作成ピア uni 宛の黙殺を
        // 残さない)。ストリーム数制限超過は ensure_peer_stream の
        // STREAM_LIMIT_ERROR に委ねる。
        self.ensure_peer_stream(f.stream_id.as_u64())?;

        // ensure_peer_stream 成功後はストリームの存在が保証される。
        let stream = self
            .streams
            .get_mut(&f.stream_id.as_u64())
            .expect("stream must exist after ensure_peer_stream; None is an implementation bug");

        // RFC 9000 Section 19.10: receive-only ストリーム (ピア起動 uni) 宛
        // MAX_STREAM_DATA は STREAM_STATE_ERROR で接続を閉じる MUST。作成済みと
        // ensure_peer_stream が今回生成したものの両方を send_state の None で捕捉する。
        if stream.send_state.is_none() {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!("MAX_STREAM_DATA for receive-only stream {}", f.stream_id),
            });
        }

        // 上限の増加のみ受け入れる (RFC 9000 Section 4.1)
        if f.maximum_stream_data > stream.send_max_data {
            stream.send_max_data = f.maximum_stream_data.as_u64();
            self.events.push_back(StreamEvent::StreamWritable {
                stream_id: f.stream_id.as_u64(),
            });
        }
        Ok(())
    }

    /// MAX_STREAMS フレームを処理する
    pub fn on_max_streams(&mut self, f: &frame::max_streams::MaxStreams) -> Result<(), Error> {
        // RFC 9000 Section 19.11: maximum_streams は 2^60 を超えてはならない。
        // 超過値は FRAME_ENCODING_ERROR または STREAM_LIMIT_ERROR で接続を閉じる MUST。
        if f.maximum_streams > MAX_STREAMS_PROTOCOL_LIMIT {
            return Err(Error::Protocol {
                code: tobi_core::error::TransportErrorCode::FRAME_ENCODING_ERROR,
                reason: format!(
                    "MAX_STREAMS maximum_streams {} exceeds 2^60",
                    f.maximum_streams
                ),
            });
        }

        // 上限の増加のみ受け入れる (RFC 9000 Section 4.6)
        if f.bidirectional {
            if f.maximum_streams > self.peer_max_streams_bidi {
                self.peer_max_streams_bidi = f.maximum_streams.as_u64();
            }
        } else if f.maximum_streams > self.peer_max_streams_uni {
            self.peer_max_streams_uni = f.maximum_streams.as_u64();
        }
        Ok(())
    }

    /// MAX_DATA フレームを処理する
    pub fn on_max_data(&mut self, maximum_data: u64) {
        if maximum_data > self.send_max_data {
            self.send_max_data = maximum_data;
        }
    }

    /// STREAM_DATA_BLOCKED フレームを処理する
    ///
    /// send-only ストリーム (自身が起動した単方向ストリーム) 宛の
    /// STREAM_DATA_BLOCKED は STREAM_STATE_ERROR で接続を閉じる
    /// (RFC 9000 Section 19.13 MUST)。それ以外は情報提供のみで
    /// アクションを起こさない (RFC 9000 Section 4.1)。
    pub fn on_stream_data_blocked(
        &mut self,
        f: &frame::stream_data_blocked::StreamDataBlocked,
    ) -> Result<(), Error> {
        if self.is_gc_closed(f.stream_id.as_u64()) {
            return Ok(());
        }
        let stream_type = StreamType::from_id(f.stream_id.as_u64());
        let is_local_initiated = match self.role {
            Role::Client => stream_type.is_client_initiated(),
            Role::Server => stream_type.is_server_initiated(),
        };
        if is_local_initiated && stream_type.is_unidirectional() {
            return Err(Error::Protocol {
                code: TransportErrorCode::STREAM_STATE_ERROR,
                reason: format!("STREAM_DATA_BLOCKED for send-only stream {}", f.stream_id),
            });
        }
        // RFC 9000 Section 3.2: ピア起動ストリームの受信側は、最初の STREAM /
        // STREAM_DATA_BLOCKED / RESET_STREAM で作成する。下位 ID のストリームも
        // すべて作成し、ストリーム数制限を超えていれば STREAM_LIMIT_ERROR で
        // 接続を閉じる (Section 4.6)。
        self.ensure_peer_stream(f.stream_id.as_u64())?;
        Ok(())
    }

    /// STREAMS_BLOCKED フレームを処理する (情報提供のみ)
    ///
    /// RFC 9000 Section 19.14: Maximum Streams は 2^60 を超えてはならない。
    /// 超過値は STREAM_LIMIT_ERROR または FRAME_ENCODING_ERROR で接続を閉じる
    /// (MUST)。MAX_STREAMS の検証と同じく FRAME_ENCODING_ERROR を使う。
    pub fn on_streams_blocked(
        &mut self,
        f: &frame::streams_blocked::StreamsBlocked,
    ) -> Result<(), Error> {
        if f.maximum_streams > MAX_STREAMS_PROTOCOL_LIMIT {
            return Err(Error::Protocol {
                code: TransportErrorCode::FRAME_ENCODING_ERROR,
                reason: format!(
                    "STREAMS_BLOCKED maximum_streams {} exceeds 2^60",
                    f.maximum_streams
                ),
            });
        }
        // RFC 9000 Section 4.6: 情報提供フレーム、アクション不要
        Ok(())
    }

    /// 受信ウィンドウの自動拡大の上限を設定する
    ///
    /// 接続の生成時に `ConnectionConfig` の値で上書きする。`StreamManager` を
    /// 直接使う場合は既定値 (ストリーム 16 MiB、接続 24 MiB) のまま動く。
    pub fn set_receive_window_limits(
        &mut self,
        max_stream_receive_window: u64,
        max_connection_receive_window: u64,
    ) {
        self.max_stream_receive_window = max_stream_receive_window;
        self.max_connection_receive_window = max_connection_receive_window;
    }

    /// 受信ウィンドウの自動拡大に使う現在時刻と RTT を設定する
    ///
    /// `Connection` が `receive` / `handle_timer` / `flush` の入口で呼ぶ。
    /// RTT が `None` の間は RTT 未計測として拡大しない。
    pub fn set_autotune_context(&mut self, now: Timestamp, rtt: Option<Duration>) {
        self.autotune_now = now;
        self.autotune_rtt = rtt;
    }

    /// ピアが許可したストリームの送信上限 (絶対バイトオフセット) を返す
    ///
    /// 送信側から見た受信ウィンドウの広告値である。ストリームが存在しない
    /// 場合は `None` を返す。受信専用ストリームは送信側を持たないため `Some(0)`
    /// を返す。
    pub fn send_max_stream_data(&self, stream_id: u64) -> Option<u64> {
        self.streams
            .get(&stream_id)
            .map(|stream| stream.send_max_data)
    }

    /// 接続レベルの受信上限 (recv_max_data) を返す
    /// RFC 9000 Section 13.3: MAX_DATA ロスト時の再送で使用する
    pub fn recv_max_data(&self) -> u64 {
        self.recv_max_data
    }

    /// 指定ストリームの受信上限 (recv_max_data) を返す
    /// RFC 9000 Section 13.3: MAX_STREAM_DATA ロスト時の再送で使用する
    /// ストリームが存在しない場合は None を返す
    pub fn recv_max_stream_data(&self, stream_id: u64) -> Option<u64> {
        self.streams.get(&stream_id).map(|s| s.recv_max_data)
    }

    /// リセット済みストリームの最終サイズを返す
    ///
    /// RESET_STREAM で確定した final_size を返す。リセットを受けていない
    /// ストリームや存在しないストリームの場合は `None` を返す。
    pub fn recv_final_size(&self, stream_id: u64) -> Option<u64> {
        let stream = self.streams.get(&stream_id)?;
        // FIN でも final_size は設定されるため、リセット受信済みのストリームに
        // 限って返す。
        stream.recv_reset_error_code?;
        stream.recv_buf.as_ref()?.final_size()
    }

    /// ピアが RESET_STREAM で通知したエラーコードを返す
    ///
    /// ピアがストリームをリセットしていない場合や、ストリームが存在しない
    /// 場合は `None` を返す。アプリへ `StreamError::Reset` を返すために使う。
    pub fn recv_reset_error_code(&self, stream_id: u64) -> Option<u64> {
        self.streams
            .get(&stream_id)
            .and_then(|s| s.recv_reset_error_code)
    }

    /// ピアが RESET_STREAM_AT で通知した Reliable Size を返す
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 4 / Section 5。
    /// RESET_STREAM_AT を受信していない場合、ストリームが存在しない場合、
    /// RESET_STREAM によるリセットの場合は `None` を返す。`Some(0)` は
    /// RESET_STREAM_AT が Reliable Size 0 を宣言したことを表し、
    /// RESET_STREAM とは区別される。
    pub fn recv_reset_at_reliable_size(&self, stream_id: u64) -> Option<u64> {
        self.streams
            .get(&stream_id)
            .and_then(|s| s.recv_reset_at_reliable_size)
    }

    /// ストリームの送信側がアプリからの書き込みを受け付けない状態かを返す
    ///
    /// FIN を送信済み (DataSent / DataRecvd) またはリセット済み
    /// (ResetSent / ResetRecvd) の場合に `true` を返す。回収済みのストリームも
    /// 保持されていないため、作成済み範囲とマップの有無で終端済みと判定して
    /// `true` を返す。追加送信の拒否を `StreamError::FinishedSending` として
    /// 扱うために使う。
    pub fn send_finished(&self, stream_id: u64) -> bool {
        if self.is_gc_closed(stream_id) {
            return true;
        }
        self.streams.get(&stream_id).is_some_and(|s| {
            matches!(
                s.send_state,
                Some(
                    SendState::DataSent
                        | SendState::DataRecvd
                        | SendState::ResetSent
                        | SendState::ResetRecvd
                )
            )
        })
    }

    /// ピアが STOP_SENDING で通知したエラーコードを返す
    ///
    /// ピアが送信停止を要求していない場合は `None` を返す。アプリへ
    /// `StreamError::Stopped` を返すために使う。
    pub fn send_stopped_error_code(&self, stream_id: u64) -> Option<u64> {
        self.streams
            .get(&stream_id)
            .and_then(|s| s.peer_stop_sending_error_code)
    }

    /// 送信側の終端結果をストリームより長く保持できる参照を取得する。
    pub fn send_stop_status(&self, stream_id: u64) -> Option<SendStreamStopStatus> {
        self.streams.get(&stream_id)?.send_stop_status.clone()
    }

    /// ローカルが許容する双方向ストリームの最大数を返す
    /// RFC 9000 Section 13.3: MAX_STREAMS ロスト時の再送で使用する
    pub fn local_max_streams_bidi(&self) -> u64 {
        self.local_max_streams_bidi
    }

    /// ローカルが許容する単方向ストリームの最大数を返す
    /// RFC 9000 Section 13.3: MAX_STREAMS ロスト時の再送で使用する
    pub fn local_max_streams_uni(&self) -> u64 {
        self.local_max_streams_uni
    }

    /// ロストした STREAM フレームのデータを再送キューに追加する
    ///
    /// `meta` は元の送信パスとロスト理由を保持し、送信時の再送パス選択
    /// (`RetransmissionPolicy::decide_retx`) に渡す。
    ///
    /// 終端状態の判定だけをここで行い、ACK 済み範囲の除外、Reliable Size に
    /// よる切り詰め、FIN の再送可否の判定は `SendBuffer::mark_lost` に任せる。
    /// これらの状態は `reset_stream` / `reset_stream_at` / `on_stop_sending` /
    /// `demote_unsupported_reset_stream_at` の各リセット経路が
    /// `SendBuffer::trim_retransmit_for_reliable_size` で反映済みであり、
    /// ここで再度判定すると同じ規則が二重になる。
    pub fn mark_lost(
        &mut self,
        stream_id: u64,
        offset: u64,
        length: usize,
        fin: bool,
        meta: RetxMeta,
    ) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        // 送信側が終端状態に達した後は、遅延したロスト判定で再送を復活させない
        // (RFC 9000 Section 3.1)。
        if matches!(
            stream.send_state,
            Some(SendState::DataRecvd | SendState::ResetRecvd)
        ) {
            return;
        }
        let Some(send_buf) = stream.send_buf.as_mut() else {
            return;
        };
        // draft-ietf-quic-reliable-stream-reset-11 Section 5:
        // RESET_STREAM_AT / RESET_STREAM 後の Reliable Size 超過分は
        // SendBuffer 側で保持データから既に切り詰められている。FIN も
        // リセット後は再送不要として無視される。
        send_buf.mark_lost(offset, length, fin, meta);
        self.refresh_send_indexes(stream_id);
    }

    /// 次に再送する STREAM データの情報を返す
    ///
    /// ストリーム ID の昇順で最初に再送待ちを持つストリームを選ぶ。
    /// 返り値はそのまま `write_retransmit_frame` に渡せる。
    /// 再送パス選択ポリシーはこの情報を使って送信パスを決める。
    pub fn next_retransmit(&self) -> Option<RetxTarget> {
        // 索引が完全なら先頭 1 件で足りる。索引に解消済みの残骸が残って
        // いても再送を止めないよう、先頭から再送待ちを持つ最初のストリームを
        // 探す。更新点が refresh を呼び忘れた場合の挿入漏れは、後続の refresh
        // 時に debug ビルドの debug_assert_send_indexes が検出する。
        for stream_id in &self.retransmit_streams {
            let Some(stream) = self.streams.get(stream_id) else {
                continue;
            };
            let Some(send_buf) = stream.send_buf.as_ref() else {
                continue;
            };
            if let Some(info) = send_buf.pending_retransmit_info() {
                return Some(RetxTarget {
                    stream_id: *stream_id,
                    info,
                });
            }
        }
        None
    }

    /// 未送信の STREAM データが残っているかを返す
    ///
    /// フロー制御で今すぐ送れない場合も「未送信データあり」として true を返す。
    /// BBR の CheckIfApplicationLimited が「送信可能なアプリケーションデータが
    /// 無い」ことを判定するために使う
    /// (draft-ietf-ccwg-bbr-07 Section 4.1.2.4)。
    pub fn has_unsent_data(&self) -> bool {
        !self.unsent_streams.is_empty()
    }

    /// ストリーム 1 本の状態変更を両索引へ反映し、索引全体を検査する
    fn refresh_send_indexes(&mut self, stream_id: u64) {
        self.update_send_indexes(stream_id);
        #[cfg(debug_assertions)]
        self.debug_assert_send_indexes();
    }

    /// 指定ストリームの送信索引を現在の状態に合わせる
    ///
    /// 複数本を変更した場合は、すべての ID を反映してから索引全体を検査する。
    fn update_send_indexes(&mut self, stream_id: u64) {
        let (unsent, retransmit) = match self.streams.get(&stream_id) {
            Some(stream) => (
                stream_has_unsent_data(stream),
                stream
                    .send_buf
                    .as_ref()
                    .is_some_and(|send_buf| send_buf.has_pending_retransmit()),
            ),
            None => (false, false),
        };
        if unsent {
            self.unsent_streams.insert(stream_id);
        } else {
            self.unsent_streams.remove(&stream_id);
        }
        if retransmit {
            self.retransmit_streams.insert(stream_id);
        } else {
            self.retransmit_streams.remove(&stream_id);
        }
    }

    /// インデックスが全走査結果と一致することを debug ビルドで検査する
    ///
    /// アロケーションを避けるため、全走査側は「述語を満たすストリームが
    /// 索引に含まれる」ことと件数の一致だけを見て、索引側は「各要素が
    /// 述語を満たす」ことを見る。両方向の検査で集合の一致になる。
    #[cfg(debug_assertions)]
    fn debug_assert_send_indexes(&self) {
        let mut unsent_count = 0;
        let mut retransmit_count = 0;
        for (stream_id, stream) in &self.streams {
            if stream_has_unsent_data(stream) {
                unsent_count += 1;
                debug_assert!(
                    self.unsent_streams.contains(stream_id),
                    "stream {stream_id} has unsent data but is not indexed"
                );
            }
            if stream
                .send_buf
                .as_ref()
                .is_some_and(|send_buf| send_buf.has_pending_retransmit())
            {
                retransmit_count += 1;
                debug_assert!(
                    self.retransmit_streams.contains(stream_id),
                    "stream {stream_id} has retransmit data but is not indexed"
                );
            }
        }
        debug_assert_eq!(
            unsent_count,
            self.unsent_streams.len(),
            "unsent_streams index must match the full scan"
        );
        debug_assert_eq!(
            retransmit_count,
            self.retransmit_streams.len(),
            "retransmit_streams index must match the full scan"
        );
        for stream_id in &self.unsent_streams {
            let Some(stream) = self.streams.get(stream_id) else {
                debug_assert!(false, "unsent_streams contains missing stream {stream_id}");
                continue;
            };
            debug_assert!(
                stream_has_unsent_data(stream),
                "stream {stream_id} is indexed as unsent but has no unsent data"
            );
        }
        for stream_id in &self.retransmit_streams {
            let Some(stream) = self.streams.get(stream_id) else {
                debug_assert!(
                    false,
                    "retransmit_streams contains missing stream {stream_id}"
                );
                continue;
            };
            debug_assert!(
                stream
                    .send_buf
                    .as_ref()
                    .is_some_and(|send_buf| send_buf.has_pending_retransmit()),
                "stream {stream_id} is indexed as retransmit but has no retransmit data"
            );
        }
    }

    /// バッファ済みの未送信データがフロー制御だけで止まっているか
    ///
    /// 受理済みデータの接続全体クレジットは `send()` の時点で予約されているため、
    /// 送信可否はストリーム単位のクレジットだけで決まる。未送信データがあり、
    /// どのストリームも 1 バイト送れない場合に true を返す。FIN だけが未送信の
    /// 場合はフロー制御で止まらないため false を返す。
    pub fn unsent_data_flow_control_blocked(&self) -> bool {
        let mut has_pending = false;
        for stream_id in &self.unsent_streams {
            let Some(stream) = self.streams.get(stream_id) else {
                continue;
            };
            if !stream_allows_unsent_data(stream) {
                continue;
            }
            let Some(send_buf) = stream.send_buf.as_ref() else {
                continue;
            };
            let Some((offset, data, _fin)) = send_buf.pending_data(usize::MAX) else {
                continue;
            };
            if data.is_empty() {
                return false;
            }
            has_pending = true;
            if stream.send_max_data.saturating_sub(offset) > 0 {
                return false;
            }
        }
        has_pending
    }

    /// 再送対象の STREAM フレームを `payload` の末尾に書き込む
    ///
    /// 再送先パスの PMTU が元パスより小さくても収まるよう、STREAM フレームの
    /// データ長を `max_payload` に合わせて分割する。分割した残りは再送キューに
    /// 残り、次の送信機会に改めて再送される。cross-path 再送で PMTU の異なる
    /// パスへ送る場合の再分割はこの経路で行う。
    ///
    /// 再送対象が `next_retransmit` の結果から変わっていた場合は `None`。
    pub fn write_retransmit_frame(
        &mut self,
        payload: &mut Vec<u8>,
        max_payload: usize,
        target: &RetxTarget,
    ) -> Option<StreamFrameOut> {
        let remaining = max_payload.saturating_sub(payload.len());
        // STREAM フレームの最悪ヘッダ長 (stream_id / offset / length の varint) を確保する
        let overhead = 25;
        if remaining <= overhead {
            return None;
        }
        let max_data_len = remaining - overhead;

        let stream = self.streams.get(&target.stream_id)?;
        let send_buf = stream.send_buf.as_ref()?;
        let (offset, data, fin) = send_buf.pending_retransmit(max_data_len)?;
        if offset != target.info.offset {
            return None;
        }

        let data_len = data.len();

        let before_len = payload.len();
        frame::stream::encode_stream_frame(
            payload,
            VarInt::new(target.stream_id).expect("value fits in 62-bit varint"),
            VarInt::new(offset).expect("value fits in 62-bit varint"),
            fin,
            data,
        );
        let encoded_len = payload.len() - before_len;

        if payload.len() > max_payload {
            payload.truncate(before_len);
            return None;
        }

        let stream = self.streams.get_mut(&target.stream_id)?;
        let send_buf = stream.send_buf.as_mut()?;
        send_buf.mark_retransmit_sent(offset, data_len, fin);
        self.refresh_send_indexes(target.stream_id);

        Some(StreamFrameOut {
            stream_id: target.stream_id,
            offset,
            length: data_len,
            fin,
            encoded_len,
            // このフレームは 1 回再送されたので、再送回数を 1 つ進める
            retransmission_count: target.info.meta.after_retransmit().retransmission_count,
        })
    }

    /// 再送済み範囲のデータを取得する
    ///
    /// `RetxDecision::Duplicate` で同じデータをもう 1 つのパスへ複製送信
    /// するときに使う。範囲外なら `None`。
    pub fn retransmit_data(&self, stream_id: u64, offset: u64, length: usize) -> Option<&[u8]> {
        let stream = self.streams.get(&stream_id)?;
        stream.send_buf.as_ref()?.data_at(offset, length)
    }

    /// パケット化したフレームの所有を未出力として保持する。
    pub(crate) fn reserve_queued_frame(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.send_queued_count += 1;
        }
    }

    /// 実出力または取り消しにより、未出力フレームの予約を解放する。
    pub(crate) fn release_queued_frame(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.send_queued_count = stream.send_queued_count.saturating_sub(1);
        }
    }

    /// RESET_STREAM_AT を送信キューから取り出したときに呼ぶ
    ///
    /// 送信キューに残っている間は Data Recvd への遷移を保留するため、
    /// 実際にパケットへ書き込んだ時点でフラグを下ろす。
    pub fn mark_reset_stream_at_sent(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.reset_at_frame_queued = false;
        }
    }

    /// ACK された RESET_STREAM_AT を記録し、送信側の終端遷移を試みる
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 5.2 / Section 5.3:
    /// Data Recvd への遷移条件は「現在の最小 Reliable Size を持つ
    /// RESET_STREAM_AT が ACK されること」である。Reliable Size を縮小した
    /// 場合、より大きい Reliable Size を持つ古いフレームの ACK で条件を
    /// 満たしてはならないため、ACK されたフレームの Reliable Size が現在値と
    /// 一致する場合にのみ ACK 済みフラグを立てる。
    ///
    /// 同じ Reliable Size のフレームが再送待ちで送信キューに残っていても、
    /// 現在のリセット情報がピアへ届いたことは変わらないため ACK 済みとして
    /// 扱う。残っている再送は終端遷移の時点で破棄する (RFC 9000 Section 3.3)。
    pub fn on_reset_stream_at_acked(&mut self, stream_id: u64, reliable_size: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && stream.reset_at_reliable_size == Some(reliable_size)
        {
            stream.reset_at_frame_acked = true;
        }
        self.try_transition_send_terminal(stream_id);
    }

    /// ACK された STREAM フレームの ACK 範囲を記録し、送信側の終端遷移を試みる
    ///
    /// ACK された `(offset, length)` を送信バッファへ記録し、ACK 済み範囲を
    /// 再送待ちと保持データから取り除く (RFC 9000 Section 13.3)。同じパケットに
    /// 複数の STREAM フレームが含まれる場合も、フレームごとに ACK 範囲が
    /// 異なるため個別に処理する。
    ///
    /// RFC 9002 Section 6.1: ロスト判定は後から覆ることがある。ロスト判定済み
    /// パケットの STREAM フレームが後から ACK された場合も、ACK された情報は
    /// 再送しなくてよい (RFC 9000 Section 13.3) ため、同じ処理で ACK 済み範囲を
    /// 記録して終端遷移を試みる。
    pub fn on_stream_frame_acked(&mut self, stream_id: u64, offset: u64, length: usize, fin: bool) {
        self.acknowledge_stream_frame(stream_id, offset, length, fin);
        self.try_transition_send_terminal(stream_id);
    }

    /// ACK された STREAM フレームの範囲を送信バッファへ記録する
    ///
    /// 終端遷移は呼び出し側が記録の後に行う。
    fn acknowledge_stream_frame(&mut self, stream_id: u64, offset: u64, length: usize, fin: bool) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let Some(send_buf) = stream.send_buf.as_mut() else {
            return;
        };
        send_buf.acknowledge(offset, length, fin);
        self.refresh_send_indexes(stream_id);
    }

    /// ACK された RESET_STREAM フレームを記録し、送信側の終端遷移を試みる
    ///
    /// RESET_STREAM は STREAM データの ACK 範囲を持たないため、送信バッファの
    /// ACK 範囲は更新しない。RESET_STREAM は Reliable Size 0 の
    /// RESET_STREAM_AT と等価である (draft-ietf-quic-reliable-stream-reset-11
    /// Section 5)。ResetSent の間は現在の Reliable Size も 0 であるため、
    /// この ACK で現在のリセット情報が ACK されたものとして扱う。
    pub fn on_reset_stream_acked(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && stream.send_state == Some(SendState::ResetSent)
        {
            stream.reset_at_frame_acked = true;
        }
        self.try_transition_send_terminal(stream_id);
    }

    /// 送信側が終端状態 (DataRecvd / ResetRecvd) か
    pub(crate) fn is_send_terminal(&self, stream_id: u64) -> bool {
        self.streams
            .get(&stream_id)
            .and_then(|stream| stream.send_state)
            .is_some_and(SendState::is_terminal)
    }

    /// 未出力の予約が無く、再送待ちと保持データが無く、必要なフレームが
    /// ACK 済みのストリームの終端遷移を試みる
    ///
    /// DataSent → DataRecvd は、RESET_STREAM_AT を送ったストリームでは
    /// 「現在の最小 Reliable Size を持つフレームが ACK 済み」「Reliable Size
    /// までのデータを送信済み」「保持データが無い」「再送待ちが無い」ことを
    /// 確認する。FIN 経路では FIN が ACK 済みであることも確認する。
    /// ResetSent → ResetRecvd は現在のリセット情報の ACK で遷移する。
    /// RESET_STREAM の ACK、または Reliable Size 0 の RESET_STREAM_AT の
    /// ACK がこれに当たる。RESET_STREAM_AT を使ったストリームでも
    /// reset_stream / STOP_SENDING 応答 / 0-RTT 降格で ResetSent になり得る。
    ///
    /// 判定は送信フレームの in-flight 件数ではなく、送信バッファが保持する
    /// ACK 済み範囲と再送待ちの状態で行う。再送キューから再送した STREAM
    /// フレームのうち 1 つが ACK されれば、その範囲は ACK 済みであり再送は
    /// 不要になる (RFC 9000 Section 13.3)。in-flight の件数を待つと、ACK が
    /// 先に届いて元パケットが後からロスト判定される場合に終端遷移が起きない。
    /// 冗長スケジューラで複製送信したパケットの ACK 会計は、この判定の対象外
    /// とする。
    ///
    /// # 呼び出し順序
    ///
    /// ロスト・破棄・キャンセルの各経路では、状態を変える処理をすべて終えた
    /// 後に呼ぶこと。具体的には、再送キューへの復元 (`mark_lost`)、未出力の
    /// 予約の解放 (`release_queued_frame`)、ACK 済み範囲の記録 (`acknowledge`)
    /// が済んでいる必要がある。この順序を守らないと、まだ再送待ちや保持データ
    /// が残っている状態を終端と誤判定するか、逆に遷移可能な状態を見逃す。
    ///
    /// 終端状態へ遷移した時点で送信バッファの保持データを解放し、未送信の
    /// リセットフレームも破棄する。通常は ACK の trim や RESET_STREAM の trim で
    /// 解放済みであり、ここでの解放は終端状態で保持データを残さないための防御で
    /// ある。GC まで待たないため、ピアが受信側ストリームを長く開いたままでも
    /// 送信データは残らない。
    pub(crate) fn try_transition_send_terminal(&mut self, stream_id: u64) {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        // パケット化済みでまだ実送信していないフレームがある間は、送信後に
        // 状態が変わり得るため遷移しない。
        if stream.send_queued_count > 0 {
            return;
        }
        let next_state = match stream.send_state {
            Some(SendState::DataSent) => {
                let Some(send_buf) = stream.send_buf.as_ref() else {
                    return;
                };
                // 再送待ちデータがないことを確認する
                if send_buf.has_pending_retransmit() {
                    return;
                }
                // 保持データが残っている間は、まだ ACK されていない範囲がある。
                // ACK 済みの先頭連続範囲は SendBuffer が解放済みである。
                if send_buf.retained_len() > 0 {
                    return;
                }
                if let Some(reliable) = stream.reset_at_reliable_size {
                    // 現在の Reliable Size を持つフレームの ACK が確認できるまで
                    // 遷移しない。同じ Reliable Size のフレームが再送待ちで
                    // 残っていても、その Reliable Size の ACK が届いていれば
                    // 現在のリセット情報はピアへ届いており再送は不要である。
                    if !stream.reset_at_frame_acked {
                        return;
                    }
                    // 内部の経路ではここへ到達しない防御である。保持データが 0 で
                    // 再送待ちも無いなら、Reliable Size までのデータはすべて
                    // ACK 済みであり、Reliable Size を超えるデータは
                    // `trim_retransmit_for_reliable_size` で解放済みのため、
                    // `send_offset` は必ず Reliable Size 以上になる。将来この
                    // 不変条件が崩れたときに終端状態へ誤遷移しないように残す。
                    if send_buf.send_offset() < reliable {
                        return;
                    }
                } else if !send_buf.is_fin_acked() {
                    // FIN 経路では FIN 自体が ACK 済みであることを確認する。
                    return;
                }
                Some(SendState::DataRecvd)
            }
            Some(SendState::ResetSent) => {
                // RESET_STREAM / RESET_STREAM_AT の ACK が確認できるまで遷移
                // しない。ロスト判定だけでは Reset Recvd にならない
                // (RFC 9000 Section 3.1)。
                if !stream.reset_at_frame_acked {
                    return;
                }
                Some(SendState::ResetRecvd)
            }
            _ => None,
        };
        let Some(next_state) = next_state else {
            return;
        };
        stream.send_state = Some(next_state);
        if let Some(status) = &stream.send_stop_status {
            status.record_finished();
        }
        // 終端状態では現在のリセット情報を送り直さないため、送信待ちの印も
        // 落とす。送信キューに残っているフレームは下の
        // `discard_pending_reset_frames` で破棄する (RFC 9000 Section 3.3)。
        stream.reset_at_frame_queued = false;
        // 通常は ACK による trim や RESET_STREAM の trim で解放済みである。
        // ここでの解放は、終端状態へ遷移した以上は保持データを残さないための
        // 防御であり、GC まで送信データを保持しないことを保証する
        // (RFC 9000 Section 3.1, Section 13.3)。
        if let Some(send_buf) = stream.send_buf.as_mut() {
            send_buf.release_all();
        }
        self.refresh_send_indexes(stream_id);
        // 終端状態では RESET_STREAM / RESET_STREAM_AT を送信してはならない
        // (RFC 9000 Section 3.3)。ロスト再送で積まれた未送信のリセットも
        // ここで破棄する。
        self.discard_pending_reset_frames(stream_id);
        // 送信側も終端したため、受信側が終端済みなら回収候補へ積む。
        self.mark_finished_candidate(stream_id);
    }

    /// 指定ストリームの未送信リセットフレームを送信キューから取り除く
    ///
    /// 終端状態へ遷移した後はリセットを再送しない (RFC 9000 Section 3.3)。
    /// 予約済みで実送信前のフレームは `send_queued_count` が残るため、
    /// 呼び出し側は予約が無いことを確認してからこのメソッドを呼ぶ。
    fn discard_pending_reset_frames(&mut self, stream_id: u64) {
        self.pending_frames.retain(|frame| match frame {
            frame::Frame::ResetStream(reset) => reset.stream_id.as_u64() != stream_id,
            frame::Frame::ResetStreamAt(reset) => reset.stream_id.as_u64() != stream_id,
            _ => true,
        });
    }

    /// ロストした RESET_STREAM_AT を、現在の Reliable Size で再キューする
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 4: ロストした
    /// RESET_STREAM_AT は Data Recvd / Reset Recvd へ遷移済みでない限り
    /// 再送しなければならない (MUST)。Section 5.2: 再送する情報は送信時の
    /// ものではなく、現在の最小 Reliable Size を持つフレームのものでなければ
    /// ならない (MUST)。送信キューに既にフレームがある場合は、それが現在の
    /// 情報を運ぶため重複して積まない。
    pub fn requeue_reset_stream_at(
        &mut self,
        stream_id: u64,
    ) -> Option<frame::reset_stream_at::ResetStreamAt> {
        let stream = self.streams.get_mut(&stream_id)?;
        // DataSent 以外 (DataRecvd / ResetSent / ResetRecvd) では再送しない
        if stream.send_state != Some(SendState::DataSent) {
            return None;
        }
        if stream.reset_at_frame_queued {
            return None;
        }
        let reliable_size = stream.reset_at_reliable_size?;
        let error_code = stream.reset_at_error_code?;
        let final_size = stream.reset_at_final_size?;
        // 再送したフレームが ACK されるまで Data Recvd へ遷移させない
        stream.reset_at_frame_queued = true;
        stream.reset_at_frame_acked = false;
        Some(frame::reset_stream_at::ResetStreamAt {
            stream_id: VarInt::new(stream_id).expect("value fits in 62-bit varint"),
            application_protocol_error_code: VarInt::new(error_code)
                .expect("value fits in 62-bit varint"),
            final_size: VarInt::new(final_size).expect("value fits in 62-bit varint"),
            reliable_size: VarInt::new(reliable_size).expect("value fits in 62-bit varint"),
        })
    }

    /// 送信可能な STREAM フレームをペイロードバッファに書き込む
    ///
    /// 再送データを通常データより優先する。
    /// 各ストリームの SendBuffer から未送信データを取得し、
    /// ストリームレベル・接続レベルのフロー制御を考慮して
    /// STREAM フレームとしてエンコードする。
    /// 返り値は SentPacket 記録用のフレーム情報リスト。
    ///
    /// この関数は再送パス選択を行わない経路 (0-RTT など) 用である。
    /// 1-RTT の再送は `next_retransmit` と `write_retransmit_frame` を使い、
    /// 選択した送信パスの PMTU に合わせて再分割する。
    pub fn write_stream_frames(
        &mut self,
        payload: &mut Vec<u8>,
        max_payload: usize,
    ) -> Vec<StreamFrameOut> {
        let mut result = Vec::new();

        // 再送待ちのストリーム ID を先に収集する
        let retransmit_ids: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&id, stream)| {
                let send_buf = stream.send_buf.as_ref()?;
                if send_buf.has_pending_retransmit() {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();

        // 再送データを優先して書き込む
        for stream_id in retransmit_ids {
            let Some(stream) = self.streams.get(&stream_id) else {
                continue;
            };
            let Some(send_buf) = stream.send_buf.as_ref() else {
                continue;
            };
            let Some(info) = send_buf.pending_retransmit_info() else {
                continue;
            };
            let target = RetxTarget { stream_id, info };
            if let Some(out) = self.write_retransmit_frame(payload, max_payload, &target) {
                result.push(out);
            }
        }

        // 通常の未送信データを書き込む
        result.extend(self.write_new_data_frames(payload, max_payload));
        result
    }

    /// 未送信の STREAM データをペイロードバッファに書き込む
    ///
    /// 接続レベルのフロー制御 (RFC 9000 Section 4.1) は `send()` で
    /// `send_data_total` を増やすときに既に適用済みなので、ここでは
    /// ストリームレベルのバジェットのみチェックする。接続レベルのチェックを
    /// ここでも行うと、`send()` が `send_max_data` 一杯までバッファに書き込んだ
    /// 直後、`write_new_data_frames` 側で `conn_budget == 0` となり、
    /// バッファに滞留したデータが一切フレーム化されない不具合が生じる。
    pub fn write_new_data_frames(
        &mut self,
        payload: &mut Vec<u8>,
        max_payload: usize,
    ) -> Vec<StreamFrameOut> {
        let mut result = Vec::new();

        // 直前に出力した ID より大きい範囲を先に走査し、必要なときだけ
        // 先頭へ折り返す。直前の ID が索引から消えていても、同じ順に巡回できる。
        // フレーム化が済むまで索引を更新しないことで、各 ID を最大 1 回だけ調べる。
        let after_last = self
            .last_new_data_stream
            .map_or(Bound::Unbounded, Bound::Excluded);
        let mut stream_ids = self
            .unsent_streams
            .range((after_last, Bound::Unbounded))
            .chain(
                self.last_new_data_stream
                    .into_iter()
                    .flat_map(|last| self.unsent_streams.range(..=last)),
            );

        // フレーム型に 1 バイト、ID・オフセット・長さに最大 8 バイトずつ残す。
        let data_limit = max_payload.saturating_sub(25);
        loop {
            let max_data_len = data_limit.saturating_sub(payload.len());
            if max_data_len == 0 {
                break;
            }
            let Some(&stream_id) = stream_ids.next() else {
                break;
            };

            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };
            if !stream_allows_unsent_data(stream) {
                continue;
            }
            let Some(send_buf) = stream.send_buf.as_mut() else {
                continue;
            };

            // 接続レベルのバジェットは `send()` 側で消費済みなので再チェックしない。
            let stream_budget = stream.send_max_data.saturating_sub(send_buf.send_offset());
            let mut max_len = max_data_len.min(stream_budget as usize);
            if let Some(reliable) = stream.reset_at_reliable_size {
                // Reliable Size を超えるデータを送らない
                // (draft-ietf-quic-reliable-stream-reset-11 Section 5)
                let reliable_remaining = reliable.saturating_sub(send_buf.send_offset());
                max_len = max_len.min(reliable_remaining as usize);
            }

            let Some((offset, data, fin)) = send_buf.pending_data(max_len) else {
                continue;
            };
            // RESET_STREAM_AT は Final Size を運ぶため、FIN は送らない
            let fin = fin && stream.reset_at_reliable_size.is_none();

            let data_len = data.len();

            let before_len = payload.len();
            frame::stream::encode_stream_frame(
                payload,
                VarInt::new(stream_id).expect("value fits in 62-bit varint"),
                VarInt::new(offset).expect("value fits in 62-bit varint"),
                fin,
                data,
            );
            let encoded_len = payload.len() - before_len;

            if payload.len() > max_payload {
                payload.truncate(before_len);
                break;
            }

            send_buf.mark_sent(data_len, fin);

            if let Some(state) = stream.send_state {
                if state == SendState::Ready && (data_len > 0 || fin) {
                    stream.send_state = Some(SendState::Send);
                }
                if fin && stream.send_state == Some(SendState::Send) {
                    stream.send_state = Some(SendState::DataSent);
                }
            }
            result.push(StreamFrameOut {
                stream_id,
                offset,
                length: data_len,
                fin,
                encoded_len,
                // 未送信データの初回送信なので再送回数は 0
                retransmission_count: 0,
            });
        }

        if let Some(last) = result.last() {
            // 書き出せたストリームだけが変化した。索引の走査後に反映し、
            // パケットへ入らなかった候補からは次の送信機会を奪わない。
            self.last_new_data_stream = Some(last.stream_id);
            for frame in &result {
                self.update_send_indexes(frame.stream_id);
            }
            #[cfg(debug_assertions)]
            self.debug_assert_send_indexes();
        }

        result
    }

    /// リセットフレームが現在のフロー制御上限に収まるかを判定する
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 4:
    /// 「受信側が広告したそのストリームの最大ストリームデータ値を超える、
    /// または受信側の最大データ制限に違反する RESET_STREAM_AT を送っては
    /// ならない (MUST NOT)。したがって送信側は、ストリームまたは接続レベルの
    /// フロー制御クレジットが十分になるまで RESET_STREAM_AT の送信を延期する
    /// 必要がある場合がある」。
    ///
    /// 0-RTT 拒否後に確定した peer transport parameter が記憶値より小さい場合、
    /// 送信キューに残っているリセットフレームが上限を超えることがある。
    /// その場合は false を返し、クレジットが増えるまで送信を延期する。
    /// 送信待ちフレームがフロー制御で送れないリセットフレームだけか
    ///
    /// `pending_frames` が空でない場合に、送信可能なフレームが 1 つも
    /// 残っていないかを判定する。リセット以外のフレームはフロー制御の
    /// 対象外として送信可能と扱う。
    pub fn pending_frames_flow_control_blocked(&self) -> bool {
        !self.pending_frames.is_empty()
            && self
                .pending_frames
                .iter()
                .all(|frame| !self.reset_frame_fits_flow_control(frame))
    }

    pub fn reset_frame_fits_flow_control(&self, frame: &frame::Frame) -> bool {
        let (stream_id, final_size) = match frame {
            frame::Frame::ResetStream(reset) => {
                (reset.stream_id.as_u64(), reset.final_size.as_u64())
            }
            frame::Frame::ResetStreamAt(reset) => {
                (reset.stream_id.as_u64(), reset.final_size.as_u64())
            }
            // リセット以外のフレームは対象外
            _ => return true,
        };
        let Some(stream) = self.streams.get(&stream_id) else {
            return true;
        };
        // RFC 9000 Section 19.10: ストリームの Final Size はストリーム上限に収まること
        if final_size > stream.send_max_data {
            return false;
        }
        // RFC 9000 Section 19.9: 全ストリームの Final Size の合計は接続上限を
        // 超えてはならない。書込済みバイトはすべて将来の Final Size として
        // 計上されるため、書込総量で保守的に判定する。
        self.send_data_total <= self.send_max_data
    }

    /// 送信待ちの RESET_STREAM_AT を RESET_STREAM に降格する
    ///
    /// draft-ietf-quic-reliable-stream-reset-11 Section 3:
    /// 「ピアが reset_stream_at を広告していない場合は RESET_STREAM_AT を
    /// 送ってはならない (MUST NOT)」。0-RTT では前回セッションの広告を
    /// 記憶してフレームをキューするため、確定した今回の peer transport
    /// parameter が未広告だった場合にこのメソッドで置き換える。
    /// RESET_STREAM は Reliable Size 0 相当であり、リセット自体は伝わる。
    ///
    /// 戻り値は降格したストリーム数。
    pub fn demote_unsupported_reset_stream_at(&mut self) -> usize {
        let stream_ids: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream.send_state == Some(SendState::DataSent)
                    && stream.reset_at_reliable_size.is_some()
            })
            .map(|(&stream_id, _)| stream_id)
            .collect();
        if stream_ids.is_empty() {
            return 0;
        }
        // 送信キューに残っている RESET_STREAM_AT を除去する
        self.pending_frames.retain(|frame| {
            !matches!(
                frame,
                frame::Frame::ResetStreamAt(rsa) if stream_ids.contains(&rsa.stream_id.as_u64())
            )
        });
        let mut demoted = 0;
        for stream_id in stream_ids {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };
            let Some(final_size) = stream.reset_at_final_size else {
                continue;
            };
            let error_code = stream.reset_at_error_code.unwrap_or(0);
            stream.send_state = Some(SendState::ResetSent);
            if let Some(status) = &stream.send_stop_status {
                status.record_finished();
            }
            stream.reset_at_reliable_size = Some(0);
            stream.reset_at_frame_queued = false;
            stream.reset_at_frame_acked = false;
            if let Some(send_buf) = stream.send_buf.as_mut() {
                send_buf.trim_retransmit_for_reliable_size(0);
            }
            self.refresh_send_indexes(stream_id);
            self.pending_frames.push_back(frame::Frame::ResetStream(
                frame::reset_stream::ResetStream {
                    stream_id: VarInt::new(stream_id).expect("value fits in 62-bit varint"),
                    application_protocol_error_code: VarInt::new(error_code)
                        .expect("value fits in 62-bit varint"),
                    final_size: VarInt::new(final_size).expect("value fits in 62-bit varint"),
                },
            ));
            demoted += 1;
        }
        demoted
    }

    /// ストリームを取得する
    pub fn get_stream(&self, stream_id: u64) -> Option<&Stream> {
        self.streams.get(&stream_id)
    }
}

/// 再送対象の STREAM データ
///
/// 再送キューから取り出した 1 件分の再送情報。送信パス選択ポリシーは
/// `info.meta` の元パス・ロスト理由を使って送信パスを決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetxTarget {
    /// ストリーム ID
    pub stream_id: u64,
    /// 再送対象の情報
    pub info: RetransmitInfo,
}

/// STREAM フレーム送信結果 (SentPacket 記録用)
#[derive(Debug, Clone)]
pub struct StreamFrameOut {
    /// ストリーム ID
    pub stream_id: u64,
    /// データオフセット
    pub offset: u64,
    /// データ長
    pub length: usize,
    /// FIN フラグ
    pub fin: bool,
    /// エンコード後のフレームサイズ
    pub encoded_len: usize,
    /// このフレームをこれまでに再送した回数 (初回送信は 0)
    pub retransmission_count: u32,
}
