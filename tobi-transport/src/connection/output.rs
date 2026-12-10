// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! 1-RTT の未送信内容と、実出力時のパケット化・ACK の同梱・送信会計。

use super::*;
use crate::stream::state::SendState;

/// 暗号化済み出力に、1-RTT と PN 空間を共有するパケットが含まれるか調べる。
///
/// RFC 9000 Section 12.2: Initial の後ろへ coalesce した 0-RTT も確認する。
/// ヘッダー保護で変わらない Length だけを使い、フレームや鍵には触れない。
pub(super) fn has_application_data(mut datagram: &[u8]) -> bool {
    while let Some(first) = datagram.first() {
        if !header::is_long_header(*first) {
            return true;
        }
        let Ok(long) = LongHeader::decode(datagram) else {
            return false;
        };
        match long.packet_type {
            LongPacketType::ZeroRtt => return true,
            LongPacketType::Initial | LongPacketType::Handshake => {}
            _ => return false,
        }
        let mut offset = long.header_len;
        if long.packet_type == LongPacketType::Initial {
            let Ok((token_len, used)) = VarInt::decode(&datagram[offset..]) else {
                return false;
            };
            let Ok(token_len) = usize::try_from(token_len.as_u64()) else {
                return false;
            };
            let Some(end) = offset
                .checked_add(used)
                .and_then(|value| value.checked_add(token_len))
            else {
                return false;
            };
            if end > datagram.len() {
                return false;
            }
            offset = end;
        }
        let Ok((length, used)) = VarInt::decode(&datagram[offset..]) else {
            return false;
        };
        let Ok(length) = usize::try_from(length.as_u64()) else {
            return false;
        };
        let Some(end) = offset
            .checked_add(used)
            .and_then(|value| value.checked_add(length))
        else {
            return false;
        };
        if end > datagram.len() {
            return false;
        }
        datagram = &datagram[end..];
        // Initial の最低サイズを満たすための、パケット外側の 0 埋めは終了とする。
        if datagram.iter().all(|byte| *byte == 0) {
            return false;
        }
    }
    false
}

/// CID と PN が出力待ちの間に変わっても収まるように確保する最大長。
pub(super) const MAX_ONE_RTT_OVERHEAD: usize = 1 + 20 + 4 + 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OneRttPurpose {
    Regular,
    PathChallenge { data: [u8; 8], generation: u64 },
    PathResponse { data: [u8; 8] },
    PathResponses { data: Vec<[u8; 8]> },
    Pto,
    Pmtu,
}

/// 冗長スケジューラーが送る STREAM の複製を、送信前の陳腐化判定に使うメタデータ
#[derive(Clone, Copy, Debug)]
pub(super) struct DuplicateStreamInfo {
    pub(super) stream_id: u64,
}

/// PN、CID、鍵をまだ割り当てていない送信内容。
pub(super) struct PendingOneRtt {
    pub(super) path_id: PathId,
    pub(super) payload: Vec<u8>,
    pub(super) frames: Vec<SentFrameInfo>,
    pub(super) ack_eliciting: bool,
    pub(super) min_size: usize,
    pub(super) remote_addr: Option<std::net::SocketAddr>,
    pub(super) local_addr: Option<std::net::SocketAddr>,
    /// パスの送信先 CID ではなく、この送信だけで使う DCID
    ///
    /// 4-tuple 移行の検証パケットは、移行先の宛先アドレスへ送るため、パスが
    /// 現在使っている CID ではなく移行候補の CID を DCID にしなければならない
    /// (RFC 9000 Section 9.5)。`None` の場合は `Connection::path_dcid` が返す
    /// パスの送信先 CID を使う。
    pub(super) dcid_override: Option<ConnectionId>,
    pub(super) purpose: OneRttPurpose,
    /// ACK Delay に実際の出力待ち時間を加えるための基準時刻
    pub(super) prepared_at: Timestamp,
    /// 予約を譲った本文は保持し、新しい通常データの生成だけを止める。
    pub(super) reserved: bool,
    /// この出力が運ぶ冗長複製 STREAM のメタデータ
    ///
    /// 複製は `SentFrameInfo::Other` で追跡されストリーム ID を持たないため、
    /// `stream_id` を持たせて payload を decode し直さずに終端状態を判定できるようにする。
    pub(super) duplicate_stream: Option<DuplicateStreamInfo>,
    /// この出力に含まれる PATH_ABANDON のうち、ピアの PATH_ABANDON への応答である Path ID
    ///
    /// ローカル起点の PATH_ABANDON やロスト再送と区別するために持つ。応答を
    /// 暗号化して出力パケットを確定した時点で、未送信集合から送信確定集合へ
    /// 移す。取り消したときの戻し先は [`Connection::restore_unsent_one_rtt`] を
    /// 参照する。
    pub(super) path_abandon_replies: Vec<PathId>,
}

impl PendingOneRtt {
    /// 現在の本文に ACK を追加同梱しない場合のパケット長の上界を返す。
    ///
    /// `one_rtt_size_for_payload_len` は PN と本文の合計を最低 4 バイトにする。
    /// PN は最大 4 バイトなので、ヘッダー保護用の PADDING を含めた合計も
    /// 本文長 + 4 バイト以下となる。
    fn reserved_size(&self) -> u64 {
        let minimum = if matches!(
            &self.purpose,
            OneRttPurpose::PathChallenge { .. }
                | OneRttPurpose::PathResponse { .. }
                | OneRttPurpose::PathResponses { .. }
        ) {
            1200
        } else {
            self.min_size
        };
        (self.payload.len() + MAX_ONE_RTT_OVERHEAD).max(minimum) as u64
    }

    /// PATH_ABANDON を含むか調べる。
    fn has_path_abandon(&self) -> bool {
        self.frames
            .iter()
            .any(|info| matches!(info, SentFrameInfo::PathAbandon { .. }))
    }
}

/// 1-RTT のパケットに同梱する ACK / PATH_ACK
///
/// RFC 9000 Section 13.2 / Section 13.2.1: パケットを送るときは、まだ送って
/// いない ACK を同じパケットに載せる (SHOULD)。
///
/// ACK の内容は、パケットを送信キューから取り出す時点で `AckTracker::peek_ack`
/// から作る。まだ ACK を送っていないという状態は、パケットを暗号化してキュー
/// から外した後に `AckTracker::mark_ack_sent` で消す。作る時点で状態を消さない
/// 理由は 2 つある。
///
/// - 収まるかどうかを試す間は、載せないと決めた ACK の状態を変えられない。
/// - パケットの組み立ては、送らずに戻ることがある (DCID が無い、パケット番号を
///   使い切った、暗号化に失敗した)。その場合に状態を消していると、ACK が
///   どのパケットにも載らないまま、送った扱いになる。
pub(super) struct BundledAck {
    /// 確認応答する path ID
    ack_path_id: PathId,
    /// ACK 返送パスの選択 (`AckPathPolicy`) が、このパケットを送るパスを選んだか
    ///
    /// 偽の場合は、PATH_RESPONSE か、検証中のパスの PATH_CHALLENGE のパケットに、
    /// 同じ path ID の ACK を載せている (RFC 10069 Section 3.1)。ACK 返送パスの
    /// 選択の結果ではないので、ACK 返送パスの記録を変えない。
    selected_by_policy: bool,
    /// 符号化したフレーム
    payload: Vec<u8>,
    /// 送信済みの記録
    frame_info: SentFrameInfo,
}

/// まだ ACK を送っていない path ID と、その ACK を返送するパスの組
pub(super) struct AckRoute {
    /// 確認応答する path ID
    ack_path_id: PathId,
    /// ACK 返送パスの選択 (`AckPathPolicy`) が選んだ、ACK を返送するパス
    ///
    /// 確認済み PMTU が 1,200 バイト以上のパスが無い場合は `None` である
    /// (RFC 9000 Section 14.2)。ACK 専用パケットも同梱も積まない。
    send_path_id: Option<PathId>,
}

/// RFC 9000 Section 3.3 に従い、終了済みの送信側へデータを追加しない。
///
/// reliable-stream-reset-11 Section 5.3 の DataSent では、Reliable Size までの
/// 配信を継続する必要がある。仕様の状態定義が変わる場合は、この判定も見直す。
fn stream_data_is_obsolete(streams: &StreamManager, stream_id: u64) -> bool {
    !matches!(
        streams
            .get_stream(stream_id)
            .and_then(|stream| stream.send_state),
        Some(SendState::Ready | SendState::Send | SendState::DataSent)
    )
}

impl<F: CongestionControlFactory, S: SchedulerFactory, P: PathControllerFactory>
    Connection<F, S, P>
{
    /// 送出準備に失敗した接続を終了し、未出力の所有を解放する。
    ///
    /// RFC 9001 Section 6.6: 鍵を更新できない使用上限では、使い切った鍵で
    /// CONNECTION_CLOSE を暗号化せず、以後の通常出力を止める。
    pub(super) fn close_on_output_error(&mut self, error: &Error) {
        if self.state == ConnectionState::Closed {
            return;
        }
        self.state = ConnectionState::Closed;
        self.discard_one_rtt_outputs(false);
        self.output_queue
            .retain(|output| !matches!(output, QueuedOutput::Datagram(_)));
        let code = match error {
            Error::Protocol { code, .. } => *code,
            _ => tobi_core::error::TransportErrorCode::INTERNAL_ERROR,
        };
        self.push_event(ConnectionEvent::ConnectionClosed {
            error_code: code.as_u64(),
            reason: error.to_string().into_bytes(),
            kind: ConnectionCloseKind::Internal,
        });
    }

    /// 通常データの生成で使える枠。未出力分は bytes in flight に入れない。
    pub(super) fn one_rtt_generation_budget(&self, path_id: PathId) -> u64 {
        let Some(path) = self.paths.get(path_id) else {
            return 0;
        };
        if self
            .one_rtt_outputs
            .iter()
            .any(|pending| pending.path_id == path_id && pending.ack_eliciting && !pending.reserved)
        {
            return 0;
        }
        let reserved = self
            .one_rtt_outputs
            .iter()
            .filter(|pending| {
                pending.path_id == path_id && pending.ack_eliciting && pending.reserved
            })
            .fold(0u64, |total, pending| {
                total.saturating_add(pending.reserved_size())
            });
        path.congestion.available_window().saturating_sub(reserved)
    }

    /// プローブの予約を優先するが、先に準備したデータの本文は捨てない。
    pub(super) fn queue_one_rtt(&mut self, pending: PendingOneRtt) {
        if self.emit_tracking && !self.emit_used_paths.contains(&pending.path_id) {
            self.emit_used_paths.push(pending.path_id);
        }
        if matches!(&pending.purpose, OneRttPurpose::PathChallenge { .. }) {
            self.one_rtt_outputs.retain(|old| {
                old.path_id != pending.path_id
                    || !matches!(old.purpose, OneRttPurpose::PathChallenge { .. })
            });
            for old in &mut self.one_rtt_outputs {
                if old.path_id == pending.path_id && old.ack_eliciting {
                    old.reserved = false;
                }
            }
        }
        self.one_rtt_outputs.push_back(pending);
    }

    /// 指定パスの移行候補 CID を使う未出力のパケットを破棄する
    ///
    /// 移行を取り消した後、候補 CID を DCID にした検証パケットを送ってはならない
    /// (RFC 9000 Section 5.1.2 / Section 9.5)。未出力の予約を残すと、通常データの
    /// 生成枠を塞いで RETIRE などの制御フレームの送信を妨げるため、ここで破棄する。
    /// 予約したストリームの所有も解放する。
    pub(super) fn discard_pending_migration_outputs(&mut self, path_id: PathId) {
        let mut retained = VecDeque::new();
        while let Some(pending) = self.one_rtt_outputs.pop_front() {
            if pending.path_id == path_id && pending.dcid_override.is_some() {
                for info in &pending.frames {
                    if let Some(stream_id) = sent_frame_stream_id(info) {
                        self.streams.release_queued_frame(stream_id);
                    }
                }
                continue;
            }
            retained.push_back(pending);
        }
        self.one_rtt_outputs = retained;
    }

    /// 閉鎖する接続の予約と検証履歴を破棄する。
    pub(super) fn discard_one_rtt_outputs(&mut self, keep_final_abandon: bool) {
        let mut retained = VecDeque::new();
        while let Some(pending) = self.one_rtt_outputs.pop_front() {
            if keep_final_abandon
                && pending
                    .frames
                    .iter()
                    .any(|info| matches!(info, SentFrameInfo::PathAbandon { .. }))
            {
                retained.push_back(pending);
                continue;
            }
            for info in &pending.frames {
                if let Some(stream_id) = sent_frame_stream_id(info) {
                    self.streams.release_queued_frame(stream_id);
                }
            }
        }
        self.one_rtt_outputs = retained;
        for path in self.paths.all_paths_mut() {
            path.validation.restart();
        }
        if !keep_final_abandon {
            self.pending_abandon_completion.clear();
        }
    }

    /// パスが使えなくなった未送信内容を、実送信のロストとは区別して戻す。
    ///
    /// 捨てた送信待ちの出力に ACK / PATH_ACK があり、その ACK を送る前の状態へ
    /// 戻した場合に `true` を返す ([`Self::restore_unsent_one_rtt`] を参照)。
    ///
    /// `true` を返した場合、戻した ACK のためのタイマーは設定されない。次に
    /// `emit_packets` が呼ばれるか、ACK 返送パスの選択が選ぶパスで ack-eliciting な
    /// パケットを取り出すまで、ACK が出る保証は無い。それを待てない呼び出し元は、
    /// `emit_1rtt_path_acks` を呼ぶ。
    pub(super) fn cancel_one_rtt_path(&mut self, path_id: PathId) -> Result<bool, Error> {
        let mut retained = VecDeque::new();
        let mut ack_restored = false;
        while let Some(pending) = self.one_rtt_outputs.pop_front() {
            if pending.path_id != path_id {
                retained.push_back(pending);
                continue;
            }
            ack_restored |= self.restore_unsent_one_rtt(pending)?;
        }
        self.one_rtt_outputs = retained;
        if let Some(path) = self.paths.get_mut(path_id) {
            path.validation.restart();
        }
        Ok(ack_restored)
    }

    /// 新しいチャレンジを受ける前に、未出力の応答を上限付きキューへ戻す。
    ///
    /// 生成前と生成後に別々のキューを持つ間も、両方を合計した保持量を
    /// MAX_PENDING_RESPONSES に収める。実送信済みの応答は戻さない。
    pub(super) fn requeue_unsent_path_responses(&mut self, path_id: PathId) {
        let Some(path) = self.paths.get(path_id) else {
            return;
        };
        let default_addrs = (path.remote_addr, path.local_addr);
        let mut responses = Vec::new();
        self.one_rtt_outputs.retain(|pending| {
            if pending.path_id == path_id
                && let OneRttPurpose::PathResponse { data } = &pending.purpose
            {
                responses.push(tobi_core::path::validation::PendingPathResponse {
                    data: *data,
                    remote_addr: pending.remote_addr.unwrap_or(default_addrs.0),
                    local_addr: pending.local_addr.unwrap_or(default_addrs.1),
                    // 再投入した応答の拡張判定は、パスの現在の 4-tuple と同じ宛先
                    // なら実出力時の増幅枠で行うため、ここではデータグラム長を
                    // 引き継がない。異なる宛先への応答は拡張なしで送る (保守的)。
                    datagram_len: 0,
                });
                false
            } else if pending.path_id == path_id
                && let OneRttPurpose::PathResponses { data } = &pending.purpose
            {
                for data in data {
                    responses.push(tobi_core::path::validation::PendingPathResponse {
                        data: *data,
                        remote_addr: pending.remote_addr.unwrap_or(default_addrs.0),
                        local_addr: pending.local_addr.unwrap_or(default_addrs.1),
                        datagram_len: 0,
                    });
                }
                false
            } else {
                true
            }
        });
        let path = self.paths.get_mut(path_id).expect("response path exists");
        for response in responses.into_iter().rev() {
            path.validation.requeue_pending_response(response);
        }
    }

    /// 送らずに捨てる送信待ちの出力の中身を戻す
    ///
    /// STREAM は再送キューへ、CRYPTO は `crypto_retransmit_1rtt` へ、再送が必要な
    /// 制御フレームは送信待ち (`pending_frames`) へ戻す。
    ///
    /// ACK / PATH_ACK は、フレームを送信待ちへ戻さない。代わりに、そのフレームが
    /// 確認応答していたパスの `AckTracker` を、ACK を送る前の状態へ戻す
    /// ([`AckTracker::restore_unsent_ack`])。戻した ACK は、後の送信機会に作り直される。
    /// ACK 返送パスの選択が選んだパスで、ACK だけのパケットか、ほかのパケットへの
    /// 同梱で出る。廃棄されたパスの分は、最後の PATH_ACK でも出る。
    ///
    /// どれかの `AckTracker` を戻した場合に `true` を返す。
    fn restore_unsent_one_rtt(&mut self, pending: PendingOneRtt) -> Result<bool, Error> {
        // 取り消した出力に未確定の PATH_ABANDON 応答が含まれる場合は、未送信
        // 集合へ戻す。送信確定集合からは外し、送っていない応答を送信済みとして
        // 扱わない。戻した応答は、この後の送信機会か最終出力で送る。
        for reply_path_id in &pending.path_abandon_replies {
            self.unsent_path_abandon_replies.insert(*reply_path_id);
            self.sent_path_abandon_replies.remove(reply_path_id);
        }
        // 取り消した予約を解放し、STREAM データは再送キューへ戻す。
        // 同じフレームに複数の種類が混ざるため、終端遷移の対象は
        // ストリーム ID を集めてから処理する。
        let mut stream_ids = Vec::new();
        for info in &pending.frames {
            if let Some(stream_id) = sent_frame_stream_id(info) {
                self.streams.release_queued_frame(stream_id);
                stream_ids.push(stream_id);
            }
            if let SentFrameInfo::Stream {
                stream_id,
                offset,
                length,
                fin,
                retransmission_count,
            } = info
            {
                // この出力はまだ実送信していない。既存の再送キューへ戻す経路を
                // 再利用するためロスト理由は仮に TimeThreshold とするが、
                // パケットの送信統計やロスト統計には計上されない。
                self.streams.mark_lost(
                    *stream_id,
                    *offset,
                    *length,
                    *fin,
                    RetxMeta {
                        original_path: pending.path_id,
                        loss_reason: LossReason::TimeThreshold,
                        retransmission_count: *retransmission_count,
                    },
                );
            }
        }
        let mut ack_restored = false;
        let mut remaining = pending.payload.as_slice();
        while !remaining.is_empty() {
            let (frame, consumed) = Frame::decode(remaining)?;
            remaining = &remaining[consumed..];
            match frame {
                Frame::Stream(_)
                | Frame::Datagram(_)
                | Frame::Padding(_)
                | Frame::Ping(_)
                | Frame::PathChallenge(_)
                | Frame::PathResponse(_)
                // この通知にはパス ID がなく、別パスへ戻すと観測対象が変わる。
                | Frame::ObservedAddress(_) => {}
                // ACK を作った時点で、まだ ACK を送っていないという状態を消している。
                // 戻さないと、捨てた ACK が確認応答していたパケットは、同じパスで次に
                // ack-eliciting なパケットを受け取るまで確認応答されない
                // (RFC 9000 Section 13.2.1: ack-eliciting なパケットは max_ack_delay
                // 以内に確認応答しなければならない (MUST)。RFC 10069 Section 3.4.3:
                // 廃棄したパスで受け取った未確認応答のパケットの PATH_ACK を、速やかに
                // 送る (SHOULD))。どちらの RFC も将来改訂されうる。
                //
                // RFC 10069 Section 2.3: multipath で使う ACK フレームは、path ID 0 の
                // パケットを確認応答する。
                Frame::Ack(_) | Frame::AckReceiveTimestamps(_) => {
                    ack_restored |= self.restore_unsent_ack_for_path(PathId::INITIAL);
                }
                Frame::PathAck(ack) => {
                    ack_restored |= self.restore_unsent_ack_for_path(PathId(ack.path_id));
                }
                Frame::PathAckReceiveTimestamps(ack) => {
                    ack_restored |= self.restore_unsent_ack_for_path(PathId(ack.path_id));
                }
                Frame::Crypto(crypto) => self
                    .crypto_retransmit_1rtt
                    .push_back((crypto.offset.as_u64(), crypto.data)),
                frame => self.streams.pending_frames.push_back(frame),
            }
        }
        // 予約の解放と再送キューへの復元が終わったストリームは、ACK 済み
        // 範囲しか残っていない場合に終端状態へ遷移できる
        // (RFC 9000 Section 3.1, Section 13.3)。終端状態なら再キューした
        // リセットフレームは遷移時に破棄される。
        for stream_id in stream_ids {
            self.streams.try_transition_send_terminal(stream_id);
        }
        Ok(ack_restored)
    }

    /// 送らずに捨てた ACK が確認応答していたパスの `AckTracker` を、その ACK を送る
    /// 前の状態へ戻す
    ///
    /// パスが既に無い場合は、何もせずに `false` を返す。
    pub(super) fn restore_unsent_ack_for_path(&mut self, ack_path_id: PathId) -> bool {
        self.paths
            .get_mut(ack_path_id)
            .is_some_and(|path| path.ack_tracker.restore_unsent_ack())
    }

    /// 生成済みの通常出力が実送信時のパス PMTU に収まらないかを返す
    ///
    /// RFC 8899 Section 3: PMTU probe 以外のデータグラムを現在の PLPMTU より
    /// 大きく送ってはならない (MUST NOT)。RFC 9000 Section 14.2 は probe 以外を
    /// 最大データグラムサイズに収めることを SHOULD とし、probe は現在値より
    /// 大きいデータグラムであること、その送り方を Section 14.4 に定める。
    /// RFC 10069 Section 5.8 はパスごとの最大データグラム
    /// サイズの扱いに注意することを求める。Section 5.6 は、より小さい MTU の
    /// パスへ再送する場合に STREAM フレームを小さく送り直すことがあることを
    /// 述べる。
    ///
    /// したがって PMTU probe は対象外とする。通常出力は、収まらない場合に
    /// 種別ごとに処理する (STREAM は取り消して再分割、DATAGRAM は破棄、
    /// ACK 専用は縮小)。
    /// PATH_CHALLENGE / PATH_RESPONSE は増幅制限が許す場合に 1200 バイトへ
    /// 拡張するが、PMTU の下限も 1200 バイトであるため通常はこの判定に
    /// 掛からない。
    fn pending_exceeds_pmtu(&self, pending: &PendingOneRtt) -> bool {
        if matches!(&pending.purpose, OneRttPurpose::Pmtu) {
            return false;
        }
        let Some(path) = self.paths.get(pending.path_id) else {
            return false;
        };
        // 上界が収まる場合は厳密な CID / PN 長を求めなくてよい。上界を超えた
        // だけでは破棄せず、実際に送るヘッダー長で判定する。
        if pending.reserved_size() <= u64::from(path.pmtu) {
            return false;
        }
        self.one_rtt_size(pending)
            .is_some_and(|size| size > usize::from(path.pmtu))
    }

    /// 未出力パケットの送信先パスが、そのパケットを送信できるかを返す
    ///
    /// RFC 9000 Section 14.2: 確認済み PMTU が 1,200 バイト未満の経路では、
    /// PMTU プローブと `CONNECTION_CLOSE` を含むパケット以外を送ってはならない。
    /// PMTU プローブは常に送信でき、それ以外は `Path::can_send_path_validation`
    /// (Abandoning / Abandoned でなく、確認済み PMTU が 1,200 バイト以上) を
    /// 満たすパスだけで送る。
    ///
    /// 通常データの新規送信先はデータスケジューラーが `can_send_normal`
    /// (`Active` かつ 1,200 バイト以上) で選ぶ。ここで `can_send_normal` を
    /// 使わないのは、生成済みの出力が検証に移ったパスへ残る場合 (4-tuple 移行の
    /// 検証など) に、従来どおり小さいパケットを送れるようにするためである。
    /// 確認済み PMTU が 1,200 バイト未満のパスでは、生成済みの出力も送らない
    /// (RFC 9000 Section 14.2)。
    fn pending_path_can_send(&self, pending: &PendingOneRtt) -> bool {
        let Some(path) = self.paths.get(pending.path_id) else {
            return false;
        };
        // パスを廃棄する最後の PATH_ABANDON は、送信先のパスが `Abandoning` でも
        // 送る。ただし 1,200 バイト未満のパスでは送らない (RFC 9000 Section 14.2)。
        matches!(&pending.purpose, OneRttPurpose::Pmtu)
            || path.can_send_path_validation()
            || (path.pmtu >= tobi_core::path::mtu::BASE_MTU && pending.has_path_abandon())
    }

    /// ACK 専用の出力待ちを PMTU に収まる大きさへ縮小する
    ///
    /// RFC 9000 Section 13.2.1: ack-eliciting パケットには max_ack_delay 以内に
    /// ACK を送らなければならない (MUST)。RFC 8899 Section 3: probe 以外を現在の
    /// PLPMTU より大きく送ってはならない (MUST NOT)。ACK 専用の出力は、捨てて
    /// 作り直しても同じ範囲を載せた同じ大きさの ACK になるため、両立させるには
    /// ACK を小さく符号化し直す必要がある。
    ///
    /// 受信タイムスタンプを落とし、それでも収まらなければ古い ACK レンジから
    /// 削る (RFC 9000 Section 13.2.3 の ACK レンジ制限と同じ扱い)。
    fn shrink_ack_pending_for_pmtu(&mut self, index: usize) -> Result<bool, Error> {
        let ack_only = matches!(
            self.one_rtt_outputs[index].frames.as_slice(),
            [SentFrameInfo::Ack { .. }] | [SentFrameInfo::PathAck]
        );
        if !ack_only {
            return Ok(false);
        }
        let path_id = self.one_rtt_outputs[index].path_id;
        let Some(path) = self.paths.get(path_id) else {
            return Ok(false);
        };
        // 確認済み PMTU が 1,200 バイト未満のパスでは ACK を縮めて送らない
        // (RFC 9000 Section 14.2)。ACK は通常送信可能なパスが現れるまで保持する。
        if !path.can_send_normal() {
            return Ok(false);
        }
        let pmtu = usize::from(path.pmtu);
        let mut frame = match Frame::decode(&self.one_rtt_outputs[index].payload) {
            Ok((frame, _)) => frame,
            Err(_) => return Ok(false),
        };
        // 受信タイムスタンプは ACK の送達に必須ではないため最初に落とす。
        frame = match frame {
            Frame::AckReceiveTimestamps(receive) => Frame::Ack(receive.ack),
            Frame::PathAckReceiveTimestamps(receive) => Frame::PathAck(frame::path_ack::PathAck {
                path_id: receive.path_id,
                largest_acknowledged: receive.ack.largest_acknowledged,
                ack_delay: receive.ack.ack_delay,
                first_ack_range: receive.ack.first_ack_range,
                ack_ranges: receive.ack.ack_ranges,
                ecn_counts: receive.ack.ecn_counts,
            }),
            frame => frame,
        };
        loop {
            let mut payload = Vec::new();
            frame.encode(&mut payload);
            // `one_rtt_size` は本文の長さだけで決まるため、符号化した長さで判定する。
            let payload_len = payload.len();
            let fits = self
                .one_rtt_size_for_payload_len(&self.one_rtt_outputs[index], payload_len)
                .is_some_and(|size| size <= pmtu);
            if fits {
                let pending = &mut self.one_rtt_outputs[index];
                pending.payload = payload;
                // 受信タイムスタンプ付き ACK を plain ACK / PATH_ACK へ変換した
                // 場合、ACK 専用パケットとして扱い続ける (RFC 9000 Section 12.4:
                // ACK は ack-eliciting ではない)。
                pending.ack_eliciting = false;
                return Ok(true);
            }
            // 古い ACK レンジを 1 つ削って再試行する。最小構成でも収まらない
            // 場合は false を返し、通常の取り消し経路に委ねる。
            let ranges = match &mut frame {
                Frame::Ack(ack) => &mut ack.ack_ranges,
                Frame::PathAck(ack) => &mut ack.ack_ranges,
                _ => return Ok(false),
            };
            if ranges.pop().is_none() {
                return Ok(false);
            }
        }
    }

    /// 現在の宛先・CID・PN 長で必要なサイズを見積もる。
    fn one_rtt_size(&self, pending: &PendingOneRtt) -> Option<usize> {
        self.one_rtt_size_for_payload_len(pending, pending.payload.len())
    }

    /// 本文の長さを指定して必要なサイズを見積もる。
    ///
    /// 縮小処理と ACK を同梱するときの判定は、変えた後の本文の長さで判定する
    /// ため、キューの内容を差し替えずに済む。
    fn one_rtt_size_for_payload_len(
        &self,
        pending: &PendingOneRtt,
        payload_len: usize,
    ) -> Option<usize> {
        let path = self.paths.get(pending.path_id)?;
        // 移行の検証パケットはパスの送信先 CID ではなく候補 CID を使うため、
        // 実際に送る DCID でサイズを見積もる。
        let dcid = pending
            .dcid_override
            .clone()
            .or_else(|| self.path_dcid(pending.path_id))?;
        let pn_len = usize::from(number::encode_length(
            path.send_pn,
            path.sent_packets.largest_acked,
        ));
        let minimum = 1 + dcid.len() + pn_len + payload_len.max(4usize.saturating_sub(pn_len)) + 16;
        let padding = if matches!(&pending.purpose, OneRttPurpose::PathChallenge { .. }) {
            let remote = pending.remote_addr.unwrap_or(path.remote_addr);
            if self.send_datagram_blocked_to(1200, pending.path_id, remote) {
                0
            } else {
                1200
            }
        } else if matches!(
            pending.purpose,
            OneRttPurpose::PathResponse { .. } | OneRttPurpose::PathResponses { .. }
        ) {
            let remote = pending.remote_addr.unwrap_or(path.remote_addr);
            let local = pending.local_addr.unwrap_or(path.local_addr);
            if remote != path.remote_addr || local != path.local_addr {
                // パスの現在の 4-tuple と異なる応答先 (移行の probe への応答など)
                // も、実際に送る時点の残り増幅予算で拡張の可否を決める。
                if self.send_datagram_blocked_to(1200, pending.path_id, remote)
                    || self.path_response_min_datagram_size(pending.path_id, remote, local, 0) == 0
                {
                    0
                } else {
                    1200
                }
            } else {
                // 応答ごとに実出力時の増幅枠を確認する。最初の応答以外も
                // RFC 9000 Section 8.2.2 に従い、許される限り拡張する。
                if self.send_datagram_blocked_to(1200, pending.path_id, remote)
                    || self.path_response_min_datagram_size(pending.path_id, remote, local, 0) == 0
                {
                    0
                } else {
                    1200
                }
            }
        } else {
            pending.min_size
        };
        Some(minimum.max(padding))
    }

    /// 指定した大きさのデータグラムを、今は出せないかを返す (pacing を除く)
    ///
    /// 増幅制限、検証中のパスの大きさの上限、輻輳ウィンドウを確かめる。
    /// PMTU は確かめない (取り出す前の点検と、ACK を同梱するときの判定で扱う)。
    ///
    /// `pending` のパスが無い場合は panic する。呼び出し側は、先に
    /// `one_rtt_size` でこのパケットの大きさを求めておく。大きさを求められる
    /// のは、パスがある場合だけである。
    fn one_rtt_size_blocked(&self, pending: &PendingOneRtt, size: usize) -> bool {
        let path_id = pending.path_id;
        let path = self
            .paths
            .get(path_id)
            .expect("path of a sized 1-RTT output exists");
        let remote = pending.remote_addr.unwrap_or(path.remote_addr);
        if self.send_datagram_blocked_to(size as u64, path_id, remote) {
            return true;
        }
        // 最小 MTU を確認する間は、旧 PMTU で作った大きい本文を保持する。
        // 1,200 バイト以内の応答・制御・データは増幅枠と cwnd の範囲で進める。
        if path.state == PathState::Validating
            && size > 1200
            && !matches!(&pending.purpose, OneRttPurpose::PathChallenge { .. })
            && !pending
                .frames
                .iter()
                .any(|info| matches!(info, SentFrameInfo::PathAbandon { .. }))
        {
            return true;
        }
        // 予約は生成数の上限であり、送信可否は現在の実際の窓だけで決める。
        //
        // 経路検証の PATH_CHALLENGE は輻輳制御の窓で止めない。旧 4-tuple へ
        // 送ったパケットがすべて失われた状態で NAT リバインディングが起きると、
        // 未確認の送信で窓が埋まったまま PATH_CHALLENGE を送れず、検証
        // タイマーだけが満了して旧アドレスへ戻る。その結果、ピアからの
        // 新しい経路のパケットも ACK できず、転送が再開しない。
        // RFC 9000 Section 9.4 は経路検証の probe を輻輳制御の例外に
        // できるとしている。
        let congestion_exempt = matches!(
            pending.purpose,
            OneRttPurpose::Pto | OneRttPurpose::PathChallenge { .. }
        );
        pending.ack_eliciting
            && !congestion_exempt
            && size as u64 > path.congestion.available_window()
    }

    /// サーバーが、ピアのアドレス検証の済んでいない preferred_address から
    /// 送るパスかを返す
    ///
    /// RFC 9000 Section 9.6.2: サーバーは、preferred_address でクライアントの
    /// non-probing packet を受け取り、かつ新しいパスの検証が済むまで、
    /// non-probing packet を元のアドレスから送る (MUST)。パスのローカルアドレスが
    /// preferred_address になるのは、そこで non-probing packet を受け取った後
    /// なので、ここではローカルアドレスの一致と、アドレス検証が済んでいるかを見る。
    fn sends_from_unvalidated_preferred_address(&self, path_id: PathId) -> bool {
        let Some(path) = self.paths.get(path_id) else {
            return false;
        };
        self.role == Role::Server
            && !path.address_validated
            && self
                .local_params
                .preferred_address
                .as_ref()
                .is_some_and(|address| match path.local_addr {
                    std::net::SocketAddr::V4(local) => {
                        local.ip().octets() == address.ipv4_address
                            && local.port() == address.ipv4_port
                    }
                    std::net::SocketAddr::V6(local) => {
                        local.ip().octets() == address.ipv6_address
                            && local.port() == address.ipv6_port
                    }
                })
    }

    /// まだ ACK を送っていない path ID と、その ACK を返送するパスの組を返す
    ///
    /// path ID の小さい順に返す。返送するパスは、ACK だけのパケットを送る
    /// `emit_1rtt_path_acks` と同じ `select_ack_send_path` で決める。同梱する ACK が、
    /// ACK だけのパケットと同じパスで返るようにするためである (RFC 10069
    /// Section 5.4: ACK を一貫して同じパスで送る場合に RTT の推定がよく働く)。
    ///
    /// `AckPathPolicy::select_ack_path` には状態を持つ方針がある。1 個のパケットに
    /// 載せる ACK を決める間と、1 回の `emit_1rtt_data` で ACK の分を空ける間は、
    /// この関数を 1 回だけ呼んで結果を使い回し、途中で返送するパスが変わらない
    /// ようにする。
    pub(super) fn select_pending_ack_routes(&mut self) -> Vec<AckRoute> {
        let mut ack_path_ids: Vec<PathId> = self
            .paths
            .all_paths()
            .filter(|path| path.ack_tracker.needs_ack())
            .map(|path| path.id)
            .collect();
        if ack_path_ids.is_empty() {
            return Vec::new();
        }
        ack_path_ids.sort_unstable();
        let metrics = self.paths.collect_metrics();
        ack_path_ids
            .into_iter()
            .map(|ack_path_id| AckRoute {
                ack_path_id,
                send_path_id: self.select_ack_send_path(&metrics, ack_path_id),
            })
            .collect()
    }

    /// 送信キューのパケットが、ACK を同梱してよいパケットかを返す
    ///
    /// 次のパケットには同梱しない。
    ///
    /// - ack-eliciting でないパケット (ACK だけのパケットなど)。RFC 9000
    ///   Section 13.2.1 が ACK を載せるよう求めるのは、ほかのフレームを送る
    ///   パケットである。ACK だけのパケットどうしを 1 個にまとめることは、
    ///   ここでは行わない。
    /// - PMTU プローブ。意図して PMTU より大きくしたパケットで、落ちやすい
    ///   (RFC 9000 Section 14.4)。載せた ACK が一緒に落ちると、ピアが確認応答を
    ///   受け取るのが、次の ACK を送るときまで遅れる。
    /// - 送信に使う 4-tuple か DCID が、パスの今の値と違うパケット (移行の候補の
    ///   4-tuple で送る PATH_CHALLENGE と、受け取った 4-tuple へ返す
    ///   PATH_RESPONSE)。RFC 9000 Section 9.1 は PATH_CHALLENGE / PATH_RESPONSE /
    ///   NEW_CONNECTION_ID / PADDING だけのパケットを probing packet とする。
    ///   ACK を載せると non-probing packet になる。
    ///   - 自分のアドレスが違う場合。ピアは、新しいアドレスから届いた
    ///     non-probing packet を、そのアドレスへの移行として扱う (Section 9.3)。
    ///     サーバーが preferred_address から送る場合は、Section 9.6.2 が、
    ///     パスの検証が済むまで non-probing packet を元のアドレスから送るよう
    ///     求める (MUST)。
    ///   - ピアのアドレスが違う場合。その宛先は、ピアがプローブしただけで、
    ///     まだ移行していないアドレスである。端点が送信先のアドレスを変える
    ///     のは、ピアの non-probing packet に応じてだけなので (Section 9.3)、
    ///     応答以外のフレームをそこへ送らない。
    ///
    ///   RFC 10069 Section 3.1.2 は、使用中の path ID のパケットの 4-tuple が
    ///   今の値と違う場合を、この移行として扱うよう求める。
    /// - 検証の済んでいない preferred_address から出すパケット
    ///   (RFC 9000 Section 9.6.2)。
    /// - 接続を閉じている間のパケット。RFC 9000 Section 10.2.1: closing 状態の
    ///   端点が送るのは、CONNECTION_CLOSE を含むパケットである。
    fn can_bundle_ack(&self, pending: &PendingOneRtt) -> bool {
        if !pending.ack_eliciting || pending.purpose == OneRttPurpose::Pmtu {
            return false;
        }
        if !matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Handshaking
        ) {
            return false;
        }
        let Some(path) = self.paths.get(pending.path_id) else {
            return false;
        };
        if pending
            .remote_addr
            .is_some_and(|addr| addr != path.remote_addr)
            || pending
                .local_addr
                .is_some_and(|addr| addr != path.local_addr)
        {
            return false;
        }
        if let Some(cid) = &pending.dcid_override
            && self.path_dcid(pending.path_id).as_ref() != Some(cid)
        {
            return false;
        }
        !self.sends_from_unvalidated_preferred_address(pending.path_id)
    }

    /// 状態を変えずに、指定した path ID の ACK / PATH_ACK を組み立てる
    ///
    /// まだ ACK を送っていない ack-eliciting なパケットが無ければ `None` を返す。
    /// `with_timestamps` が真で、受信タイムスタンプの拡張
    /// (draft-ietf-quic-receive-ts-03。draft であり、将来変更される可能性が
    /// ある) で載せる時刻がある場合は、受信タイムスタンプを付けたフレームにする。
    fn peek_ack_frame(
        &self,
        ack_path_id: PathId,
        with_timestamps: bool,
        now: Timestamp,
    ) -> Option<(Vec<u8>, SentFrameInfo)> {
        let path = self.paths.get(ack_path_id)?;
        if !path.ack_tracker.needs_ack() {
            return None;
        }
        // RFC 9000 Section 13.2.5: ACK Delay は、パケットを取り出す今の時刻から作る。
        let ack_delay = ack_delay_field(&path.ack_tracker, now, self.local_ack_delay_exponent());
        let ack = path.ack_tracker.peek_ack(ack_delay)?;
        let timestamps = if with_timestamps {
            receive_timestamps_for_ack(self.peer_receive_timestamps, &path.ack_tracker, &ack)
        } else {
            None
        };
        Some(self.encode_ack_frame(ack_path_id, ack, timestamps))
    }

    /// 送信キューのパケットに同梱する ACK を選び、同梱した後の大きさを返す
    ///
    /// `routes` は `select_pending_ack_routes` の結果、`base_size` は ACK を載せない
    /// 場合の大きさである。次のどちらかに当たる path ID の ACK を、path ID の
    /// 小さい順に、収まる分だけ選ぶ。
    ///
    /// - ACK 返送パスの選択が、このパケットを送るパスを選ぶ path ID。
    /// - パケットが PATH_RESPONSE か、検証中のパスの PATH_CHALLENGE の場合の、
    ///   パケットを送るパスと同じ path ID。RFC 10069 Section 3.1: "it can be
    ///   beneficial to bundle a PATH_ACK frame with the PATH_RESPONSE frame during
    ///   path validation." Section 3.1.1 の例 (Figure 4) では、PATH_RESPONSE と
    ///   PATH_CHALLENGE を運ぶパケットに PATH_ACK が載っている。検証中のパスは
    ///   ACK 返送パスの選択の候補にならないので、これが無いと、そのパスで
    ///   受け取ったパケットの ACK がそのパスに載らない。検証の済んだパスの
    ///   PATH_RESPONSE にも載せるのは、RFC 9000 Section 9.3.3 が、使用中のパスで
    ///   PATH_CHALLENGE を受け取った端点に non-probing packet での応答を勧める
    ///   ためである (SHOULD)。検証の済んだパスへ送る PATH_CHALLENGE (待機パスの
    ///   疎通の確認など) は、ACK 返送パスの選択に従う。検証の済んだパスは
    ///   選択の候補になるので、選択に従っても ACK を返せる。選択と違うパスで
    ///   返すと、同じ path ID の ACK が続けて別々のパスを通り、ピアが測る RTT の
    ///   サンプルが大きく揺れうる (RFC 10069 Section 5.4)。
    ///
    /// 大きさ (PMTU、増幅制限、検証中のパスの上限、輻輳ウィンドウ) は、ACK を
    /// 載せた後の大きさで判定する。収まらない場合は受信タイムスタンプを付けずに
    /// 試し、それでも収まらなければ、その ACK を載せない。ACK の範囲は削らず、
    /// 受信タイムスタンプの数も減らさない (全部を付けるか、付けないかである)。
    /// 載せなかった ACK は、ACK だけのパケットで出る。
    ///
    /// 検証中のパスでは、ACK を載せた後の大きさが 1,200 バイトを超える場合は
    /// 載せない。経路が運べると決まっている大きさ (RFC 9000 Section 14 の
    /// 1,200 バイト) より大きいデータグラムが届くことを、まだ確かめていない
    /// ためである (Section 8.2.1)。`one_rtt_size_blocked` の検証中のパスの上限は、
    /// PATH_CHALLENGE と PATH_ABANDON のパケットを例外にしている。ここでは、
    /// その例外のパケットにも上限を掛ける。
    ///
    /// `pending` のパスが無い場合は panic する (`one_rtt_size_blocked` と同じ
    /// 前提である)。
    fn select_bundled_acks(
        &self,
        pending: &PendingOneRtt,
        routes: &[AckRoute],
        base_size: usize,
        now: Timestamp,
    ) -> (Vec<BundledAck>, usize) {
        let mut bundled: Vec<BundledAck> = Vec::new();
        let mut size = base_size;
        let path = self
            .paths
            .get(pending.path_id)
            .expect("path of a sized 1-RTT output exists");
        let validating = path.state == PathState::Validating;
        let size_limit = if validating {
            usize::from(path.pmtu).min(1200)
        } else {
            usize::from(path.pmtu)
        };
        let carries_own_path_ack = match &pending.purpose {
            OneRttPurpose::PathResponse { .. } | OneRttPurpose::PathResponses { .. } => true,
            OneRttPurpose::PathChallenge { .. } => validating,
            _ => false,
        };
        let mut bundled_len = 0;
        for route in routes {
            let ack_path_id = route.ack_path_id;
            let selected_by_policy = route.send_path_id == Some(pending.path_id);
            let own_path_ack = carries_own_path_ack && ack_path_id == pending.path_id;
            if !selected_by_policy && !own_path_ack {
                continue;
            }
            // 受信タイムスタンプを付けたフレームから試す。載せる時刻が無い場合は
            // 2 回とも同じフレームになり、結果は変わらない。
            let fitting = [true, false].into_iter().find_map(|with_timestamps| {
                let (payload, frame_info) =
                    self.peek_ack_frame(ack_path_id, with_timestamps, now)?;
                let payload_len = pending.payload.len() + bundled_len + payload.len();
                let candidate = self.one_rtt_size_for_payload_len(pending, payload_len)?;
                (candidate <= size_limit && !self.one_rtt_size_blocked(pending, candidate))
                    .then_some((payload, frame_info, candidate))
            });
            if let Some((payload, frame_info, candidate)) = fitting {
                bundled_len += payload.len();
                size = candidate;
                bundled.push(BundledAck {
                    ack_path_id,
                    selected_by_policy,
                    payload,
                    frame_info,
                });
            }
        }
        (bundled, size)
    }

    /// 指定したパスへ次に送るパケットに同梱する候補の ACK の、符号化した長さを返す
    ///
    /// パケットを組み立てる側が、ACK の分を空けておくために使う。`routes` は
    /// `select_pending_ack_routes` の結果である。
    ///
    /// 返すのは、ACK 返送パスの選択が `send_path_id` を選んだ ACK を、受信
    /// タイムスタンプを付けて全部載せた場合の長さである。実際に同梱する ACK
    /// (`select_bundled_acks`) は、パケットに収まる分だけなので、これより短い
    /// ことがある。パス検証のパケットに選択によらず載せる ACK と、同梱しない
    /// パケット (`can_bundle_ack`) は見ない。この関数を使う `emit_1rtt_data` が
    /// 組み立てるのは、パス検証のパケットではない。同梱しないパケットに当たる
    /// 場合 (検証の済んでいない preferred_address から出すパケットなど) は、
    /// ACK が載らないのに空けることになり、載せるデータが ACK の長さだけ減る。
    pub(super) fn ack_reserve_len(
        &self,
        send_path_id: PathId,
        routes: &[AckRoute],
        now: Timestamp,
    ) -> usize {
        routes
            .iter()
            .filter(|route| route.send_path_id == Some(send_path_id))
            .filter_map(|route| self.peek_ack_frame(route.ack_path_id, true, now))
            .map(|(payload, _)| payload.len())
            .sum()
    }

    /// ACK を同梱したパケットを、暗号化してキューから外した後の処理を行う
    ///
    /// まだ ACK を送っていないという状態を消し、ACK だけのパケットを送った
    /// 場合と同じ後処理を行う。`send_path_id` は、ACK を載せたパケットを送る
    /// パスである。
    ///
    /// 確認応答する path ID のパスが無い場合は panic する。同梱する ACK は、同じ
    /// `poll_one_rtt_output` の中で、そのパスの `AckTracker` から作っている。
    fn commit_bundled_ack(&mut self, ack: &BundledAck, send_path_id: PathId) {
        let was_pending = self
            .paths
            .get_mut(ack.ack_path_id)
            .expect("path of a bundled ACK exists")
            .ack_tracker
            .mark_ack_sent();
        debug_assert!(was_pending, "bundled ACK was pending when it was selected");
        if ack.selected_by_policy {
            self.record_ack_send_path(ack.ack_path_id, send_path_id);
        }
        self.clear_ack_delay_timer_after_ack(ack.ack_path_id);
    }

    fn one_rtt_pending_valid(&self, pending: &PendingOneRtt) -> bool {
        let Some(path) = self.paths.get(pending.path_id) else {
            return false;
        };
        let open_connection = matches!(
            self.state,
            ConnectionState::Connected | ConnectionState::Handshaking
        );
        // 接続を閉じるとき、またはパスを廃棄するときだけ、例外として送れる
        // PATH_ABANDON が入っているかを調べる。
        if !open_connection
            && (self.state != ConnectionState::Closing
                || self.closing_packet.is_some()
                || self.pending_abandon_completion.is_empty())
        {
            return false;
        }
        if (!open_connection || matches!(path.state, PathState::Abandoning | PathState::Abandoned))
            && !pending.has_path_abandon()
        {
            return false;
        }
        // 移行候補の CID を送信直前に点検する。候補が退役したり、移行が取り消され
        // た後に、退役済み CID や別用途へ切り替わった CID を DCID にしたパケットを
        // 送ってはならない (RFC 9000 Section 5.1.2 / Section 9.5)。候補 CID を
        // 使えるのは、送信先の 4-tuple が現在の移行候補の 4-tuple と一致する
        // 場合だけである。abort 後に残った古い PATH_RESPONSE や、別の宛先へ
        // 再開した移行の古い出力を、新しい候補の CID で送らない。
        if let Some(cid) = &pending.dcid_override {
            let remote_addr = pending.remote_addr.unwrap_or(path.remote_addr);
            let local_addr = pending.local_addr.unwrap_or(path.local_addr);
            let candidate_dcid =
                self.migration_candidate_dcid_for(pending.path_id, remote_addr, local_addr);
            if candidate_dcid.as_ref() != Some(cid)
                || !self.is_active_peer_cid(pending.path_id, cid)
            {
                return false;
            }
        }
        if let OneRttPurpose::PathChallenge { data, generation } = pending.purpose {
            return path.validation.is_challenge_queued(&data, generation);
        }
        true
    }

    /// 待機中に変更された送信状態と制御情報を実送信時の状態へ合わせる。
    ///
    /// pending のメタデータ点検だけを行い、payload は再構築しない。
    /// PATH_STATUS と ACK_FREQUENCY の古い新規通知のメタデータを除去し
    /// (RFC 10069 Section 4.3 / draft-ietf-quic-ack-frequency-14 Section 4)、
    /// 陳腐化した STREAM の予約を解放する。冗長複製 STREAM は
    /// `SentFrameInfo::Other` で追跡されるため、陳腐化したときに対応する
    /// `Other` を除去する。`ResetStreamAt` は現在の Reliable Size を
    /// 運ぶフレームを再送する必要があるため (reliable-stream-reset-11
    /// Section 5.2)、状態が変わっていれば payload の再構築を要求する。
    ///
    /// 戻り値は (メタデータを変更したか, payload の再構築が必要か)。
    /// メタデータを変更した場合は必ず dirty になるため、呼び出し側は
    /// dirty のときだけ `refresh_queued_frames` を呼ぶこと。
    pub(super) fn check_queued_frames_metadata(&mut self, index: usize) -> (bool, bool) {
        let pending = &mut self.one_rtt_outputs[index];
        let mut changed = false;
        let mut needs_reset_stream_at = false;
        let mut remove = Vec::new();
        for (position, info) in pending.frames.iter().enumerate() {
            match info {
                SentFrameInfo::Stream { stream_id, .. }
                    if stream_data_is_obsolete(&self.streams, *stream_id) =>
                {
                    remove.push((position, Some(*stream_id)));
                }
                SentFrameInfo::StreamDataBlocked { stream_id }
                    if stream_data_is_obsolete(&self.streams, *stream_id) =>
                {
                    remove.push((position, None));
                }
                SentFrameInfo::PathStatus {
                    path_id,
                    sequence_number,
                    ..
                } => {
                    let obsolete = self.paths.get(PathId(*path_id)).is_none_or(|path| {
                        *sequence_number < path.status_seq_send.saturating_sub(1)
                    });
                    if obsolete {
                        remove.push((position, None));
                    }
                }
                SentFrameInfo::AckFrequency {
                    sequence_number, ..
                } if *sequence_number
                    < self.ack_frequency_next_sequence_number.saturating_sub(1) =>
                {
                    remove.push((position, None));
                }
                SentFrameInfo::ResetStreamAt {
                    stream_id,
                    reliable_size,
                    ..
                } if !needs_reset_stream_at => {
                    // 予約の解放で変わるのは件数だけなので、送信状態と Reliable
                    // Size も同じ走査で点検できる。置換や除去は本文の再構築時に行う。
                    needs_reset_stream_at =
                        self.streams.get_stream(*stream_id).is_none_or(|stream| {
                            stream.send_state != Some(SendState::DataSent)
                                || stream.reset_at_reliable_size != Some(*reliable_size)
                        });
                }
                _ => {}
            }
        }
        for (position, stream_id) in remove.into_iter().rev() {
            pending.frames.remove(position);
            if let Some(stream_id) = stream_id {
                self.streams.release_queued_frame(stream_id);
            }
            changed = true;
        }
        // 複製 STREAM は単一フレームの pending なので、最初の `Other` がその
        // フレームのメタデータである。`emit_duplicate_stream_frame` がこの
        // 前提を保つ。
        if let Some(duplicate) = pending.duplicate_stream
            && stream_data_is_obsolete(&self.streams, duplicate.stream_id)
        {
            let duplicate_position = match pending.frames.as_slice() {
                [SentFrameInfo::Other] => Some(0),
                _ => None,
            };
            debug_assert!(
                duplicate_position.is_some(),
                "duplicate STREAM output must contain exactly one untracked frame"
            );
            if let Some(position) = duplicate_position {
                pending.frames.remove(position);
            }
            pending.duplicate_stream = None;
            changed = true;
        }
        let dirty = changed || needs_reset_stream_at;
        (changed, dirty)
    }

    /// 送信待ちの pending の payload を decode し直し、現在の状態に合わせて
    /// 陳腐化したフレームを除去・置換する。
    ///
    /// Reliable Size は増やさず (reliable-stream-reset-11 Section 5.2)、
    /// PATH_STATUS と ACK_FREQUENCY の古い新規通知を後から送らない
    /// (RFC 10069 Section 4.3 / draft-ietf-quic-ack-frequency-14 Section 4)。
    ///
    /// 戻り値は payload を変更したかどうか。payload のフレームを decode できない
    /// 場合は `Err` を返す。
    pub(super) fn refresh_queued_frames(&mut self, index: usize) -> Result<bool, Error> {
        let pending = &mut self.one_rtt_outputs[index];
        let mut rest = pending.payload.as_slice();
        let mut payload = Vec::new();
        let mut kept = Vec::new();
        let mut changed = false;
        while !rest.is_empty() {
            let (mut frame, consumed) = Frame::decode(rest)?;
            rest = &rest[consumed..];
            let obsolete = match &mut frame {
                Frame::Stream(stream) => {
                    let stream_id = stream.stream_id.as_u64();
                    let obsolete = stream_data_is_obsolete(&self.streams, stream_id);
                    if obsolete
                        && let Some(position) = pending.frames.iter().position(|info| {
                            matches!(info, SentFrameInfo::Stream { stream_id: id, offset, length, fin, .. }
                                if *id == stream_id && *offset == stream.offset.as_u64()
                                    && *length == stream.data.len() && *fin == stream.fin)
                        })
                    {
                        pending.frames.remove(position);
                        self.streams.release_queued_frame(stream_id);
                    }
                    // 冗長コピーは Other として追跡するため、所有メタデータの
                    // 有無にかかわらず、実際の STREAM 本文から終了状態を調べる。
                    obsolete
                }
                Frame::StreamDataBlocked(blocked) => {
                    stream_data_is_obsolete(&self.streams, blocked.stream_id.as_u64())
                }
                Frame::ResetStreamAt(reset) => {
                    let stream_id = reset.stream_id.as_u64();
                    let stream = self.streams.get_stream(stream_id);
                    let replacement = match stream.and_then(|stream| stream.send_state) {
                        Some(SendState::DataSent) => {
                            let stream = stream.expect("reset stream exists");
                            let previous = reset.reliable_size;
                            reset.reliable_size = VarInt::new(
                                stream.reset_at_reliable_size.expect("reliable size exists"),
                            )
                            .expect("reliable size fits in varint");
                            changed |= reset.reliable_size != previous;
                            Some(Frame::ResetStreamAt(*reset))
                        }
                        Some(SendState::ResetSent) => {
                            changed = true;
                            Some(Frame::ResetStream(frame::reset_stream::ResetStream {
                                stream_id: reset.stream_id,
                                application_protocol_error_code: reset
                                    .application_protocol_error_code,
                                final_size: reset.final_size,
                            }))
                        }
                        _ => None,
                    };
                    if let Some(replacement) = replacement {
                        // 同じストリームの複数の通知も、同じ現在値を記録する。
                        //
                        // `sent_frame_info_for_control` の送信パス引数は、
                        // OBSERVED_ADDRESS のようにフレーム自身が送信パスを
                        // 持たない制御フレームだけに使う。ここで置き換えるのは
                        // ResetStream / ResetStreamAt であり、どちらも送信パスに
                        // 依存しないため、`pending.path_id` は変換結果に影響しない。
                        for info in &mut pending.frames {
                            if matches!(info, SentFrameInfo::ResetStreamAt { stream_id: id, .. }
                                | SentFrameInfo::ResetStream { stream_id: id, .. } if *id == stream_id)
                            {
                                *info = sent_frame_info_for_control(&replacement, pending.path_id);
                            }
                        }
                        frame = replacement;
                        false
                    } else {
                        if let Some(position) = pending.frames.iter().position(|info| {
                            matches!(info, SentFrameInfo::ResetStreamAt { stream_id: id, .. } if *id == stream_id)
                        }) {
                            pending.frames.remove(position);
                            self.streams.release_queued_frame(stream_id);
                        }
                        true
                    }
                }
                Frame::PathStatusAvailable(status) => {
                    self.paths.get(PathId(status.path_id)).is_none_or(|path| {
                        status.path_status_sequence_number.as_u64()
                            < path.status_seq_send.saturating_sub(1)
                    })
                }
                Frame::PathStatusBackup(status) => {
                    self.paths.get(PathId(status.path_id)).is_none_or(|path| {
                        status.path_status_sequence_number.as_u64()
                            < path.status_seq_send.saturating_sub(1)
                    })
                }
                Frame::AckFrequency(frequency) => {
                    frequency.sequence_number.as_u64()
                        < self.ack_frequency_next_sequence_number.saturating_sub(1)
                }
                _ => false,
            };
            if obsolete {
                changed = true;
                // 同種の複数フレームを含む場合は、今回捨てる 1 件だけを外す。
                let position = pending.frames.iter().position(|info| match (&frame, info) {
                    (
                        Frame::PathStatusAvailable(status),
                        SentFrameInfo::PathStatus {
                            path_id,
                            status: value,
                            sequence_number,
                            ..
                        },
                    ) => {
                        status.path_id == *path_id
                            && *value == PathStatus::Available
                            && status.path_status_sequence_number.as_u64() == *sequence_number
                    }
                    (
                        Frame::PathStatusBackup(status),
                        SentFrameInfo::PathStatus {
                            path_id,
                            status: value,
                            sequence_number,
                            ..
                        },
                    ) => {
                        status.path_id == *path_id
                            && *value == PathStatus::Backup
                            && status.path_status_sequence_number.as_u64() == *sequence_number
                    }
                    (
                        Frame::AckFrequency(frequency),
                        SentFrameInfo::AckFrequency {
                            sequence_number, ..
                        },
                    ) => frequency.sequence_number.as_u64() == *sequence_number,
                    _ => false,
                });
                if let Some(position) = position {
                    pending.frames.remove(position);
                }
                continue;
            }
            frame.encode(&mut payload);
            kept.push(frame);
        }
        pending.payload = payload;
        pending.ack_eliciting = !frames_are_ack_only(&kept);
        Ok(changed)
    }

    /// ACK Delay は、生成後に出力を待った時間も含める (RFC 9000 Section 13.2.5)。
    ///
    /// ここで更新するのは 1-RTT のキューにある payload だけでよい。1-RTT の
    /// qlog は `prepare_one_rtt_output` が送信 payload をデコードして作るため、
    /// 1-RTT 空間の `SentFrameInfo::Ack` が持つ ACK Delay は qlog の入力に
    /// ならない (送信内容は payload を正とする)。一方、Initial / Handshake
    /// 空間の ACK Delay は `sent_frame_to_qlog` が読むが、それらはこの関数の
    /// 対象外である。
    fn refresh_queued_ack_delay(&mut self, index: usize, now: Timestamp) -> Result<(), Error> {
        // 指数の選択は ACK 生成と qlog 記録で共通のヘルパーに集約している。
        // `pending` を可変借用したまま self のメソッドを呼べないため先に求める。
        let ack_delay_exponent = self.local_ack_delay_exponent();
        let pending = &mut self.one_rtt_outputs[index];
        if pending.ack_eliciting || pending.prepared_at >= now {
            return Ok(());
        }
        let elapsed = now
            .saturating_duration_since(pending.prepared_at)
            .as_micros()
            >> ack_delay_exponent;
        let mut rest = pending.payload.as_slice();
        let mut payload = Vec::new();
        while !rest.is_empty() {
            let (mut frame, consumed) = Frame::decode(rest)?;
            rest = &rest[consumed..];
            let ack_delay = match &mut frame {
                Frame::Ack(ack) => Some(&mut ack.ack_delay),
                Frame::PathAck(ack) => Some(&mut ack.ack_delay),
                Frame::AckReceiveTimestamps(ack) => Some(&mut ack.ack.ack_delay),
                Frame::PathAckReceiveTimestamps(ack) => Some(&mut ack.ack.ack_delay),
                _ => None,
            };
            if let Some(delay) = ack_delay {
                *delay = VarInt::new(delay.as_u64().saturating_add(elapsed).min((1u64 << 62) - 1))
                    .expect("ACK delay fits in varint");
            }
            frame.encode(&mut payload);
        }
        pending.payload = payload;
        // 符号化単位未満の端数は次回へ残す。細かい poll でも待ち時間を失わない。
        pending.prepared_at =
            pending.prepared_at + Duration::from_micros(elapsed << ack_delay_exponent);
        Ok(())
    }

    /// 出力順を確定してから PN と現在の鍵を割り当てる。
    ///
    /// 取り出すパケットが ack-eliciting なら、まだ送っていない ACK を同梱する
    /// (`can_bundle_ack` と `select_bundled_acks` を参照)。
    pub(super) fn poll_one_rtt_output(
        &mut self,
        now: Timestamp,
    ) -> Result<Option<QueuedDatagram>, Error> {
        let first_challenge = loop {
            let mut changed = false;
            let mut index = 0;
            let mut first_challenge = None;
            while index < self.one_rtt_outputs.len() {
                let (metadata_changed, dirty) = self.check_queued_frames_metadata(index);
                changed |= metadata_changed;
                if dirty {
                    changed |= self.refresh_queued_frames(index)?;
                }
                self.refresh_queued_ack_delay(index, now)?;
                let empty_or_invalid = self.one_rtt_outputs[index].payload.is_empty()
                    || !self.one_rtt_pending_valid(&self.one_rtt_outputs[index]);
                // 送信先のパスが通常送信できない場合は、大きさに関係なく送らない
                // (RFC 9000 Section 14.2)。PATH_CHALLENGE / PATH_RESPONSE は
                // パス検証の可否で判定し、送れない間も保持して経路の回復後に送る。
                let purpose = &self.one_rtt_outputs[index].purpose;
                let is_challenge = matches!(purpose, OneRttPurpose::PathChallenge { .. });
                let keep_for_path_validation = is_challenge
                    || matches!(
                        purpose,
                        OneRttPurpose::PathResponse { .. } | OneRttPurpose::PathResponses { .. }
                    );
                let path_cannot_send =
                    !empty_or_invalid && !self.pending_path_can_send(&self.one_rtt_outputs[index]);
                let drop_for_path = path_cannot_send && !keep_for_path_validation;
                // ACK 専用の出力は、作り直しても同じ大きさになるため、PMTU に収まる
                // よう縮小する。縮小できない場合だけ通常の取り消し経路へ流す。
                let drop_for_pmtu = !empty_or_invalid
                    && !drop_for_path
                    && !keep_for_path_validation
                    && self.pending_exceeds_pmtu(&self.one_rtt_outputs[index])
                    && !self.shrink_ack_pending_for_pmtu(index)?;
                if empty_or_invalid || drop_for_path || drop_for_pmtu {
                    let pending = self
                        .one_rtt_outputs
                        .remove(index)
                        .expect("pending output exists");
                    changed = true;
                    // 接続終了時には再送先がない。パスだけの失効なら別パスへ戻す。
                    // 捨てた ACK は、`AckTracker` を送る前の状態へ戻す。戻したか
                    // どうかは使わない。ここで ACK だけのパケットを積み直すと、
                    // 積む先が廃棄中か廃棄済みの初期パスになる場合に、積んでは
                    // 捨てることを、このループの中で繰り返す。戻した ACK は、
                    // この後に選ぶパケットへの同梱か、次の送信機会で出る。
                    if self.state == ConnectionState::Connected {
                        self.restore_unsent_one_rtt(pending)?;
                    } else {
                        for info in &pending.frames {
                            if let Some(stream_id) = sent_frame_stream_id(info) {
                                self.streams.release_queued_frame(stream_id);
                            }
                        }
                        if let Some(path) = self.paths.get_mut(pending.path_id) {
                            path.validation.restart();
                        }
                    }
                } else {
                    if is_challenge {
                        first_challenge.get_or_insert(index);
                    }
                    index += 1;
                }
            }
            if !changed || self.state != ConnectionState::Connected || self.one_rtt_keys.is_none() {
                break first_challenge;
            }
            // 取り消した予約を待って、最新の制御情報が生成待ちに残り得る。
            // 空いた枠で再生成し、新しく取り出した古い情報も送信前に点検する。
            self.emit_1rtt_data(now)?;
            self.emit_1rtt_datagrams(now)?;
        };
        let end = self.one_rtt_outputs.len();
        let challenge_start = first_challenge.unwrap_or(end);
        // 4-tuple の変更直後は、PATH_CHALLENGE を最初のパケットにする。保留中の
        // PATH_CHALLENGE が無くなった場合は、他の出力を止め続けないよう解除する。
        if let Some(deferred) = self.defer_path_datagrams_until_challenge
            && !self
                .one_rtt_outputs
                .iter()
                .skip(challenge_start)
                .any(|pending| {
                    pending.path_id == deferred
                        && matches!(&pending.purpose, OneRttPurpose::PathChallenge { .. })
                })
        {
            self.defer_path_datagrams_until_challenge = None;
        }
        let deferred_path = self.defer_path_datagrams_until_challenge;
        // PATH_CHALLENGE が残るときだけ先に走査する。どちらの種類もキュー順を
        // 保ち、出力順のための一時配列とソートを作らない。
        let order = (challenge_start..end)
            .map(|index| (index, true))
            .chain((0..end).map(|index| (index, false)));
        for (index, want_challenge) in order {
            let pending = &self.one_rtt_outputs[index];
            let path_id = pending.path_id;
            let is_challenge = matches!(&pending.purpose, OneRttPurpose::PathChallenge { .. });
            if is_challenge != want_challenge {
                continue;
            }
            // 送信先のパスがこのパケットを送れない間は、そのまま保持して
            // 次の送信機会に回す。パス検証のパケットは経路の回復後に送る。
            if !self.pending_path_can_send(pending) {
                continue;
            }
            if deferred_path == Some(path_id) && !is_challenge {
                // PATH_CHALLENGE より先に ACK などを送らない。
                continue;
            }
            let Some(size) = self.one_rtt_size(pending) else {
                continue;
            };
            // RFC 9000 Section 9.6.2: サーバーの preferred_address からは、
            // ピアのアドレス検証が済むまで non-probing パケットを送らない。
            // PATH_CHALLENGE が pacing 待ちでも、ACK だけを先に通さない。
            if self.sends_from_unvalidated_preferred_address(path_id)
                && !matches!(
                    pending.purpose,
                    OneRttPurpose::PathChallenge { .. }
                        | OneRttPurpose::PathResponse { .. }
                        | OneRttPurpose::PathResponses { .. }
                )
            {
                continue;
            }
            if self.one_rtt_size_blocked(pending, size) {
                continue;
            }
            if pending.ack_eliciting {
                let burst = self
                    .one_rtt_bursts
                    .get(&path_id)
                    .filter(|(at, _)| *at == now)
                    .map_or(0, |(_, bytes)| *bytes);
                if self.pacing_blocked(path_id, now, burst) {
                    continue;
                }
            }
            // 取り出すパケットが決まった。まだ送っていない ACK を同梱する
            // (RFC 9000 Section 13.2 / Section 13.2.1 の SHOULD)。載せなかった ACK は、
            // 後で取り出すパケットに載るか、ACK だけのパケットで出る。
            let (bundled, size) = if self.can_bundle_ack(&self.one_rtt_outputs[index]) {
                let routes = self.select_pending_ack_routes();
                self.select_bundled_acks(&self.one_rtt_outputs[index], &routes, size, now)
            } else {
                (Vec::new(), size)
            };
            let output = self.prepare_one_rtt_output(index, size, bundled, now)?;
            if is_challenge && deferred_path == Some(path_id) {
                // PATH_CHALLENGE を送信したので、保留していた出力を再開する。
                self.defer_path_datagrams_until_challenge = None;
            }
            return Ok(output);
        }
        Ok(None)
    }

    /// パケットに含まれる RETIRE が、そのパケットの DCID を退役させないかを返す
    ///
    /// RFC 9000 Section 19.16: RETIRE_CONNECTION_ID / PATH_RETIRE_CONNECTION_ID
    /// のシーケンス番号は、そのパケットの Destination Connection ID を指しては
    /// ならない (MUST NOT)。CID 選択の不整合を送信前に検出するための防御的な
    /// 検査であり、通常の経路では一致しない。
    ///
    /// DCID が有効なピア CID として登録されていない場合も、退役履歴の対応表から
    /// シーケンス番号を引く。送信先 CID の退役直後は、退役した CID がパスの現在の
    /// 送信先として残っていることがあり、その場合は有効な CID の集合だけを見ると
    /// RETIRE が DCID を指していることを検出できない。対応表は退役履歴と同じ上限を
    /// 持ち、上限を超えて捨てられた古い CID は引けない。CID を追跡できない場合は
    /// 対象外として送信を許可する。
    fn retires_packet_dcid(
        &self,
        path_id: PathId,
        dcid: &ConnectionId,
        frames: &[SentFrameInfo],
    ) -> bool {
        let dcid_sequence = self
            .peer_cid_entries
            .iter()
            .find(|entry| entry.path_id == path_id && &entry.connection_id == dcid)
            .map(|entry| entry.sequence_number)
            .or_else(|| {
                self.retired_peer_cid_identities
                    .iter()
                    .find(|((retired_path_id, _), retired_cid)| {
                        *retired_path_id == path_id.0 && *retired_cid == dcid
                    })
                    .map(|((_, sequence_number), _)| *sequence_number)
            });
        let Some(dcid_sequence) = dcid_sequence else {
            return false;
        };
        frames.iter().any(|info| {
            matches!(
                info,
                SentFrameInfo::RetireConnectionId {
                    path_id: frame_path_id,
                    sequence_number,
                } if *frame_path_id == path_id.0 && *sequence_number == dcid_sequence
            )
        })
    }

    /// 選択済みの内容を暗号化し、同じ時点で回復・輻輳・観測へ登録する。
    ///
    /// `bundled` は、このパケットに同梱する ACK である。payload の先頭に置く。
    /// `size` は、同梱した後の大きさで渡す。
    ///
    /// payload は PN を取得した後に出力キューからローカルへ移動する。成功時は
    /// 出力キューの要素を削除し、失敗時は呼び出し元が接続を閉じて出力キューを
    /// 破棄する前提であり、移動済みの payload は復元しない。
    pub(super) fn prepare_one_rtt_output(
        &mut self,
        index: usize,
        size: usize,
        bundled: Vec<BundledAck>,
        now: Timestamp,
    ) -> Result<Option<QueuedDatagram>, Error> {
        self.check_aead_limits(now)?;
        // 後続で self を可変借用するため、送信内容から必要な値を先に取り出す。
        let (path_id, dcid_override, remote_addr_override, local_addr_override) = {
            let pending = &self.one_rtt_outputs[index];
            (
                pending.path_id,
                pending.dcid_override.clone(),
                pending.remote_addr,
                pending.local_addr,
            )
        };
        let Some(dcid) = dcid_override.clone().or_else(|| self.path_dcid(path_id)) else {
            return Ok(None);
        };
        // RFC 9000 Section 19.16: RETIRE_CONNECTION_ID / PATH_RETIRE_CONNECTION_ID
        // のシーケンス番号は、そのパケットの DCID を指してはならない (MUST NOT)。
        // CID の選択ロジックが壊れた場合に不正なパケットを送らないよう、
        // 送信直前に防御的に検査する。
        if self.retires_packet_dcid(path_id, &dcid, &self.one_rtt_outputs[index].frames) {
            return Err(Error::InvalidData(
                "RETIRE_CONNECTION_ID must not retire the packet's destination connection ID"
                    .into(),
            ));
        }
        let path = self.paths.get_mut(path_id).expect("selected path exists");
        let Some(pn) = path.next_pn() else {
            self.close_on_send_pn_limit();
            return Ok(None);
        };
        let pn_len = number::encode_length(pn, path.sent_packets.largest_acked);
        let remote_addr = remote_addr_override.unwrap_or(path.remote_addr);
        let local_addr = local_addr_override.unwrap_or(path.local_addr);
        // payload はこの送信で 1 回だけ使うため、出力キューからローカルへ移動する。
        // DCID の決定と PN の取得は済んでおり、この先の `?` はすべて `Err` を返して
        // 呼び出し元の close_on_output_error が接続を閉じ、出力キューを破棄する。
        // 空になった payload が再送に使われることはない。
        let mut payload = std::mem::take(&mut self.one_rtt_outputs[index].payload);
        // 同梱する ACK を payload の先頭に置く。受け取る側はフレームを並び順に
        // 処理するので、確認応答を反映してから残りのフレームを処理できる。
        // qlog の packet_sent は下で payload をデコードして作るので、その前に
        // 足す。まだ ACK を送っていないという状態を消すのは、暗号化が済んで
        // このパケットをキューから外す時点である (この先の暗号化が失敗すると、
        // パケットを送らずに戻るため)。
        if !bundled.is_empty() {
            // 移動した payload をそのまま連結し、暗号化前のコピーを 1 回にする。
            let ack_bytes = bundled.iter().map(|ack| ack.payload.len()).sum::<usize>();
            let mut with_acks = Vec::with_capacity(ack_bytes + payload.len());
            for ack in &bundled {
                with_acks.extend_from_slice(&ack.payload);
            }
            with_acks.append(&mut payload);
            payload = with_acks;
        }
        let mut packet = vec![ShortHeader::build_first_byte_with_quic_bit(
            false,
            self.key_phase,
            pn_len,
            self.send_quic_bit_zero(),
        )];
        packet.extend_from_slice(dcid.as_bytes());
        let pn_offset = packet.len();
        let mut pn_bytes = [0; 4];
        number::encode(pn, pn_len, &mut pn_bytes)?;
        packet.extend_from_slice(&pn_bytes[..usize::from(pn_len)]);
        // 暗号化と HP が成功するまでは、キューに所有情報 (送信記録と予約) を
        // 保持する。本文は PN 取得後にローカルへ移動済みで、この先の失敗は
        // 接続を閉じて出力キューを破棄する。
        // qlog: packet_sent (1-RTT)。ここでデコードする payload は PADDING を
        // 付与する前のフレーム列である (後段でサイズ調整のために追加する
        // PADDING は qlog の frames に記録しない)。
        // ACK / PATH_ACK の ACK Delay は送信側であるローカルの
        // ack_delay_exponent で ms に変換する (RFC 9000 Section 19.3)。
        let mut qlog_frames = Vec::new();
        if self.qlog_writer.is_some() {
            let ack_delay_exponent = self.local_ack_delay_exponent();
            let mut remaining = payload.as_slice();
            while !remaining.is_empty() {
                let (frame, consumed) = Frame::decode(remaining)?;
                qlog_frames.push(qlog::QlogFrame::from_frame(&frame, ack_delay_exponent));
                remaining = &remaining[consumed..];
            }
        }
        payload.resize(size.saturating_sub(packet.len() + 16).max(payload.len()), 0);
        let keys = self
            .one_rtt_keys
            .as_ref()
            .ok_or_else(|| Error::InvalidData("no 1-RTT keys".into()))?;
        let tag = keys
            .local_packet
            .encrypt_in_place_for_path(path_id.0, pn, &packet, &mut payload)
            .map_err(|_| Error::InvalidData("1-RTT encryption failed".into()))?;
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(tag.as_ref());
        apply_hp_rustls(&mut packet, pn_offset, pn_len, &*keys.local_header, false)?;
        // RFC 9000 Section 9.5: 送信先に使った CID は、その時点で使用済みとして
        // 記録する。候補選択時に予約として `used` を立てているが、暗号化と
        // ヘッダ保護が成功して実際に送る段階で改めて記録し、移行の検証パケットの
        // 送信有無を確定する。送信前に取り消した場合は候補 CID を未使用へ戻せる。
        // 併せて実際に送った 4-tuple を記録し、同じ 4-tuple への再試行だけを
        // 許可する (RFC 9000 Section 9.5)。
        self.record_peer_cid_send_target(path_id, &dcid, remote_addr, local_addr);
        if let Some(cid) = &dcid_override
            && let Some(migration) = self.pending_migrations.get_mut(&path_id)
            && &migration.candidate_peer_cid == cid
        {
            migration.candidate_probe_sent = true;
        }
        let mut pending = self
            .one_rtt_outputs
            .remove(index)
            .expect("prepared output exists");
        // パケットを暗号化して出力を確定した。この出力に含めた PATH_ABANDON の
        // 応答は送信済みとし、同じ Path ID の応答を最終出力で作り直さない。
        // 出力キューへ積むだけでは確定しないため、`queue_one_rtt` では移さない。
        for reply_path_id in &pending.path_abandon_replies {
            self.unsent_path_abandon_replies.remove(reply_path_id);
            self.sent_path_abandon_replies.insert(*reply_path_id);
        }
        // パケットを暗号化してキューから外した。同梱した ACK について、まだ ACK を
        // 送っていないという状態を消し、payload と同じ並び (先頭) で送信済みの
        // 記録に足す。同梱しなければ、既存の記録を新しい配列へ移さず使う。
        if !bundled.is_empty() {
            let mut frames = Vec::with_capacity(bundled.len() + pending.frames.len());
            for ack in bundled {
                self.commit_bundled_ack(&ack, path_id);
                frames.push(ack.frame_info);
            }
            frames.append(&mut pending.frames);
            pending.frames = frames;
        }
        let ecn = self.path_ecn_codepoint(path_id);
        let bytes = packet.len() as u64;
        let path = self.paths.get_mut(path_id).expect("selected path exists");
        if let OneRttPurpose::PathChallenge { data, generation } = pending.purpose {
            let sent = path
                .validation
                .challenge_sent(&data, generation, packet.len(), remote_addr);
            debug_assert!(sent);
        }
        if pending.ack_eliciting {
            path.congestion.on_packet_sent(bytes);
            path.congestion
                .on_packet_sent_cc(PacketNumberSpace::ApplicationData, pn, bytes, now);
            let burst = self.one_rtt_bursts.entry(path_id).or_insert((now, 0));
            if burst.0 != now {
                *burst = (now, 0);
            }
            burst.1 = burst.1.saturating_add(bytes);
        }
        path.loss_detectors.on_packet_sent(
            PacketNumberSpace::ApplicationData,
            now,
            pending.ack_eliciting,
        );
        path.record_sent(now);
        if matches!(ecn, EcnCodepoint::Ect0) {
            path.record_ecn_ect0_sent();
        }
        for info in &pending.frames {
            // 実出力したフレームの未出力予約を解放する。
            if let Some(stream_id) = sent_frame_stream_id(info) {
                self.streams.release_queued_frame(stream_id);
            }
            if let SentFrameInfo::ResetStreamAt { stream_id, .. } = info {
                self.streams.mark_reset_stream_at_sent(*stream_id);
            }
            if let SentFrameInfo::AckFrequency {
                sequence_number,
                requested_max_ack_delay,
            } = info
            {
                self.ack_frequency_in_flight
                    .retain(|(sequence, _)| sequence != sequence_number);
                self.ack_frequency_in_flight
                    .push((*sequence_number, *requested_max_ack_delay));
            }
        }
        let completed_abandons: Vec<PathId> = pending
            .frames
            .iter()
            .filter_map(|info| {
                if let SentFrameInfo::PathAbandon { path_id, .. } = info {
                    Some(PathId(*path_id))
                } else {
                    None
                }
            })
            .collect();
        path.sent_packets.record(SentPacket {
            pn,
            time_sent: now,
            ack_eliciting: pending.ack_eliciting,
            in_flight: pending.ack_eliciting,
            sent_bytes: bytes,
            frames: pending.frames,
            ecn,
        });
        if pending.purpose == OneRttPurpose::Pmtu {
            path.sent_packets.mark_pmtu_probe(pn);
            // ACK / ロストの判定に `probe_size` ではなく実送信サイズを使えるよう、
            // 送信時のデータグラム長を MTU コントローラへ渡す。
            let sent_bytes = u16::try_from(bytes).expect("1-RTT datagram size fits in u16");
            path.mtu_controller.on_probe_sent(pn, sent_bytes, now);
            let pto = path.rtt.pto();
            let deadline = now + self.pmtu_probe_timeout(path_id, pto);
            self.queue_control(ConnectionOutput::SetTimer {
                id: TimerId::PmtuProbe { path_id },
                deadline,
            });
            self.pmtu_probe_pns.push((path_id, pn));
        }
        // RFC 9000 Section 10.1: 前回の有効なパケット受信以降で最初の
        // ack-eliciting パケットの送信なら、アイドルタイマーを送信時刻から
        // 再開する。ACK / PATH_ACK / PADDING のみのパケットは ack-eliciting では
        // ないため再開しない。path の可変借用は PMTU プローブの記録で終わって
        // いるため、ここから呼べる。
        self.restart_idle_timer_on_ack_eliciting_send(pending.ack_eliciting, now);
        self.one_rtt_packets_sent = self.one_rtt_packets_sent.saturating_add(1);
        let time_ms = self.qlog_time_ms();
        let qlog_path_id = self.qlog_packet_path_id(path_id, qlog::PacketType::OneRtt);
        if let Some(writer) = self.qlog_writer.as_mut() {
            writer.on_packet_sent(
                time_ms,
                qlog_path_id,
                &qlog::PacketHeader {
                    packet_type: qlog::PacketType::OneRtt,
                    packet_number: pn,
                    dcid: qlog::cid_to_hex(&dcid),
                    scid: None,
                    version: None,
                },
                &qlog_frames,
                packet.len(),
            );
        }
        self.observe(ConnectionObservationEvent::PacketSent {
            path_id,
            packet_number: pn,
            size: packet.len(),
        });
        for abandoned in completed_abandons {
            if self.pending_abandon_completion.remove(&abandoned) {
                self.retire_peer_cids_for_path(abandoned, now)?;
                if let Some(path) = self.paths.get_mut(abandoned) {
                    path.peer_cid = None;
                }
                self.queue_control(ConnectionOutput::PathClosed { path_id: abandoned });
            }
        }
        // 1-RTT パケットの qlog と観測イベントは、この関数の中で実出力として
        // 確定した時点で記録済みである。poll_output が二重に記録しないよう、
        // 記録済みフラグを立てたメタデータを持たせる。
        let packet_len = packet.len();
        Ok(Some(QueuedDatagram {
            data: packet,
            path_id,
            remote_addr,
            local_addr,
            ecn,
            flight: None,
            packets: vec![QueuedPacket::recorded(
                EncryptionLevel::OneRtt,
                pn,
                path_id,
                0..packet_len,
            )],
        }))
    }
}
