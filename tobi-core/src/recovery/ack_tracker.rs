// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! ACK 範囲追跡
//!
//! 受信したパケット番号を追跡し、ACK フレームを生成する。
//! パスごとに独立したインスタンスを持つ。

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::connection::EcnCodepoint;
use crate::frame::ack::{Ack, AckRange, EcnCounts};
use crate::frame::receive_timestamps::{ReceiveTimestamps, TimestampRange};
use crate::time::Timestamp;
use crate::varint::VarInt;

/// 受信パケット番号の範囲
#[derive(Debug, Clone)]
struct Range {
    /// 範囲の開始 (含む)
    start: u64,
    /// 範囲の終了 (含む)
    end: u64,
}

/// ACK 範囲数の上限 (RFC 9000 Section 13.2.3)
///
/// 範囲数を制限してメモリと ACK 生成の CPU を bounded にする。
/// 68 範囲まで保持し、ACK フレームが 1 パケットに収まる範囲に抑える。
pub const MAX_ACK_RANGES: usize = 68;

/// ACK 遅延中に上限超過を許容する ACK 範囲数の余裕
///
/// ACK Frequency 拡張で ACK を遅延している間、上限を超えた範囲を即時 ACK で
/// 送るために一時的に保持する。上限を大きく超えた場合はメモリ保護のため
/// 従来どおり古い範囲を破棄する。
const DEFERRED_TRIM_MAX_OVERFLOW: usize = 8;

/// Receive Timestamps 拡張で保持する受信時刻の上限
///
/// draft-ietf-quic-receive-ts-03 Section 9 の資源制限に従い、ピアが広告した
/// 上限とは独立に保持数を bounded にする。新しい受信に合わせて古い記録を捨てる。
const MAX_RECEIVE_TIMESTAMPS_STORED: usize = 256;

/// ECN カウントの内部累計
///
/// 受信のたびに加算するため u64 で保持し、ACK フレーム構築時に
/// [`EcnCounts`] (VarInt) へ変換する。
#[derive(Debug, Clone, Copy, Default)]
struct EcnCountsCounter {
    ect0: u64,
    ect1: u64,
    ecn_ce: u64,
}

/// ACK 追跡器
#[derive(Debug)]
pub struct AckTracker {
    /// 受信パケット番号の範囲リスト (降順)
    ranges: Vec<Range>,
    /// 破棄済み範囲の下限 PN
    ///
    /// RFC 9000 Section 13.2.3: 古い範囲は破棄してよいが、破棄した範囲の PN を
    /// 以後 accept してはならない (MUST)。この値以下の PN は受信済みとして扱い、
    /// 再 ACK しない。
    min_pn: Option<u64>,
    /// ACK 送信が必要か
    ack_eliciting_received: bool,
    /// 最初の未 ACK の ack-eliciting パケット受信時刻
    first_ack_eliciting_time: Option<Timestamp>,
    /// 最大受信パケット番号に対応する受信時刻 (RFC 9000 Section 13.2.5)
    largest_received_time: Option<Timestamp>,
    /// 未 ACK の ack-eliciting パケット受信カウント
    ack_eliciting_count: u32,
    /// 受信パケットの ECN コードポイント別累計 (RFC 9000 Section 13.4.2)
    ///
    /// 接続全体の累計であり、ACK 送信後もリセットしない。ACK_ECN には
    /// 生成時点の累計を載せる。
    ecn_counts_received: EcnCountsCounter,
    /// ACK を送る時点を決める状態
    ack_frequency: AckFrequencyState,
    /// 直前の受信パケットの ECN コードポイント
    ///
    /// draft-ietf-quic-ack-frequency-14 Section 6.3 の CE 遷移検出に使う。
    previous_ecn: EcnCodepoint,
    /// 直前の受信が CE で今回も CE だったかを判定するための遷移フラグ
    ce_transition: bool,
    /// 受信時刻の記録 (パケット番号, 受信時刻)
    ///
    /// draft-ietf-quic-receive-ts-03 Section 4.1 のタイムスタンプレンジ生成に使う。
    /// ACK を送るかどうかとは独立に記録し、フレーム生成時に拡張の
    /// ネゴシエーション状態に応じて使う。古い記録を O(1) で捨てるため
    /// `VecDeque` を使い、`MAX_RECEIVE_TIMESTAMPS_STORED` 件を超えたら
    /// 最も古い記録を 1 件捨てる。
    received_times: VecDeque<(u64, Timestamp)>,
}

/// ACK を送る時点を決める状態
///
/// ACK Frequency 拡張 (draft-ietf-quic-ack-frequency-14 Section 4) で受信した
/// 値のほかに、拡張の有無によらず更新する記録を持つ。
#[derive(Debug, Clone)]
struct AckFrequencyState {
    /// 最後に処理した ACK_FREQUENCY のシーケンス番号
    largest_processed_sequence_number: Option<u64>,
    /// ACK を送らずに受け取れる ack-eliciting パケットの最大数
    ack_eliciting_threshold: u64,
    /// ピアが要求した max_ack_delay (マイクロ秒)
    requested_max_ack_delay: Option<u64>,
    /// 再順序で即時 ACK を出す閾値
    reordering_threshold: u64,
    /// 最後に送信した ACK の largest_acknowledged
    largest_acked_sent: Option<u64>,
    /// 受信した ack-eliciting パケットの最大パケット番号
    ///
    /// ACK Frequency 拡張の有無によらず更新する。ACK を生成しても、ACK 範囲を
    /// 破棄しても、巻き戻さない。次の 2 つの判定が、この値を読む。
    ///
    /// - 拡張を受信していない場合の、ギャップの判定 (RFC 9000 Section 13.2.1)。
    /// - 拡張を受信した後の、Reordering Threshold の判定
    ///   (draft-ietf-quic-ack-frequency-14 Section 6.2 の Largest Unacked)。
    largest_ack_eliciting_received: Option<u64>,
    /// 次の ACK 生成を強制する
    ///
    /// 受信の記録の中の判定と `request_immediate_ack` が立て、`mark_ack_sent` が
    /// 消す。
    force_ack: bool,
}

impl Default for AckFrequencyState {
    fn default() -> Self {
        Self {
            largest_processed_sequence_number: None,
            // RFC 9000 Section 13.2.2 の既定動作 (2 個目で即時 ACK) に対応する
            ack_eliciting_threshold: 1,
            requested_max_ack_delay: None,
            // 既定では再順序を受けたら即時 ACK する (RFC 9000 Section 13.2.1)
            reordering_threshold: 1,
            largest_acked_sent: None,
            largest_ack_eliciting_received: None,
            force_ack: false,
        }
    }
}

impl AckFrequencyState {
    /// ACK_FREQUENCY を受信して制御が有効になっているか
    fn is_active(&self) -> bool {
        self.largest_processed_sequence_number.is_some()
    }
}

impl Default for AckTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// ACK トラッカーの内部値を VarInt へ変換する
///
/// ACK 範囲のパケット番号は受信時に 2^62-1 以下であることが検証済みで、
/// ACK 遅延・ECN 累計も varint の範囲に収まるため、値域外にはならない。
fn to_varint(value: u64) -> VarInt {
    VarInt::new(value).expect("ACK tracker value fits in 62-bit varint")
}

impl AckTracker {
    pub fn new() -> Self {
        Self {
            ranges: Vec::new(),
            min_pn: None,
            ack_eliciting_received: false,
            first_ack_eliciting_time: None,
            largest_received_time: None,
            ack_eliciting_count: 0,
            ecn_counts_received: EcnCountsCounter::default(),
            ack_frequency: AckFrequencyState::default(),
            previous_ecn: EcnCodepoint::NotEct,
            ce_transition: false,
            received_times: VecDeque::new(),
        }
    }

    /// 受信パケットの ECN コードポイントを記録する (RFC 9000 Section 13.4.2)
    ///
    /// `NotEct` はカウントしない (ECT / CE のみが対象)。
    pub fn record_ecn(&mut self, ecn: EcnCodepoint) {
        // draft-ietf-quic-ack-frequency-14 Section 6.3:
        // 前回が CE でなく今回が CE の遷移を記録する。
        self.ce_transition =
            matches!(ecn, EcnCodepoint::Ce) && !matches!(self.previous_ecn, EcnCodepoint::Ce);
        self.previous_ecn = ecn;
        match ecn {
            EcnCodepoint::NotEct => {}
            EcnCodepoint::Ect0 => self.ecn_counts_received.ect0 += 1,
            EcnCodepoint::Ect1 => self.ecn_counts_received.ect1 += 1,
            EcnCodepoint::Ce => self.ecn_counts_received.ecn_ce += 1,
        }
    }

    /// 受信した ECN コードポイントの累計を返す
    pub fn ecn_counts_received(&self) -> EcnCounts {
        EcnCounts {
            ect0: VarInt::new(self.ecn_counts_received.ect0)
                .expect("received ECN count fits in 62-bit varint"),
            ect1: VarInt::new(self.ecn_counts_received.ect1)
                .expect("received ECN count fits in 62-bit varint"),
            ecn_ce: VarInt::new(self.ecn_counts_received.ecn_ce)
                .expect("received ECN count fits in 62-bit varint"),
        }
    }

    /// パケット番号を記録する
    ///
    /// Receive Timestamps 拡張用のパケット別の受信時刻は記録しない。
    /// ACK Delay 用の最大番号の受信時刻は保持する。0-RTT / Initial /
    /// Handshake パケットと、拡張を使わない 1-RTT パケットに使う。
    ///
    /// ack-eliciting なパケットが、再順序で届いた場合と、ギャップの後に届いた
    /// 場合は、次の ACK 生成を強制する (RFC 9000 Section 13.2.1)。この判定は、
    /// `pn` がまだ受け取っていない番号であることを前提にしている。重複した
    /// パケットは、呼び出し側が [`Self::is_already_received`] で確かめて、
    /// 記録の前に捨てる。
    pub fn record_received(&mut self, pn: u64, ack_eliciting: bool, now: Timestamp) {
        self.record_received_inner(pn, ack_eliciting, now, false);
    }

    /// パケット番号と受信時刻を記録する
    ///
    /// Receive Timestamps 拡張は post-handshake の 1-RTT パケットを対象とする
    /// ため、受信時刻を記録するのは 1-RTT パケットの受信時だけにする。
    /// 即時 ACK の判定と、重複したパケットの扱いは、[`Self::record_received`] と
    /// 同じである。
    pub fn record_received_with_timestamp(&mut self, pn: u64, ack_eliciting: bool, now: Timestamp) {
        self.record_received_inner(pn, ack_eliciting, now, true);
    }

    fn record_received_inner(
        &mut self,
        pn: u64,
        ack_eliciting: bool,
        now: Timestamp,
        record_timestamp: bool,
    ) {
        // 破棄済み範囲の PN は受信済み扱いとし、再 ACK しない
        if let Some(min_pn) = self.min_pn
            && pn <= min_pn
        {
            return;
        }
        // ACK Delay は最大のパケット番号の受信時刻から計算する。
        // ACK のみのパケットでも更新し、再順序や重複で時刻を上書きしない。
        if self.largest_received().is_none_or(|largest| pn > largest) {
            self.largest_received_time = Some(now);
        }
        if ack_eliciting {
            // RFC 9000 Section 13.2.1: 再順序またはギャップを検出した場合は
            // 即時 ACK を送る (SHOULD)。ACK Frequency 拡張が有効な場合は
            // ピアが指定した Reordering Threshold に従うため、ここでは扱わない。
            // 判定は、このパケットより前の受信の記録を見る。下の
            // `largest_ack_eliciting_received` の更新と `insert_pn` より前に行う。
            if !self.ack_frequency.is_active() && self.is_reordered_or_after_gap(pn) {
                self.ack_frequency.force_ack = true;
            }
            self.ack_eliciting_received = true;
            // ACK を送るまでに受信した ack-eliciting パケット数の上限。
            // 極端に長い ACK 遅延でも debug ビルドで overflow しないよう飽和させる。
            self.ack_eliciting_count = self.ack_eliciting_count.saturating_add(1);
            if self.first_ack_eliciting_time.is_none() {
                self.first_ack_eliciting_time = Some(now);
            }
            self.ack_frequency.largest_ack_eliciting_received = Some(
                self.ack_frequency
                    .largest_ack_eliciting_received
                    .map_or(pn, |current| current.max(pn)),
            );
        }
        self.insert_pn(pn);
        if record_timestamp {
            self.record_receive_timestamp(pn, now);
        }
        if self.ack_frequency.is_active()
            && self.ack_eliciting_received
            && self.ranges.len() > MAX_ACK_RANGES
        {
            // draft-ietf-quic-ack-frequency-14 Section 6:
            // ACK を遅延している間に ACK 範囲の上限を超えた場合、ここで古い範囲を
            // 破棄すると未送信の範囲が ACK されずに失われる。即時 ACK を強制し、
            // 破棄は ACK 生成後に行う。
            // 上限を大きく超える場合はメモリ保護のため従来どおり破棄する。
            if self.ranges.len() <= MAX_ACK_RANGES + DEFERRED_TRIM_MAX_OVERFLOW {
                self.ack_frequency.force_ack = true;
                return;
            }
        }
        self.enforce_range_limit();
    }

    /// これから記録する ack-eliciting なパケットが、再順序で届いたか、ギャップの
    /// 後に届いたかを返す
    ///
    /// RFC 9000 Section 13.2.1 は、次のどちらかに当たる ack-eliciting なパケットを
    /// 受け取ったときに、ACK を遅延せずに送るよう求める (SHOULD)。
    ///
    /// - 受信済みのほかの ack-eliciting なパケットより、番号が小さい。
    /// - 受信済みの最大の ack-eliciting なパケットより番号が大きく、その
    ///   パケットとの間に、受け取っていないパケットがある。
    ///
    /// RFC 9000 は将来改訂されうる。
    ///
    /// 次の 2 つの場合は、RFC の条件に当たらなくても `true` を返す。どちらも、
    /// ACK が早く出るだけである。
    ///
    /// - ack-eliciting でないパケットを含めた、受信済みの最大の番号より、番号が
    ///   小さい。
    /// - ack-eliciting なパケットをまだ受け取っていなくて、受信済みの最大の番号の
    ///   次の番号より、番号が大きい。
    ///
    /// `pn` を記録する前に呼ぶ。何も受け取っていない場合は `false` を返す。
    ///
    /// 接続は、重複したパケットを記録の前に捨てるので、`pn` は、まだ受け取って
    /// いない番号である。同じ番号をもう 1 回記録した場合は、その番号を新しく
    /// 届いたものとして、同じ規則で判定する。
    fn is_reordered_or_after_gap(&self, pn: u64) -> bool {
        let Some(largest) = self.largest_received() else {
            return false;
        };
        // 1 つ目の条件は、受信済みの最大の番号 (ack-eliciting でないパケットを
        // 含む) と比べる。RFC の条件より広いが、番号の小さいパケットが後から
        // 届いたことは再順序であり、ACK が早く出ても害は無い。
        if pn < largest {
            return true;
        }
        match self.ack_frequency.largest_ack_eliciting_received {
            // 2 つ目の条件は、間の番号を受信済みの範囲と照らし合わせる。間に
            // 受け取ったパケットが ack-eliciting でないパケット (ACK だけの
            // パケットなど) でも、受信済みなので、ギャップに数えない。
            Some(largest_ack_eliciting) => self.has_unreceived_between(largest_ack_eliciting, pn),
            // ack-eliciting なパケットをまだ受け取っていない場合は、RFC の条件の
            // 比べる相手が無い。受信済みの最大の番号の次の番号より大きければ、
            // ギャップとして扱う (受け取っていないパケットがあるので、早く知らせる)。
            None => pn > largest + 1,
        }
    }

    /// `low` と `high` の間 (両端を含まない) に、受け取っていないパケット番号が
    /// あるかを返す
    ///
    /// 受け取ったかどうかは、`is_already_received` と同じ基準で見る。範囲数の
    /// 上限で破棄した範囲 (`min_pn` 以下) の番号は、受信済みとして扱う (破棄した
    /// 後は、受け取ったかどうかを区別する情報が残っていない)。
    fn has_unreceived_between(&self, low: u64, high: u64) -> bool {
        // `min_pn` 以下の番号は受信済みとして扱うので、`min_pn` より下からは
        // 探さない (`min_pn` の次の番号は探す)
        let low = self.min_pn.map_or(low, |min_pn| low.max(min_pn));
        // 間に番号が無い
        if high <= low + 1 {
            return false;
        }
        // 範囲は互いに隣り合わないので、間の番号を全部受け取っているのは、
        // 1 つの範囲が間の番号を全部覆っている場合だけである
        !self
            .ranges
            .iter()
            .any(|range| range.start <= low + 1 && range.end >= high - 1)
    }

    /// 受信時刻を記録する
    ///
    /// basis (0) 以下の時刻はタイムスタンプとして報告できないため記録しない。
    fn record_receive_timestamp(&mut self, pn: u64, now: Timestamp) {
        if now.as_micros() == 0 {
            return;
        }
        self.received_times.push_back((pn, now));
        if self.received_times.len() > MAX_RECEIVE_TIMESTAMPS_STORED {
            self.received_times.pop_front();
        }
    }

    /// Receive Timestamps 拡張のタイムスタンプレンジを生成する
    ///
    /// (draft-ietf-quic-receive-ts-03 Section 4.1)
    /// 現在の ACK で確認応答するパケットのうち、受信時刻を記録済みのものを
    /// 受信時刻の降順に最大 `max_count` 件選び、連続するパケット番号ごとに
    /// タイムスタンプレンジへまとめる。`basis` は全セッションで固定の基準値、
    /// `exponent` はピアが広告した `receive_timestamps_exponent` である。
    pub fn generate_receive_timestamps(
        &self,
        largest_acknowledged: u64,
        first_ack_range: u64,
        ack_ranges: &[AckRange],
        max_count: u64,
        basis: u64,
        exponent: u32,
    ) -> Option<ReceiveTimestamps> {
        if max_count == 0 {
            return None;
        }
        let max_count = usize::try_from(max_count).unwrap_or(usize::MAX);

        // 現在の ACK が確認応答するパケットで、受信時刻を記録済みのものを選ぶ。
        let mut entries: Vec<(u64, u64)> = self
            .received_times
            .iter()
            .filter(|(pn, ts)| {
                *pn <= largest_acknowledged
                    && ts.as_micros() > basis
                    && ack_range_contains(largest_acknowledged, first_ack_range, ack_ranges, *pn)
            })
            .map(|(pn, ts)| (*pn, ts.as_micros()))
            .collect();
        if entries.is_empty() {
            return None;
        }
        // 受信時刻の降順 (最も新しい受信を優先して保持する)
        entries.sort_unstable_by_key(|entry| core::cmp::Reverse(entry.1));
        entries.truncate(max_count);

        let mut timestamp_ranges: Vec<TimestampRange> = Vec::new();
        let mut current: Option<TimestampRange> = None;
        let mut previous_ts: Option<u64> = None;
        let mut previous_pn: Option<u64> = None;
        for (pn, ts) in entries {
            // 最初の delta は basis からの差、以降は直前のタイムスタンプとの差。
            let delta = match previous_ts {
                Some(previous) => previous.saturating_sub(ts),
                None => ts.saturating_sub(basis),
            };
            // exponent はピアが広告する値で、通常は 20 以下に検証されている。
            // 直接 API を呼ぶ利用者が 64 以上を渡しても debug ビルドで
            // panic しないよう、シフト量を 63 に丸める。
            let encoded = delta >> exponent.min(63);
            if encoded > crate::varint::MAX_VALUE {
                // varint で表現できない差分は報告しない (best effort)
                return None;
            }
            let continues = current.is_some() && previous_pn == Some(pn.saturating_add(1));
            if continues {
                current
                    .as_mut()
                    .expect("current range exists")
                    .deltas
                    .push(to_varint(encoded));
            } else {
                if let Some(range) = current.take() {
                    timestamp_ranges.push(range);
                }
                current = Some(TimestampRange {
                    delta_largest_acknowledged: to_varint(largest_acknowledged - pn),
                    deltas: alloc::vec![to_varint(encoded)],
                });
            }
            previous_ts = Some(ts);
            previous_pn = Some(pn);
        }
        if let Some(range) = current {
            timestamp_ranges.push(range);
        }
        Some(ReceiveTimestamps { timestamp_ranges })
    }

    /// ACK を送る必要がある場合に、ACK に載せる最大のパケット番号を返す
    ///
    /// ACK を送る必要があるのは、ACK に載せる範囲があり、かつ次のどちらかに
    /// 当たる場合である。
    ///
    /// - まだ ACK を送っていない ack-eliciting なパケットがある。
    /// - 即時の ACK を求められている。
    fn pending_ack_largest(&self) -> Option<u64> {
        if self.ranges.is_empty() || !(self.ack_eliciting_received || self.ack_frequency.force_ack)
        {
            return None;
        }
        Some(self.ranges[0].end)
    }

    /// 状態を変えずに ACK フレームを組み立てる
    ///
    /// ACK に載せる範囲があり、かつ「まだ ACK を送っていない ack-eliciting な
    /// パケットがある」か「即時の ACK を求められている」場合に `Some` を返す
    /// ([`Self::needs_ack`] と違い、即時の ACK の要求だけでも `Some` を返す)。
    /// 返す内容は、同じ `ack_delay` で直後に呼ぶ [`Self::generate_ack`] と同じ
    /// である。ACK を送ることが決まる前に、載せる内容と符号化した長さを求める
    /// ために使う。送ることが決まったら [`Self::mark_ack_sent`] を呼び、まだ ACK を
    /// 送っていないという状態を消す。
    ///
    /// この関数を呼んでから [`Self::mark_ack_sent`] を呼ぶまでの間に、受信の記録
    /// ([`Self::record_received`] など)、即時の ACK の要求
    /// ([`Self::request_immediate_ack`])、送らずに捨てた ACK を戻すこと
    /// ([`Self::restore_unsent_ack`]) を行ってはならない。
    /// [`Self::mark_ack_sent`] は、呼んだ時点の状態を送ったものとして扱う。間に
    /// 受け取ったパケットは、ACK に載せていないのに ACK を送った扱いになり、
    /// 次の ack-eliciting なパケットを受け取るまで確認応答されない。間に戻した
    /// 状態も、[`Self::mark_ack_sent`] が消す。
    pub fn peek_ack(&self, ack_delay: u64) -> Option<Ack> {
        let largest = self.pending_ack_largest()?;
        let first_range = self.ranges[0].end - self.ranges[0].start;

        let mut ack_ranges = Vec::new();
        for i in 1..self.ranges.len() {
            let gap = self.ranges[i - 1]
                .start
                .saturating_sub(self.ranges[i].end)
                .saturating_sub(2);
            let range_len = self.ranges[i].end - self.ranges[i].start;
            ack_ranges.push(AckRange {
                gap: to_varint(gap),
                ack_range: to_varint(range_len),
            });
        }

        // RFC 9000 Section 13.4.2: 受信した ECT(0) / ECT(1) / CE の累計を
        // ACK_ECN として報告する。累計が 0 の場合は ECN 非対応のピアと
        // 区別できないため ACK_ECN を付けない。
        let ecn_counter = self.ecn_counts_received;
        let ecn_counts =
            if ecn_counter.ect0 == 0 && ecn_counter.ect1 == 0 && ecn_counter.ecn_ce == 0 {
                None
            } else {
                Some(self.ecn_counts_received())
            };

        Some(Ack {
            largest_acknowledged: to_varint(largest),
            ack_delay: to_varint(ack_delay),
            first_ack_range: to_varint(first_range),
            ack_ranges,
            ecn_counts,
        })
    }

    /// ACK フレームを生成する
    ///
    /// [`Self::peek_ack`] が `Some` を返す場合に、その ACK を返し、まだ ACK を
    /// 送っていないという状態を消す。
    pub fn generate_ack(&mut self, ack_delay: u64) -> Option<Ack> {
        let ack = self.peek_ack(ack_delay)?;
        self.mark_ack_sent();
        Some(ack)
    }

    /// 直前の [`Self::peek_ack`] で組み立てた ACK を送った後の状態にする
    ///
    /// まだ ACK を送っていないという状態を消し、`true` を返す。
    /// [`Self::peek_ack`] が `None` を返す状態では、何もせずに `false` を返す。
    ///
    /// [`Self::peek_ack`] を呼んでからこの関数を呼ぶまでの間に行ってはならない
    /// 操作は、[`Self::peek_ack`] の説明を参照。
    pub fn mark_ack_sent(&mut self) -> bool {
        let Some(largest) = self.pending_ack_largest() else {
            return false;
        };

        self.ack_eliciting_received = false;
        self.ack_eliciting_count = 0;
        self.first_ack_eliciting_time = None;
        // 遅延中に上限を超えて保持した範囲は、この ACK で一度報告済みになるため
        // ここで破棄して上限内に戻す (draft-ietf-quic-ack-frequency-14 Section 6:
        // 全パケットは少なくとも 1 回 ACK されなければならない)。
        self.enforce_range_limit();
        // 送信した ACK の largest_acknowledged を記録する。
        // 再順序に基づく即時 ACK の判定 (draft-ietf-quic-ack-frequency-14 Section 6.2)
        // で Largest Acked として使う。
        self.ack_frequency.largest_acked_sent = Some(largest);
        self.ack_frequency.force_ack = false;
        true
    }

    /// ACK 送信が必要か
    ///
    /// 未 ACK の ack-eliciting パケットがあるかを返す。IMMEDIATE_ACK などの
    /// 強制フラグはここには含めない (未 ACK パケットが無い状態で強制しても
    /// ACK に載せる範囲が無いため)。
    pub fn needs_ack(&self) -> bool {
        self.ack_eliciting_received && !self.ranges.is_empty()
    }

    /// 即座に ACK を送信すべきか (RFC 9000 Section 13.2.1 / 13.2.2)
    ///
    /// 2 個以上の ack-eliciting パケットを受信した場合、または再順序・ギャップ・
    /// CE などで即時 ACK が要求されている場合に true を返す。
    pub fn should_send_ack_immediately(&self) -> bool {
        self.ack_frequency.force_ack || self.ack_eliciting_count >= 2
    }

    /// 今すぐ ACK を生成すべきか
    ///
    /// ACK Frequency 拡張を受信していない場合は、RFC 9000 Section 13.2.2 に
    /// 従い 2 個以上の ack-eliciting パケットを受信するまで遅延する。再順序・
    /// ギャップ・CE は `force_ack` で即時送信する (Section 13.2.1)。
    /// 拡張を受信した後は Ack-Eliciting Threshold を超えた場合、または
    /// IMMEDIATE_ACK / AckDelay タイマーで強制された場合に true を返す
    /// (draft-ietf-quic-ack-frequency-14 Section 6)。
    pub fn should_send_ack_now(&self) -> bool {
        // 未 ACK の ack-eliciting パケットが無ければ、強制フラグが残っていても
        // ACK を生成しない (古い AckDelay タイマーによる空 ACK を防ぐ)。
        if !self.ack_eliciting_received {
            return false;
        }
        if self.ack_frequency.force_ack {
            return true;
        }
        if self.ack_frequency.is_active() {
            return self.ack_eliciting_count as u64 > self.ack_frequency.ack_eliciting_threshold;
        }
        self.ack_eliciting_count >= 2
    }

    /// ACK 遅延タイマーの期限を返す
    ///
    /// 1 個の ack-eliciting パケットを受信し、まだ ACK を送信していない場合に
    /// max_ack_delay 後の期限を返す (RFC 9000 Section 13.2.1 / 13.2.2)。
    /// ACK Frequency 拡張が有効な場合は 1 個以上受信していれば期限を返す
    /// (draft-ietf-quic-ack-frequency-14 Section 6)。
    pub fn ack_delay_deadline(&self, max_ack_delay: crate::time::Duration) -> Option<Timestamp> {
        let target = if self.ack_frequency.is_active() {
            self.ack_eliciting_count >= 1
        } else {
            self.ack_eliciting_count == 1
        };
        if target {
            self.first_ack_eliciting_time.map(|t| t + max_ack_delay)
        } else {
            None
        }
    }

    /// 受信した ACK_FREQUENCY のシーケンス番号が新しく適用すべきものか
    ///
    /// draft-ietf-quic-ack-frequency-14 Section 4:
    /// 最後に処理した Sequence Number 以下は無視しなければならない (MUST)。
    pub fn is_new_ack_frequency_sequence(&self, sequence_number: u64) -> bool {
        self.ack_frequency
            .largest_processed_sequence_number
            .is_none_or(|processed| sequence_number > processed)
    }

    /// ACK_FREQUENCY フレームを適用する (draft-ietf-quic-ack-frequency-14 Section 4)
    ///
    /// シーケンス番号が既に処理した値以下の場合は古いフレームとして無視する (MUST)。
    /// 戻り値は適用したかどうか。値の妥当性検証 (Requested Max Ack Delay) は
    /// 呼び出し側が行う。
    pub fn apply_ack_frequency(
        &mut self,
        sequence_number: u64,
        ack_eliciting_threshold: u64,
        requested_max_ack_delay: u64,
        reordering_threshold: u64,
    ) -> bool {
        if self
            .ack_frequency
            .largest_processed_sequence_number
            .is_some_and(|processed| sequence_number <= processed)
        {
            return false;
        }
        self.ack_frequency.largest_processed_sequence_number = Some(sequence_number);
        self.ack_frequency.ack_eliciting_threshold = ack_eliciting_threshold;
        self.ack_frequency.requested_max_ack_delay = Some(requested_max_ack_delay);
        self.ack_frequency.reordering_threshold = reordering_threshold;
        true
    }

    /// ACK Frequency 拡張が有効か (ACK_FREQUENCY を受信済みか)
    pub fn is_ack_frequency_active(&self) -> bool {
        self.ack_frequency.is_active()
    }

    /// ピアが要求した max_ack_delay (マイクロ秒) を返す
    pub fn requested_max_ack_delay_micros(&self) -> Option<u64> {
        self.ack_frequency.requested_max_ack_delay
    }

    /// 次の ACK 生成を強制する
    ///
    /// 呼び出し側が、受信の記録の中の判定とは別の理由で、即時の ACK を求める
    /// ときに使う (IMMEDIATE_ACK の受信、AckDelay タイマーの発火など)。
    pub fn request_immediate_ack(&mut self) {
        self.ack_frequency.force_ack = true;
    }

    /// 送らずに捨てた ACK を、送る前の状態へ戻す
    ///
    /// この `AckTracker` の [`Self::generate_ack`] (または [`Self::peek_ack`] と
    /// [`Self::mark_ack_sent`]) で作った ACK を、ピアへ送らずに捨てた場合にだけ呼ぶ。
    /// 作って捨てた ACK が無いのに呼ぶと、ack-eliciting でないパケットしか受け取って
    /// いない場合にも ACK を返すことになる (RFC 9000 Section 13.2.1: ack-eliciting
    /// でないパケットへの応答として、ack-eliciting でないパケットを送っては
    /// ならない)。RFC 9000 は将来改訂されうる。
    ///
    /// 受信済みの範囲があれば、まだ ACK を送っていない ack-eliciting なパケットが
    /// ある状態に戻し、即時の ACK を求めて、`true` を返す。作り直した ACK は、
    /// 保持している範囲の全部を載せる。範囲が無ければ、何もせずに `false` を返す。
    /// ACK Frequency 拡張で範囲数の上限を超えて保持していた範囲は、ACK を作った
    /// 時点で破棄しているので、作り直した ACK には載らない (RFC 9000
    /// Section 13.2.3: 未確認応答の範囲の破棄は、送信側の再送が増える代わりに
    /// 許される)。
    ///
    /// ACK を作った時点で消した、ack-eliciting なパケットの個数と、最初の
    /// ack-eliciting なパケットの受信時刻は戻さない。ACK を作った時点で記録した、
    /// 送った ACK の最大のパケット番号も戻さない。即時の ACK を求めるので、個数や
    /// 再順序の判定によらず ACK が作られる。ACK Delay は、最大のパケット番号の
    /// 受信時刻から計算するので、影響を受けない。
    ///
    /// `true` を返した後は、[`Self::should_send_ack_now`] が真になる。この関数は、
    /// 戻した ACK のための [`Self::ack_delay_deadline`] の期限を作らない (個数と
    /// 受信時刻を戻さないため。ACK を作った後に受け取った ack-eliciting な
    /// パケットの期限は、そのまま残る)。呼び出し側は、タイマーを待たずに ACK を
    /// 送る機会を作ること。
    pub fn restore_unsent_ack(&mut self) -> bool {
        if self.ranges.is_empty() {
            return false;
        }
        self.ack_eliciting_received = true;
        self.ack_frequency.force_ack = true;
        true
    }

    /// ECN の CE 遷移で即時 ACK を送るべきか
    ///
    /// draft-ietf-quic-ack-frequency-14 Section 6.3:
    /// Ack-Eliciting Threshold が 1 より大きい場合、CE マーク付きパケットを
    /// 受信し、直前の受信パケットが CE でなければ即時 ACK する (SHOULD)。
    /// 遷移フラグは 1 度だけ消費する。
    ///
    /// 閾値が 0 の場合は全 ack-eliciting パケットを即時 ACK し、1 の場合は
    /// RFC 9000 Section 13.2.1 の既定 ACK 戦略 (本実装では 2 個受信までの
    /// 遅延とタイマー) に委ねるため、ここでは CE 遷移による追加の即時 ACK を
    /// 行わない。拡張未使用時は RFC 9000 Section 13.2.1 に従い、CE マーク付き
    /// パケットの受信を即時 ACK する (SHOULD)。
    pub fn take_ecn_transition_ack(&mut self) -> bool {
        let transition = self.ce_transition;
        self.ce_transition = false;
        if !transition {
            return false;
        }
        if self.ack_frequency.is_active() {
            self.ack_frequency.ack_eliciting_threshold > 1
        } else {
            true
        }
    }

    /// 再順序に基づき即時 ACK を送るべきか
    /// (draft-ietf-quic-ack-frequency-14 Section 6.2)
    ///
    /// `received_pn` は順序外で受信した ack-eliciting パケットの番号。
    pub fn should_ack_for_reordering(&self, received_pn: u64) -> bool {
        if !self.ack_frequency.is_active() {
            // 拡張を受信していない場合は、`record_received_inner` が判定する
            return false;
        }
        let threshold = self.ack_frequency.reordering_threshold;
        if threshold == 0 {
            // 再順序では即時 ACK しない
            return false;
        }
        let Some(largest_unacked) = self.ack_frequency.largest_ack_eliciting_received else {
            return false;
        };
        let largest_acked = self.ack_frequency.largest_acked_sent;
        // 条件 2: 受信パケット番号が Largest Acked - Reordering Threshold 以下。
        // 送信側がすでに spurious なロスト判定をした可能性があるパケット。
        if let Some(largest_acked) = largest_acked
            && largest_acked >= threshold
            && received_pn <= largest_acked - threshold
        {
            return true;
        }
        // 条件 1: 最小の Unreported Missing と Largest Unacked の差が閾値以上。
        // 差が閾値以上になるのは Missing が Largest Unacked - Reordering Threshold
        // 以下の場合だけなので、その範囲だけを調べる。
        // Largest Reported Missing が未確定 (ACK 未送信) の場合は全範囲を調べる。
        let search_start = largest_acked.map_or(0, |largest_acked| {
            largest_acked.saturating_sub(threshold).saturating_add(1)
        });
        let Some(limit) = largest_unacked.checked_sub(threshold) else {
            // 最大受信番号より大きい閾値に達する missing は存在しない。
            return false;
        };
        let mut candidate = search_start;
        // 破棄した範囲は受信済み扱いなので、パケット番号ごとの走査を省く。
        // 大きな番号を飛び飛びに受信しても、走査量を ACK 範囲数に抑える。
        if let Some(floor) = self.min_pn {
            if floor >= limit {
                return false;
            }
            candidate = candidate.max(floor + 1);
        }
        if candidate > limit {
            return false;
        }
        for range in self.ranges.iter().rev() {
            if range.end < candidate {
                continue;
            }
            if range.start > candidate {
                return true;
            }
            if range.end >= limit {
                return false;
            }
            candidate = range.end + 1;
        }
        candidate <= limit
    }

    /// 最初の ack-eliciting パケット受信時刻を返す
    pub fn first_ack_eliciting_time(&self) -> Option<Timestamp> {
        self.first_ack_eliciting_time
    }

    /// 最大受信パケット番号の受信時刻を返す
    ///
    /// ACK Delay の基準時刻であり、ACK を生成した後も保持する。
    pub fn largest_received_time(&self) -> Option<Timestamp> {
        self.largest_received_time
    }

    /// 受信した最大パケット番号
    pub fn largest_received(&self) -> Option<u64> {
        self.ranges.first().map(|r| r.end)
    }

    /// パケット番号が既に受信済みかを判定する (RFC 9000 Section 13.2.3)
    pub fn is_already_received(&self, pn: u64) -> bool {
        // 上限超過で破棄した範囲の PN は受信済み扱いにする (MUST)
        if let Some(min_pn) = self.min_pn
            && pn <= min_pn
        {
            return true;
        }
        self.ranges.iter().any(|r| pn >= r.start && pn <= r.end)
    }

    /// 追跡中の ACK 範囲数を返す (監視用)
    pub fn range_count(&self) -> usize {
        self.ranges.len()
    }

    /// 破棄済み範囲の下限 PN を返す (監視用)
    pub fn min_pn(&self) -> Option<u64> {
        self.min_pn
    }

    /// 範囲数が上限を超えたら最古の範囲を破棄し、下限 PN を引き上げる
    ///
    /// RFC 9000 Section 13.2.3: 古い ACK 範囲は破棄してよいが、破棄した範囲の
    /// パケット番号を以後 accept しないため下限 PN を保持しなければならない (MUST)。
    fn enforce_range_limit(&mut self) {
        while self.ranges.len() > MAX_ACK_RANGES {
            // 降順リストの末尾が最古 (PN が最小) の範囲
            let oldest = self.ranges.pop().expect("ranges is not empty");
            let end = oldest.end;
            self.min_pn = Some(self.min_pn.map_or(end, |current| current.max(end)));
        }
    }

    /// パケット番号を範囲リストに挿入する
    ///
    /// ranges は降順 (end が大きい順) を維持する。
    /// 二分探索で挿入位置を決定し、ソートを不要にする。
    fn insert_pn(&mut self, pn: u64) {
        // 既存の範囲を拡張できるか確認
        for range in &mut self.ranges {
            if pn >= range.start && pn <= range.end {
                // 既に含まれている
                return;
            }
            if pn == range.end + 1 {
                range.end = pn;
                self.merge_ranges();
                return;
            }
            if pn + 1 == range.start {
                range.start = pn;
                self.merge_ranges();
                return;
            }
        }

        // 降順リストへの二分探索挿入
        let pos = self.ranges.partition_point(|r| r.end > pn);
        self.ranges.insert(pos, Range { start: pn, end: pn });
    }

    /// 隣接する範囲をマージする
    ///
    /// ranges が降順であることを前提とし、ソートせずに隣接範囲をマージする。
    fn merge_ranges(&mut self) {
        let mut i = 0;
        while i + 1 < self.ranges.len() {
            if self.ranges[i].start <= self.ranges[i + 1].end + 1 {
                let merged_start = self.ranges[i].start.min(self.ranges[i + 1].start);
                self.ranges[i].start = merged_start;
                self.ranges.remove(i + 1);
            } else {
                i += 1;
            }
        }
    }
}

/// ACK レンジが指定したパケット番号を確認応答しているかを返す
///
/// `largest_acknowledged` / `first_ack_range` / `ack_ranges` は
/// `Ack` のフィールドと同じ表現 (RFC 9000 Section 19.3)。
fn ack_range_contains(
    largest_acknowledged: u64,
    first_ack_range: u64,
    ack_ranges: &[AckRange],
    pn: u64,
) -> bool {
    if pn > largest_acknowledged {
        return false;
    }
    let mut range_largest = largest_acknowledged;
    let mut range_len = first_ack_range;
    for i in 0..=ack_ranges.len() {
        let range_smallest = range_largest.saturating_sub(range_len);
        if pn >= range_smallest && pn <= range_largest {
            return true;
        }
        let Some(range) = ack_ranges.get(i) else {
            break;
        };
        // 次のレンジは、直前のレンジの最小値から gap + 2 だけ小さい番号から始まる
        let Some(next_largest) = range_smallest
            .checked_sub(range.gap.as_u64())
            .and_then(|value| value.checked_sub(2))
        else {
            break;
        };
        range_largest = next_largest;
        range_len = range.ack_range.as_u64();
    }
    false
}
