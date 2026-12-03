// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! BBRv3 inflight モデル (draft-ietf-ccwg-bbr-07 Section 5.5.6)
//!
//! BBRv2 との差分:
//! - inflight_hi → inflight_longterm
//! - inflight_lo → inflight_shortterm
//! - HandleSpuriousLossDetection() による inflight_longterm / inflight_shortterm 復元
//! - extra_acked フィルタ長が Startup 中は 1 ラウンド、それ以外は 10 ラウンド
//!   (Section 5.5.9)

use crate::recovery::bbr::bandwidth::Bandwidth;
use crate::recovery::bbr::retained_after_loss;
use crate::recovery::windowed_filter::RoundBasedMaxFilter;
use crate::time::{Duration, Timestamp};

/// min_rtt フィルタ長 (10s)
const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);

/// ProbeRTT 間隔 (5s)
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(5);

/// 頑健な BDP 用 RTT 推定に使う初期標本数の上限
///
/// ジッタ経路では RTT 標本の最小値がジッタ分布の下側の裾を拾い、BDP を
/// 過小評価する。更新を続ける窓から下位パーセンタイルを求めると、
/// キュー遅延も推定に混ざり、cwnd とキュー遅延が互いに押し上げ合う。
///
/// そのため推定は接続開始直後の固定個数の標本だけで行い、その値に
/// 固定する。初期の送信は cwnd が小さくキュー遅延が少ないため、下位
/// パーセンタイルは経路の伝搬遅延にジッタの下側の裾を加えた値になる。
/// RFC 9002 の min_rtt と同じく、推定は 1 回決めたら接続中に増やさない。
const ROBUST_BDP_RTT_INITIAL_SAMPLES: usize = 64;

/// 頑健な BDP 用 RTT 推定で使う下位パーセンタイル (分母)
///
/// 初期 64 標本を昇順に並べ、下位 12.5% に相当するインデックス
/// `(64 - 1) / 8 = 7` の値を使う。最小値だけに頼らず、中央値よりも
/// キュー遅延の影響を受けにくい推定にするため、下位パーセンタイルを使う。
const ROBUST_BDP_RTT_PERCENT_DEN: usize = 8;

/// 頑健な BDP 用 RTT 推定の上限倍率 (RFC 9002 の min_rtt に対する)
///
/// 初期標本に起動直後のキュー遅延が混ざる場合に備え、推定値は RFC 9002 の
/// min_rtt の 3 倍を上限にする。初期標本だけで決めるためフィードバックは
/// 閉じているが、上限は経路の変更や極端な初期値に対する防御として残す。
const ROBUST_BDP_RTT_MAX_RATIO: u32 = 3;

/// 頑健な BDP 用 RTT 推定で保持する標本数の上限
///
/// [`ROBUST_BDP_RTT_INITIAL_SAMPLES`] までしか記録しないため、それ以上の
/// 容量は使わない。no_std でも固定長配列で扱えるようにしている。
const ROBUST_BDP_RTT_CAPACITY: usize = ROBUST_BDP_RTT_INITIAL_SAMPLES;

/// Startup 中の ExtraACKed フィルタのウィンドウ長 (1 ラウンド)
///
/// draft-ietf-ccwg-bbr-07 Section 5.5.9: Startup 中は 1 ラウンド分のみ記憶する。
pub const STARTUP_EXTRA_ACKED_FILTER_LEN: u64 = 1;

/// 定常状態の ExtraACKed フィルタのウィンドウ長 (10 ラウンド)
///
/// draft-ietf-ccwg-bbr-07 Section 5.5.9 / Section 2.12:
/// BBR.ExtraAckedFilterLen = 10 packet-timed round trips。
pub const STEADY_EXTRA_ACKED_FILTER_LEN: u64 = 10;

/// inflight の「制限なし」を表す値
const INFLIGHT_UNLIMITED: u64 = u64::MAX;

/// BBRv3 inflight モデル
#[derive(Debug)]
pub struct Model {
    // --- min_rtt ---
    min_rtt: Option<Duration>,
    min_rtt_stamp: Option<Timestamp>,

    // --- 頑健な BDP 用 RTT 推定 ---
    /// 頑健な BDP 用 RTT 推定を有効にするか
    ///
    /// 既定は false。false のときは従来どおり `min_rtt` を BDP に使う。
    robust_bdp_rtt: bool,
    /// 初期の RTT 標本
    rtt_samples: [Duration; ROBUST_BDP_RTT_CAPACITY],
    /// 上記に入っている標本数
    rtt_samples_len: usize,
    /// 初期標本から求めた下位パーセンタイル (BDP 用)
    ///
    /// 一度確定したら接続中に再計算しない。キュー遅延を推定へ取り込まない
    /// ための固定である。
    bdp_rtt_estimate: Option<Duration>,

    // --- ProbeRTT スケジューリング ---
    probe_rtt_min_delay: Option<Duration>,
    probe_rtt_min_stamp: Option<Timestamp>,
    probe_rtt_expired: bool,

    // --- ExtraACKed ---
    extra_acked_filter: RoundBasedMaxFilter,
    extra_acked_interval_start: Option<Timestamp>,
    extra_acked_delivered: u64,
    extra_acked: u64,

    // --- inflight 上下限 ---
    /// 長期 inflight 上限 (BBRv2 の inflight_hi)
    /// None = 制限なし (初期状態、または未設定)
    inflight_longterm: Option<u64>,
    /// 短期 inflight 下限 (BBRv2 の inflight_lo)
    /// None = 制限なし (初期状態、またはリセット済み)
    inflight_shortterm: Option<u64>,
}

impl Model {
    pub fn new() -> Self {
        Self::with_robust_bdp_rtt(false)
    }

    /// 頑健な BDP 用 RTT 推定の有無を指定してモデルを作成する
    ///
    /// `robust` が false のときは従来と同じ挙動になる。true のときは
    /// [`Model::bdp_min_rtt`] が初期 64 標本の下位 12.5% を返し、cwnd と
    /// inflight の目標 (`bdp_multiple`) だけがその値を使う。推定は接続開始
    /// 直後に 1 回だけ確定し、以後は変えない。
    /// BBR の窓付き最小 RTT と、標本判定に使う生涯最小 RTT は別に扱う。
    pub fn with_robust_bdp_rtt(robust: bool) -> Self {
        Self {
            min_rtt: None,
            min_rtt_stamp: None,
            probe_rtt_min_delay: None,
            probe_rtt_min_stamp: None,
            probe_rtt_expired: false,
            robust_bdp_rtt: robust,
            rtt_samples: [Duration::ZERO; ROBUST_BDP_RTT_CAPACITY],
            rtt_samples_len: 0,
            bdp_rtt_estimate: None,
            extra_acked_filter: RoundBasedMaxFilter::new(STEADY_EXTRA_ACKED_FILTER_LEN),
            extra_acked_interval_start: None,
            extra_acked_delivered: 0,
            extra_acked: 0,
            inflight_longterm: None,
            inflight_shortterm: None,
        }
    }

    pub fn min_rtt(&self) -> Option<Duration> {
        self.min_rtt
    }

    /// BDP の計算に使う RTT を返す
    ///
    /// 頑健な BDP 用 RTT 推定が有効で、推定が確定しているときは初期標本の
    /// 下位 12.5% と窓付き最小 RTT の大きい方を返す。それ以外は窓付き最小 RTT を返す。
    ///
    /// ジッタのある経路では窓付き最小 RTT がジッタ分布の下側になり、
    /// BDP = bw × min_rtt を過小評価する。下位パーセンタイルは最小値より
    /// 大きく、かつ中央値より小さいため、キュー遅延を過大に取り込まずに
    /// BDP の過小評価だけを緩められる。
    pub fn bdp_min_rtt(&self) -> Option<Duration> {
        if self.robust_bdp_rtt
            && let Some(estimate) = self.bdp_rtt_estimate
        {
            return Some(estimate.max(self.min_rtt.unwrap_or(Duration::ZERO)));
        }
        self.min_rtt
    }

    /// RTT 標本を頑健な BDP 用 RTT 推定へ記録する
    ///
    /// 推定が確定するまでは初期標本として数え、[`ROBUST_BDP_RTT_INITIAL_SAMPLES`]
    /// 個に達した時点で下位 12.5% を計算して固定する。確定後は記録しない。
    /// 初期標本だけで決めることで、キュー遅延が推定へ入り込む経路を断つ。
    fn record_bdp_rtt_sample(&mut self, rtt_sample: Duration) {
        if !self.robust_bdp_rtt || self.bdp_rtt_estimate.is_some() {
            return;
        }
        if self.rtt_samples_len == ROBUST_BDP_RTT_CAPACITY {
            return;
        }
        self.rtt_samples[self.rtt_samples_len] = rtt_sample;
        self.rtt_samples_len += 1;
        if self.rtt_samples_len < ROBUST_BDP_RTT_INITIAL_SAMPLES {
            return;
        }
        // 初期標本を昇順に整列する。要素数は 64 個であり、接続開始時に
        // 1 回だけ行うので挿入ソートで十分である。
        let mut sorted = self.rtt_samples;
        for index in 1..self.rtt_samples_len {
            let value = sorted[index];
            let mut position = index;
            while position > 0 && sorted[position - 1] > value {
                sorted[position] = sorted[position - 1];
                position -= 1;
            }
            sorted[position] = value;
        }
        let index = (self.rtt_samples_len - 1) / ROBUST_BDP_RTT_PERCENT_DEN;
        // 初期標本にキュー遅延が混ざる場合に備え、RFC 9002 の min_rtt の
        // 一定倍を上限にする。
        let capped = match self.min_rtt {
            Some(min_rtt) => sorted[index].min(min_rtt.mul(ROBUST_BDP_RTT_MAX_RATIO)),
            None => sorted[index],
        };
        self.bdp_rtt_estimate = Some(capped);
        // 計測時に RFC 9002 の min_rtt と BDP 用の推定値の差を追えるように
        // する。既定の INFO では出ない。
        tracing::debug!(
            rfc_min_rtt_us = self.min_rtt.unwrap_or(Duration::ZERO).as_micros(),
            robust_bdp_rtt_us = capped.as_micros(),
            samples = self.rtt_samples_len,
            "robust bdp rtt updated"
        );
    }

    pub fn extra_acked(&self) -> u64 {
        self.extra_acked
    }

    /// inflight 長期上限を返す (未設定の場合は INFLIGHT_UNLIMITED)
    pub fn inflight_longterm(&self) -> u64 {
        self.inflight_longterm.unwrap_or(INFLIGHT_UNLIMITED)
    }

    /// inflight 長期上限が設定済みか
    pub fn has_inflight_longterm(&self) -> bool {
        self.inflight_longterm.is_some()
    }

    pub fn set_inflight_longterm(&mut self, value: u64) {
        self.inflight_longterm = Some(value);
    }

    /// inflight 短期下限を返す (未設定の場合は INFLIGHT_UNLIMITED)
    pub fn inflight_shortterm(&self) -> u64 {
        self.inflight_shortterm.unwrap_or(INFLIGHT_UNLIMITED)
    }

    pub fn probe_rtt_expired(&self) -> bool {
        self.probe_rtt_expired
    }

    pub fn update_min_rtt(&mut self, rtt_sample: Duration, now: Timestamp) {
        self.probe_rtt_expired = match self.probe_rtt_min_stamp {
            Some(stamp) => now >= stamp + PROBE_RTT_INTERVAL,
            // 未測定なら期限切れではなく、測定期間をここから始める。
            // draft-ietf-ccwg-bbr-07 Section 5.3.4.3: 古い測定値の再測定と
            // 初回測定を区別する。draft 改訂で期間が変わる可能性がある。
            None => false,
        };

        if self.probe_rtt_min_delay.is_none_or(|d| rtt_sample < d) || self.probe_rtt_expired {
            self.probe_rtt_min_delay = Some(rtt_sample);
            self.probe_rtt_min_stamp = Some(now);
        }

        let min_rtt_expired = match self.min_rtt_stamp {
            Some(stamp) => now >= stamp + MIN_RTT_FILTER_LEN,
            None => true,
        };

        if self.min_rtt.is_none_or(|d| {
            self.probe_rtt_min_delay
                .expect("probe_rtt_min_delay must be set before min_rtt")
                < d
        }) || min_rtt_expired
        {
            self.min_rtt = self.probe_rtt_min_delay;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }

        // 頑健な BDP 用 RTT 推定には、最小値フィルタが捨てる標本も含めて
        // すべての RTT 標本を渡す。最小値だけを見るとジッタの下側の裾しか
        // 残らないため、分布の下位パーセンタイルを別に数える必要がある。
        self.record_bdp_rtt_sample(rtt_sample);
    }

    pub fn schedule_next_probe_rtt(&mut self, now: Timestamp) {
        self.probe_rtt_min_stamp = Some(now);
    }

    /// ACK aggregation 推定を更新する
    ///
    /// draft-ietf-ccwg-bbr-07 Section 5.5.9
    ///
    /// `filter_len` は extra_acked フィルタのウィンドウ長 (ラウンド数)。
    /// Startup 中は `STARTUP_EXTRA_ACKED_FILTER_LEN` (1)、
    /// それ以外は `STEADY_EXTRA_ACKED_FILTER_LEN` (10) を渡す。
    pub fn update_ack_aggregation(
        &mut self,
        bw: Bandwidth,
        newly_acked: u64,
        cwnd: u64,
        round_count: u64,
        filter_len: u64,
        now: Timestamp,
    ) {
        let interval = match self.extra_acked_interval_start {
            Some(start) => now - start,
            None => {
                self.extra_acked_interval_start = Some(now);
                Duration::ZERO
            }
        };
        let mut expected_delivered = bw.bytes_for_duration(interval);
        // ACK レートが期待帯域を下回る場合は集約エピソードが終了したとみなし、
        // サンプリング区間を現在時刻からやり直す。
        // このとき expected_delivered も 0 に戻さないと、直後に追加する
        // newly_acked から古い区間の期待配送量を差し引いてしまう。
        if self.extra_acked_delivered <= expected_delivered {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = Some(now);
            expected_delivered = 0;
        }
        self.extra_acked_delivered += newly_acked;
        let extra = self
            .extra_acked_delivered
            .saturating_sub(expected_delivered)
            .min(cwnd);
        self.extra_acked_filter
            .update_with_window_length(extra, round_count, filter_len);
        self.extra_acked = self.extra_acked_filter.value().unwrap_or(0);
    }

    pub fn reset_ack_aggregation_interval(&mut self) {
        self.extra_acked_interval_start = None;
    }

    pub fn raise_inflight_longterm(&mut self, delta: u64) {
        self.inflight_longterm = Some(self.inflight_longterm().saturating_add(delta));
    }

    pub fn init_inflight_shortterm(&mut self, cwnd: u64) {
        if self.inflight_shortterm.is_none() {
            self.inflight_shortterm = Some(cwnd);
        }
    }

    pub fn update_inflight_shortterm(&mut self, inflight_latest: u64) {
        let current = self.inflight_shortterm();
        self.inflight_shortterm = Some(inflight_latest.max(retained_after_loss(current)));
    }

    pub fn reset_inflight_shortterm(&mut self) {
        self.inflight_shortterm = None;
    }

    /// Spurious loss 検出時に inflight_longterm を復元する
    ///
    /// draft-ietf-ccwg-bbr-07 Section 5.5.11.2:
    /// BBR.inflight_longterm = max(BBR.inflight_longterm, BBR.undo_inflight_longterm)
    ///
    /// 損失回復開始時に保存した値 (`saved`) を渡す。
    pub fn restore_inflight_longterm(&mut self, saved: u64) {
        // u64::MAX は「制限なし (Infinity)」の内部表現である。現在値または
        // 保存値のどちらかが Infinity なら max() の結果も Infinity であり、
        // 通常の値として max() すると制限なしを表す Some(u64::MAX) が
        // 設定済みに変わってしまうため、None のまま維持する。
        let current = self.inflight_longterm();
        if current == INFLIGHT_UNLIMITED || saved == INFLIGHT_UNLIMITED {
            self.inflight_longterm = None;
            return;
        }
        self.inflight_longterm = Some(current.max(saved));
    }

    /// Spurious loss 検出時に inflight_shortterm を復元する
    ///
    /// draft-ietf-ccwg-bbr-07 Section 5.5.11.2:
    /// BBR.inflight_shortterm = max(BBR.inflight_shortterm, BBR.undo_inflight_shortterm)
    pub fn restore_inflight_shortterm(&mut self, saved: u64) {
        // restore_inflight_longterm と同じく、Infinity は Infinity のまま維持する。
        let current = self.inflight_shortterm();
        if current == INFLIGHT_UNLIMITED || saved == INFLIGHT_UNLIMITED {
            self.inflight_shortterm = None;
            return;
        }
        self.inflight_shortterm = Some(current.max(saved));
    }
}

impl Default for Model {
    fn default() -> Self {
        Self::new()
    }
}
