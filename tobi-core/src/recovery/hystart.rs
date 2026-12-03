// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! HyStart++ (RFC 9406)
//!
//! スロースタートの出口判定を RTT 増加の検知で改善する。CUBIC と CUBACK が
//! 共通に使う。両アルゴリズムの輻輳回避方式には依存しない。

use crate::time::{Duration, Timestamp};

// ---------------------------------------------------------------------------
// HyStart++ 定数 (RFC 9406 Section 4)
// ---------------------------------------------------------------------------

/// 最小 RTT 閾値 (4 ms)
const HYSTART_MIN_RTT_THRESH: Duration = Duration::from_millis(4);

/// 最大 RTT 閾値 (16 ms)
const HYSTART_MAX_RTT_THRESH: Duration = Duration::from_millis(16);

/// RTT 分割因子
const HYSTART_MIN_RTT_DIVISOR: u64 = 8;

/// ラウンドあたりの最小 RTT サンプル数
pub(crate) const HYSTART_N_RTT_SAMPLE: usize = 8;

/// CSS 成長除数
const HYSTART_CSS_GROWTH_DIVISOR: u64 = 4;

/// CSS 最大ラウンド数
const HYSTART_CSS_ROUNDS: usize = 5;

/// HyStart++ の状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HyStartPhase {
    /// 標準スロースタート
    SlowStart,
    /// 保守的スロースタート (CSS)
    Css { rounds: usize },
}

/// ラウンド終了時の遷移結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HyStartTransition {
    /// スロースタートを継続する
    Continue,
    /// CSS のラウンド上限に達したので輻輳回避へ移る
    EnterCongestionAvoidance,
}

/// HyStart++ (RFC 9406)
///
/// スロースタートの出口判定を RTT 増加検知で改善する。
#[derive(Debug)]
pub(crate) struct HyStartPlusPlus {
    /// 現在のフェーズ
    phase: HyStartPhase,
    /// 前ラウンドの最小 RTT
    last_round_min_rtt: Option<Duration>,
    /// 現在ラウンドの最小 RTT
    current_round_min_rtt: Option<Duration>,
    /// 現在ラウンドの RTT サンプル数
    rtt_sample_count: usize,
    /// ラウンド終了判定用の送信時刻境界
    ///
    /// RFC 9406 Section 4.2 は TCP のシーケンス番号でラウンドを区切る
    /// (windowEnd が ACK されたらラウンド終了)。QUIC ではパケット番号が
    /// 対応するが、本実装の HyStart++ は輻輳制御フック
    /// `on_ack_received` が受け取る「ACK された最新パケットの送信時刻」だけを
    /// 利用できる。パケット番号ベースの厳密なラウンド管理には CC フックへの
    /// 追加情報が必要なため、送信時刻による近似を使う。
    /// `start_new_round` で ACK 時刻を記録し、それ以降に送信されたパケットが
    /// ACK されたときにラウンド終了とみなす。近似はラウンド長を最大 1 RTT
    /// 程度過大にするが、RTT 増加検知の閾値判定への影響は小さい。
    round_end_time: Option<Timestamp>,
    /// CSS 開始時のベースライン最小 RTT
    css_baseline_min_rtt: Option<Duration>,
}

impl HyStartPlusPlus {
    /// 状態を初期化する
    pub(crate) fn new() -> Self {
        Self {
            phase: HyStartPhase::SlowStart,
            last_round_min_rtt: None,
            current_round_min_rtt: None,
            rtt_sample_count: 0,
            round_end_time: None,
            css_baseline_min_rtt: None,
        }
    }

    /// 新しいラウンドを開始する
    pub(crate) fn start_new_round(&mut self, now: Timestamp) {
        self.last_round_min_rtt = self.current_round_min_rtt;
        self.current_round_min_rtt = None;
        self.rtt_sample_count = 0;
        self.round_end_time = Some(now);
    }

    /// RTT サンプルを受け取る
    pub(crate) fn on_rtt_sample(&mut self, rtt: Duration) {
        self.current_round_min_rtt = Some(match self.current_round_min_rtt {
            Some(min) if rtt < min => rtt,
            Some(min) => min,
            None => rtt,
        });
        self.rtt_sample_count += 1;
    }

    /// ラウンド終了判定: newest_acked_time_sent が round_end_time 以上になったか
    pub(crate) fn is_round_ended(&self, newest_acked_time_sent: Timestamp) -> bool {
        match self.round_end_time {
            Some(end) => newest_acked_time_sent >= end,
            None => true,
        }
    }

    /// 現在のフェーズを返す
    pub(crate) fn phase(&self) -> HyStartPhase {
        self.phase
    }

    /// ラウンド終了時の状態遷移を行う
    ///
    /// スロースタートから CSS への移行、CSS からの復帰、CSS のラウンド
    /// 上限判定をここに閉じ込める。呼び出し側は cwnd の増加だけを担当する。
    pub(crate) fn on_round_ended(&mut self, now: Timestamp) -> HyStartTransition {
        match self.phase {
            HyStartPhase::SlowStart => {
                if self.should_exit_slow_start() {
                    self.css_baseline_min_rtt = self.current_round_min_rtt;
                    self.phase = HyStartPhase::Css { rounds: 0 };
                }
                self.start_new_round(now);
                HyStartTransition::Continue
            }
            HyStartPhase::Css { rounds } => {
                if self.should_reenter_slow_start() {
                    self.css_baseline_min_rtt = None;
                    self.phase = HyStartPhase::SlowStart;
                    self.start_new_round(now);
                    return HyStartTransition::Continue;
                }

                let rounds = rounds + 1;
                self.phase = HyStartPhase::Css { rounds };
                self.start_new_round(now);
                if rounds >= HYSTART_CSS_ROUNDS {
                    HyStartTransition::EnterCongestionAvoidance
                } else {
                    HyStartTransition::Continue
                }
            }
        }
    }

    /// ラウンド終了時にスロースタート終了判定を行う (RFC 9406 Section 3)
    ///
    /// 戻り値: true ならスロースタート終了、CSS に入る
    pub(crate) fn should_exit_slow_start(&self) -> bool {
        if self.rtt_sample_count < HYSTART_N_RTT_SAMPLE {
            return false;
        }

        let (current_min, last_min) = match (self.current_round_min_rtt, self.last_round_min_rtt) {
            (Some(c), Some(l)) => (c, l),
            _ => return false,
        };

        // RttThresh = max(MIN_RTT_THRESH, min(lastRoundMinRTT / MIN_RTT_DIVISOR, MAX_RTT_THRESH))
        let rtt_divisor = Duration::from_micros(last_min.as_micros() / HYSTART_MIN_RTT_DIVISOR);
        let rtt_thresh_inner = if rtt_divisor < HYSTART_MAX_RTT_THRESH {
            rtt_divisor
        } else {
            HYSTART_MAX_RTT_THRESH
        };
        let rtt_thresh = if HYSTART_MIN_RTT_THRESH > rtt_thresh_inner {
            HYSTART_MIN_RTT_THRESH
        } else {
            rtt_thresh_inner
        };

        // currentRoundMinRTT >= lastRoundMinRTT + RttThresh
        current_min >= last_min.saturating_add(rtt_thresh)
    }

    /// CSS でのウィンドウ増加量を計算する
    pub(crate) fn css_increment(&self, bytes_acknowledged: u64) -> u64 {
        bytes_acknowledged / HYSTART_CSS_GROWTH_DIVISOR
    }

    /// CSS で偽のスロースタート終了を検出した場合にスロースタートに戻る
    /// (RFC 9406 Section 3: currentRoundMinRTT < cssBaselineMinRtt)
    pub(crate) fn should_reenter_slow_start(&self) -> bool {
        // RFC 9406 Section 4.2: N_RTT_SAMPLE 個以上の RTT サンプルが
        // 得られたラウンドだけを判定対象にする。
        if self.rtt_sample_count < HYSTART_N_RTT_SAMPLE {
            return false;
        }
        match (self.current_round_min_rtt, self.css_baseline_min_rtt) {
            (Some(current), Some(baseline)) => current < baseline,
            _ => false,
        }
    }
}
