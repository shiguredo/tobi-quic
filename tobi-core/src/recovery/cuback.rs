// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! CUBACK 輻輳制御 (draft-kazuho-ccwg-cuback-01)
//!
//! CUBIC の輻輳回避を ACK 駆動へ書き換えたアルゴリズムである。輻輳回避の
//! 開始時にパラメータを確定し、以後は現在の cwnd だけを入力とする純関数で
//! 1 セグメント増やすまでに必要な ACK バイト数を求める。時間で進む窓推定と、
//! アプリケーション制限に合わせて止める epoch 参照時刻を持たない。
//!
//! この draft は Internet-Draft であり、将来変更される可能性がある。
//! 既定の輻輳制御は CUBIC のままで、CUBACK は draft に基づく選択肢として提供する。
//!
//! スロースタートは RFC 9002 Section 7.3.1 の指数的増加と HyStart++ (RFC 9406)
//! を使う。HyStart++ は CUBIC と共通の実装であり、両アルゴリズムの輻輳回避
//! 方式には依存しない。
//!
//! ## 参照
//!
//! - draft-kazuho-ccwg-cuback-01: CUBACK: CUBIC Driven by the ACK Clock
//! - RFC 9438: CUBIC for Fast and Long-Distance Networks
//! - RFC 9406: HyStart++: Modified Slow Start for TCP
//! - RFC 9002: QUIC Loss Detection and Congestion Control

use crate::recovery::congestion::{
    CongestionControl, CongestionControlFactory, CongestionStateKind, IdleReason,
};
use crate::recovery::hystart::{HyStartPhase, HyStartPlusPlus, HyStartTransition};
use crate::recovery::pacing::Pacer;
use crate::recovery::{initial_window, minimum_window};
use crate::time::{Duration, Timestamp};

// ---------------------------------------------------------------------------
// CUBACK 定数 (draft-kazuho-ccwg-cuback-01 Section 3)
// ---------------------------------------------------------------------------

/// CUBIC の積極性パラメータ
const C: f64 = 0.4;

/// 乗法的減少係数の分子 (beta_cubic = 0.7 を整数で計算する)
const BETA_NUM: u64 = 7;

/// 乗法的減少係数の分母
const BETA_DEN: u64 = 10;

/// CUBIC の乗法的減少係数 (W_max の計算など、浮動小数点が必要な箇所で使う)
const BETA_CUBIC: f64 = 0.7;

/// Reno-フレンドリー領域での加法的増加係数
///
/// 仕様の推奨値 0.529 ではなく、定義どおり 3 * (1 - beta) / (1 + beta) を使う。
/// テストベクタもこの値で計算されている。
const ALPHA_CUBIC: f64 = 3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC);

/// pacing rate のゲイン (RFC 9002 Section 7.7 の N = 1.25)
const PACING_GAIN_NUM: u64 = 5;

/// pacing rate のゲインの分母
const PACING_GAIN_DEN: u64 = 4;

/// RTT 標本がない間に使う初期 RTT (RFC 9002 Appendix B.1)
const INITIAL_RTT: Duration = Duration::from_millis(333);

// ---------------------------------------------------------------------------
// CUBACK の状態
// ---------------------------------------------------------------------------

/// CUBACK の輻輳制御状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CubackState {
    /// スロースタート (RFC 9002 Section 7.3.1)
    SlowStart,
    /// リカバリ: ロス検出後、recovery_start_time 以降のパケットが ACK されるまで
    Recovery { recovery_start_time: Timestamp },
    /// 輻輳回避: ACK 駆動の D(w) に従ってウィンドウを増加する
    CongestionAvoidance,
}

// ---------------------------------------------------------------------------
// 輻輳回避の epoch パラメータと純関数
// ---------------------------------------------------------------------------

/// 輻輳回避の開始時に確定し、次の輻輳イベントまで変更しないパラメータ
///
/// 窓の単位は SMSS を 1 としたセグメントである。仕様の式をそのまま扱うため、
/// 内部ではセグメント単位の f64 で計算する。
#[derive(Debug, Clone, Copy)]
struct CubackEpoch {
    /// 前回の輻輳イベント時の窓 (セグメント)
    w_max: f64,
    /// 輻輳回避開始時の窓 (セグメント)
    cwnd_epoch: f64,
    /// 窓を削減する前の窓 (セグメント)
    ///
    /// A_reno で alpha_cubic から 1 へ切り替える位置である
    /// (draft-kazuho-ccwg-cuback-01 Section 3.1)。
    cwnd_prior: f64,
    /// ボトルネックがデータを届ける速度 (セグメント/秒)
    bandwidth: f64,
    /// cwnd_epoch から W_max へ到達する時間 (秒)
    k: f64,
}

impl CubackEpoch {
    /// 輻輳回避のパラメータを確定する
    fn new(w_max: f64, cwnd_epoch: f64, cwnd_prior: f64, bandwidth: f64) -> Self {
        // 仕様では cwnd_prior >= cwnd_epoch である。最小ウィンドウでの
        // クランプなどで逆転した場合に A_reno が負の領域へ入らないよう、
        // 同じ値へ寄せる。
        let cwnd_prior = cwnd_prior.max(cwnd_epoch);
        let k = libm::cbrt((w_max - cwnd_epoch) / C);
        Self {
            w_max,
            cwnd_epoch,
            cwnd_prior,
            bandwidth,
            k,
        }
    }

    /// 3 次曲線の逆関数 A_cubic(w) を返す (セグメント)
    ///
    /// A_cubic(w) = bandwidth * (K + cbrt((w - W_max) / C))
    fn a_cubic(&self, w: f64) -> f64 {
        self.bandwidth * (self.k + libm::cbrt((w - self.w_max) / C))
    }

    /// Reno-フレンドリー曲線の逆関数 A_reno(w) を返す (セグメント)
    ///
    /// alpha_cubic から 1 への切り替えは W_max ではなく cwnd_prior で行う
    /// (draft-kazuho-ccwg-cuback-01 Section 3.1)。
    fn a_reno(&self, w: f64) -> f64 {
        if w <= self.cwnd_prior {
            (w - self.cwnd_epoch) * (w + self.cwnd_epoch - 1.0) / (2.0 * ALPHA_CUBIC)
        } else {
            (self.cwnd_prior - self.cwnd_epoch) * (self.cwnd_prior + self.cwnd_epoch - 1.0)
                / (2.0 * ALPHA_CUBIC)
                + (w - self.cwnd_prior) * (w + self.cwnd_prior - 1.0) / 2.0
        }
    }

    /// 2 つの曲線の小さい方を返す (セグメント)
    ///
    /// CUBIC は 2 つの窓成長関数の大きい方を選ぶ。両者は単調増加なので、
    /// その逆関数は 2 つの逆関数の小さい方になる
    /// (draft-kazuho-ccwg-cuback-01 Appendix A)。
    fn a(&self, w: f64) -> f64 {
        self.a_cubic(w).min(self.a_reno(w))
    }

    /// 窓を w から w + 1 へ増やすために必要な ACK データ量を返す (セグメント)
    ///
    /// D(w) = max(2, A(w + 1) - A(w))
    fn d(&self, w: f64) -> f64 {
        (self.a(w + 1.0) - self.a(w)).max(2.0)
    }

    /// バイト単位の cwnd に対する D(cwnd) を返す (バイト)
    ///
    /// A は連続関数なので、必要な ACK バイト数は切り上げる。
    fn d_bytes(&self, cwnd_bytes: u64, max_datagram_size: u64) -> u64 {
        let w = cwnd_bytes as f64 / max_datagram_size as f64;
        let d = self.d(w) * max_datagram_size as f64;
        let d = libm::ceil(d);
        if d >= u64::MAX as f64 {
            u64::MAX
        } else {
            d as u64
        }
    }

    /// cwnd を 1 セグメント増やしてよいかを rate-limited の上限で判定する
    ///
    /// draft-kazuho-ccwg-cuback-01 Section 3.3.1:
    /// `(A(w + 1) - A(maxFS) <= maxFS かつ w + 1 <= 1.5 * maxFS) または
    /// w <= maxFS` のときだけ増加を許す。
    fn allows_increase(
        &self,
        cwnd_bytes: u64,
        max_flight_size: u64,
        max_datagram_size: u64,
    ) -> bool {
        // 仕様の窓はセグメント単位の整数である。cwnd と FlightSize をバイトで
        // 保持しているため、SMSS で割った商をセグメント数として使う。端数を
        // 切り捨てずに比較すると、cwnd が SMSS の倍数でないときに w が
        // maxFS をわずかに上回り、cwnd を埋め切っていても増加が止まる。
        let w = cwnd_bytes / max_datagram_size;
        let max_fs = max_flight_size / max_datagram_size;
        let next = w.saturating_add(1);
        (self.a(next as f64) - self.a(max_fs as f64) <= max_fs as f64
            && next as f64 <= 1.5 * max_fs as f64)
            || w <= max_fs
    }
}

// ---------------------------------------------------------------------------
// CUBACK 輻輳制御器
// ---------------------------------------------------------------------------

/// CUBACK 輻輳制御 (draft-kazuho-ccwg-cuback-01)
///
/// RFC 10069 Section 5.3:
/// パスごとに独立した輻輳制御状態を保持する。
#[derive(Debug)]
pub struct Cuback {
    /// 輻輳ウィンドウ (バイト)
    congestion_window: u64,
    /// 送信中バイト数 (ACK 未受信)
    bytes_in_flight: u64,
    /// スロースタート閾値
    ssthresh: u64,
    /// 輻輳制御の状態
    state: CubackState,
    /// 直近の輻輳イベントで復旧期間を開始した時刻
    ///
    /// RFC 9002 Appendix B.6 の `InCongestionRecovery(sent_time)` に使う。
    /// 復旧期間が終了した後も保持し、復旧開始前に送信されたパケットの
    /// 損失が遅れて宣言されても二度目の削減をしないようにする。
    last_recovery_start_time: Option<Timestamp>,
    /// 最大データグラムサイズ
    max_datagram_size: u64,
    /// 直近の送信で cwnd を埋め切れたか (app-limited 判定、RFC 9002 Section 7.8)
    cwnd_limited: bool,
    /// 現在の輻輳回避 epoch のパラメータ
    epoch: Option<CubackEpoch>,
    /// 次の 1 セグメント増加のために ACK を待っているバイト数
    pending: u64,
    /// 前回の輻輳イベント時の窓 (セグメント)
    ///
    /// Fast Convergence の判定に使う (RFC 9438 Section 4.7)。輻輳イベントを
    /// またいで保持する。
    w_max: f64,
    /// 平滑化 RTT
    smoothed_rtt: Duration,
    /// HyStart++ 状態
    hystart: HyStartPlusPlus,
    /// cwnd を最後に削減して以降に観測した最大の FlightSize (バイト)
    ///
    /// draft-kazuho-ccwg-cuback-01 Section 3.3.1 の rate-limited 上限に使う。
    max_flight_size: u64,
    /// Pacing (RFC 9002 Section 7.7)
    pacer: Pacer,
}

impl Cuback {
    /// 新しい CUBACK 輻輳制御器を作成する
    ///
    /// # Panics
    ///
    /// `max_datagram_size` が 0 の場合。
    pub fn new(max_datagram_size: u64) -> Self {
        assert!(
            max_datagram_size > 0,
            "max_datagram_size must be greater than zero"
        );
        Self {
            congestion_window: initial_window(max_datagram_size),
            bytes_in_flight: 0,
            ssthresh: u64::MAX,
            state: CubackState::SlowStart,
            last_recovery_start_time: None,
            max_datagram_size,
            // 送信実績が無い間は cwnd 律速扱いにする
            cwnd_limited: true,
            epoch: None,
            pending: 0,
            w_max: 0.0,
            smoothed_rtt: INITIAL_RTT,
            hystart: HyStartPlusPlus::new(),
            // RATE-LIMITED Section 3: 輻輳制御の開始時に maxFS を initcwnd へ
            // 初期化しなければならない (MUST)。小さな初回送信でも、ここで
            // initcwnd を下回らないようにする。
            max_flight_size: initial_window(max_datagram_size),
            pacer: Pacer::new(max_datagram_size),
        }
    }

    /// 現在の輻輳状態を返す
    pub fn state(&self) -> CubackState {
        self.state
    }

    /// ssthresh を返す
    pub fn ssthresh(&self) -> u64 {
        self.ssthresh
    }

    /// バイトをセグメントに変換する
    fn bytes_to_segments(&self, bytes: u64) -> f64 {
        bytes as f64 / self.max_datagram_size as f64
    }

    /// 平滑化 RTT を秒で返す
    ///
    /// RTT 標本がない間は初期 RTT を使う。0 除算を避けるため下限を 1 とする。
    fn rtt_seconds(&self) -> f64 {
        self.smoothed_rtt.as_micros().max(1) as f64 / 1_000_000.0
    }

    /// smoothed RTT と cwnd から pacing rate を更新する
    ///
    /// RFC 9002 Section 7.7 の rate = N * congestion_window / smoothed_rtt
    /// (N = 1.25) を使う。
    fn update_pacing_rate(&mut self) {
        let rtt_us = self.smoothed_rtt.as_micros();
        if rtt_us == 0 {
            return;
        }
        let rate = (self.congestion_window as u128 * PACING_GAIN_NUM as u128 * 1_000_000)
            / (rtt_us as u128 * PACING_GAIN_DEN as u128);
        self.pacer
            .set_pacing_rate_value(rate.min(u64::MAX as u128) as u64);
    }

    /// 輻輳イベントなしで輻輳回避に入るときの epoch を確定する
    ///
    /// スロースタートの終了など、cwnd を削減せずに輻輳回避へ移る場合である。
    /// cwnd は削減しないので W_max = cwnd_epoch となり K は 0 になる
    /// (draft-kazuho-ccwg-cuback-01 Section 3)。
    fn enter_congestion_avoidance_without_event(&mut self) {
        let cwnd = self.bytes_to_segments(self.congestion_window);
        let bandwidth = cwnd / self.rtt_seconds();
        self.w_max = cwnd;
        self.epoch = Some(CubackEpoch::new(cwnd, cwnd, cwnd, bandwidth));
        self.pending = 0;
    }

    /// 乗法的減少と epoch パラメータの確定を行う
    ///
    /// RFC 9438 Section 4.6 / Section 4.7 と
    /// draft-kazuho-ccwg-cuback-01 Section 3 / Section 3.1 に従う。
    fn multiplicative_decrease(&mut self) {
        // 削減前の cwnd が cwnd_prior であり、bandwidth の分子でもある。
        let cwnd_prior = self.bytes_to_segments(self.congestion_window);

        // Fast Convergence: 削減前の cwnd が前回の W_max を下回るとき、
        // W_max をさらに下げる (RFC 9438 Section 4.7)。
        if cwnd_prior < self.w_max {
            self.w_max = cwnd_prior * (1.0 + BETA_CUBIC) / 2.0;
        } else {
            self.w_max = cwnd_prior;
        }

        // beta_cubic = 0.7 を整数で計算し、減少則を浮動小数点に依存させない。
        let retained = self.congestion_window.saturating_mul(BETA_NUM) / BETA_DEN;
        self.ssthresh = retained.max(minimum_window(self.max_datagram_size));
        self.congestion_window = self.ssthresh;

        // epoch のパラメータは輻輳イベントの時点で確定し、次のイベントまで
        // 変更しない (draft-kazuho-ccwg-cuback-01 Section 3)。
        let cwnd_epoch = self.bytes_to_segments(self.congestion_window);
        let bandwidth = cwnd_prior / self.rtt_seconds();
        self.epoch = Some(CubackEpoch::new(
            self.w_max, cwnd_epoch, cwnd_prior, bandwidth,
        ));
        self.pending = 0;
        // rate-limited 上限の maxFS は cwnd の削減時に 0 へ戻し、削減後の最初の
        // FlightSize 標本から測り直す (draft-ietf-ccwg-ratelimited-increase-11
        // Section 3)。削減前の FlightSize を引き継ぐと、削減後の cwnd より
        // 大きい値が上限に残り、制限が緩む。
        self.max_flight_size = 0;
    }

    /// 新しい輻輳イベントを処理する (RFC 9002 Section 7.3.2 / Appendix B.6)
    fn on_congestion_event(&mut self, now: Timestamp) {
        // Recovery 中は追加の輻輳イベントを無視する (RFC 9002 Appendix B.6)
        if matches!(self.state, CubackState::Recovery { .. }) {
            return;
        }

        // 復旧期間の開始時刻を記録する。復旧期間が終了しても保持し、
        // 復旧開始前に送信されたパケットの遅れた損失を判別できるようにする。
        self.last_recovery_start_time = Some(now);

        self.multiplicative_decrease();
        self.state = CubackState::Recovery {
            recovery_start_time: now,
        };

        self.update_pacing_rate();
    }

    /// 輻輳回避中の ACK を処理する
    ///
    /// draft-kazuho-ccwg-cuback-01 Section 3 の擬似コードをバイト単位で行う。
    /// pending が D(cwnd) に達するたびに cwnd を 1 SMSS 増やす。
    fn congestion_avoidance_on_ack(&mut self, bytes_acknowledged: u64) {
        // cwnd を埋めていない ACK では増加させない
        // (RFC 9438 Section 5.8 / RFC 9002 Section 7.8)。
        if !self.cwnd_limited || bytes_acknowledged == 0 {
            return;
        }
        let Some(epoch) = self.epoch else {
            return;
        };

        self.pending = self.pending.saturating_add(bytes_acknowledged);
        loop {
            let d = epoch.d_bytes(self.congestion_window, self.max_datagram_size);
            if self.pending < d {
                break;
            }
            if !epoch.allows_increase(
                self.congestion_window,
                self.max_flight_size,
                self.max_datagram_size,
            ) {
                // 増加が rate-limited の上限で止まっている間は、閾値を超えた
                // 分をためておかない。許されたときに複数セグメントをまとめて
                // 増やすと上限を一時的に超えるためである。
                self.pending = d;
                break;
            }
            self.pending -= d;
            if self.congestion_window > u64::MAX - self.max_datagram_size {
                self.congestion_window = u64::MAX;
                break;
            }
            self.congestion_window += self.max_datagram_size;
        }
    }
}

impl CongestionControl for Cuback {
    fn state_kind(&self) -> CongestionStateKind {
        match self.state {
            CubackState::SlowStart => CongestionStateKind::SlowStart,
            CubackState::Recovery { .. } => CongestionStateKind::Recovery,
            CubackState::CongestionAvoidance => CongestionStateKind::CongestionAvoidance,
        }
    }

    /// in-flight パケットの送信時に呼び出す (RFC 9002 Appendix B.4)
    fn on_packet_sent(&mut self, sent_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(sent_bytes);
        // 直近の送信で cwnd を埋め切れたかを記録する (RFC 9002 Section 7.8)。
        self.cwnd_limited =
            self.bytes_in_flight.saturating_add(self.max_datagram_size) > self.congestion_window;
        // rate-limited 上限に使う最大 FlightSize を更新する。
        self.max_flight_size = self.max_flight_size.max(self.bytes_in_flight);
    }

    fn on_packet_acked_bytes(&mut self, acked_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
    }

    /// PMTU の更新を 1 データグラム長に反映する
    ///
    /// RFC 8899 Section 3: PLPMTU の更新で輻輳ウィンドウをバイト単位で増やしては
    /// ならない (MUST NOT)。cwnd のバイト数は据え置く。epoch は新しい SMSS に
    /// 換算して K を再計算し、閾値の途中経過である pending は破棄する。
    /// pacing rate と送信量子も更新する。
    ///
    /// # Panics
    ///
    /// `new_mtu` が 0 の場合。
    fn on_mtu_update(&mut self, new_mtu: u64) {
        assert!(new_mtu > 0, "max_datagram_size must be greater than zero");
        if new_mtu != self.max_datagram_size {
            // epoch のパラメータはセグメント単位なので、SMSS の変化に
            // 合わせてバイト量を保つように換算する。換算しないと、同じ
            // cwnd バイト数に対して曲線の評価点がずれる。
            let ratio = self.max_datagram_size as f64 / new_mtu as f64;
            self.w_max *= ratio;
            if let Some(epoch) = self.epoch.as_mut() {
                *epoch = CubackEpoch::new(
                    epoch.w_max * ratio,
                    epoch.cwnd_epoch * ratio,
                    epoch.cwnd_prior * ratio,
                    epoch.bandwidth * ratio,
                );
            }
            self.max_datagram_size = new_mtu;
            self.pending = 0;
            self.pacer.set_send_quantum(new_mtu);
        }
        self.update_pacing_rate();
    }

    fn on_packet_discarded_bytes(&mut self, discarded_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(discarded_bytes);
    }

    fn on_ack_received(
        &mut self,
        bytes_acknowledged: u64,
        newest_acked_time_sent: Timestamp,
        now: Timestamp,
    ) {
        match self.state {
            CubackState::SlowStart => {
                // HyStart++ のラウンド管理 (RFC 9406 Section 4.2)。
                let round_ended = self.hystart.is_round_ended(newest_acked_time_sent);

                // cwnd を埋めていない ACK では増加させない
                // (RFC 9002 Section 7.8)。
                if self.cwnd_limited {
                    let increment = match self.hystart.phase() {
                        HyStartPhase::SlowStart => bytes_acknowledged,
                        HyStartPhase::Css { .. } => self.hystart.css_increment(bytes_acknowledged),
                    };
                    self.congestion_window = self.congestion_window.saturating_add(increment);
                }

                let mut enter_congestion_avoidance = false;
                if round_ended
                    && self.hystart.on_round_ended(now)
                        == HyStartTransition::EnterCongestionAvoidance
                {
                    // CSS のラウンド上限に達したら輻輳回避へ移る。
                    self.ssthresh = self.congestion_window;
                    enter_congestion_avoidance = true;
                }

                // ssthresh を超えたら輻輳回避へ移る。
                if !enter_congestion_avoidance && self.congestion_window >= self.ssthresh {
                    enter_congestion_avoidance = true;
                }
                if enter_congestion_avoidance {
                    self.enter_congestion_avoidance_without_event();
                    self.state = CubackState::CongestionAvoidance;
                }
            }
            CubackState::Recovery {
                recovery_start_time,
            } => {
                // Recovery 中はウィンドウを増加しない。recovery_start_time より
                // 後に送信されたパケットが ACK されたら終了する。
                if newest_acked_time_sent > recovery_start_time {
                    self.state = CubackState::CongestionAvoidance;
                }
            }
            CubackState::CongestionAvoidance => {
                self.congestion_avoidance_on_ack(bytes_acknowledged);
            }
        }

        self.update_pacing_rate();
    }

    fn on_packets_lost(&mut self, lost_bytes: u64, now: Timestamp) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);

        self.on_congestion_event(now);
    }

    /// ロスト検出時に、ロストしたパケット群の最新送信時刻を伴って呼び出す
    ///
    /// RFC 9002 Appendix B.6: 損失パケットの送信時刻が直近の復旧開始時刻
    /// 以前なら、復旧期間の内側として新しい輻輳イベントにしない。
    fn on_packets_lost_with_sent_time(
        &mut self,
        lost_bytes: u64,
        sent_time_of_last_loss: Timestamp,
        now: Timestamp,
    ) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);

        if let Some(recovery_start_time) = self.last_recovery_start_time
            && sent_time_of_last_loss <= recovery_start_time
        {
            return;
        }

        self.on_congestion_event(now);
    }

    /// ECN-CE カウントの増加を新しい輻輳イベントとして扱う
    /// (RFC 9002 Section 7.1 / Appendix B.7)
    fn on_ecn_ce_count(&mut self, ce_count: u64, now: Timestamp) {
        if ce_count == 0 {
            return;
        }

        self.on_congestion_event(now);
    }

    /// ECN CE カウントの増加を、最大 ACK パケットの送信時刻を伴って処理する
    ///
    /// RFC 9002 Appendix B.7: 復旧開始前に送信したパケットの CE 通知が
    /// 復旧期間の終了後に届いても、新しい輻輳イベントにしない。
    fn on_ecn_ce_count_with_sent_time(
        &mut self,
        ce_count: u64,
        sent_time_of_largest_acked: Timestamp,
        now: Timestamp,
    ) {
        if ce_count == 0 {
            return;
        }

        if let Some(recovery_start_time) = self.last_recovery_start_time
            && sent_time_of_largest_acked <= recovery_start_time
        {
            return;
        }

        self.on_congestion_event(now);
    }

    fn on_persistent_congestion(&mut self) {
        self.congestion_window = minimum_window(self.max_datagram_size);
        self.ssthresh = u64::MAX;
        self.state = CubackState::SlowStart;
        self.epoch = None;
        self.pending = 0;
        self.w_max = 0.0;
        self.max_flight_size = 0;
        self.hystart = HyStartPlusPlus::new();
        // RFC 9002 Appendix B.8: 持続的輻輳の宣言時は復旧開始時刻を 0 に戻す。
        self.last_recovery_start_time = None;

        self.update_pacing_rate();
    }

    fn congestion_window(&self) -> u64 {
        self.congestion_window
    }

    fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    fn available_window(&self) -> u64 {
        self.congestion_window.saturating_sub(self.bytes_in_flight)
    }

    fn is_congestion_limited(&self) -> bool {
        self.available_window() < self.max_datagram_size
    }

    fn on_rtt_update(&mut self, smoothed_rtt: Duration, _min_rtt: Duration, latest_rtt: Duration) {
        self.smoothed_rtt = smoothed_rtt;

        // HyStart++ に RTT サンプルを通知する。
        if self.state == CubackState::SlowStart {
            self.hystart.on_rtt_sample(latest_rtt);
        }

        self.update_pacing_rate();
    }

    /// パケット送信時に pacer の departure time を更新する
    fn on_packet_sent_cc(
        &mut self,
        _space: crate::recovery::loss_detection::PacketNumberSpace,
        _pn: u64,
        sent_bytes: u64,
        now: Timestamp,
    ) {
        self.pacer.on_packet_sent(now, sent_bytes);
    }

    /// 送信停止の通知
    ///
    /// CUBACK は時間で進む epoch を持たないため、休止期間を経過時間から除外する
    /// 処理は不要である。ACK が届かなければ A(w) は進まず、データが届いた分だけ
    /// 増加する。
    fn on_idle(&mut self, _reason: IdleReason) {}

    fn pacing_rate(&self) -> Option<u64> {
        if self.pacer.pacing_rate() > 0 {
            Some(self.pacer.pacing_rate())
        } else {
            None
        }
    }

    fn earliest_departure_time(&self) -> Option<Timestamp> {
        self.pacer.earliest_departure_time()
    }
}

/// CUBACK ファクトリ
#[derive(Debug, Clone)]
pub struct CubackFactory;

impl CongestionControlFactory for CubackFactory {
    type Controller = Cuback;

    /// # Panics
    ///
    /// `max_datagram_size` が 0 の場合。
    fn create(&self, max_datagram_size: u64) -> Cuback {
        Cuback::new(max_datagram_size)
    }
}
