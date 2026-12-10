// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! BBRv3 輻輳制御 (draft-ietf-ccwg-bbr-07)
//!
//! モデルベースの輻輳制御アルゴリズム。帯域推定と pacing により
//! bufferbloat 耐性が高く、Multipath QUIC で有効。
//!
//! BBRv2 からの主な変更点:
//! - bw_hi を廃止し bw = min(max_bw, bw_shortterm) のみで操作帯域を決定する
//! - inflight_hi / inflight_lo を inflight_longterm / inflight_shortterm にリネームする

// BBRv2 と共通のモジュールを re-export
pub use crate::recovery::bbr::bbrv2::congestion;
pub use crate::recovery::bbr::bbrv2::full_pipe;
pub use crate::recovery::bbr::bbrv2::probe_rtt;
pub use crate::recovery::bbr::bbrv2::recovery;
pub use crate::recovery::bbr::bbrv2::round;

// BBRv3 固有のモジュール
pub mod balm;
pub mod data_rate;
pub mod data_volume;
pub mod drain;
pub mod probe_bw;
pub mod startup;

mod loss_undo;

use hashbrown::HashMap;

use crate::recovery::bbr::INITIAL_SRTT;
use crate::recovery::bbr::bandwidth::Bandwidth;
use crate::recovery::bbr::delivery_rate::{DeliveryRateEstimator, PacketDeliveryState, RateSample};
use crate::recovery::bbr::retained_after_loss;
use crate::recovery::bbr::rng::Rng;
use crate::recovery::congestion::{
    AckedPacketInfo, CongestionControl, CongestionControlFactory, CongestionStateKind, IdleReason,
    LostPacketInfo,
};
use crate::recovery::loss_detection::PacketNumberSpace;
use crate::recovery::pacing::Pacer;
use crate::time::{Duration, Timestamp};

// ---------------------------------------------------------------------------
// 定数 (draft-ietf-ccwg-bbr-07 Section 2.8)
// ---------------------------------------------------------------------------

// --- 輻輳モデル ---

/// ロスト率閾値 (2%)
const LOSS_THRESH_NUM: u64 = 1;
const LOSS_THRESH_DEN: u64 = 50;

/// ヘッドルーム係数 (0.85)
const HEADROOM_NUM: u64 = 85;
const HEADROOM_DEN: u64 = 100;

/// 最小パイプ cwnd (パケット数)
const MIN_PIPE_CWND_PACKETS: u64 = 4;

// ---------------------------------------------------------------------------
// 状態定義 (draft-ietf-ccwg-bbr-07 Section 5.1.1)
// ---------------------------------------------------------------------------

/// BBRv3 の状態マシン
///
/// 帯域探索の各フェーズを表す。
/// Multipath QUIC ではパスごとに独立した状態を持つ。
///
/// ```text
/// Startup → Drain → ProbeBW ←→ ProbeRTT
///                    (Down → Cruise → Refill → Up → Down → ...)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbrState {
    /// 帯域の上限を指数的に探索する初期フェーズ
    Startup,
    /// Startup で蓄積したキューを排出するフェーズ
    Drain,
    /// 定常状態: 4 フェーズサイクルで帯域をプローブする
    /// サイクルフェーズは probe_bw::State で管理する
    ProbeBw,
    /// 最小 RTT を計測するために inflight を最小化するフェーズ
    ProbeRtt,
}

/// 損失回復開始時に保存する遷移元の状態 (draft-ietf-ccwg-bbr-07 Section 2.15)
///
/// 損失回復が後から spurious と判明したとき、ここに記録した状態へ戻す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UndoState {
    /// Startup を損失で抜けた場合の取り消し用
    Startup,
    /// ProbeBW_UP を損失で抜けた場合の取り消し用
    ProbeBwUp,
}

/// BBRv3 の設定
///
/// 既定の [`BbrV3Factory`] は [`BbrV3Config::default`] を使い、仕様どおりの
/// BBRv3 と同じ挙動になる。max_bw フィルタの窓長と BDP 用 RTT 推定だけを
/// 変えられる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BbrV3Config {
    /// max_bw フィルタの窓長 (ProbeBW サイクル数)
    ///
    /// `draft-ietf-ccwg-bbr-07` Section 2.11 の既定値は 2。
    pub(crate) max_bw_filter_len: u64,
    /// BDP の計算に使う RTT を下位パーセンタイルにするか
    ///
    /// 既定は false。true のときは接続開始直後の RTT 標本 64 個の下位
    /// 12.5% を BDP に使い、ジッタ経路で最小値が下側の裾を拾って BDP が
    /// 過小になる問題を緩和する。実装は
    /// [`data_volume::Model::with_robust_bdp_rtt`] を参照。
    pub(crate) robust_bdp_rtt: bool,
}

impl Default for BbrV3Config {
    fn default() -> Self {
        Self {
            max_bw_filter_len: data_rate::MAX_BW_FILTER_LEN,
            robust_bdp_rtt: false,
        }
    }
}

/// 結合 BBRv3 の推定と補正を切り替える設定
///
/// 推定の頑健化と、アンカーの上方補正および結合の補正を独立に無効化できる。
/// 既定はすべて true であり、ジッタ経路で公平性が崩れる問題への対策と、
/// 競合フローが 0 本のときにアンカーが過小になる問題、競合フローが後から
/// 現れたときの戻りの遅さへの対策を最初から有効にする。無効化する場合は
/// [`BbrV3RobustEstimators::disabled`] を渡すか、フィールドを直接 false に
/// する。この型は
/// [`crate::recovery::congestion::CongestionControlAlgorithm::Balm`]
/// が結合の設定を 1 つにまとめて運ぶためにも使う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BbrV3RobustEstimators {
    /// BDP に使う min_rtt を下位パーセンタイルにする
    ///
    /// ジッタ経路では RFC 9002 の min_rtt がジッタ分布の最小値になり、
    /// BDP = bw × min_rtt が過小になる。接続開始直後の RTT 標本 64 個の
    /// 下位 12.5% を BDP に使い、RFC 9002 の min_rtt の 3 倍を上限にする。
    /// cwnd と inflight の目標だけが変わり、損失検出と ProbeBW の
    /// フェーズ時間に使う min_rtt は RFC 9002 のままである。既定は true。
    pub min_rtt: bool,
    /// アンカーの確定に直近 1 秒の配送レート標本の中央値を使う
    ///
    /// 自動推定の観測区間は 2.5 秒 (2 経路) であり、その前半には起動の
    /// ランプが含まれる。観測区間全体のサイクル平均の中央値を使うと、
    /// ランプの低い配送レートがアンカーに混ざる。確定に直近 1 秒の標本の
    /// 中央値を使い、低い側の古い標本を推定から外す。標本を直接使うため
    /// サイクル平均の確定を待つ必要がなく、ProbeBW のサイクルが長い経路
    /// (RTT の大きい経路) でも 2.5 秒の境界で確定できる。観測時間そのものは
    /// 延ばさないため、結合前の未結合期間も変わらない。既定は true。
    pub anchor: bool,
    /// キュー遅延でゲートしたアンカーの上方補正を有効にする
    ///
    /// 競合フローが 0 本で回線に余裕があるときも、自動推定の式は競合 1 本を
    /// 仮定するためアンカーは集約配送レートの 3/4 (n = 2) に留まる。
    /// キュー遅延が小さい観測が 3 回続いたときだけアンカーを上げ、初期値の
    /// `2n / (n + 1)` 倍 (第 1 段) で止める。上げ幅は通常 2% であり、
    /// アンカー確定直後の 4 段だけ 5% にする。上限段階が有効なら追加の
    /// 証拠で 3/2 倍、2 倍へ上げる。損失率が 0.5% を超えたら上方補正前の
    /// 安定値へ戻す。競合フローがいる条件ではキュー遅延が大きいため上げない。
    /// 既定は true。
    pub upward_correction: bool,
    /// 上方補正の上限を段階的に上げる
    ///
    /// 5 秒の窓でゲートが開き続け、キュー遅延の中央値が閾値を十分下回り、
    /// アンカーが現在の上限に達していれば、上限を `2n / (n + 1)` から
    /// 3/2、2 へと 1 段ずつ上げる。上げた後にキュー遅延が閾値を超えた状態が
    /// 続いたら 1 段戻す。既定は true。
    pub cap_tiers: bool,
    /// 競合フローが後から現れたときにアンカーを段階的に下げる
    ///
    /// キュー遅延のゲートが 4 秒続けて閉じたら、アンカーを 2% ずつ下限
    /// まで下げる。上方補正で上げた分を速やかに返し、後から現れた競合
    /// フローとの比を戻す。既定は true。
    pub late_competing_recovery: bool,
    /// 競合フロー出現後の段階復帰の下限を初期アンカーの 2/3 にする
    ///
    /// 自動推定は競合フロー 1 本を仮定するため、競合フロー 0 本で推定した
    /// 初期アンカーは公平な共有の 3/2 倍になる。上方補正が動いた接続
    /// (競合フロー 0 本の観測からアンカーを上げた接続) だけ、段階復帰の
    /// 下限を初期アンカーの 2/3 まで下げる。上方補正が動いていない接続では
    /// 初期アンカーが fair share そのものなので、下限は初期アンカーのまま
    /// にする。既定は true。
    pub recovery_floor: bool,
    /// 上方補正の第 1 段の上限を経路数 `2n / (n + 1)` にする
    ///
    /// n = 2 では 4/3、n = 3 では 3/2、n = 4 では 8/5 になる。false の
    /// ときは経路数に依らず 4/3 倍を第 1 段にする。既定は true。
    pub path_count_cap: bool,
    /// アイドル経路の古い損失率を補正の判定から除く
    ///
    /// 経路に 2 秒以上送信が無い場合、その経路の平滑化した損失率を 0 と
    /// みなす。損失率は 128 パケットの送信窓でしか更新されないため、送信の
    /// 止まった経路に高い損失率が残ると上方補正のゲートが永久に閉じる。
    /// 既定は true。
    pub idle_loss_freshness: bool,
}

impl Default for BbrV3RobustEstimators {
    /// 2 つの推定と結合の補正をすべて有効にする
    fn default() -> Self {
        Self {
            min_rtt: true,
            anchor: true,
            upward_correction: true,
            cap_tiers: true,
            late_competing_recovery: true,
            recovery_floor: true,
            path_count_cap: true,
            idle_loss_freshness: true,
        }
    }
}

impl BbrV3RobustEstimators {
    /// 2 つの推定を無効にした設定を返す
    ///
    /// 既定有効化前の挙動に戻したい場合に使う。上方補正と上限段階、競合
    /// フロー出現後の復帰、アイドル経路の損失率の鮮度は推定の頑健化では
    /// ないため、この関数では無効にしない。無効にする場合はそれぞれの
    /// フィールドを直接 false にする。
    pub const fn disabled() -> Self {
        Self {
            min_rtt: false,
            anchor: false,
            upward_correction: true,
            cap_tiers: true,
            late_competing_recovery: true,
            recovery_floor: true,
            path_count_cap: true,
            idle_loss_freshness: true,
        }
    }

    /// 2 つの推定のうち少なくとも一方が有効か
    pub const fn any(self) -> bool {
        self.min_rtt || self.anchor
    }
}

// ---------------------------------------------------------------------------
// BbrV3 本体
// ---------------------------------------------------------------------------

/// BBRv3 輻輳制御
/// draft-ietf-ccwg-bbr-07
#[derive(Debug)]
pub struct BbrV3 {
    // --- 状態マシン ---
    state: BbrState,
    probe_bw: probe_bw::State,
    full_pipe: full_pipe::Estimator,

    // --- 制御パラメータ ---
    cwnd: u64,
    prior_cwnd: u64,
    pacer: Pacer,

    // --- 帯域モデル ---
    data_rate: data_rate::Model,

    // --- inflight モデル ---
    data_volume: data_volume::Model,

    // --- ProbeRTT ---
    probe_rtt_state: probe_rtt::State,
    /// ProbeRTT に入る ACK で RTT を更新する前の上限。最小パイプ幅の適用前の値。
    probe_rtt_cwnd_at_entry: Option<u64>,

    // --- ラウンド追跡 ---
    round: round::Counter,

    // --- 輻輳信号 ---
    congestion: congestion::State,

    // --- Spurious loss undo (draft-ietf-ccwg-bbr-07 Section 2.15) ---
    /// 損失回復開始時に記録した遷移元の状態
    undo_state: Option<UndoState>,
    /// 保存後に ProbeRTT が `prior_cwnd` を更新しても、回復開始時の値を保持する。
    undo_cwnd: u64,
    /// 損失回復開始時の bw_shortterm
    undo_bw_shortterm: Bandwidth,
    /// 損失回復開始時の inflight_shortterm
    undo_inflight_shortterm: u64,
    /// 損失回復開始時の inflight_longterm
    undo_inflight_longterm: u64,
    /// 損失回復開始時に状態を保存済みか
    ///
    /// undo_state は損失起因の状態遷移が起きたときだけ設定されるため、
    /// 「保存済みだが遷移はしていない」場合と「未保存」を区別する。
    loss_state_saved: bool,
    /// 個別の遅延 ACK を最新の損失回復と照合する。
    loss_undo_packets: loss_undo::Packets,

    // --- ロスト追跡 ---
    /// 空間ごとの最後にロストしたパケット番号 (loss burst 検出用)
    ///
    /// パケット番号は空間ごとに独立して採番されるため、空間をまたいで
    /// 連続性を判定してはならない (RFC 9000 Section 12.3)。空間ごとに
    /// 直前のロスト PN を持つことで、Initial / Handshake / Application Data
    /// のロストが交互に発生しても burst を過小カウントしない。
    last_lost_pn: [Option<u64>; PacketNumberSpace::ALL.len()],

    // --- 乱数生成 ---
    rng: Rng,

    // --- アイドル ---
    idle_restart: bool,

    // --- Delivery Rate ---
    delivery_rate: DeliveryRateEstimator,
    /// この経路で観測した正の生 RTT の最小値。帯域標本の信頼性判定にだけ使う。
    sampling_min_rtt: Option<Duration>,
    /// per-packet delivery state
    ///
    /// パケット番号は空間ごとに独立して採番されるため、(空間, パケット番号) の
    /// 組で管理する (RFC 9000 Section 12.3)。
    packet_states: HashMap<(PacketNumberSpace, u64), PacketDeliveryState>,

    // --- 基本パラメータ ---
    max_datagram_size: u64,
    bytes_in_flight: u64,
    initial_cwnd: u64,

    // --- Recovery ---
    recovery: recovery::State,

    /// 現在のラウンドで cwnd が送信を制限したか
    cwnd_limited_in_round: bool,

    // --- 公平結合制御 ---
    /// 同一接続のパス間で共有する公平結合の状態
    ///
    /// 単一パスの BBRv3 では `None`。`None` のときは結合用のフックがすべて
    /// 無効になり、従来の BBRv3 と完全に同じ値を返す。結合の有効化は
    /// [`balm::BalmFactory`] だけが行う。
    fair: Option<balm::CoupledCoupling>,
    /// 直近の平滑化 RTT
    ///
    /// 上方補正のキュー遅延ゲート (`smoothed_rtt - min_rtt`) に使う。
    /// [`CongestionControl::on_rtt_update`] で経路の RTT 推定器から渡される。
    /// 結合を使わないときは参照しない。
    rtt_smoothed: Duration,
    /// 直近の最小 RTT (RFC 9002)
    ///
    /// 上方補正の閾値 `min(5 ms, 0.6 × min_rtt)` に使う。RTT 標本をまだ
    /// 観測していない間は 0 であり、ゲートは閉じたままにする。
    rtt_min: Duration,

    // --- スケジューラー向けの観測値 ---
    /// スケジューラー向けの実測配送レートの指数移動平均 (bytes/sec)
    ///
    /// RateSample の配送レートは ACK 間隔で大きく振れるため、重みに使う前に
    /// 1/8 の平滑化を行う。アプリケーション制限の標本は含めない。
    scheduler_delivery_rate: u64,
}

impl BbrV3 {
    /// 既定のチューニングで新しい BBRv3 インスタンスを作成する
    pub fn new(max_datagram_size: u64) -> Self {
        Self::with_config(max_datagram_size, BbrV3Config::default())
    }

    /// チューニングを指定して新しい BBRv3 インスタンスを作成する
    ///
    /// 既定の [`BbrV3Factory`] は [`BbrV3Config::default`] を渡すため、この
    /// 関数を追加しても既存の BBRv3 の挙動は変わらない。
    pub(crate) fn with_config(max_datagram_size: u64, config: BbrV3Config) -> Self {
        let initial_cwnd = initial_window(max_datagram_size);
        let min_pipe_cwnd = MIN_PIPE_CWND_PACKETS * max_datagram_size;

        let mut s = Self {
            state: BbrState::Startup,
            probe_bw: probe_bw::State::new(),
            full_pipe: full_pipe::Estimator::new(full_pipe::STARTUP_LOSS_BURST_THRESH_BBRV3),

            cwnd: initial_cwnd,
            prior_cwnd: 0,
            pacer: Pacer::new(max_datagram_size),

            data_rate: data_rate::Model::with_max_bw_filter_len(config.max_bw_filter_len),

            data_volume: data_volume::Model::with_robust_bdp_rtt(config.robust_bdp_rtt),

            probe_rtt_state: probe_rtt::State::new(),
            probe_rtt_cwnd_at_entry: None,

            round: round::Counter::new(),

            congestion: congestion::State::new(),

            undo_state: None,
            undo_cwnd: 0,
            undo_bw_shortterm: Bandwidth::INFINITE,
            undo_inflight_shortterm: u64::MAX,
            undo_inflight_longterm: u64::MAX,
            loss_state_saved: false,
            loss_undo_packets: loss_undo::Packets::default(),

            last_lost_pn: [None; PacketNumberSpace::ALL.len()],

            // max_datagram_size をシードにする。公平結合では、同じ MTU の
            // 経路が同じ乱数列を使わないよう、接続内の連番で後から上書きする
            // (`reseed_for_fair`)。
            rng: Rng::new(
                max_datagram_size
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1),
            ),

            idle_restart: false,

            delivery_rate: DeliveryRateEstimator::new(),
            sampling_min_rtt: None,
            packet_states: HashMap::new(),

            max_datagram_size,
            bytes_in_flight: 0,
            initial_cwnd,

            recovery: recovery::State::new(),

            cwnd_limited_in_round: false,

            fair: None,
            // RTT 標本をまだ観測していない。min_rtt が 0 の間は上方補正の
            // キュー遅延ゲートを開かない。
            rtt_smoothed: Duration::ZERO,
            rtt_min: Duration::ZERO,

            scheduler_delivery_rate: 0,
        };
        // 初期パイプ cwnd を保証する
        s.cwnd = s.cwnd.max(min_pipe_cwnd);
        // draft-ietf-ccwg-bbr-07 Section 5.1 の OnCreate / OnInit: 初期 pacing rate を
        // 初期 cwnd と初期 srtt (333ms) から設定する。
        s.init_pacing_rate(INITIAL_SRTT);
        s
    }

    /// 公平結合の共有状態とチューニングを持つ BBRv3 を作成する
    ///
    /// 結合の配分と補正則はそのままに、max_bw の窓長など BBRv3 本体の
    /// パラメータだけを変えた個体を作るために使う。
    fn with_fair_config(
        max_datagram_size: u64,
        fair: Option<balm::CoupledCoupling>,
        config: BbrV3Config,
    ) -> Self {
        let mut bbr = Self::with_config(max_datagram_size, config);
        bbr.fair = fair;
        bbr
    }

    /// 公平結合の経路ごとに ProbeBW の乱数シードをずらす
    ///
    /// 同じ MTU の経路は `BbrV3::new` で同じ乱数列を持つ。ProbeBW のプローブ
    /// 待ちが一致すると DOWN/UP が同期し、バーストとレート変動が同時に起きる。
    /// RFC 9743 Section 7.10 は輻輳制御機構の同期が公平性を損ないうることを
    /// 評価するよう求めているため、公平結合では接続内の連番 `offset` を
    /// シードへ混ぜ、経路ごとに異なる乱数列を与える。
    fn reseed_for_fair(&mut self, offset: u32) {
        self.rng = Rng::new(
            self.max_datagram_size
                .wrapping_mul(6364136223846793005)
                .wrapping_add(u64::from(offset)),
        );
    }

    // --- 状態アクセサ ---

    /// モデルが推定した帯域 (bytes/sec) を返す
    ///
    /// BBR の配送レート推定から得た操作帯域。公開 API やスケジューラーが
    /// パスごとの推定帯域として参照する。
    pub fn model_bandwidth(&self) -> Bandwidth {
        self.data_rate.bw()
    }

    /// 現在の BBR 状態を返す
    pub fn state(&self) -> BbrState {
        self.state
    }

    /// 現在の状態に基づく pacing gain を返す (分子, 分母)
    fn pacing_gain(&self) -> (u64, u64) {
        match self.state {
            BbrState::Startup => (startup::PACING_GAIN_NUM, startup::PACING_GAIN_DEN),
            BbrState::Drain => (drain::PACING_GAIN_NUM, drain::PACING_GAIN_DEN),
            BbrState::ProbeBw => self.probe_bw.pacing_gain(),
            BbrState::ProbeRtt => (1, 1),
        }
    }

    /// 現在の状態に基づく cwnd gain を返す (分子, 分母)
    fn cwnd_gain(&self) -> (u64, u64) {
        match self.state {
            BbrState::Startup | BbrState::Drain => (startup::CWND_GAIN_NUM, startup::CWND_GAIN_DEN),
            BbrState::ProbeBw => self.probe_bw.cwnd_gain(),
            BbrState::ProbeRtt => (probe_rtt::CWND_GAIN_NUM, probe_rtt::CWND_GAIN_DEN),
        }
    }

    /// 最小パイプ cwnd
    fn min_pipe_cwnd(&self) -> u64 {
        MIN_PIPE_CWND_PACKETS * self.max_datagram_size
    }

    // =======================================================================
    // ラウンド追跡 (draft-ietf-ccwg-bbr-07 Section 5.5.1)
    // =======================================================================

    fn update_round(&mut self, rs: &RateSample) {
        let prev_count = self.round.round_count();
        self.round
            .on_ack(rs.prior_delivered, self.delivery_rate.delivered());
        if self.round.round_count() > prev_count {
            self.probe_bw.on_round_start();
        }
    }

    // =======================================================================
    // BDP と inflight 計算 (draft-ietf-ccwg-bbr-07 Section 5.6.4.2)
    // =======================================================================

    /// BDP * gain を計算する
    ///
    /// 既定では BBR の窓付き最小 RTT を使う。頑健な BDP 用 RTT 推定が有効な
    /// ときは、[`data_volume::Model::bdp_min_rtt`] が初期 64 標本の下位 12.5%
    /// を手掛かりにして、ジッタで BDP が過小になるのを抑える。レート標本の
    /// 信頼性判定は、いずれの BDP 用推定値にも依存しない。
    fn bdp_multiple(&self, gain_num: u64, gain_den: u64) -> u64 {
        self.bdp_multiple_for_rtt(self.data_volume.bdp_min_rtt(), gain_num, gain_den)
    }

    fn bdp_multiple_for_rtt(&self, rtt: Option<Duration>, gain_num: u64, gain_den: u64) -> u64 {
        match rtt {
            None => self.initial_cwnd,
            Some(min_rtt) => {
                let bdp = self.data_rate.bw().bytes_for_duration(min_rtt);
                bdp * gain_num / gain_den
            }
        }
    }

    /// 量子化バジェットを適用する
    fn quantization_budget(&self, mut inflight: u64) -> u64 {
        // offload_budget = 3 * send_quantum
        let offload_budget = 3 * self.pacer.send_quantum();
        inflight = inflight.max(offload_budget);
        inflight = inflight.max(self.min_pipe_cwnd());
        if self.state == BbrState::ProbeBw && self.probe_bw.phase() == probe_bw::CyclePhase::Up {
            inflight += 2 * self.max_datagram_size;
        }
        inflight
    }

    /// Inflight(gain): BDP * gain + 量子化
    fn inflight_for_gain(&self, gain_num: u64, gain_den: u64) -> u64 {
        let inflight = self.bdp_multiple(gain_num, gain_den);
        self.quantization_budget(inflight)
    }

    /// BBRTargetInflight: min(bdp, cwnd)
    fn target_inflight(&self) -> u64 {
        let bdp = self.bdp_multiple(1, 1);
        bdp.min(self.cwnd)
    }

    /// max_inflight を更新する
    fn update_max_inflight(&self) -> u64 {
        let (cg_num, cg_den) = self.cwnd_gain();
        let mut inflight = self.bdp_multiple(cg_num, cg_den);
        inflight += self.data_volume.extra_acked();
        self.quantization_budget(inflight)
    }

    /// headroom 付き inflight
    /// BBRv3 では inflight_longterm (BBRv2 の inflight_hi 相当) を使用する
    fn inflight_with_headroom(&self) -> u64 {
        if !self.data_volume.has_inflight_longterm() {
            return u64::MAX;
        }
        let longterm = self.data_volume.inflight_longterm();
        let headroom = (longterm * (HEADROOM_DEN - HEADROOM_NUM) / HEADROOM_DEN).max(1);
        longterm.saturating_sub(headroom).max(self.min_pipe_cwnd())
    }

    // =======================================================================
    // 状態遷移 (draft-ietf-ccwg-bbr-07 Section 5.3)
    // =======================================================================

    // --- Startup ---

    fn enter_startup(&mut self) {
        self.state = BbrState::Startup;
    }

    fn check_startup_done(&mut self) {
        if self.state != BbrState::Startup {
            return;
        }

        // 帯域プラトー検出 (ラウンド開始時)
        // draft-ietf-ccwg-bbr-07 Section 5.3.1.2:
        // BBRv3 は BBR.max_bw ではなく現在の RS.delivery_rate のプラトーで
        // full pipe を判定する。
        if self.round.round_start() {
            let rs = self.delivery_rate.rate_sample();
            self.full_pipe
                .on_round_start(rs.delivery_rate, rs.is_app_limited);
        }

        // 過剰ロストチェック (ロスラウンド開始時)
        if self.congestion.loss_round_start() {
            let rs = *self.delivery_rate.rate_sample();
            let was_filled = self.full_pipe.filled_pipe();
            self.full_pipe
                .on_loss_round_start(self.congestion.loss_bursts_in_round(), &rs);
            // 損失を契機に Startup を抜けた場合、spurious loss に備えて
            // 遷移元の状態を記録する (Section 5.3.1.3, Section 5.5.11.1)。
            if !was_filled && self.full_pipe.filled_pipe() {
                self.undo_state = Some(UndoState::Startup);
                // draft-ietf-ccwg-bbr-07 Section 5.3.1.3:
                // inflight_longterm = max(BBR.bdp, BBR.inflight_latest) とし、
                // 損失が示す安全な inflight とする。
                let bdp = self.bdp_multiple(1, 1);
                let inflight_latest = self.congestion.inflight_latest();
                self.data_volume
                    .set_inflight_longterm(bdp.max(inflight_latest));
            }
        }

        if self.full_pipe.filled_pipe() {
            self.enter_drain();
        }
    }

    // --- Drain ---

    fn enter_drain(&mut self) {
        self.state = BbrState::Drain;
    }

    fn check_drain(&mut self, now: Timestamp) {
        if self.state == BbrState::Drain && self.bytes_in_flight <= self.inflight_for_gain(1, 1) {
            self.enter_probe_bw(now);
        }
    }

    // --- ProbeBW ---

    /// Drain 完了 (CheckDrainDone) として ProbeBW を開始する
    fn enter_probe_bw(&mut self, now: Timestamp) {
        self.start_probe_bw_down(now);
    }

    fn start_probe_bw_down(&mut self, now: Timestamp) {
        self.reset_congestion_signals();
        self.probe_bw.start_down(&mut self.rng);
        // draft-ietf-ccwg-bbr-07 Section 5.3.3.9:
        // StartProbeBW_DOWN() は BBR.cycle_stamp = Now() を設定する。
        // start_down は cycle_stamp を未設定にするため、DOWN へ入る全経路
        // (Drain 完了 / ProbeRTT 終了 / 過剰ロスト / UP からの遷移) で
        // ここで開始時刻を設定する。設定しないと has_elapsed_in_phase が
        // 常に true になり、DOWN を待たずに REFILL へ遷移してしまう。
        self.probe_bw.set_cycle_stamp(now);
        self.round.set_round_end(self.delivery_rate.delivered());
        self.state = BbrState::ProbeBw;

        // 公平結合制御では ProbeBW のサイクル境界で自分の操作帯域と直近の
        // 配送レートを共有状態へ公開する。サイクル途中の値を公開すると、
        // 経路ごとに観測時刻のずれた値が目標の配分と下方補正へ混ざるため、
        // DOWN へ入る境界に限定する。`max_bw` と `bw_shortterm` は変更しない。
        // 自動推定が未確定の間は、共有状態ではなく連続した観測区間で配送
        // レートを標本として集め、サイクル平均の中央値を公開する。
        if self.fair.is_some() {
            let bw = self.data_rate.bw();
            let delivery_rate = self.delivery_rate.rate_sample().delivery_rate;
            // 下方補正の入力には、前回の境界からの配送量 (累計配送バイト数の
            // 差分) を使う。ACK ごとの配送レート標本は損失下で実際の配送量より
            // 低く出るため、そのまま下方補正へ渡さない。
            let delivered = self.delivery_rate.delivered();
            if let Some(fair) = &mut self.fair {
                fair.publish(bw, delivery_rate, delivered, now);
            }
        }
    }

    fn start_probe_bw_cruise(&mut self) {
        self.probe_bw.start_cruise();
    }

    fn start_probe_bw_refill(&mut self) {
        self.reset_lower_bounds();
        self.probe_bw.start_refill();
        self.round.set_round_end(self.delivery_rate.delivered());
    }

    fn start_probe_bw_up(&mut self, now: Timestamp) {
        self.probe_bw
            .start_up(now, self.cwnd, self.max_datagram_size);
        self.round.set_round_end(self.delivery_rate.delivered());
    }

    fn update_probe_bw_cycle_phase(&mut self, newly_acked: u64, now: Timestamp) {
        if !self.full_pipe.filled_pipe() {
            return;
        }
        if self.adapt_upper_bounds(newly_acked, now) {
            // 予防的プロービングの加速で状態遷移した
            return;
        }
        if self.state != BbrState::ProbeBw {
            return;
        }

        match self.probe_bw.phase() {
            probe_bw::CyclePhase::Down => {
                if self.check_time_to_probe_bw(now) {
                    return;
                }
                if self.check_time_to_cruise() {
                    self.start_probe_bw_cruise();
                }
            }
            probe_bw::CyclePhase::Cruise => {
                let _ = self.check_time_to_probe_bw(now);
            }
            probe_bw::CyclePhase::Refill => {
                if self.round.round_start() {
                    self.probe_bw.set_bw_probe_samples(true);
                    self.start_probe_bw_up(now);
                }
            }
            probe_bw::CyclePhase::Up => {
                if self.is_time_to_go_down(now) {
                    // UP を抜けるときは次のプローブのためにフラグを戻す (Section 5.3.3)
                    self.probe_bw.set_prev_probe_too_high(false);
                    self.start_probe_bw_down(now);
                }
            }
        }
    }

    fn is_in_probe_bw_state(&self) -> bool {
        self.state == BbrState::ProbeBw
    }

    fn check_time_to_probe_bw(&mut self, now: Timestamp) -> bool {
        if self
            .probe_bw
            .is_time_to_probe_bw(now, self.target_inflight(), self.max_datagram_size)
        {
            self.start_probe_bw_refill();
            return true;
        }
        false
    }

    fn check_time_to_cruise(&self) -> bool {
        self.probe_bw.check_time_to_cruise(
            self.bytes_in_flight,
            self.inflight_with_headroom(),
            self.inflight_for_gain(1, 1),
        )
    }

    /// ProbeBW_UP から ProbeBW_DOWN へ移るかどうかを返す
    ///
    /// IsTimeToGoDown (Section 5.3.3) に相当する。直前のプローブが過剰ロスト
    /// だった場合は inflight_longterm に達した時点で切り上げる
    /// (Section 5.3.3.6 の減速)。
    fn is_time_to_go_down(&mut self, now: Timestamp) -> bool {
        if self.probe_bw.prev_probe_too_high()
            && self.bytes_in_flight >= self.data_volume.inflight_longterm()
        {
            self.probe_bw.set_prev_probe_precautionary(true);
            return true;
        }

        let (up_gain_num, up_gain_den) = self.probe_bw.pacing_gain();
        if let Some(min_rtt) = self.data_volume.min_rtt()
            && self.probe_bw.has_elapsed_in_phase(min_rtt, now)
            && self.bytes_in_flight > self.inflight_for_gain(up_gain_num, up_gain_den)
        {
            return true;
        }
        false
    }

    /// inflight_longterm を上方向にプローブする
    ///
    /// `newly_acked` はこの ACK の新規確認バイト数であり、サンプリング期間の
    /// 配送量 (`RateSample::delivered`) ではない
    /// (draft-ietf-ccwg-bbr-07 Section 2.3 / Section 5.3.3.9)。
    fn probe_inflight_longterm_upward(&mut self, newly_acked: u64) {
        let round_start = self.round.round_start();
        let delta = self.probe_bw.probe_inflight_longterm_upward(
            newly_acked,
            self.cwnd,
            self.cwnd_limited_in_round,
            self.data_volume.inflight_longterm(),
            self.max_datagram_size,
            round_start,
        );
        if delta > 0 {
            self.data_volume.raise_inflight_longterm(delta);
        }
    }

    // --- ProbeRTT ---

    fn enter_probe_rtt(&mut self, previous_bdp_rtt: Option<Duration>) {
        // draft-ietf-ccwg-bbr-07 Section 5.3.4.3: RTT の期限切れで BDP が増えても
        // キューを排出できるように、RTT 更新前の上限を保存する。draft 改訂で
        // 保存条件が変わり得る。ここでは既存の再測定の開始条件を維持する。
        self.probe_rtt_cwnd_at_entry = Some(self.bdp_multiple_for_rtt(
            previous_bdp_rtt,
            probe_rtt::CWND_GAIN_NUM,
            probe_rtt::CWND_GAIN_DEN,
        ));
        self.state = BbrState::ProbeRtt;
        self.probe_rtt_state.enter();
    }

    fn probe_rtt_cwnd(&self) -> u64 {
        let current = self.bdp_multiple(probe_rtt::CWND_GAIN_NUM, probe_rtt::CWND_GAIN_DEN);
        // draft-ietf-ccwg-bbr-07 Section 5.6.4.5: 現在値と保存値で先に制限し、
        // 最小パイプ幅は最後に適用する。この算出は draft 改訂で変わり得る。
        current
            .min(self.probe_rtt_cwnd_at_entry.unwrap_or(u64::MAX))
            .max(self.min_pipe_cwnd())
    }

    fn update_probe_rtt(&mut self, rtt_sample: Option<Duration>, now: Timestamp) {
        let previous_bdp_rtt = self.data_volume.bdp_min_rtt();
        if let Some(rtt) = rtt_sample {
            self.data_volume.update_min_rtt(rtt, now);
        }
        if self.state != BbrState::ProbeRtt
            && self.data_volume.probe_rtt_expired()
            && !self.idle_restart
        {
            self.enter_probe_rtt(previous_bdp_rtt);
            self.save_cwnd();
            self.round.set_round_end(self.delivery_rate.delivered());
        }

        if self.state == BbrState::ProbeRtt {
            self.handle_probe_rtt(now);
        }

        if self.delivery_rate.delivered() > 0 {
            self.idle_restart = false;
        }
    }

    fn handle_probe_rtt(&mut self, now: Timestamp) {
        // ProbeRTT 中は app_limited としてマークする
        self.delivery_rate.mark_app_limited(self.bytes_in_flight);

        let probe_cwnd = self.probe_rtt_cwnd();
        self.probe_rtt_state.handle(
            self.bytes_in_flight,
            probe_cwnd,
            now,
            self.round.round_start(),
        );

        if self.probe_rtt_state.is_done(now) {
            self.data_volume.schedule_next_probe_rtt(now);
            self.restore_cwnd();
            self.exit_probe_rtt(now);
        }
    }

    fn exit_probe_rtt(&mut self, now: Timestamp) {
        self.probe_rtt_cwnd_at_entry = None;
        self.reset_lower_bounds();
        if self.full_pipe.filled_pipe() {
            // Down フェーズから開始し、update_probe_bw_cycle_phase で
            // 通常の Down → Cruise 遷移を行う
            self.start_probe_bw_down(now);
        } else {
            self.enter_startup();
        }
    }

    // =======================================================================
    // 輻輳信号 (draft-ietf-ccwg-bbr-07 Section 5.5.10)
    // =======================================================================

    fn update_latest_delivery_signals(&mut self) {
        let rs = *self.delivery_rate.rate_sample();
        let delivered = self.delivery_rate.delivered();
        self.congestion.update_latest(&rs, delivered);
    }

    fn advance_latest_delivery_signals(&mut self) {
        let rs = *self.delivery_rate.rate_sample();
        self.congestion.advance(&rs);
    }

    fn update_congestion_signals(&mut self, rs: &RateSample) {
        self.update_round(rs);
        self.data_rate.update_max_bw(rs);
        // 損失信号と最初の損失時の境界は on_packets_lost_cc で設定済み。
        if !self.congestion.loss_round_start() {
            return;
        }
        self.adapt_lower_bounds_from_congestion();
        // draft-ietf-ccwg-bbr-07 Section 5.5.10.3:
        // UpdateCongestionSignals() がリセットするのは is_loss_in_round だけ。
        // loss burst 数は直後の check_startup_done が CheckStartupHighLoss の
        // 入力として読むため、ここでは消さない。
        self.congestion.reset_round_signals_except_bursts();
    }

    fn adapt_lower_bounds_from_congestion(&mut self) {
        if self.is_probing_bw() {
            return;
        }
        if self.congestion.loss_in_round() {
            self.init_lower_bounds();
            self.loss_lower_bounds();
        }
    }

    fn is_probing_bw(&self) -> bool {
        // draft-ietf-ccwg-bbr-07 Section 5.3.3.9 / Section 5.5.10.3:
        // Startup も帯域探査として扱い、損失で短期上限を更新しない。
        // この分類は draft 改訂で変わり得る。Startup の損失終了判定は別に行う。
        match self.state {
            BbrState::Startup => true,
            BbrState::ProbeBw => match self.probe_bw.phase() {
                probe_bw::CyclePhase::Refill | probe_bw::CyclePhase::Up => true,
                probe_bw::CyclePhase::Down | probe_bw::CyclePhase::Cruise => false,
            },
            BbrState::Drain | BbrState::ProbeRtt => false,
        }
    }

    /// 下限を初期化する
    /// BBRv3 では bw_hi がないため data_rate.init_lower_bounds() のみ
    fn init_lower_bounds(&mut self) {
        self.data_rate.init_lower_bounds();
        self.data_volume.init_inflight_shortterm(self.cwnd);
    }

    fn loss_lower_bounds(&mut self) {
        self.data_rate
            .update_lower_bound(self.congestion.bw_latest());
        self.data_volume
            .update_inflight_shortterm(self.congestion.inflight_latest());
    }

    fn reset_congestion_signals(&mut self) {
        self.congestion.reset();
    }

    fn reset_lower_bounds(&mut self) {
        self.data_rate.reset_lower_bound();
        self.data_volume.reset_inflight_shortterm();
    }

    fn bound_bw_for_model(&mut self) {
        self.data_rate.bound_bw_for_model();
    }

    // --- upper bounds ---

    /// 上限を適応させる
    /// BBRv3 では bw_hi がないため、inflight_longterm のみ更新する
    ///
    /// AdaptLongTermModel (Section 5.3.3) に相当する。状態遷移した場合は
    /// true を返す。
    fn adapt_upper_bounds(&mut self, newly_acked: u64, now: Timestamp) -> bool {
        if self.round.round_start() {
            // draft-ietf-ccwg-bbr-07 Section 5.3.3.9 AdaptLongTermModel:
            // ACKS_PROBE_STOPPING → ACKS_INIT の遷移でのみ max_bw フィルタの
            // 仮想時間 (cycle_count) を進める。これによりフィルタ窓は
            // 2 ProbeBW サイクル分になる (Section 5.5.3, Section 5.5.6)。
            let advanced = self.probe_bw.update_ack_phase_on_round_start();
            let is_app_limited = self.delivery_rate.rate_sample().is_app_limited;
            let at_filter_boundary = advanced && self.is_in_probe_bw_state();
            if at_filter_boundary && !is_app_limited {
                self.data_rate.advance_max_bw_filter();
            }
            // 予防的プロービングの加速: 慎重なプローブが過剰ロストなく終わったら
            // REFILL に戻して再プローブする (Section 5.3.3.6)
            if self.is_in_probe_bw_state()
                && self.probe_bw.prev_probe_precautionary()
                && !self.probe_bw.prev_probe_too_high()
            {
                self.start_probe_bw_refill();
                return true;
            }
        }

        let rs = *self.delivery_rate.rate_sample();
        if !self.check_inflight_too_high(&rs, now) {
            // ロスト率は安全、上限を引き上げ可能
            // BBRv3 では bw_hi がないため inflight_longterm のみチェックする
            if !self.data_volume.has_inflight_longterm() {
                return false;
            }
            if rs.prior_inflight > self.data_volume.inflight_longterm() {
                self.data_volume.set_inflight_longterm(rs.prior_inflight);
            }
            if self.state == BbrState::ProbeBw && self.probe_bw.phase() == probe_bw::CyclePhase::Up
            {
                // draft-ietf-ccwg-bbr-07 Section 2.3: RS.delivered はサンプリング
                // 期間の配送量であり、今回の ACK の新規確認量ではない。Section
                // 5.3.3.9 の ProbeInflightLongtermUpward は `bw_probe_up_acked +=
                // RS.newly_acked` とするため、ここでは newly_acked を渡す。
                self.probe_inflight_longterm_upward(newly_acked);
            }
        }
        false
    }

    fn check_inflight_too_high(&mut self, rs: &RateSample, now: Timestamp) -> bool {
        if Self::is_inflight_too_high(rs) {
            if self.probe_bw.bw_probe_samples() {
                let prior_inflight = rs.prior_inflight;
                let is_app_limited = rs.is_app_limited;
                self.handle_inflight_too_high(prior_inflight, is_app_limited, now);
            }
            return true;
        }
        false
    }

    fn is_inflight_too_high(rs: &RateSample) -> bool {
        if rs.prior_inflight == 0 {
            return false;
        }
        rs.lost * LOSS_THRESH_DEN > rs.prior_inflight * LOSS_THRESH_NUM
    }

    fn handle_inflight_too_high(
        &mut self,
        prior_inflight: u64,
        is_app_limited: bool,
        now: Timestamp,
    ) {
        // 次のプローブを慎重に実施するための記録 (Section 5.3.3.6)
        self.probe_bw.set_prev_probe_too_high(true);
        self.probe_bw.set_bw_probe_samples(false);
        if !is_app_limited {
            let target = retained_after_loss(self.target_inflight());
            self.data_volume
                .set_inflight_longterm(prior_inflight.max(target));
        }
        if self.state == BbrState::ProbeBw && self.probe_bw.phase() == probe_bw::CyclePhase::Up {
            // ProbeBW_UP から損失で ProbeBW_DOWN へ移る場合、spurious loss に
            // 備えて遷移元の状態を記録する (Section 5.5.11.1)。
            self.undo_state = Some(UndoState::ProbeBwUp);
            self.start_probe_bw_down(now);
        }
    }

    // =======================================================================
    // Spurious loss recovery (draft-ietf-ccwg-bbr-07 Section 5.5.11)
    // =======================================================================

    /// 損失回復開始時に状態を保存する (SaveStateUponLoss)
    ///
    /// draft-ietf-ccwg-bbr-07 Section 5.5.11.1:
    /// cwnd と短期・長期のモデルパラメータを保存し、undo_state を初期化する。
    fn save_state_upon_loss(&mut self) {
        self.save_cwnd();
        self.loss_state_saved = true;
        self.undo_state = None;
        self.undo_cwnd = self.prior_cwnd;
        self.undo_bw_shortterm = self.data_rate.bw_shortterm();
        self.undo_inflight_shortterm = self.data_volume.inflight_shortterm();
        self.undo_inflight_longterm = self.data_volume.inflight_longterm();
        self.loss_undo_packets.start();
    }

    /// 保存状態と個別の照合記録を破棄する。回復状態そのものは変更しない。
    fn discard_loss_undo(&mut self) {
        self.loss_state_saved = false;
        self.undo_state = None;
        self.loss_undo_packets.clear();
    }

    /// 損失回復が spurious だったと判明したときの処理 (HandleSpuriousLossDetection)
    ///
    /// draft-ietf-ccwg-bbr-07 Section 5.5.11.2:
    /// cwnd・モデルパラメータを保存時の値へ戻し、損失起因で Startup または
    /// ProbeBW_UP を抜けていた場合は元の状態へ戻す。
    ///
    /// 仕様は undo のたびに ResetFullBW するが、この実装では損失起因の
    /// Startup 終了を取り消して Startup に戻る場合だけリセットする。理由は
    /// 下のコメントを参照。
    fn handle_spurious_loss_detection(&mut self) {
        // モデルと一緒に回復を終了する。保存状態がない通知では回復も変更しない。
        if !self.loss_state_saved {
            return;
        }
        self.recovery = recovery::State::new();
        self.cwnd = self.cwnd.max(self.undo_cwnd);
        self.congestion.reset_round_signals();
        self.data_rate.restore_bw_shortterm(self.undo_bw_shortterm);
        self.data_volume
            .restore_inflight_shortterm(self.undo_inflight_shortterm);
        self.data_volume
            .restore_inflight_longterm(self.undo_inflight_longterm);

        match self.undo_state {
            Some(UndoState::Startup) if self.state != BbrState::Startup => {
                // 損失を契機に Startup を抜けた判断を取り消すので、帯域プラトーの
                // 学習をやり直す (draft-ietf-ccwg-bbr-07 Section 5.5.11.2 の
                // ResetFullBW)。
                //
                // 仕様どおりにすべての誤検出の取り消しでリセットすると、再順序が
                // 多い経路では停滞カウントが蓄積せず、Startup を抜けられなくなる。
                // Startup に留まっている間は学習を続ける。ProbeBW_UP でも
                // 帯域プラトーを学習しないため、リセットしない。
                self.full_pipe.reset();
                self.full_pipe.clear_filled_pipe();
                if self.state != BbrState::ProbeRtt {
                    self.enter_startup();
                }
            }
            Some(UndoState::ProbeBwUp)
                if !(self.state == BbrState::ProbeBw
                    && self.probe_bw.phase() == probe_bw::CyclePhase::Up)
                    && self.state != BbrState::ProbeRtt =>
            {
                self.start_probe_bw_refill();
            }
            _ => {}
        }
        self.discard_loss_undo();

        // draft-ietf-ccwg-bbr-07 Section 5.6.4.4: 回復を取り消した後も現在の
        // モデルと ProbeRTT の上限を適用する。通知は通常の ACK 更新より後なので、
        // 配送量を二重計上せず制御値だけを更新する。draft 改訂で順序は変わり得る。
        self.bound_bw_for_model();
        self.set_pacing_rate();
        self.set_send_quantum();
        self.set_cwnd(0);
    }

    /// ロストしたパケット単位の輻輳制御処理
    ///
    /// 呼び出し側は、この関数を呼ぶ前に `delivery_rate.on_packets_lost` へ
    /// 同じ検出のロストバイトを会計済みにしておくこと (`handle_lost_packet` が
    /// 累計ロストバイトを読むため)。
    fn apply_lost_packet_infos(&mut self, lost_packets: &[LostPacketInfo], now: Timestamp) {
        self.loss_undo_packets.note_details(lost_packets, now);
        let delivered = self.delivery_rate.delivered();
        for pkt_info in lost_packets {
            // loss burst 検出: 同じ空間で直前にロストしたパケットと連続して
            // いなければ新しい burst。空間ごとに独立して比較するため、別空間の
            // ロストが間に入っても同じ空間の連続したロストは 1 burst のまま数える。
            // 各空間で最初のロストは直前の PN が無いので必ず新しい burst になる。
            let space_index = pkt_info.space.index();
            let is_new_burst = match self.last_lost_pn[space_index] {
                Some(last_pn) => pkt_info.pn > last_pn.saturating_add(1),
                None => true,
            };
            self.last_lost_pn[space_index] = Some(pkt_info.pn);

            self.congestion
                .on_packet_lost_with_delivery_boundary(is_new_burst, delivered);

            // per-packet delivery state を取得して handle_lost_packet を呼ぶ
            if let Some(pkt_state) = self.packet_states.remove(&(pkt_info.space, pkt_info.pn)) {
                self.handle_lost_packet(&pkt_state, pkt_info.sent_bytes, now);
            }
        }
        // 公平結合制御は経路ごとの損失検出数を数え、損失率の平滑化に使う。
        if let Some(fair) = &mut self.fair {
            for pkt_info in lost_packets {
                fair.on_packet_lost(pkt_info.space);
            }
        }
    }

    // =======================================================================
    // Extra ACKed (draft-ietf-ccwg-bbr-07 Section 5.5.9)
    // =======================================================================

    fn update_ack_aggregation(&mut self, newly_acked: u64, now: Timestamp) {
        // draft-ietf-ccwg-bbr-07 Section 5.5.9:
        // Startup 中は 1 ラウンド、full_bw_reached 後は 10 ラウンドの窓を使う。
        let filter_len = if self.full_pipe.filled_pipe() {
            data_volume::STEADY_EXTRA_ACKED_FILTER_LEN
        } else {
            data_volume::STARTUP_EXTRA_ACKED_FILTER_LEN
        };
        self.data_volume.update_ack_aggregation(
            self.data_rate.bw(),
            newly_acked,
            self.cwnd,
            self.round.round_count(),
            filter_len,
            now,
        );
    }

    // =======================================================================
    // 制御パラメータ更新 (draft-ietf-ccwg-bbr-07 Section 5.6)
    // =======================================================================

    fn set_pacing_rate(&mut self) {
        let (pg_num, pg_den) = self.pacing_gain();
        self.set_pacing_rate_with_gain(pg_num, pg_den);
    }

    fn set_pacing_rate_with_gain(&mut self, gain_num: u64, gain_den: u64) {
        self.pacer.set_pacing_rate(
            self.data_rate.bw(),
            gain_num,
            gain_den,
            self.full_pipe.filled_pipe(),
        );
        // 公平結合制御では、ProbeBW の全フェーズの pacing rate を経路ごとの
        // 目標で上限する。DOWN/UP のゲイン定数 (0.9 / 1.25) と
        // `max_bw` / `bw_shortterm` は変えず、絶対レートの上限だけを課す。
        //
        // CRUISE と REFILL だけに上限を課すと、DOWN や UP で目標を超えて
        // 送信できるため、全フェーズに上限を課す。結合していない場合は
        // `pacing_limit` が `None` を返す。目標が 0 の場合も pacing を
        // 無効化しないように上限を課さない。
        if let Some(fair) = &self.fair
            && self.state == BbrState::ProbeBw
            && let Some(target) = fair.pacing_limit()
            && target > 0
        {
            let rate = self.pacer.pacing_rate().min(target);
            self.pacer.set_pacing_rate_value(rate);
        }
    }

    fn init_pacing_rate(&mut self, srtt: Duration) {
        self.pacer.initialize_pacing_rate(
            self.initial_cwnd,
            srtt,
            startup::PACING_GAIN_NUM,
            startup::PACING_GAIN_DEN,
        );
    }

    fn set_send_quantum(&mut self) {
        self.pacer.set_send_quantum(self.max_datagram_size);
    }

    fn set_cwnd(&mut self, newly_acked: u64) {
        let max_inflight = self.update_max_inflight();
        // draft-ietf-ccwg-bbr-07 Section 5.6.4.4 / 5.6.4.6:
        // 回復中もモデルに従って cwnd を更新する。BBRv2 の最初の RTT の
        // パケット保存モードは適用しない。draft 改訂で変わる可能性がある。
        if self.full_pipe.filled_pipe() {
            self.cwnd = (self.cwnd + newly_acked).min(max_inflight);
        } else if self.cwnd < max_inflight || self.delivery_rate.delivered() < self.initial_cwnd {
            self.cwnd += newly_acked;
        }
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());

        self.bound_cwnd_for_probe_rtt();
        self.bound_cwnd_for_model();
    }

    fn bound_cwnd_for_probe_rtt(&mut self) {
        if self.state == BbrState::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd());
        }
    }

    /// cwnd をモデルで制限する
    /// BBRv3 では inflight_longterm / inflight_shortterm を使用する
    fn bound_cwnd_for_model(&mut self) {
        let mut cap = u64::MAX;
        let is_cruise = self.state == BbrState::ProbeBw
            && self.probe_bw.phase() == probe_bw::CyclePhase::Cruise;
        if self.is_in_probe_bw_state() && !is_cruise {
            cap = self.data_volume.inflight_longterm();
        } else if self.state == BbrState::ProbeRtt || is_cruise {
            cap = self.inflight_with_headroom();
        }
        cap = cap.min(self.data_volume.inflight_shortterm());
        cap = cap.max(self.min_pipe_cwnd());
        self.cwnd = self.cwnd.min(cap);
    }

    fn save_cwnd(&mut self) {
        if !self.recovery.in_recovery() && self.state != BbrState::ProbeRtt {
            self.prior_cwnd = self.cwnd;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(self.cwnd);
        }
    }

    fn restore_cwnd(&mut self) {
        self.cwnd = self.cwnd.max(self.prior_cwnd);
    }

    // =======================================================================
    // アイドル復帰 (draft-ietf-ccwg-bbr-07 Section 5.4)
    // =======================================================================

    /// 送信前の in-flight を復元する
    ///
    /// 呼び出し契約: `on_packet_sent` が同一 `sent_bytes` で先に呼ばれ、
    /// `sent_bytes` が `bytes_in_flight` に加算済みであること。アイドル復帰
    /// (draft-ietf-ccwg-bbr-07 Section 5.4.1) と Delivery Rate Sampling は
    /// 「送信前」と「送信直後」の in-flight を必要とするため、加算済みの値から
    /// 送信前の値を復元する。契約違反は `debug_assert` で検出する。
    fn inflight_before_send(&self, sent_bytes: u64) -> u64 {
        debug_assert!(
            self.bytes_in_flight >= sent_bytes,
            "on_packet_sent must be called before on_packet_sent_cc"
        );
        self.bytes_in_flight.saturating_sub(sent_bytes)
    }

    fn handle_restart_from_idle(&mut self, inflight_before_send: u64) {
        // draft-ietf-ccwg-bbr-07 Section 5.4.1:
        // HandleRestartFromIdle() は「送信前」の C.inflight == 0 と C.app_limited を
        // 条件にする。
        if inflight_before_send == 0 && self.delivery_rate.is_app_limited() {
            self.idle_restart = true;
            self.data_volume.reset_ack_aggregation_interval();
            if self.is_in_probe_bw_state() {
                self.set_pacing_rate_with_gain(1, 1);
            }
        }
    }

    // =======================================================================
    // ロスト処理 (draft-ietf-ccwg-bbr-07 Section 5.5.10.2)
    // =======================================================================

    fn handle_lost_packet(
        &mut self,
        pkt_state: &PacketDeliveryState,
        pkt_size: u64,
        now: Timestamp,
    ) {
        if !self.probe_bw.bw_probe_samples() {
            return;
        }
        let lost_since_send = self
            .delivery_rate
            .lost_bytes()
            .saturating_sub(pkt_state.lost_bytes);

        // IsInflightTooHigh チェック
        if pkt_state.tx_in_flight > 0
            && lost_since_send * LOSS_THRESH_DEN > pkt_state.tx_in_flight * LOSS_THRESH_NUM
        {
            // inflight_longterm を推定する
            let inflight_prev = pkt_state.tx_in_flight.saturating_sub(pkt_size);
            let lost_prev = lost_since_send.saturating_sub(pkt_size);
            // lost_prefix = (LOSS_THRESH * inflight_prev - lost_prev) / (1 - LOSS_THRESH)
            // 整数展開: (NUM * inflight_prev - lost_prev * DEN) / (DEN - NUM)
            let numerator =
                (LOSS_THRESH_NUM * inflight_prev).saturating_sub(lost_prev * LOSS_THRESH_DEN);
            let denominator = LOSS_THRESH_DEN - LOSS_THRESH_NUM;
            let lost_prefix = numerator.checked_div(denominator).unwrap_or(0);
            let estimated_inflight = inflight_prev + lost_prefix;

            self.handle_inflight_too_high(estimated_inflight, pkt_state.is_app_limited, now);
        }
    }

    // =======================================================================
    // Per-ACK メインループ (draft-ietf-ccwg-bbr-07 Section 5.2.3)
    // =======================================================================

    /// Per-ACK メイン処理 (draft-ietf-ccwg-bbr-07 Section 5.2.3)
    ///
    /// `rtt_sample`: 最新の ACK されたパケットから計算した RTT サンプル。
    /// None の場合は min_rtt を更新しない。
    fn update_on_ack(&mut self, newly_acked: u64, rtt_sample: Option<Duration>, now: Timestamp) {
        // draft-ietf-ccwg-bbr-07 Section 4.1.2.1.1 / Section 4.1.2.3:
        // 当該 ACK の生 RTT を含めた生涯最小値を標本の下限に使う。BDP 用の窓付き
        // 最小値とは分ける。この判定条件は draft 改訂で変わり得る。
        // 同じ時計の刻みで観測したゼロを永久に下限にしない。
        if let Some(rtt) = rtt_sample.filter(|&rtt| rtt > Duration::ZERO) {
            self.sampling_min_rtt = Some(self.sampling_min_rtt.map_or(rtt, |prior| prior.min(rtt)));
        }
        self.delivery_rate
            .generate_rate_sample(self.sampling_min_rtt);

        let rs = *self.delivery_rate.rate_sample();

        // スケジューラー向けの実測配送レートを 1/8 の指数移動平均で平滑化する。
        // RateSample は ACK 間隔で大きく振れるため、そのまま重みに使うと配分が
        // 乱れる。アプリケーション制限中の標本は回線速度を表さないため含めない。
        // 平滑化で 0 に張り付かないよう、正の標本では最低 1 bytes/sec を加える。
        if !rs.is_app_limited {
            let sample = rs.delivery_rate.as_bytes_per_second();
            if sample > 0 {
                if self.scheduler_delivery_rate == 0 {
                    self.scheduler_delivery_rate = sample;
                } else {
                    let decayed = self
                        .scheduler_delivery_rate
                        .saturating_sub(self.scheduler_delivery_rate / 8);
                    self.scheduler_delivery_rate = decayed.saturating_add((sample / 8).max(1));
                }
            }
        }

        // 公平結合の自動推定では、連続した観測区間のサイクル平均の中央値を
        // 使う。単一の標本は ProbeBW の位相 (DOWN 0.9 / UP 1.25) と ACK の
        // 間隔で大きく振れるため、そのまま推定に使うとアンカーが大きく
        // ばらつく。アンカー確定後は共有状態が標本を受け取らない。標本の
        // 途切れとアプリケーション制限を判定するため、ACK の時刻と
        // アプリケーション制限の有無も渡す。
        //
        // 上方補正のキュー遅延ゲートには、この ACK までに経路の RTT 推定器が
        // 更新した smoothed_rtt と min_rtt の差を渡す。RTT 標本がまだ無い
        // 間 (min_rtt = 0) はゲートを開かない。
        let rtt_smoothed = self.rtt_smoothed;
        let rtt_min = self.rtt_min;
        if let Some(fair) = &mut self.fair {
            fair.observe(rs.delivery_rate, now, rs.is_app_limited);
            fair.observe_queue_delay(
                rtt_smoothed.saturating_sub(rtt_min),
                rtt_min,
                rs.is_app_limited,
                now,
            );
        }

        // draft-ietf-ccwg-bbr-07 Section 5.2.3: ACK ごとにモデルと状態を更新してから
        // 制御パラメーターを計算する。この順序は draft の改訂で変わる可能性がある。
        // 同じラウンド内でも、キューの排出や ProbeRTT の期限切れを検出できる。
        self.update_latest_delivery_signals();
        self.update_congestion_signals(&rs);
        self.update_ack_aggregation(newly_acked, now);
        self.check_startup_done();
        // Startup の損失終了判定がこのロスラウンドの loss burst 数を読んだので、
        // 次のロスラウンドへ持ち越さないようにここでリセットする。
        // (update_congestion_signals は burst 数を残している)
        if self.congestion.loss_round_start() {
            self.congestion.reset_loss_bursts();
        }
        self.check_drain(now);
        self.update_probe_bw_cycle_phase(newly_acked, now);

        self.update_probe_rtt(rtt_sample, now);
        self.advance_latest_delivery_signals();
        self.bound_bw_for_model();

        self.set_pacing_rate();
        self.set_send_quantum();
        self.set_cwnd(newly_acked);
    }
}

use crate::recovery::initial_window;

// ===========================================================================
// CongestionControl trait 実装
// ===========================================================================

impl CongestionControl for BbrV3 {
    fn on_packet_sent(&mut self, sent_bytes: u64) {
        if sent_bytes > 0 {
            self.recovery.on_packet_sent();
        }
        self.bytes_in_flight += sent_bytes;
        // cwnd_limited 追跡
        if self.bytes_in_flight + self.max_datagram_size > self.cwnd {
            self.cwnd_limited_in_round = true;
        }
    }

    fn on_packet_acked_bytes(&mut self, acked_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
    }

    /// 鍵破棄に伴い破棄したパケットのバイト数を bytes_in_flight から除去する
    /// (RFC 9002 Section 6.4)
    fn on_packet_discarded_bytes(&mut self, discarded_bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(discarded_bytes);
        if discarded_bytes > 0 {
            self.recovery.on_packet_discarded();
        }
    }

    /// 鍵破棄された空間の per-packet delivery state を削除する
    ///
    /// 削除しないと、別空間で同じパケット番号を送ったときに古い状態を
    /// 誤って参照し、また鍵破棄後もメモリが残る (RFC 9002 Section 6.4)。
    fn on_packets_discarded_cc(&mut self, space: PacketNumberSpace, packet_numbers: &[u64]) {
        for pn in packet_numbers {
            self.packet_states.remove(&(space, *pn));
        }
    }

    fn on_ack_received(
        &mut self,
        _bytes_acknowledged: u64,
        _newest_acked_time_sent: Timestamp,
        _now: Timestamp,
    ) {
        // BBR は on_packets_acked_cc で処理する
    }

    fn on_packets_lost(&mut self, lost_bytes: u64, now: Timestamp) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        if lost_bytes == 0 {
            return;
        }
        // draft-ietf-ccwg-bbr-07 Section 5.5.11.1 / Section 5.6.4.4:
        // 回復開始前の状態を一度だけ保存する。回復内の別の損失ラウンドで
        // 保存値を上書きしない。draft 改訂で保存対象が変わる可能性がある。
        if !self.recovery.in_recovery() {
            self.save_state_upon_loss();
            self.recovery.on_congestion_event(now);
        }
        self.delivery_rate.on_packets_lost(lost_bytes);
        self.loss_undo_packets.note_bytes(lost_bytes, now);
    }

    fn on_persistent_congestion(&mut self) {
        self.cwnd = self.min_pipe_cwnd();
    }

    fn bandwidth_estimate(&self) -> Option<u64> {
        let bandwidth = self.model_bandwidth();
        let bps = bandwidth.as_bytes_per_second();
        if bps == 0 || bps == u64::MAX {
            None
        } else {
            Some(bps)
        }
    }

    fn delivery_rate_estimate(&self) -> Option<u64> {
        // スケジューラーが重みに使う実測配送レート。まだ信頼できる標本が
        // 無い場合は帯域推定へフォールバックする。
        if self.scheduler_delivery_rate > 0 {
            Some(self.scheduler_delivery_rate)
        } else {
            self.bandwidth_estimate()
        }
    }

    fn congestion_window(&self) -> u64 {
        self.cwnd
    }

    fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    fn available_window(&self) -> u64 {
        let available = self.cwnd.saturating_sub(self.bytes_in_flight);
        // RFC 9002 Section 7.3.2 の回復開始直後の 1 パケット送信を許可する。
        if self.recovery.requires_fast_retransmission() {
            available.max(self.max_datagram_size)
        } else {
            available
        }
    }

    /// 観測用に BBR の状態を分類して返す
    ///
    /// Startup と ProbeBW はどちらも輻輳回避として扱うが、Startup の間は
    /// cwnd が BBR.max_inflight で制限されない (draft-ietf-ccwg-bbr-07
    /// Section 5.6.4.4)。状態を観測できるようにしておくと、アプリケーション
    /// 制限で Startup から抜けられない状況を診断できる。
    fn state_kind(&self) -> CongestionStateKind {
        match self.state {
            BbrState::Startup => CongestionStateKind::SlowStart,
            BbrState::Drain => CongestionStateKind::CongestionAvoidance,
            BbrState::ProbeBw => CongestionStateKind::CongestionAvoidance,
            BbrState::ProbeRtt => CongestionStateKind::CongestionAvoidance,
        }
    }

    fn is_congestion_limited(&self) -> bool {
        self.available_window() < self.max_datagram_size
    }

    fn on_rtt_update(&mut self, smoothed_rtt: Duration, min_rtt: Duration, latest_rtt: Duration) {
        // 初期 pacing rate は OnInit (new) で 333ms の srtt を使って設定済み。
        // 何らかの理由で未設定のまま最初の RTT サンプルが来た場合はここで初期化する。
        if self.pacer.pacing_rate() == 0 && smoothed_rtt.as_micros() > 0 {
            self.init_pacing_rate(smoothed_rtt);
        }
        // BBR では min_rtt は on_packets_acked_cc 内で新鮮な RTT サンプルから直接更新する。
        // on_rtt_update の Timestamp (now) が利用できないため、min_rtt の更新には使わない。
        // 結合の上方補正だけは、キュー遅延 (smoothed_rtt - min_rtt) の判定に
        // 経路の RTT 推定器の値をそのまま使う。推定器の min_rtt は RFC 9002 の
        // 最小値であり、キュー遅延の基準になる。
        self.rtt_smoothed = smoothed_rtt;
        self.rtt_min = min_rtt;
        let _ = latest_rtt;
    }

    fn on_packet_sent_cc(
        &mut self,
        space: PacketNumberSpace,
        pn: u64,
        sent_bytes: u64,
        now: Timestamp,
    ) {
        let inflight_before_send = self.inflight_before_send(sent_bytes);
        self.handle_restart_from_idle(inflight_before_send);
        // pacing の departure time を P.send_time として使う。
        let send_time = self.pacer.on_packet_sent(now, sent_bytes);
        // P.tx_in_flight は送信直後の C.inflight (このパケットを含む)。
        // 送信前の inflight は Delivery Rate Sampling とアイドル復帰判定に使う。
        let pkt_state = self.delivery_rate.on_packet_sent(
            inflight_before_send,
            self.bytes_in_flight,
            send_time,
        );
        self.packet_states.insert((space, pn), pkt_state);
        // 公平結合制御は経路ごとの損失率を測り、損失下のワイヤ目標を補正する。
        // 送信時刻はアイドル経路の損失率の鮮度判定にも使う。
        if let Some(fair) = &mut self.fair {
            fair.on_packet_sent(space, now);
        }
    }

    fn on_packet_sent_cc_unpaced(
        &mut self,
        space: PacketNumberSpace,
        pn: u64,
        sent_bytes: u64,
        now: Timestamp,
    ) {
        let inflight_before_send = self.inflight_before_send(sent_bytes);
        self.handle_restart_from_idle(inflight_before_send);
        // pacing の対象外の経路では P.send_time に実際の送信時刻を使う。
        self.pacer.on_packet_sent(now, sent_bytes);
        let pkt_state =
            self.delivery_rate
                .on_packet_sent(inflight_before_send, self.bytes_in_flight, now);
        self.packet_states.insert((space, pn), pkt_state);
        // 公平結合制御は経路ごとの損失率を測り、損失下のワイヤ目標を補正する。
        // 送信時刻はアイドル経路の損失率の鮮度判定にも使う。
        if let Some(fair) = &mut self.fair {
            fair.on_packet_sent(space, now);
        }
    }

    fn on_packets_acked_cc(&mut self, packets: &[AckedPacketInfo], now: Timestamp) {
        if packets.is_empty() {
            return;
        }

        let mut newly_acked: u64 = 0;

        // Delivery Rate Sampling: 各パケットの RateSample を更新する
        self.delivery_rate.init_rate_sample();
        for pkt in packets {
            if let Some(pkt_state) = self.packet_states.remove(&(pkt.space, pkt.pn)) {
                self.delivery_rate
                    .update_rate_sample(pkt.pn, pkt.sent_bytes, &pkt_state, now);
            }
            newly_acked += pkt.sent_bytes;
        }

        // RTT サンプルは ACK された中で最も新しく送信されたパケットから計算する。
        // draft-ietf-ccwg-bbr-07 Section 5.5.7.1:
        // 「the data packet with the latest transmission time」を使う。
        let newest_acked_time_sent = packets
            .iter()
            .map(|pkt| pkt.time_sent)
            .max()
            .expect("non-empty acknowledged packet list");
        let rtt_sample = Some(now - newest_acked_time_sent);

        // 回復終了時の復元をモデルの上限制御より先に行う
        // (draft-ietf-ccwg-bbr-07 Section 5.6.4.4 / RFC 9002 Section 7.3.2)。
        if self.recovery.on_ack(newest_acked_time_sent) {
            self.restore_cwnd();
        }

        // Per-ACK 処理 (RTT サンプルを渡して update_min_rtt を一箇所で呼ぶ)
        self.update_on_ack(newly_acked, rtt_sample, now);

        // ラウンド開始時に cwnd_limited をリセット
        if self.round.round_start() {
            self.cwnd_limited_in_round = false;
        }
    }

    fn on_packets_lost_cc(&mut self, lost_packets: &[LostPacketInfo], now: Timestamp) {
        self.apply_lost_packet_infos(lost_packets, now);
    }

    fn on_mtu_update(&mut self, new_mtu: u64) {
        let old_mtu = self.max_datagram_size;
        if old_mtu == 0 || new_mtu == 0 || old_mtu == new_mtu {
            return;
        }
        self.max_datagram_size = new_mtu;

        // RFC 8899 Section 3: PLPMTU の更新で輻輳ウィンドウをバイト単位で
        // 増やしてはならない (MUST NOT)。MTU 比のスケーリングも行わず、
        // cwnd のバイト数を据え置く。初期ウィンドウは再計算して保持する
        // (RFC 9002 Section 7.2) が、既存の cwnd は引き上げない。
        self.initial_cwnd = initial_window(new_mtu);

        // send_quantum を再計算する
        self.pacer.set_send_quantum(new_mtu);
    }

    fn on_ecn_ce_count(&mut self, ce_count: u64, now: Timestamp) {
        if ce_count == 0 {
            return;
        }
        // ECN CE をラウンド内の輻輳信号として記録する
        self.delivery_rate.on_ecn_ce(ce_count);
        self.congestion.on_explicit_congestion();

        // ECT(0) / ECT(1) をマークした接続は CE マークを輻輳として扱う
        // (draft-ietf-ccwg-bbr-07 Section 3.7)。CE マーク時点の in-flight を
        // 上限推定に使い、inflight_longterm を引き下げる。ProbeBW_UP 中で
        // あればロスと同じく ProbeBW_DOWN へ遷移して増加を止める。
        let prior_inflight = self.bytes_in_flight.max(self.min_pipe_cwnd());
        self.handle_inflight_too_high(prior_inflight, false, now);
        // 損失がすべて誤検出だった場合でも、独立した CE 応答を巻き戻さない。
        self.discard_loss_undo();
    }

    fn on_app_limited(&mut self) {
        // draft-ietf-ccwg-bbr-07 Section 4.1.2.4 CheckIfApplicationLimited:
        // 送信可能なデータが尽きた時点で inflight < cwnd なら
        // アプリケーション制限状態としてマークする。
        self.delivery_rate
            .check_if_application_limited(self.bytes_in_flight, self.cwnd);
    }

    fn on_idle(&mut self, reason: IdleReason) {
        if matches!(reason, IdleReason::NoData | IdleReason::PathNotSelected) {
            self.on_app_limited();
        }
    }

    fn on_spurious_loss_detection(&mut self, _now: Timestamp) {
        // 輸送層が最新の回復全体を確認済みの場合の明示通知。個別通知とは区別する。
        self.handle_spurious_loss_detection();
    }

    fn on_spurious_loss_detection_of_packet(
        &mut self,
        space: PacketNumberSpace,
        pn: u64,
        now: Timestamp,
    ) {
        self.on_spurious_losses_in_ack(&[(space, pn)], false, now);
    }

    fn on_spurious_losses_in_ack(
        &mut self,
        packets: &[(PacketNumberSpace, u64)],
        has_new_congestion_loss: bool,
        _now: Timestamp,
    ) {
        let mut confirmed_episode = false;
        for &(space, pn) in packets {
            confirmed_episode |= self.loss_undo_packets.confirm(space, pn);
        }
        // draft-ietf-ccwg-bbr-07 Section 5.5.11: 同じ回復の全損失が誤検出と確認
        // できたときだけ復元する。draft 改訂で条件が変わる可能性がある。
        // この ACK が新しい損失も検出した場合は、後続の損失通知を待つ。
        if confirmed_episode && !has_new_congestion_loss {
            self.handle_spurious_loss_detection();
        }
    }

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

// ===========================================================================
// ファクトリ
// ===========================================================================

/// BBRv3 ファクトリ
#[derive(Debug, Clone)]
pub struct BbrV3Factory;

impl CongestionControlFactory for BbrV3Factory {
    type Controller = BbrV3;

    fn create(&self, max_datagram_size: u64) -> BbrV3 {
        BbrV3::new(max_datagram_size)
    }
}
