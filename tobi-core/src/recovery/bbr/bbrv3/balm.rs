// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! BALM (BBR with Anchor-based Limits for Multipath) の結合輻輳制御
//!
//! 同一接続の経路間で 1 つのアンカー (単一パス相当レート) を共有し、
//! ProbeBW のサイクル境界で各経路が公開した操作帯域と配送レートから、
//! ProbeBW の全フェーズの pacing rate を経路ごとの目標で上限する。
//!
//! # 設計の根拠
//!
//! - アンカーは経路数に依らない集約目標である。外部から与えるか、結合前に
//!   各経路で観測した配送レート `d_i` から接続内で 1 回だけ推定する。容量 `C`
//!   の共有ボトルネックに競合フローが 1 本あると仮定し、`d_i ≈ C / (n + 1)`
//!   から単一パス相当の `C / 2` を `anchor = (n + 1) * Σ d_i / (2 * n)` で
//!   求める。結合後の配送レートはアンカーに制約されるため、再推定を繰り返すと
//!   アンカーが縮み続ける。
//! - 自動推定では ACK 標本の間隔が 250 ms を超えたら観測をやり直し、最初の
//!   400 ms とアプリケーション制限中の標本を除く。最小連続観測時間は 2 経路で
//!   2.5 秒、3 経路以上で 1.5 秒であり、ウォームアップ後の標本を 100 個以上
//!   必要とする。既定では直近 1 秒の配送レート標本の中央値を使い、起動時の
//!   低い標本の影響を抑える。この推定では ProbeBW のサイクルが 1 周以上必要で
//!   ある。頑健化を無効にすると 4 周以上を必要とし、サイクル平均の中央値
//!   (最大 32 サイクル保持) を使う。中央値を使うのは ProbeBW の探査や ACK 圧縮
//!   による一時的な上振れで、推定値が大きく変わらないようにするためである。
//! - アンカーを n 経路へ等分するとき、切り捨て商を全経路へ配り、余りを
//!   共有スロットの先頭から 1 ずつ配る。補正前の配分の合計はアンカーに一致する。
//!   アンカーと配分した目標は pacing (ワイヤ) レートの上限として扱う。配送
//!   レートから自動推定すると、ワイヤレートと配送レートの差のぶんだけ目標は
//!   控えめになる。
//! - 損失下では、配送量 `a` を損失率 `p` (%) の下で維持するのにワイヤ送信量が
//!   `a * 100 / (100 - p)` 以上必要になる。異なる損失率 `p1` と `p2` の経路に
//!   同じ送信量を配ると、配送量の比が `(100 - p1) / (100 - p2)` に偏る。
//!   そのため損失率は経路ごとに 128 パケットの送信窓で求め、EWMA (重み 1/8)
//!   で平滑化する。補正するのはワイヤの上限だけで、アンカーは変えない。損失率が
//!   50% を超えても倍率を 2 倍に抑え、過剰な送信を避ける。損失率が 0 または
//!   未観測のときは、アンカーの配分をそのまま使う。
//! - `max_bw` と `bw_shortterm` は変更しない。目標を課すのは pacing rate
//!   だけである。推定値を経路数で割ると正の不動点が消えて 0 に崩壊する。
//! - 競合フローが 0 本でも推定式は競合 1 本を仮定するため、初期アンカーは
//!   観測した集約配送レートの 3/4 (n = 2) に留まる。帯域に余裕があることの
//!   手がかりとしてキュー遅延 `smoothed_rtt - min_rtt` を観測し、全経路で
//!   `min(5 ms, 0.6 × min_rtt)` 未満の観測が 3 回続いたときだけアンカーを上げる。
//!   経路あたり 250 ms に 1 回観測し、上げ幅は通常 2%、最初の 4 段だけ 5% とする。
//!   立ち上がりを速めつつ、容量に近づいたときは小さい幅で探査するためである。
//!   キュー遅延は競合フローの有無を直接示すものではない。平滑化した損失率が
//!   0.5% を超えたら上方補正前の安定値へ戻し、上限段階も最初に戻す。
//! - 上方補正の第 1 段の上限は初期アンカーの `2n / (n + 1)` 倍とする。n = 2 では
//!   4/3、n = 3 では 3/2、n = 4 では 8/5 である。この比率は競合フロー 1 本のときの
//!   集約シェア `n / (n + 1)` と単一パス相当の 1/2 との比に対応する。上限の
//!   計算には操作帯域を公開済みの経路数を使い、経路数の変化だけでは既に
//!   上げたアンカーを強制的に下げない。
//! - 上限を上げるのは、5 秒の窓に観測が 12 個以上あり、ゲート開放率が 75% 以上、
//!   キュー遅延の中央値がゲート閾値の 90% 未満、アンカーが現在の上限の 98% 以上
//!   で、窓の終わりでもゲートが開いているときだけである。上限を 1 段上げ、
//!   アンカーを新しい上限へ移す。上限は `2n / (n + 1)` → 3/2 → 2 の順だが、
//!   第 1 段が 3/2 以上なら中間段を飛ばす。ゲートが 5 秒続けて閉じたら上限を
//!   1 段戻し、アンカーを新しい上限以下にする。上限を上げた直後は遅延が
//!   一時的に増えることがあるため、4 秒間は段階の戻し、段階復帰、下方補正を
//!   抑止する。
//! - 競合フローが後から現れたときに備え、ゲートが 4 秒続けて閉じたらアンカーを
//!   2% ずつ下げる。上方補正が一度も動いていなければ初期アンカーを下限とする。
//!   競合がいない状態で推定したアンカーは競合 1 本との公平な共有より大きい
//!   ため、上方補正でアンカーを上げた接続では初期アンカーの 2/3 まで下げられる
//!   ようにする (2 経路のモデルでは競合 1 本との公平な共有に相当する)。
//! - 経路に 2 秒以上送信が無い場合、その経路の古い損失率を上方補正と損失による
//!   減衰の判定から除く。損失率は送信窓でしか更新されないため、アイドル経路の
//!   古い損失率で上方補正が止まり続けるのを避ける。
//! - 目標に届かない状態が続いたときは、アンカーを集約配送レートへ向けて下げる。
//!   ACK ごとの配送レート標本ではなく、ProbeBW のサイクル境界間の配送バイト数を
//!   経過時間で割った値を使う。さらに直近 3 サイクルの中央値を使うことで、
//!   ACK 間隔のばらつきや一時的な配送の落ち込みを持続する過小使用と区別する。
//! - 経路のいずれかで平滑化した損失率が 0.5% 以上のときは下方補正を抑止する。
//!   損失と回復による配送量の低下をアンカーの過大と誤認すると、アンカーを
//!   下げるほどワイヤ目標も下がって配送量がさらに減るためである。1 回の下げ幅の
//!   上限はアンカーの 5% (上限の最小値は 1 KiB/s) とし、配送不足が続いても
//!   急激に下げない。上方補正と下方補正は、片方で更新した直後に他方が動くことを
//!   避けるため、他方には改めて連続した観測を要求する。
//! - 共有誤差へ経路ごとに利得 `k` で反応すると閉ループ利得は `n * k` になる。
//!   下方補正では経路ごとの補正量を `k / n` に正規化し、集約の利得を経路数に
//!   依存しない `k` に戻す。
//!
//! # 共有状態
//!
//! LIA の `LiaShared` と同じく、接続ごとに 1 つの [`Arc`] を共有し、
//! パスごとのスロットとアンカーを atomic だけで読み書きする。ロックを
//! 使わないため no_std でも利用できる。アンカーとレートは 32 bit atomic に
//! 収めるため KiB/s 単位で保持し、自動推定時は 0 を「未推定」の番兵として使う。
//!
//! ProbeBW の全フェーズで pacing rate を経路ごとの目標で上限し、DOWN (0.9) と
//! UP (1.25) のゲイン定数および帯域推定は変えない。経路が 1 本のときは目標を
//! 課さないが、アンカーは保持する。
//!
//! # BCP 133 との関係
//!
//! 共有ボトルネック上の公平性は RFC 10069 Section 5.3 が BCP 133
//! (RFC 9743) Section 7.10 に従って評価することを求めている。結合するのは
//! アンカーから導く pacing の上限だけで、経路ごとの輻輳ウィンドウ、ロス応答、
//! ECN 応答、帯域推定は各 `BbrV3` が独立して保持する。要求ごとの判定は
//! 各機能の実装で行う。

use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::{BbrV3, BbrV3RobustEstimators};
use crate::recovery::bbr::bandwidth::Bandwidth;
use crate::recovery::congestion::CongestionControlFactory;
use crate::recovery::loss_detection::PacketNumberSpace;
use crate::time::{Duration, Timestamp};

/// 共有状態で同時に追跡するパス数の上限
///
/// パス ID の範囲に関わらず共有状態を固定長に保つ。上限を超えたパスは
/// 結合せず、経路ごとの BBRv3 だけを使う。
const MAX_PATHS: usize = 32;

/// レートを共有スロットへ格納するときのスケール (bytes/sec を KiB/s にする)
///
/// 32 bit atomic しか使えない no_std ターゲットでも動くよう、レートは
/// u32 に収める。1 KiB/s 単位で保持すれば上限は約 4 TiB/s になり、
/// 表現範囲内での量子化誤差は 1 KiB/s 未満である。
const RATE_SCALE: u64 = 1024;

/// 下方補正を始める閾値 (アンカーの 80%)
///
/// ACK の偏りなどで配送レートは変動し、pacing の上限を守っていても配送
/// レートは目標を下回り得る。わずかな不足をアンカーの過大と誤認しないよう、
/// 配送レートがアンカーの 80% 未満の状態が続いたときだけ補正する。
const SHORTFALL_PERCENT: u64 = 80;

/// 下方補正を確定するために必要な連続した観測回数
const SHORTFALL_CONFIRMATIONS: u32 = 3;

/// 下方補正の入力にする配送レートを平滑化するために保持するサイクル数
///
/// サイクル境界間の配送レートでも、損失からの回復や ACK の偏りで一時的に
/// 低く出ることがある。3 サイクルの中央値なら、1 サイクルだけの落ち込みは
/// 除きながら、複数サイクル続く配送不足を入力に反映できる。
const SHORTFALL_RATE_MEDIAN_CYCLES: usize = 3;

/// 下方補正の入力を測る公開間隔の下限
///
/// 配送量の差分を経過時間で割るため、間隔が短すぎると量子化誤差が大きくなる。
/// 回復後に ProbeBW へ再突入した場合など、20 ms 未満で現れた境界の区間は
/// 下方補正の入力にしない。
const SHORTFALL_WINDOW_MIN: Duration = Duration::from_millis(20);

/// 下方補正を抑止する損失率 (パーミル)
///
/// 損失率が 0.5% 以上の経路があれば、配送レートがアンカーの 80% 未満でも
/// 過小使用とはみなさない。ワイヤ目標で損失分を補っても、損失検出と回復で
/// 配送量は一時的に落ち得る。その落ち込みでアンカーを下げると、ワイヤの
/// 上限も下がり、配送量がさらに減る。
const SHORTFALL_SUPPRESS_LOSS_PERMILLE: u32 = 5;

/// 下方補正 1 回の下げ幅の上限 (アンカーの 5%)
///
/// 平滑化と連続回数の判定を通る配送不足でも、1 回の下げ幅を制限して
/// アンカーが短時間で崩れないようにする。配送不足が続く場合は補正を
/// 繰り返して追従する。下げ幅の上限は最低 1 KiB/s とする。
const ANCHOR_DOWN_STEP_PERCENT: u64 = 5;

/// アンカーの下限 (KiB/s)
///
/// 0 にすると経路ごとの目標が 0 になり送信が止まるため、1 KiB/s を下限に
/// する。目標が実際の公平シェアを大きく下回る場合は、下方補正ではなく
/// アンカーの与え方の問題として扱う。
const ANCHOR_MIN_KIB: u32 = 1;

/// 自動推定で連続した観測区間とみなす標本間隔の上限
///
/// ACK ごとの配送レート標本の間隔が上限を超えたら、それ以前の標本を捨てて
/// 観測区間をやり直す。送信を再開した後の標本に、休止前の送信状態が混ざる
/// のを避けるためである。
const AUTO_ANCHOR_OBSERVATION_GAP: Duration = Duration::from_millis(250);

/// 自動推定で捨てる起動直後の区間 (最初の標本から)
///
/// Startup の立ち上がりや ProbeBW へ移る過渡でアンカーが決まらないよう、
/// 観測区間の最初の 400 ms の標本は推定に使わない。
const AUTO_ANCHOR_WARMUP: Duration = Duration::from_millis(400);

/// 2 経路での自動推定の最小連続観測時間
///
/// 結合前の観測区間では、主接続は経路ごとの独立した BBRv3 として競合フローと
/// 帯域を分け合うため、集約シェアは `n / (n + 1)` になる。公平な `1 / 2` との
/// 差は経路数が少ないほど小さい。2 経路では結合を急ぐよりも一時的な帯域変動の
/// 影響を抑えることを優先し、2.5 秒観測する。
const AUTO_ANCHOR_TWO_PATH_MIN: Duration = Duration::from_millis(2_500);

/// 3 経路以上での自動推定の最小連続観測時間
///
/// 経路数が多いほど結合前の集約シェアの優位 `n / (n + 1) - 1 / 2` が大きい。
/// 観測区間を延ばすと未結合で過ごす時間が増え、公平性の比が上振れするため、
/// 1.5 秒に留める。
const AUTO_ANCHOR_MANY_PATH_MIN: Duration = Duration::from_millis(1_500);

/// 自動推定でウォームアップ後に必要とする標本数
///
/// 最小連続観測時間を過ぎても、標本が少ないと ProbeBW の一部のフェーズに
/// 推定が偏る。必要な標本が集まるまで確定しない。
const AUTO_ANCHOR_MIN_SAMPLES: u32 = 100;

/// 頑健な推定を無効にした場合の自動推定で必要とするサイクル数
const AUTO_ANCHOR_MIN_CYCLES: u32 = 4;

/// 自動推定で保持するサイクル平均の上限
///
/// 履歴のメモリ使用量と中央値の計算量を制限するため、観測区間のサイクル平均を
/// 最大 32 個まで保持する。
const AUTO_ANCHOR_CYCLE_MEANS_CAPACITY: usize = 32;

/// 頑健なアンカー推定で参照する直近の時間窓
///
/// 観測区間全体を使うと、起動後に配送レートが立ち上がる途中の低い標本が
/// 推定に混ざる。直近 1 秒の標本に絞って古い標本を除き、中央値を使って
/// 一時的な変動の影響を抑える。
const AUTO_ANCHOR_RECENT_WINDOW: Duration = Duration::from_secs(1);

/// 頑健なアンカー推定の直近窓に記録する標本の間隔 (観測した標本数)
///
/// ACK ごとの配送レート標本を一定間隔で間引き、固定長のバッファでより広い
/// 区間の標本を保持する。
const AUTO_ANCHOR_RECENT_SAMPLE_STRIDE: u32 = 8;

/// 頑健なアンカー推定の直近窓に保持する標本数の上限
const AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY: usize = 32;

/// 頑健なアンカー推定で必要とするサイクル数
///
/// 頑健な推定は直近 1 秒の配送レート標本を使うため、サイクル平均を複数そろえる
/// 必要がない。ProbeBW に入ったことを確認する 1 サイクルに留め、サイクルの
/// 長い経路で推定の確定が遅れるのを避ける。
const AUTO_ANCHOR_ROBUST_MIN_CYCLES: u32 = 1;

/// 上方補正を許可するキュー遅延の絶対上限
///
/// min_rtt に対する比率だけでは RTT の長い経路で大きなキュー遅延も許すため、
/// `smoothed_rtt - min_rtt` に 5 ms の絶対上限を置く。
const ANCHOR_UP_QUEUE_DELAY_MAX: Duration = Duration::from_millis(5);

/// 上方補正を許可するキュー遅延の min_rtt に対する比率 (%)
///
/// 絶対値だけでは RTT の短い経路のキューを見落とすため、キュー遅延が
/// min_rtt の 60% を下回ることも要求する。ゲートを開くには両方を満たす
/// 必要がある。
const ANCHOR_UP_QUEUE_DELAY_RTT_PERCENT: u64 = 60;

/// 上方補正を確定するために必要な連続した観測回数
///
/// 一時的なキュー遅延の低下を帯域の余裕と誤認しないよう、3 回連続で
/// 閾値を下回ることを要求する。
const ANCHOR_UP_CONFIRMATIONS: u32 = 3;

/// 上方補正 1 回の増加率 (アンカーの 2%)
///
/// 1 段を小さくして、アンカーが容量を超えたときの探索の行き過ぎを抑える。
const ANCHOR_UP_STEP_PERCENT: u64 = 2;

/// アンカー確定直後の上方補正 1 回の増加率 (アンカーの 5%)
///
/// 最初の数段だけ上げ幅を大きくして立ち上がりを速める。容量に近づいても
/// 大きい幅で上げ続けると探査が粗くなるため、それ以降は 2% に戻す。
const ANCHOR_UP_FAST_STEP_PERCENT: u64 = 5;

/// アンカー確定直後に 5% で上げる段数
///
/// 端数を無視すると、5% ずつ 4 段上げた値は初期アンカーの約 1.216 倍である。
/// 第 1 段の上限が 4/3 倍の場合にも、残りを 2% の小さい幅で探査できる。
const ANCHOR_UP_FAST_STEPS: u32 = 4;

/// 上限の第 2 段 (初期アンカーの 3/2 倍)
///
/// 第 1 段で余裕が続いたことを確認してから上げる。競合フローの数を直接
/// 観測できないため、無条件に上限を外すとアンカーがワインドアップする。
const ANCHOR_CAP_TIER_MIDDLE_NUMERATOR: u64 = 3;
const ANCHOR_CAP_TIER_MIDDLE_DENOMINATOR: u64 = 2;

/// 上限の最終段 (初期アンカーの 2 倍)
const ANCHOR_CAP_TIER_MAX_NUMERATOR: u64 = 2;
const ANCHOR_CAP_TIER_MAX_DENOMINATOR: u64 = 1;

/// 上限段階を評価する時間窓
///
/// ProbeBW の探査でゲートが一時的に閉じるため、個々の観測だけで上限を
/// 変えると段階が振動する。5 秒の窓で統計を取り、窓の終わりに上限を
/// 上げるかを判定する。
const CAP_TIER_WINDOW: Duration = Duration::from_secs(5);

/// 上限段階を上げるために必要なゲート開放率 (%)
///
/// ゲートが一時的に開いただけでは上限を上げず、窓の大半 (75% 以上) で
/// 開いていることを要求する。
const CAP_TIER_OPEN_PERCENT: u64 = 75;

/// 上限段階を上げるために必要なキュー遅延の中央値の上限 (閾値に対する %)
///
/// ゲート開放率だけではキュー遅延がどれだけ閾値に近いかは分からない。
/// 中央値もゲート閾値の 90% 未満であることを要求し、上限を上げる前に
/// キュー遅延の余裕を確かめる。
const CAP_TIER_QUEUE_PERCENT: u64 = 90;

/// 上限段階の評価に必要な最小観測数
///
/// 250 ms に 1 回の観測で 5 秒の窓は 20 個になる。6 割の 12 個を要求し、
/// 経路の再開などで観測が欠けた窓を評価しない。
const CAP_TIER_MIN_SAMPLES: u32 = 12;

/// キュー遅延の中央値を求めるヒストグラムの段数
///
/// キュー遅延 / ゲート閾値を 10% 刻みの段に入れ、中央値が入る段で判定する。
/// 固定長の配列で保持でき、no_std でも並べ替えずに中央値相当の値を得られる。
const CAP_TIER_QUEUE_BUCKETS: usize = 10;

/// ゲートが閉じたままこの時間続いたら上限を 1 段戻す
///
/// 1 回の観測で戻すと、ProbeBW の UP フェーズの一時的なキュー遅延で
/// 上限が振動する。5 秒続けて閉じた場合だけ段階を戻し、ワインドアップを防ぐ。
const CAP_TIER_DROP: Duration = Duration::from_secs(5);

/// 上限段階を上げた直後に、段階の戻し、段階復帰、下方補正を抑止する時間
///
/// 上限を引き上げるとアンカーも上がり、キュー遅延が一時的に増えたり、
/// 配送レートが新しい目標に追いつかなかったりする。これらの過渡を持続する
/// 輻輳や配送不足と誤認しないよう、4 秒のクールダウンを置く。ゲートが
/// 閉じている時間は数え続け、クールダウン後は通常の閾値で判定する。
const CAP_TIER_RAISE_COOLDOWN: Duration = Duration::from_secs(4);

/// 競合フローの出現後にアンカーを下げ始めるまでに、ゲートが閉じている時間
///
/// 競合フローが後から現れると、キュー遅延が閾値を超えた状態が続くことが
/// ある。一時的なキュー遅延でアンカーを下げないよう、4 秒続けてゲートが
/// 閉じたときだけ段階復帰を始める。
const LATE_COMPETING_RECOVERY_DELAY: Duration = Duration::from_secs(4);

/// 競合フロー出現後に 1 回の観測で下げるアンカーの比率 (%)
///
/// 1 段を小さくし、ゲートが閉じた状態が長く続かなかった場合の下げ過ぎを
/// 抑える。
const LATE_COMPETING_RECOVERY_STEP_PERCENT: u64 = 2;

/// 段階復帰の下限を初期アンカーに対するこの比率まで下げる (分子)
///
/// 自動推定は競合フロー 1 本を仮定する。2 経路のモデルでは、競合フローが
/// いないときに推定した値は、競合フロー 1 本との公平な共有の 3/2 倍になる。
/// 2/3 を掛ければ、初期アンカーより小さいその値まで下げられる。
const LATE_COMPETING_RECOVERY_FLOOR_NUMERATOR: u64 = 2;

/// 段階復帰の下限の分母
const LATE_COMPETING_RECOVERY_FLOOR_DENOMINATOR: u64 = 3;

/// 上方補正と損失による減衰の判定からアイドル経路を除くまでの時間
///
/// 損失率は 128 パケットの送信窓でしか更新されないため、送信の止まった
/// 経路には古い損失率が残る。一時的な送信の途切れで損失率を無視しないよう、
/// アイドルとみなすまで待つ。
const IDLE_LOSS_FRESHNESS: Duration = Duration::from_secs(2);

/// 上方補正の評価間隔
///
/// ProbeBW の境界を待たず、ACK 処理でキュー遅延を読んだときに判定する。
/// サイクルが長くても評価が遅れないようにしつつ、評価間隔を 250 ms 以上
/// 空け、ACK が集中しても連続観測回数が一度に進まないようにする。
const ANCHOR_UP_OBSERVATION_INTERVAL: Duration = Duration::from_millis(250);

/// 上方補正で上げたアンカーを安定値へ戻す損失率 (パーミル)
///
/// 経路の平滑化した損失率が 0.5% を超えたら、上方補正前の安定値へ戻す。
/// 容量を超えたアンカーは損失を増やすため、損失を観測したら上げた分を
/// 取り消す。0.5% は下方補正を抑止する閾値と同じであり、損失下の配送量の
/// 落ち込みを上方補正の継続と誤認しないための境界でもある。
const ANCHOR_UP_DECAY_LOSS_PERMILLE: u32 = 5;

/// 経路ごとの損失率を測る測定窓の送信パケット数
///
/// 経過時間ではなくパケット数で窓を区切り、送信レートが変動しても同じ
/// 個数で損失率を求める。直近の送信パケットはまだ損失を判定できないことが
/// あるため、評価するのは 1 つ前の窓である。
const LOSS_WINDOW_PACKETS: u32 = 128;

/// 損失率の EWMA の重みの指数 (重みは 1 / 2^LOSS_EWMA_SHIFT)
///
/// 窓を評価するたびに 1/8 ずつ新しい観測へ寄せる。1 窓だけ損失が偏っても
/// ワイヤ目標が急変しないようにし、損失が減った後は徐々に補正を弱める。
const LOSS_EWMA_SHIFT: u32 = 3;

/// ワイヤ目標の補正に使う損失率の上限 (パーミル)
///
/// ワイヤ目標の倍率は `1000 / (1000 - p)` であり、`p = 500` (50%) で 2 倍に
/// なる。50% を超える損失は「その経路がほぼ使えない」状態に近く、目標を
/// 無制限に膨らませると経路間の公平性と過剰送信の両方を壊す。上限を置く
/// ことで倍率は 2 倍で飽和し、分母も 0 にならない (損失率は 50% 未満を
/// 前提とする)。
const LOSS_MAX_PERMILLE: u32 = 500;

/// パーミルの分母
const PERMILLE: u64 = 1000;

/// 1 パス分の共有スロット
struct FairSlot {
    /// このスロットが使用中か
    active: AtomicBool,
    /// ProbeBW のサイクル境界で公開した操作帯域 `bw` (KiB/s)
    ///
    /// 0 は「まだサイクル境界を観測していない」を表す。
    bw_kib: AtomicU32,
    /// ProbeBW のサイクル境界で公開した直近の配送レート (KiB/s)
    delivery_rate_kib: AtomicU32,
    /// 経路ごとの平滑化した損失率 (パーミル)
    ///
    /// 0 は「損失を観測していない」と「まだ観測していない」の両方を表し、
    /// どちらも補正しない (従来と同じワイヤ目標) として扱う。この値は
    /// 経路自身が送信パケット数と損失検出数から更新し、目標の計算だけが
    /// 読む。
    loss_permille: AtomicU32,
    /// 直近のキュー遅延の観測が上方補正のゲートを満たしたか
    ///
    /// 上方補正は全経路のキュー遅延が小さいときだけ行う。経路ごとに直近の
    /// 判定を残し、全経路の判定が真のときだけ連続観測回数を数える。
    queue_delay_ok: AtomicBool,
    /// この経路が最後に Application Data パケットを送った時刻 (ミリ秒)
    ///
    /// 損失率は 128 パケットの送信窓でしか更新されない。送信の止まった経路に
    /// 古い損失率が残ると補正の判定を誤るため、この時刻からの経過で損失率の
    /// 鮮度を判断する。0 は「まだ送っていない」を表し、その経路の損失率は
    /// 0 なので鮮度の判定は不要である。
    last_sent_ms: AtomicU32,
}

impl FairSlot {
    /// 未使用のスロットを作成する
    fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            bw_kib: AtomicU32::new(0),
            delivery_rate_kib: AtomicU32::new(0),
            loss_permille: AtomicU32::new(0),
            queue_delay_ok: AtomicBool::new(false),
            last_sent_ms: AtomicU32::new(0),
        }
    }
}

/// アンカーの与え方
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorMode {
    /// ファクトリが受け取った外部の単一パス相当レートを使う
    Fixed,
    /// 全経路が連続観測区間のサイクル平均の中央値を公開した時点で 1 回だけ推定する
    Auto,
}

/// 公平結合制御のパス間共有状態
///
/// 同じ接続のパス間で 1 つのインスタンスを共有する。アンカーはファクトリが
/// 受け取った単一パス相当レート、または連続した観測区間で観測した配送レートの
/// サイクル平均の中央値から 1 回だけ推定した値である。いずれの場合も接続内で
/// 再計算しない。各パスは ProbeBW のサイクル境界で操作帯域と配送レートを
/// 公開し、公開のたびに目標へ届かない状態が続いていないかを確かめる。
struct CoupledShared {
    /// パスごとのスロット
    slots: [FairSlot; MAX_PATHS],
    /// 次に登録を試すスロットのヒント
    next_index: AtomicUsize,
    /// アンカーの与え方
    anchor_mode: AnchorMode,
    /// アンカーの確定に直近 1 秒の配送レート標本を使うか (既定で有効)
    ///
    /// false なら観測区間のサイクル平均の中央値を使う。true なら確定に
    /// 直近 1 秒の配送レート標本の中央値を優先し、観測区間の前半 (起動の
    /// ランプ) の低い標本を推定から外す。最小観測時間は変えない。
    robust_anchor: bool,
    /// キュー遅延でゲートした上方補正を行うか (既定で有効)
    ///
    /// false のときはアンカーを引き上げない。段階復帰が有効なら、その
    /// 判定には引き続きキュー遅延を使う。
    upward_correction: bool,
    /// 上方補正の上限を段階的に上げるか (既定で有効)
    ///
    /// true のときは、上限段階を評価する時間窓でゲートが開き続けていれば
    /// 上限を 1 段上げる。false のときは第 1 段 (`2n / (n + 1)`) で止まる。
    cap_tiers: bool,
    /// 競合フローが後から現れたときにアンカーを段階的に下げるか (既定で有効)
    ///
    /// true のときは、ゲートが 4 秒続けて閉じたらアンカーを 2% ずつ下限
    /// まで下げる。false のときは下方補正と損失の減衰だけで戻す。
    late_competing_recovery: bool,
    /// 段階復帰の下限を初期アンカーの 2/3 まで下げるか (既定で有効)
    ///
    /// 上方補正が動いた接続 (競合フロー 0 本の観測からアンカーを上げた
    /// 接続) だけ、段階復帰の下限を初期アンカーの 2/3 にする。上方補正が
    /// 動いていない接続は初期アンカーが fair share そのものなので、下限は
    /// 初期アンカーのままにする。
    recovery_floor: bool,
    /// 上方補正の第 1 段の上限を経路数 `2n / (n + 1)` にするか (既定で有効)
    ///
    /// false のときは経路数に依らず 4/3 倍を第 1 段にする。
    path_count_cap: bool,
    /// アイドル経路の古い損失率を補正の判定から除くか (既定で有効)
    ///
    /// true のときは、最後の送信から 2 秒以上たった経路の損失率を 0 と
    /// みなす。false のときは送信が止まっても最後の測定値をそのまま使う。
    idle_loss_freshness: bool,
    /// 単一パス相当レートのアンカー (KiB/s)
    ///
    /// `AnchorMode::Auto` では 0 が「未推定」を表し、推定後に一度だけ
    /// 0 以外へ変わる。
    anchor_kib: AtomicU32,
    /// 推定または外部指定で決まった最初のアンカー (KiB/s)
    ///
    /// 上方補正の上限を最初のアンカーからの比率で決めるために保持する。
    /// 自動推定では推定が確定するまで 0。
    initial_anchor_kib: AtomicU32,
    /// 上方補正前の安定アンカー (KiB/s)
    ///
    /// 損失率が 0.5% を超えたときに戻す値である。アンカーが決まった時点と
    /// 下方補正のたびに更新する。0 は未確定を表す。
    stable_anchor_kib: AtomicU32,
    /// 目標に届かない観測が連続した回数
    shortfall_observations: AtomicU32,
    /// キュー遅延が閾値未満だった連続観測回数
    upward_observations: AtomicU32,
    /// 上方補正の観測を最後に数えた時刻 (ミリ秒)
    ///
    /// 経路ごとに ACK で観測するため、そのまま数えると同じ時間窓で経路数
    /// ぶん加算される。共有状態で最後に数えた時刻を保持し、250 ms 以上
    /// 離れた観測だけを数える。32 bit ターゲットでも動くようミリ秒の
    /// u32 で保持し、差は巻き戻りを考慮して計算する。
    upward_last_observation_ms: AtomicU32,
    /// 現在の上限段階 (0 が第 1 段)
    ///
    /// 0 は `2n / (n + 1)` (経路数に応じた第 1 段)、1 は 3/2 倍、2 は 2 倍
    /// である。上限段階を使わない設定では常に 0 のままになる。
    cap_tier: AtomicU32,
    /// 上限段階を評価する現在の窓の開始時刻 (ミリ秒、0 は未開始)
    tier_epoch_start_ms: AtomicU32,
    /// 現在の窓で観測した回数
    tier_epoch_samples: AtomicU32,
    /// 現在の窓でゲートが開いていた回数
    tier_epoch_open: AtomicU32,
    /// 現在の窓のキュー遅延 / ゲート閾値のヒストグラム (10% 刻み)
    ///
    /// 中央値を求めるために使う。固定長の配列で保持し、窓の評価が終わる
    /// たびに 0 へ戻す。
    tier_queue_histogram: [AtomicU32; CAP_TIER_QUEUE_BUCKETS],
    /// ゲートが閉じ始めた時刻 (ミリ秒、0 は閉じていない)
    ///
    /// ワインドアップ防止の段階戻しと、競合フロー出現後の段階復帰の経過
    /// 時間を測る。ゲートが開いた観測で 0 に戻す。
    tier_closed_since_ms: AtomicU32,
    /// 上限段階の評価を最後に行った時刻 (ミリ秒)
    ///
    /// 経路ごとに ACK で観測するため、250 ms に 1 回だけ評価する。
    tier_last_eval_ms: AtomicU32,
    /// 上限段階を最後に上げた時刻 (ミリ秒)
    ///
    /// 上げた直後のクールダウンの経過時間を測る。
    tier_raised_at_ms: AtomicU32,
    /// 上限段階を上げた直後のクールダウン中か
    ///
    /// true の間は、ゲートが閉じても段階の戻し、段階復帰、下方補正を
    /// 行わない。クールダウンの解除はキュー遅延の観測とパスの公開のたびに
    /// 時刻を見て行う。
    tier_cooldown: AtomicBool,
    /// 上方補正でアンカーを一度でも上げたか
    ///
    /// 競合フロー 0 本の観測からアンカーを上げた接続は、初期アンカーが
    /// 公平な共有より大きい。段階復帰の下限を初期アンカーの 2/3 まで
    /// 下げてよいかの判断に使う。下方補正や損失の減衰でアンカーが下がっても
    /// この記録は消さない。
    upward_raised: AtomicBool,
    /// アンカー確定後に上方補正で上げた段数
    ///
    /// アンカー確定直後だけ上げ幅を大きくするために数える。アンカーを
    /// 推定した時点で 0 であり、上方補正が 1 段入るたびに 1 増える。
    upward_steps: AtomicU32,
    /// 公平結合の ProbeBW 乱数シードに混ぜる連番
    ///
    /// 同じ MTU の経路が同じ乱数列を使わないようにする。
    rng_seed_counter: AtomicU32,
}

impl CoupledShared {
    /// アンカーの与え方と、推定と補正の設定を指定して作成する
    ///
    /// 推定の頑健化と上方補正の有効無効は
    /// [`super::BbrV3RobustEstimators`] で独立に切り替える。ファクトリ経由で
    /// 作成すると既定で 3 つとも有効になる。外部指定のアンカーではアンカー
    /// 推定の頑健化は影響しないが、上方補正は外部指定でも働く。
    fn with_estimators(
        anchor_mode: AnchorMode,
        anchor_kib: u32,
        robustness: BbrV3RobustEstimators,
    ) -> Self {
        // 外部指定のアンカーは最初から確定しているため、上方補正の上限と
        // 安定値をその値から決められる。自動推定では推定が確定するまで 0。
        let initial_anchor_kib = if anchor_mode == AnchorMode::Fixed {
            anchor_kib
        } else {
            0
        };
        Self {
            slots: core::array::from_fn(|_| FairSlot::new()),
            next_index: AtomicUsize::new(0),
            anchor_mode,
            robust_anchor: robustness.anchor,
            upward_correction: robustness.upward_correction,
            cap_tiers: robustness.cap_tiers,
            late_competing_recovery: robustness.late_competing_recovery,
            recovery_floor: robustness.recovery_floor,
            path_count_cap: robustness.path_count_cap,
            idle_loss_freshness: robustness.idle_loss_freshness,
            anchor_kib: AtomicU32::new(anchor_kib),
            initial_anchor_kib: AtomicU32::new(initial_anchor_kib),
            stable_anchor_kib: AtomicU32::new(initial_anchor_kib),
            shortfall_observations: AtomicU32::new(0),
            upward_observations: AtomicU32::new(0),
            upward_last_observation_ms: AtomicU32::new(0),
            cap_tier: AtomicU32::new(0),
            tier_epoch_start_ms: AtomicU32::new(0),
            tier_epoch_samples: AtomicU32::new(0),
            tier_epoch_open: AtomicU32::new(0),
            tier_queue_histogram: core::array::from_fn(|_| AtomicU32::new(0)),
            tier_closed_since_ms: AtomicU32::new(0),
            tier_last_eval_ms: AtomicU32::new(0),
            tier_raised_at_ms: AtomicU32::new(0),
            tier_cooldown: AtomicBool::new(false),
            upward_raised: AtomicBool::new(false),
            upward_steps: AtomicU32::new(0),
            rng_seed_counter: AtomicU32::new(1),
        }
    }

    /// 公平結合の ProbeBW 乱数シードに混ぜる連番を返す
    ///
    /// 接続内で一意な値にし、同じ MTU の経路でも ProbeBW の待ち時間が
    /// 一致しないようにする (RFC 9743 Section 7.10)。
    fn next_rng_seed(&self) -> u32 {
        self.rng_seed_counter.fetch_add(1, Ordering::Relaxed)
    }

    /// スロットを確保する。上限に達している場合は None を返す。
    fn register(&self) -> Option<usize> {
        let start = self.next_index.load(Ordering::Relaxed);
        for offset in 0..MAX_PATHS {
            let index = (start + offset) % MAX_PATHS;
            if self.slots[index]
                .active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                // 再利用時に前のパスの値を残さない
                self.slots[index].bw_kib.store(0, Ordering::Relaxed);
                self.slots[index]
                    .delivery_rate_kib
                    .store(0, Ordering::Relaxed);
                self.slots[index].loss_permille.store(0, Ordering::Relaxed);
                self.slots[index]
                    .queue_delay_ok
                    .store(false, Ordering::Relaxed);
                self.slots[index].last_sent_ms.store(0, Ordering::Relaxed);
                self.next_index
                    .store((index + 1) % MAX_PATHS, Ordering::Relaxed);
                return Some(index);
            }
        }
        None
    }

    /// スロットを解放する
    fn release(&self, index: usize) {
        // active を落とす前に値を 0 にし、解放済みスロットが経路数へ
        // 数えられる瞬間を作らない。
        self.slots[index].bw_kib.store(0, Ordering::Relaxed);
        self.slots[index]
            .delivery_rate_kib
            .store(0, Ordering::Relaxed);
        self.slots[index].loss_permille.store(0, Ordering::Relaxed);
        self.slots[index]
            .queue_delay_ok
            .store(false, Ordering::Relaxed);
        self.slots[index].last_sent_ms.store(0, Ordering::Relaxed);
        self.slots[index].active.store(false, Ordering::Release);
    }

    /// パスの操作帯域と配送レートを公開する
    ///
    /// 呼び出し側は ProbeBW のサイクル境界だけから呼ぶ。サイクル途中の値を
    /// 公開すると、経路ごとに観測時刻のずれた値が目標の配分と下方補正へ
    /// 混ざる。自動推定の待機中は、呼び出し側が観測区間のサイクル平均の
    /// 中央値を渡す。
    fn publish(&self, index: usize, bw: Bandwidth, delivery_rate: Bandwidth) {
        let bw_kib = encode_rate(bw.as_bytes_per_second());
        let delivery_rate_kib = encode_rate(delivery_rate.as_bytes_per_second());
        self.slots[index].bw_kib.store(bw_kib, Ordering::Relaxed);
        self.slots[index]
            .delivery_rate_kib
            .store(delivery_rate_kib, Ordering::Relaxed);
        tracing::debug!(
            slot = index,
            bw_kib = bw_kib,
            delivery_rate_kib = delivery_rate_kib,
            anchor_kib = self.anchor_kib.load(Ordering::Relaxed),
            "fair path published"
        );
        // 自動推定は公開された配送レートそのものを使うため、下方補正より
        // 先に推定を試す。推定が決まった直後の下方補正は、同じ観測を
        // アンカーに対する不足として扱うことになるが、確定には連続した
        // 観測回数が必要なので 1 回では発動しない。
        self.estimate_anchor_once();
        self.adjust_anchor();
    }

    /// 全経路がサイクル平均の中央値を公開したら、アンカーを 1 回だけ推定する
    ///
    /// 共有ボトルネックに競合フローが 1 本あるとき、経路 i の配送レートは
    /// `d_i ≈ C / (n + 1)` である。単一パス相当の `C / 2` は
    /// `anchor = (n + 1) * Σ d_i / (2 * n)` で得られる。n = 1 では
    /// `anchor = d_1` となり、配送レート基準の単一パス相当レートになる。
    ///
    /// 推定は、使用中の全経路が正の配送レートを公開した最初の時点で行う。
    /// 1 経路でも未公開または 0 の配送レートがあれば、その経路の値を使えない
    /// ため次のサイクル境界まで待つ。成功したら compare_exchange で
    /// 0 (未推定) からだけ書き込み、以後は再計算しない。結合後の配送レートは
    /// アンカーで上限された値になるため、再計算するとアンカーが結合の目標
    /// そのものを観測して縮み、0 に崩壊する。
    fn estimate_anchor_once(&self) {
        if self.anchor_mode != AnchorMode::Auto {
            return;
        }
        // 推定済みなら何もしない。この読み取りは compare_exchange の
        // 事前確認であり、競合した場合の一意性は compare_exchange が保証する。
        if self.anchor_kib.load(Ordering::Relaxed) != 0 {
            return;
        }
        let mut active_paths = 0usize;
        let mut published_paths = 0usize;
        let mut delivery_total_kib = 0u64;
        let mut delivery_rates = [0u32; MAX_PATHS];
        for slot in &self.slots {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            active_paths += 1;
            let delivery_rate_kib = slot.delivery_rate_kib.load(Ordering::Relaxed);
            // 0 は「まだ配送レートを公開していない」または「データが
            // 流れていない」を表す。どちらも推定に使えないため、全経路が
            // 正の値を公開するまで推定しない。
            if delivery_rate_kib == 0 {
                continue;
            }
            delivery_rates[published_paths] = delivery_rate_kib;
            published_paths += 1;
            delivery_total_kib += u64::from(delivery_rate_kib);
        }
        // 経路が 1 本もない場合と、まだ全経路が公開していない場合は
        // 推定しない。経路数 0 の除算をここで防ぐ。
        if active_paths == 0 || published_paths != active_paths {
            return;
        }
        let Some(anchor_kib) = estimate_anchor_kib(published_paths as u64, delivery_total_kib)
        else {
            return;
        };
        // 先に推定した経路がいる場合は書き換えない。成功した 1 本だけが
        // ログを出し、全経路で同じ推定値を見る。
        if self
            .anchor_kib
            .compare_exchange(0, anchor_kib, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            // 上方補正の上限を決める基準として、最初に確定したアンカーを
            // 残す。損失で上方補正を取り消すときはこの値へ戻す。
            self.initial_anchor_kib.store(anchor_kib, Ordering::Relaxed);
            self.stable_anchor_kib.store(anchor_kib, Ordering::Relaxed);
            tracing::info!(
                paths = published_paths,
                delivery_rates_kib = ?&delivery_rates[..published_paths],
                anchor_kib = anchor_kib,
                "fair anchor estimated"
            );
        }
    }

    /// 使用中のスロット数を返す
    ///
    /// 登録済みで解放されていないスロットを数える。自動推定の最小連続観測
    /// 時間は経路数に応じて変えるため、公開前でも経路数を知る必要がある。
    fn active_path_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.active.load(Ordering::Acquire))
            .count()
    }

    /// 使用中かつ帯域を公開済みのスロットを集計する
    ///
    /// 戻り値は (経路数, 公開済みの操作帯域の和, 公開済みの配送レートの和)。
    /// 帯域をまだ公開していないスロットは、帯域推定が未確定なので数えない。
    fn published_totals(&self) -> (usize, u64, u64) {
        let mut paths = 0;
        let mut bw_total_kib = 0;
        let mut delivery_total_kib = 0;
        for slot in &self.slots {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            let bw_kib = slot.bw_kib.load(Ordering::Relaxed);
            if bw_kib == 0 {
                continue;
            }
            paths += 1;
            bw_total_kib += u64::from(bw_kib);
            delivery_total_kib += u64::from(slot.delivery_rate_kib.load(Ordering::Relaxed));
        }
        (paths, bw_total_kib, delivery_total_kib)
    }

    /// アンカーを下方補正する
    ///
    /// 上方補正はキュー遅延を ACK ごとに観測する
    /// [`CoupledCoupling::observe_queue_delay`] が行う。ここでは下方補正だけを
    /// 行い、同じ評価で上方と下方が同時に発火しないようにする。上方補正が
    /// 入った直後は [`CoupledShared::adjust_anchor_downward`] の連続回数を
    /// 戻してあるため、下方補正にも改めて 3 回の観測が必要になる。
    /// 上限段階を上げた直後のクールダウン中は、跳ね上がった目標に対する
    /// 一時的な配送不足をアンカーの過大とみなさず、下方補正を抑止する。
    fn adjust_anchor(&self) {
        if self.cap_tier_cooldown_active() {
            self.shortfall_observations.store(0, Ordering::Relaxed);
            return;
        }
        // 経路数で正規化した下方補正を 3 回連続で確定する。
        self.adjust_anchor_downward(SHORTFALL_CONFIRMATIONS);
    }

    /// キュー遅延の観測を記録し、ゲートが開いていればアンカーを 1 段上げる
    ///
    /// `queue_delay` は経路の RTT 推定器の `smoothed_rtt - min_rtt` である。
    /// 全経路の直近の観測が閾値未満であり、損失率が 0.5% 以下で、
    /// [`ANCHOR_UP_OBSERVATION_INTERVAL`] 以上離れた観測から続けて
    /// [`ANCHOR_UP_CONFIRMATIONS`] 回目のときだけ、アンカーを 1 段上げる。
    /// 上げ幅は通常 2%、アンカー確定直後の [`ANCHOR_UP_FAST_STEPS`] 段だけ
    /// 5% である。閾値は `min(5 ms, 0.6 × min_rtt)` であり、絶対値と相対値の
    /// 両方を満たすことを要求する。
    ///
    /// 同じ観測の機会に、上限段階の評価と、競合フロー出現後の段階復帰も
    /// 行う。どちらも 250 ms に 1 回だけ記録する。キュー遅延が閾値を超えた
    /// 観測、アプリケーション制限中の観測、経路数が 2 未満になった場合は
    /// 連続回数を 0 に戻す。損失率が 0.5% を超えた場合は、上方補正で上げた
    /// 分を安定値へ戻し、上限段階も最初へ戻す。
    fn observe_queue_delay(
        &self,
        index: usize,
        queue_delay: Duration,
        min_rtt: Duration,
        now: Timestamp,
    ) {
        // 段階復帰はキュー遅延の観測だけを入力にするため、上方補正を
        // 無効にしていても復帰だけを有効にできるようにする。
        if !self.upward_correction && !self.late_competing_recovery {
            return;
        }
        if !self.slots[index].active.load(Ordering::Acquire) {
            return;
        }
        let now_millis = (now.as_micros() / 1000) as u32;
        // アンカーが未確定の間は上限も安定値も決まらない。
        if self.anchor_kib.load(Ordering::Relaxed) == 0 {
            self.upward_observations.store(0, Ordering::Relaxed);
            return;
        }
        let (paths, _, _) = self.published_totals();
        // 経路が 1 本のときは結合しないため上方補正もしない。
        if paths < 2 {
            self.upward_observations.store(0, Ordering::Relaxed);
            self.upward_last_observation_ms
                .store(now_millis, Ordering::Relaxed);
            return;
        }
        // 損失を観測したら上げた分を取り消し、ゲートを閉じる。損失率は
        // 経路ごとの平滑化値であり、最も高い経路で判定する。送信の止まった
        // 経路の古い損失率は、鮮度の設定が有効なら 0 とみなす。
        let loss_permille = self.max_fresh_loss_permille(now_millis);
        if loss_permille > ANCHOR_UP_DECAY_LOSS_PERMILLE {
            self.slots[index]
                .queue_delay_ok
                .store(false, Ordering::Relaxed);
            self.upward_observations.store(0, Ordering::Relaxed);
            self.upward_last_observation_ms
                .store(now_millis, Ordering::Relaxed);
            self.decay_anchor_on_loss(loss_permille);
            return;
        }
        let ok = queue_delay_below_gate(queue_delay, min_rtt);
        self.slots[index]
            .queue_delay_ok
            .store(ok, Ordering::Relaxed);
        tracing::debug!(
            slot = index,
            queue_delay_us = queue_delay.as_micros(),
            min_rtt_us = min_rtt.as_micros(),
            gain = ok,
            anchor_kib = self.anchor_kib.load(Ordering::Relaxed),
            "fair anchor upward observation"
        );
        if !ok {
            self.upward_observations.store(0, Ordering::Relaxed);
            self.upward_last_observation_ms
                .store(now_millis, Ordering::Relaxed);
            // ゲートが閉じた観測は、上限段階の戻しと競合フロー出現後の
            // 復帰の入力になる。250 ms に 1 回だけ記録する。
            self.record_tier_and_recovery(now_millis, false, queue_delay, min_rtt);
            return;
        }
        // 全経路の直近の観測が閾値未満でなければ数えない。1 経路でも
        // キューが伸びているなら、集約のアンカーを上げる根拠にならない。
        for slot in &self.slots {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            if slot.bw_kib.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if !slot.queue_delay_ok.load(Ordering::Relaxed) {
                self.upward_observations.store(0, Ordering::Relaxed);
                self.upward_last_observation_ms
                    .store(now_millis, Ordering::Relaxed);
                return;
            }
        }
        // 同じ時間窓で経路数ぶん数えないよう、共有状態で観測の間隔を空ける。
        let last_millis = self.upward_last_observation_ms.load(Ordering::Relaxed);
        if u64::from(now_millis.wrapping_sub(last_millis))
            < ANCHOR_UP_OBSERVATION_INTERVAL.as_micros() / 1000
        {
            return;
        }
        self.upward_last_observation_ms
            .store(now_millis, Ordering::Relaxed);
        // 全経路のゲートが開いた観測を、上限段階と段階復帰の入力にする。
        self.record_tier_and_recovery(now_millis, true, queue_delay, min_rtt);
        // 上方補正を無効にしていても、段階復帰だけはここまでで動く。
        if !self.upward_correction {
            return;
        }
        let observations = self
            .upward_observations
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if observations < ANCHOR_UP_CONFIRMATIONS {
            return;
        }
        self.upward_observations.store(0, Ordering::Relaxed);
        // 2 経路が同じ 250 ms の窓で同時に数えた場合、fetch_add の結果は
        // 3 と 4 に分かれる。1 段だけ上げるため、確認回数にちょうど達した
        // 1 本だけが上げる。
        if observations > ANCHOR_UP_CONFIRMATIONS {
            return;
        }
        // ゲートが開いた回数は、上限に達してアンカーが変わらない場合も
        // 数えられるよう、上げる前の時点で記録する。
        tracing::info!(
            slot = index,
            queue_delay_us = queue_delay.as_micros(),
            min_rtt_us = min_rtt.as_micros(),
            anchor_kib = self.anchor_kib.load(Ordering::Relaxed),
            "fair anchor upward gate opened"
        );
        self.raise_anchor_one_step();
    }

    /// 上限段階と競合フロー出現後の復帰を 250 ms に 1 回だけ記録する
    ///
    /// `open` は全経路のゲートが開いているかである。上限段階は 5 秒の窓で
    /// ゲート開放率とキュー遅延の中央値を集計し、窓の終わりに評価する。
    /// ゲートが閉じたまま [`CAP_TIER_DROP`] 続いたら上限を 1 段戻し、
    /// [`LATE_COMPETING_RECOVERY_DELAY`] 続いたらアンカーを 2% ずつ下限まで
    /// 下げる。上限段階を上げた直後の [`CAP_TIER_RAISE_COOLDOWN`] の間は、
    /// どちらも動かさない (下方補正の抑止は [`adjust_anchor`] が行う)。
    fn record_tier_and_recovery(
        &self,
        now_millis: u32,
        open: bool,
        queue_delay: Duration,
        min_rtt: Duration,
    ) {
        let last_eval_millis = self.tier_last_eval_ms.load(Ordering::Relaxed);
        if u64::from(now_millis.wrapping_sub(last_eval_millis))
            < ANCHOR_UP_OBSERVATION_INTERVAL.as_millis()
        {
            return;
        }
        self.tier_last_eval_ms.store(now_millis, Ordering::Relaxed);
        // 上限段階を上げた直後のクールダウンを、観測のたびに解除する。
        self.expire_cap_tier_cooldown(now_millis);

        // 窓の開始は最初の観測時刻になる。窓の長さは観測時刻の差で判定する。
        let epoch_start = self.tier_epoch_start_ms.load(Ordering::Relaxed);
        if epoch_start == 0 {
            self.tier_epoch_start_ms
                .store(now_millis, Ordering::Relaxed);
        }

        // キュー遅延 / ゲート閾値を 10% 刻みの段へ入れ、中央値の判定に使う。
        let gate_micros = queue_delay_gate_limit_micros(min_rtt);
        let bucket = match gate_micros {
            // 閾値が決まらない観測は、最も高い段へ入れて中央値を上げる。
            None => CAP_TIER_QUEUE_BUCKETS - 1,
            Some(limit) => {
                let ratio = queue_delay
                    .as_micros()
                    .saturating_mul(CAP_TIER_QUEUE_BUCKETS as u64)
                    / limit.max(1);
                (ratio.min((CAP_TIER_QUEUE_BUCKETS - 1) as u64)) as usize
            }
        };
        self.tier_queue_histogram[bucket].fetch_add(1, Ordering::Relaxed);
        self.tier_epoch_samples.fetch_add(1, Ordering::Relaxed);
        if open {
            self.tier_epoch_open.fetch_add(1, Ordering::Relaxed);
        }

        if open {
            self.tier_closed_since_ms.store(0, Ordering::Relaxed);
        } else {
            let closed_since = self.tier_closed_since_ms.load(Ordering::Relaxed);
            if closed_since == 0 {
                self.tier_closed_since_ms
                    .store(now_millis, Ordering::Relaxed);
            } else {
                let closed_millis = now_millis.wrapping_sub(closed_since);
                // 上限を上げた直後にゲートが閉じても、一時的なキューの伸び
                // かもしれない。クールダウン中は段階の戻しと段階復帰を抑止
                // するが、閉じている時間は数え続ける。クールダウン後も閉じて
                // いれば、通常の閾値で判定する。
                let cooldown = self.cap_tier_cooldown_active();
                // ワインドアップ防止: 上げた上限でキュー遅延が閾値を
                // 超え続けたら、上限を 1 段戻してアンカーを抑える。
                if !cooldown
                    && u64::from(closed_millis) >= CAP_TIER_DROP.as_millis()
                    && self.upward_correction
                    && self.cap_tiers
                    && self.drop_cap_tier(now_millis, closed_millis)
                {
                    // 1 段戻したら、閉じた時間を数え直す。同じ閉じた区間で
                    // 続けて段階を戻さない。
                    self.tier_closed_since_ms
                        .store(now_millis, Ordering::Relaxed);
                }
                // 競合フローが後から現れた場合の段階復帰。ゲートが閉じた
                // ままなので、下方補正の条件を待たずに下限まで戻す。
                if !cooldown
                    && u64::from(closed_millis) >= LATE_COMPETING_RECOVERY_DELAY.as_millis()
                    && self.late_competing_recovery
                {
                    self.recover_anchor_one_step(now_millis);
                }
            }
        }

        // 5 秒の窓が終わったら段階を評価し、窓をやり直す。
        let epoch_start = self.tier_epoch_start_ms.load(Ordering::Relaxed);
        if epoch_start == 0 {
            return;
        }
        if u64::from(now_millis.wrapping_sub(epoch_start)) < CAP_TIER_WINDOW.as_millis() {
            return;
        }
        // 窓の境界がゲートの閉じた観測に当たった場合は評価しない。窓の
        // 大半が開いていても、境界の時点でキューが伸びているなら上限を
        // 上げる根拠にならない。窓はやり直す。
        let samples = self.tier_epoch_samples.load(Ordering::Relaxed);
        if open && samples >= CAP_TIER_MIN_SAMPLES {
            self.evaluate_cap_tier(now_millis);
        } else {
            tracing::debug!(
                samples = samples,
                open = open,
                "fair anchor cap tier window skipped"
            );
        }
        self.reset_tier_epoch(now_millis);
    }

    /// 5 秒の窓の統計から上限段階を 1 段上げるか決める
    ///
    /// 段階を上げる条件は、ゲートが開いていた観測の割合が
    /// [`CAP_TIER_OPEN_PERCENT`] 以上であり、キュー遅延の中央値が閾値の
    /// [`CAP_TIER_QUEUE_PERCENT`] 未満であり、アンカーが現在の上限の
    /// 98% 以上であること。すべてを満たすときだけ次の段階へ進む。
    /// 満たさなかった場合は、どの条件で止まったかを debug ログに残す。
    /// 段階を上げた直後は [`CAP_TIER_RAISE_COOLDOWN`] のクールダウンを
    /// 開始し、閉じたゲートで直ちに戻さないようにする。
    fn evaluate_cap_tier(&self, now_millis: u32) {
        let (paths, _, _) = self.published_totals();
        let initial_kib = self.initial_anchor_kib.load(Ordering::Relaxed);
        let anchor_kib = self.anchor_kib.load(Ordering::Relaxed);
        let tier = self.effective_cap_tier(paths);
        let current_cap_kib = cap_kib_for_tier(initial_kib, paths, tier, self.path_count_cap);
        let samples = self.tier_epoch_samples.load(Ordering::Relaxed);
        let open = self.tier_epoch_open.load(Ordering::Relaxed);
        let median_bucket = self.tier_queue_median_bucket();
        // 段階を上げる条件を順に確かめ、満たさない理由を 1 つのログに残す。
        let reason = if !self.upward_correction || !self.cap_tiers {
            "disabled"
        } else if paths < 2 {
            "paths_below_two"
        } else if initial_kib == 0 || anchor_kib == 0 {
            "anchor_unset"
        } else if tier + 1 >= self.cap_tier_count(paths) {
            "last_tier"
        } else if u64::from(anchor_kib) * 100 < current_cap_kib * 98 {
            "anchor_below_cap"
        } else if samples == 0 || u64::from(open) * 100 < u64::from(samples) * CAP_TIER_OPEN_PERCENT
        {
            "open_below_threshold"
        } else if median_bucket
            .is_none_or(|bucket| bucket >= (CAP_TIER_QUEUE_PERCENT / 10) as usize)
        {
            // 中央値がゲート閾値の 90% 以上なら、キュー遅延に余裕がないため上げない。
            "queue_median_high"
        } else {
            "raise"
        };
        if reason == "raise" {
            let next_tier = tier + 1;
            self.cap_tier.store(next_tier, Ordering::Relaxed);
            let next_cap_kib = cap_kib_for_tier(initial_kib, paths, next_tier, self.path_count_cap);
            // 旧上限付近でキュー遅延に余裕が続いたので、上限だけでなく
            // アンカーも次の上限へ移す。通常の小刻みな上方補正を待つより
            // 早く、余裕のある帯域を使える。
            let mut current = self.anchor_kib.load(Ordering::Relaxed);
            loop {
                if u64::from(current) >= next_cap_kib {
                    break;
                }
                let next = next_cap_kib.min(u64::from(u32::MAX)) as u32;
                match self.anchor_kib.compare_exchange(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
            // 引き上げ直後は、改めてゲートの開閉を観測してから 2% の探索を
            // 再開する。
            self.upward_observations.store(0, Ordering::Relaxed);
            for slot in &self.slots {
                slot.queue_delay_ok.store(false, Ordering::Relaxed);
            }
            // 上方補正が動いた証拠として記録する。段階復帰の下限を初期
            // アンカーの 2/3 まで下げるかどうかの判断に使う。
            self.upward_raised.store(true, Ordering::Relaxed);
            // 上げた直後の閉は過渡として扱う。クールダウンを開始する。
            self.tier_raised_at_ms.store(now_millis, Ordering::Relaxed);
            self.tier_cooldown.store(true, Ordering::Relaxed);
            tracing::info!(
                tier = next_tier,
                cap_kib = next_cap_kib,
                anchor_kib = self.anchor_kib.load(Ordering::Relaxed),
                open_permille = open.saturating_mul(1000) / samples.max(1),
                queue_median_bucket = median_bucket.unwrap_or(CAP_TIER_QUEUE_BUCKETS),
                cooldown_ms = CAP_TIER_RAISE_COOLDOWN.as_millis(),
                "fair anchor cap tier raised"
            );
        }
        tracing::debug!(
            reason = reason,
            tier = tier,
            cap_kib = current_cap_kib,
            anchor_kib = anchor_kib,
            samples = samples,
            open_permille = open.saturating_mul(1000) / samples.max(1),
            queue_median_bucket = median_bucket.unwrap_or(CAP_TIER_QUEUE_BUCKETS),
            "fair anchor cap tier evaluated"
        );
    }

    /// 窓のキュー遅延ヒストグラムから中央値が入る段を返す
    ///
    /// 段はキュー遅延 / ゲート閾値を 10% 刻みにしたものである。観測が
    /// 無ければ `None` を返す。中央値の段が 8 なら中央値は 80% 以上である。
    fn tier_queue_median_bucket(&self) -> Option<usize> {
        let mut total = 0u32;
        let mut cumulative = 0u32;
        for bucket in 0..CAP_TIER_QUEUE_BUCKETS {
            total = total.saturating_add(self.tier_queue_histogram[bucket].load(Ordering::Relaxed));
        }
        if total == 0 {
            return None;
        }
        for bucket in 0..CAP_TIER_QUEUE_BUCKETS {
            cumulative = cumulative
                .saturating_add(self.tier_queue_histogram[bucket].load(Ordering::Relaxed));
            if u64::from(cumulative) * 2 >= u64::from(total) {
                return Some(bucket);
            }
        }
        Some(CAP_TIER_QUEUE_BUCKETS - 1)
    }

    /// 窓の集計をやり直す
    fn reset_tier_epoch(&self, now_millis: u32) {
        self.tier_epoch_start_ms
            .store(now_millis, Ordering::Relaxed);
        self.tier_epoch_samples.store(0, Ordering::Relaxed);
        self.tier_epoch_open.store(0, Ordering::Relaxed);
        for bucket in &self.tier_queue_histogram {
            bucket.store(0, Ordering::Relaxed);
        }
    }

    /// 現在有効な上限段階を返す
    ///
    /// 保持している段階は、経路数が増えて段階数が減った場合に範囲外へ
    /// なり得る。使える最大の段階に丸めて返す。
    fn effective_cap_tier(&self, paths: usize) -> u32 {
        self.cap_tier
            .load(Ordering::Relaxed)
            .min(self.cap_tier_count(paths).saturating_sub(1))
    }

    /// 経路数に対する上限段階の数を返す
    ///
    /// 第 1 段は `2n / (n + 1)`、第 2 段は 3/2、最終段は 2 である。第 1 段が
    /// 3/2 以上の経路数では第 2 段を飛ばし、段階は 2 段になる。上限段階を
    /// 使わない設定と、アンカーが 2 倍に達している設定では 1 段になる。
    fn cap_tier_count(&self, paths: usize) -> u32 {
        if !self.cap_tiers {
            return 1;
        }
        let (base_num, base_den) = self.base_cap_ratio(paths);
        // 3/2 より小さいか。
        let below_middle = base_num * ANCHOR_CAP_TIER_MIDDLE_DENOMINATOR
            < ANCHOR_CAP_TIER_MIDDLE_NUMERATOR * base_den;
        // 2 より小さいか。
        let below_max =
            base_num * ANCHOR_CAP_TIER_MAX_DENOMINATOR < ANCHOR_CAP_TIER_MAX_NUMERATOR * base_den;
        match (below_middle, below_max) {
            (true, true) => 3,
            (false, true) => 2,
            (_, false) => 1,
        }
    }

    /// 上限の第 1 段の比率 (分子, 分母) を返す
    ///
    /// 経路数に応じた上限を使う設定では `2n / (n + 1)`、使わない設定では
    /// 4/3 である。経路数 1 は結合しないため、2 として扱う。
    fn base_cap_ratio(&self, paths: usize) -> (u64, u64) {
        if self.path_count_cap {
            let paths = paths.max(2) as u64;
            (2 * paths, paths + 1)
        } else {
            (4, 3)
        }
    }

    /// 現在の段階でアンカーを 1 段上げる
    ///
    /// 通常は現在値の 2%、アンカー確定直後の [`ANCHOR_UP_FAST_STEPS`] 段だけ
    /// 5% 上げる。上限は初期アンカーの `2n / (n + 1)` (第 1 段) であり、
    /// 段階が上がっていれば 3/2 倍または 2 倍になる。複数の経路が同時に
    /// ゲートを通過しても、compare_exchange で 1 段ずつしか上げない。
    /// 上げた後は下方補正の連続回数を戻し、同じ期間に上方と下方が交互に
    /// 発火しないようにする。
    fn raise_anchor_one_step(&self) {
        let initial_kib = self.initial_anchor_kib.load(Ordering::Relaxed);
        if initial_kib == 0 {
            return;
        }
        let (paths, _, _) = self.published_totals();
        if paths < 2 {
            return;
        }
        let tier = self.effective_cap_tier(paths);
        let cap_kib = cap_kib_for_tier(initial_kib, paths, tier, self.path_count_cap);
        let step_percent = self.upward_step_percent();
        let mut current = self.anchor_kib.load(Ordering::Relaxed);
        loop {
            if u64::from(current) >= cap_kib {
                return;
            }
            let step_kib = (u64::from(current) * step_percent / 100).max(1);
            let next = (u64::from(current) + step_kib)
                .min(cap_kib)
                .min(u64::from(u32::MAX)) as u32;
            if next <= current {
                return;
            }
            match self.anchor_kib.compare_exchange(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // 上方補正でアンカーが変わったので、下方補正は改めて
                    // 連続した不足の観測を必要とする。逆に下方補正が起きた
                    // ときは observe_queue_delay の連続回数と全経路の判定を
                    // 戻してある。両方向が同じ評価で発火しない。
                    self.shortfall_observations.store(0, Ordering::Relaxed);
                    // 上方補正が動いた証拠として記録する。段階復帰の下限を
                    // 初期アンカーの 2/3 まで下げるかの判断に使う。
                    self.upward_raised.store(true, Ordering::Relaxed);
                    let steps = self.upward_steps.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::info!(
                        old_anchor_kib = current,
                        new_anchor_kib = next,
                        cap_kib = cap_kib,
                        tier = tier,
                        step_percent = step_percent,
                        upward_steps = steps,
                        "fair anchor raised"
                    );
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// ゲートが閉じ続けたときに上限を 1 段戻す
    ///
    /// 戻した段階の上限が現在のアンカーを下回る場合は、アンカーをその上限
    /// まで下げる。安定値と下方補正の基準は変えない。上限段階を使っていない
    /// 場合と、既に第 1 段のときは何もせず false を返す。1 段戻したときだけ
    /// true を返す。
    fn drop_cap_tier(&self, now_millis: u32, closed_millis: u32) -> bool {
        if !self.cap_tiers {
            return false;
        }
        let (paths, _, _) = self.published_totals();
        if paths < 2 {
            return false;
        }
        let tier = self.effective_cap_tier(paths);
        if tier == 0 {
            return false;
        }
        let next_tier = tier - 1;
        self.cap_tier.store(next_tier, Ordering::Relaxed);
        let initial_kib = self.initial_anchor_kib.load(Ordering::Relaxed);
        let cap_kib = if initial_kib == 0 {
            0
        } else {
            cap_kib_for_tier(initial_kib, paths, next_tier, self.path_count_cap)
        };
        let mut current = self.anchor_kib.load(Ordering::Relaxed);
        if cap_kib > 0 {
            loop {
                if u64::from(current) <= cap_kib {
                    break;
                }
                let next = cap_kib.min(u64::from(u32::MAX)) as u32;
                match self.anchor_kib.compare_exchange(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
        }
        // 戻した直後に同じ判定で上げ直さないよう、連続観測と窓を戻す。
        self.upward_observations.store(0, Ordering::Relaxed);
        // 段階を戻してアンカーが下がったので、下方補正は改めて連続した
        // 不足の観測を必要とする。
        self.shortfall_observations.store(0, Ordering::Relaxed);
        // 段階を戻したので、上げた直後のクールダウンも解除する。
        self.tier_cooldown.store(false, Ordering::Relaxed);
        for slot in &self.slots {
            slot.queue_delay_ok.store(false, Ordering::Relaxed);
        }
        self.reset_tier_epoch(now_millis);
        tracing::info!(
            tier = next_tier,
            cap_kib = cap_kib,
            anchor_kib = self.anchor_kib.load(Ordering::Relaxed),
            closed_ms = closed_millis,
            "fair anchor cap tier dropped"
        );
        true
    }

    /// 競合フロー出現後にアンカーを 1 段 (2%) 下げる
    ///
    /// 下限は初期アンカーである。ただし上方補正が動いた接続では、初期
    /// アンカーが競合フロー 0 本の観測から求めた 3/2 倍の値なので、
    /// [`CoupledShared::recovery_floor_kib`] が返す初期アンカーの 2/3 まで
    /// 下げる。下げたときは上限段階も最初へ戻し、段階復帰の途中で再び高い
    /// 上限へ上げ直さないようにする。
    fn recover_anchor_one_step(&self, now_millis: u32) {
        let initial_kib = self.initial_anchor_kib.load(Ordering::Relaxed);
        if initial_kib == 0 {
            return;
        }
        let floor_kib = self.recovery_floor_kib(initial_kib);
        let mut current = self.anchor_kib.load(Ordering::Relaxed);
        loop {
            if current <= floor_kib {
                return;
            }
            let step_kib = (u64::from(current) * LATE_COMPETING_RECOVERY_STEP_PERCENT / 100).max(1);
            let next = u64::from(current)
                .saturating_sub(step_kib)
                .max(u64::from(floor_kib)) as u32;
            if next >= current {
                return;
            }
            match self.anchor_kib.compare_exchange(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.cap_tier.store(0, Ordering::Relaxed);
                    self.upward_observations.store(0, Ordering::Relaxed);
                    // 段階復帰でアンカーが変わったので、下方補正は改めて
                    // 連続した不足の観測を必要とする。
                    self.shortfall_observations.store(0, Ordering::Relaxed);
                    // 段階を戻したので、上げた直後のクールダウンも解除する。
                    self.tier_cooldown.store(false, Ordering::Relaxed);
                    for slot in &self.slots {
                        slot.queue_delay_ok.store(false, Ordering::Relaxed);
                    }
                    self.reset_tier_epoch(now_millis);
                    tracing::info!(
                        old_anchor_kib = current,
                        new_anchor_kib = next,
                        initial_anchor_kib = initial_kib,
                        floor_kib = floor_kib,
                        "fair anchor recovered after gate closure"
                    );
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// 損失率が 0.5% を超えたときに、上方補正前の安定値へアンカーを戻す
    ///
    /// 上方補正していないとき (現在値が安定値以下) は何もしない。戻した
    /// 後は連続観測回数と全経路の判定を戻し、損失が続く間に再び上げない。
    /// 上限段階も最初へ戻す。損失は容量を超えた探査の証拠であり、上げた
    /// 上限のまま再開するとワインドアップするためである。
    fn decay_anchor_on_loss(&self, loss_permille: u32) {
        let stable_kib = self.stable_anchor_kib.load(Ordering::Relaxed);
        if stable_kib == 0 {
            return;
        }
        let mut current = self.anchor_kib.load(Ordering::Relaxed);
        loop {
            if current <= stable_kib {
                return;
            }
            match self.anchor_kib.compare_exchange(
                current,
                stable_kib,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.upward_observations.store(0, Ordering::Relaxed);
                    self.cap_tier.store(0, Ordering::Relaxed);
                    // 段階を戻したので、上げた直後のクールダウンも解除する。
                    self.tier_cooldown.store(false, Ordering::Relaxed);
                    self.tier_closed_since_ms.store(0, Ordering::Relaxed);
                    for slot in &self.slots {
                        slot.queue_delay_ok.store(false, Ordering::Relaxed);
                    }
                    // 窓の集計は損失前の観測を含むため、次の観測から数え直す。
                    // 時刻は分からないので 0 にして次の観測で開始する。
                    self.tier_epoch_start_ms.store(0, Ordering::Relaxed);
                    self.tier_epoch_samples.store(0, Ordering::Relaxed);
                    self.tier_epoch_open.store(0, Ordering::Relaxed);
                    for bucket in &self.tier_queue_histogram {
                        bucket.store(0, Ordering::Relaxed);
                    }
                    tracing::info!(
                        previous_anchor_kib = current,
                        anchor_kib = stable_kib,
                        loss_permille = loss_permille,
                        "fair anchor decayed on loss"
                    );
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// 集約の配送レートが目標に届かなければアンカーを下げる
    ///
    /// 共有誤差 `anchor - observed` を経路数で正規化した分だけ下げる。全経路が
    /// 同じ誤差を公開し終えると合計の補正量が誤差 1 回ぶんになる。下げる方向の
    /// compare_exchange だけを行い、上げる方向の更新はしない。
    /// 1 回の下げ幅はアンカーの [`ANCHOR_DOWN_STEP_PERCENT`] を上限にする。
    fn adjust_anchor_downward(&self, confirmations: u32) {
        let (paths, _, observed_kib) = self.published_totals();
        // 経路が 1 本のときは結合しない。目標を課さないので補正もしない。
        if paths < 2 {
            self.shortfall_observations.store(0, Ordering::Relaxed);
            return;
        }
        let anchor_kib = self.anchor_kib.load(Ordering::Relaxed);
        if anchor_kib == 0 {
            return;
        }
        // 損失率が高い経路があるときは、配送量の不足を「過小使用」と断定
        // できない。損失による配送量の低下をアンカーの過大と誤認すると、
        // アンカーを下げるほどワイヤ目標も下がり、配送量がさらに減る。
        if self.max_loss_permille() >= SHORTFALL_SUPPRESS_LOSS_PERMILLE {
            self.shortfall_observations.store(0, Ordering::Relaxed);
            return;
        }
        // 目標の 80% 以上を配送できていれば「届いている」とみなす。
        if observed_kib * 100 >= u64::from(anchor_kib) * SHORTFALL_PERCENT {
            self.shortfall_observations.store(0, Ordering::Relaxed);
            return;
        }
        let observations = self
            .shortfall_observations
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if observations < confirmations {
            return;
        }
        self.shortfall_observations.store(0, Ordering::Relaxed);

        // 補正の競合に備えて CAS をループする。別のパスが先に下げた場合は
        // その新しいアンカーを読み直し、下げる方向にだけ再試行する。
        let mut current = self.anchor_kib.load(Ordering::Relaxed);
        loop {
            let error = u64::from(current).saturating_sub(observed_kib);
            let reduction = normalized_error_share(error, paths as u64);
            // 1 回の下げ幅の上限。入力が持続的に低くても、1 回の補正で
            // アンカーを 5% より大きく崩さない。
            let step_cap = (u64::from(current) * ANCHOR_DOWN_STEP_PERCENT / 100).max(1);
            let reduction = reduction.min(step_cap);
            let next = u64::from(current)
                .saturating_sub(reduction)
                .max(u64::from(ANCHOR_MIN_KIB));
            if next >= u64::from(current) {
                return;
            }
            match self.anchor_kib.compare_exchange_weak(
                current,
                next as u32,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    // 下方補正後の値を新しい安定値にする。上方補正はこの
                    // 値を基準に再開し、損失時にはここへ戻る。
                    self.stable_anchor_kib.store(next as u32, Ordering::Relaxed);
                    // 上方補正の連続回数と全経路の判定を戻し、下方補正の
                    // 直後に上方補正が同じ観測で発火しないようにする。
                    self.upward_observations.store(0, Ordering::Relaxed);
                    for slot in &self.slots {
                        slot.queue_delay_ok.store(false, Ordering::Relaxed);
                    }
                    tracing::info!(
                        old_anchor_kib = current,
                        new_anchor_kib = next as u32,
                        observed_kib = observed_kib,
                        "fair anchor lowered"
                    );
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// 使用中かつ帯域を公開済みの経路のうち、最も高い損失率 (パーミル) を返す
    ///
    /// 下方補正の抑止判定に使う。経路の一部だけが損失を受けている場合、
    /// 集約の配送量は損失のない経路だけでは補えないため、最も高い損失率で
    /// 判定する。経路が無ければ 0 を返す。
    fn max_loss_permille(&self) -> u32 {
        let mut max_permille = 0u32;
        for slot in &self.slots {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            if slot.bw_kib.load(Ordering::Relaxed) == 0 {
                continue;
            }
            max_permille = max_permille.max(slot.loss_permille.load(Ordering::Relaxed));
        }
        max_permille
    }

    /// 使用中かつ帯域を公開済みの経路のうち、鮮度を考慮した最大の損失率を返す
    ///
    /// 上方補正のゲートと減衰の判定に使う。送信の止まった経路の損失率は、
    /// 更新されないまま高い値が残り得る。経路に [`IDLE_LOSS_FRESHNESS`] 以上
    /// 送信が無い場合、鮮度の設定が有効ならその経路を判定から外す。
    /// 経路が無ければ 0 を返す。
    fn max_fresh_loss_permille(&self, now_millis: u32) -> u32 {
        let mut max_permille = 0u32;
        for slot in &self.slots {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            if slot.bw_kib.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if self.idle_loss_freshness && slot_is_idle(slot, now_millis) {
                continue;
            }
            max_permille = max_permille.max(slot.loss_permille.load(Ordering::Relaxed));
        }
        max_permille
    }

    /// 現在のアンカー (KiB/s) を返す
    fn anchor_kib(&self) -> u32 {
        self.anchor_kib.load(Ordering::Relaxed)
    }

    /// 次の上方補正 1 段の増加率 (%) を返す
    ///
    /// アンカー確定直後の数段だけ 5% で上げ、それ以降は 2% に戻す。段数は
    /// 上方補正が実際にアンカーを上げた回数で数える。上限に達してアンカーが
    /// 変わらなかった観測は段数に数えない。
    fn upward_step_percent(&self) -> u64 {
        if self.upward_steps.load(Ordering::Relaxed) < ANCHOR_UP_FAST_STEPS {
            ANCHOR_UP_FAST_STEP_PERCENT
        } else {
            ANCHOR_UP_STEP_PERCENT
        }
    }

    /// 上限段階を上げた直後のクールダウン中かを返す
    fn cap_tier_cooldown_active(&self) -> bool {
        self.tier_cooldown.load(Ordering::Relaxed)
    }

    /// 上限段階を上げた直後のクールダウンが終わっていれば解除する
    ///
    /// クールダウンの開始時刻からの経過時間で判定する。キュー遅延の観測と
    /// パスの公開のたびに呼ばれ、クールダウン中の抑止を適切な時刻で解除する。
    fn expire_cap_tier_cooldown(&self, now_millis: u32) {
        if !self.cap_tier_cooldown_active() {
            return;
        }
        let raised_at = self.tier_raised_at_ms.load(Ordering::Relaxed);
        if u64::from(now_millis.wrapping_sub(raised_at)) >= CAP_TIER_RAISE_COOLDOWN.as_millis() {
            self.tier_cooldown.store(false, Ordering::Relaxed);
        }
    }

    /// 段階復帰の下限 (KiB/s) を返す
    ///
    /// 上方補正が動いていない接続は、初期アンカーが競合フロー 1 本を仮定した
    /// fair share そのものである。この場合は初期アンカーを下回らない。
    /// 上方補正が動いた接続は、初期アンカーが競合フロー 0 本の観測から
    /// 求めた 3/2 倍の値なので、2/3 を掛けて公平な共有まで下げられるように
    /// する。設定で無効にした場合は常に初期アンカーを下限にする。
    fn recovery_floor_kib(&self, initial_kib: u32) -> u32 {
        if self.recovery_floor && self.upward_raised.load(Ordering::Relaxed) {
            let floor = u64::from(initial_kib) * LATE_COMPETING_RECOVERY_FLOOR_NUMERATOR
                / LATE_COMPETING_RECOVERY_FLOOR_DENOMINATOR;
            floor.max(u64::from(ANCHOR_MIN_KIB)) as u32
        } else {
            initial_kib
        }
    }

    /// 自動推定がまだ確定していないかを返す
    ///
    /// 自動推定モードでアンカーが 0 (未推定) の間だけ true になる。外部指定の
    /// アンカーは最初から 0 以外なので false、明示的な結合なしは共有状態自体が
    /// 無いためこの関数は呼ばれない。
    fn is_estimate_pending(&self) -> bool {
        self.anchor_mode == AnchorMode::Auto && self.anchor_kib.load(Ordering::Relaxed) == 0
    }

    /// 等分したときのこのパスの目標 (KiB/s) を返す
    ///
    /// 公開済みの経路に切り捨て商 `q = anchor / n` を配り、余り `r = anchor % n`
    /// を共有スロット順で先頭の `r` 経路へ 1 ずつ配る。合計はアンカーに一致する。
    fn equal_target_kib(&self, index: usize, anchor_kib: u64) -> Option<u64> {
        let (paths, _, _) = self.published_totals();
        if paths < 2 {
            return None;
        }
        let mut rank = 0usize;
        let mut found = false;
        for (slot_index, slot) in self.slots.iter().enumerate() {
            if !slot.active.load(Ordering::Acquire) {
                continue;
            }
            if slot.bw_kib.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if slot_index == index {
                found = true;
                break;
            }
            rank += 1;
        }
        if !found {
            return None;
        }
        let quotient = anchor_kib / paths as u64;
        let remainder = anchor_kib % paths as u64;
        Some(quotient + u64::from((rank as u64) < remainder))
    }

    /// このパスに課す目標の pacing rate (bytes/sec) を返す
    ///
    /// アンカーを公開済みの経路数 n で等分する。配分した目標は、このパスの
    /// 平滑化した損失率 `p` で `1000 / (1000 - p)` 倍する (`p = 0` なら従来と
    /// 同一)。経路が 1 本だけのとき、このパスがまだサイクル境界を観測して
    /// いないとき、アンカー未推定のときは None を返す (結合しない)。
    fn path_target_bytes_per_second(&self, index: usize) -> Option<u64> {
        if !self.slots[index].active.load(Ordering::Acquire) {
            return None;
        }
        if self.slots[index].bw_kib.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let (paths, _, _) = self.published_totals();
        if paths < 2 {
            return None;
        }
        let anchor_kib = u64::from(self.anchor_kib());
        if anchor_kib == 0 {
            return None;
        }
        let target_kib = self.equal_target_kib(index, anchor_kib)?;
        // この経路の損失率 `p` の下で配送量基準の配分を維持できるよう、
        // ワイヤ目標を `1000 / (1000 - p)` 倍する。補正するのはワイヤの
        // 上限だけで、アンカーそのもの (配送量基準) は変えない。損失率が
        // 未観測または 0 のときは従来と同じ値になる。
        let target_kib = inflated_wire_target_kib(
            target_kib,
            self.slots[index].loss_permille.load(Ordering::Relaxed),
        );
        Some(target_kib * RATE_SCALE)
    }
}

/// 上方補正のゲートの閾値 (マイクロ秒) を返す
///
/// 閾値は `min(5 ms, 0.6 × min_rtt)` である。RTT の短い経路では相対上限を、
/// RTT の長い経路では絶対上限を適用し、どちらでも閾値が緩くなりすぎるのを
/// 防ぐ。`min_rtt` が 0 のときは RTT 標本がまだ無いので `None` を返す。
fn queue_delay_gate_limit_micros(min_rtt: Duration) -> Option<u64> {
    if min_rtt == Duration::ZERO {
        return None;
    }
    let absolute_limit = ANCHOR_UP_QUEUE_DELAY_MAX.as_micros();
    let relative_limit = min_rtt.as_micros() * ANCHOR_UP_QUEUE_DELAY_RTT_PERCENT / 100;
    Some(absolute_limit.min(relative_limit))
}

/// キュー遅延が上方補正のゲートを満たすかを返す
///
/// [`queue_delay_gate_limit_micros`] の閾値を下回るときだけ true を返す。
/// `min_rtt` が 0 のときは RTT 標本がまだ無いので、ゲートを開かない。
fn queue_delay_below_gate(queue_delay: Duration, min_rtt: Duration) -> bool {
    let Some(limit) = queue_delay_gate_limit_micros(min_rtt) else {
        return false;
    };
    queue_delay.as_micros() < limit
}

/// 初期アンカーと経路数、段階から上限アンカー (KiB/s) を返す
///
/// 段階 0 は `2n / (n + 1)` (経路数に応じた上限を使わない設定では 4/3)、
/// 段階 1 は 3/2、段階 2 は 2 である。切り捨てるため、戻り値は比率を
/// わずかに下回り得る。`initial_kib` が 0 のときは 0 を返す。
fn cap_kib_for_tier(initial_kib: u32, paths: usize, tier: u32, path_count_cap: bool) -> u64 {
    if initial_kib == 0 {
        return 0;
    }
    let (base_num, base_den) = if path_count_cap {
        let paths = paths.max(2) as u64;
        (2 * paths, paths + 1)
    } else {
        (4, 3)
    };
    let (numerator, denominator) = match tier {
        0 => (base_num, base_den),
        1 => {
            // 第 1 段が 3/2 以上の経路数では第 2 段を飛ばして 2 倍にする。
            if base_num * ANCHOR_CAP_TIER_MIDDLE_DENOMINATOR
                < ANCHOR_CAP_TIER_MIDDLE_NUMERATOR * base_den
            {
                (
                    ANCHOR_CAP_TIER_MIDDLE_NUMERATOR,
                    ANCHOR_CAP_TIER_MIDDLE_DENOMINATOR,
                )
            } else {
                (
                    ANCHOR_CAP_TIER_MAX_NUMERATOR,
                    ANCHOR_CAP_TIER_MAX_DENOMINATOR,
                )
            }
        }
        _ => (
            ANCHOR_CAP_TIER_MAX_NUMERATOR,
            ANCHOR_CAP_TIER_MAX_DENOMINATOR,
        ),
    };
    (u64::from(initial_kib) * numerator / denominator).max(u64::from(ANCHOR_MIN_KIB))
}

/// 経路がアイドルとみなせるかを返す
///
/// 最後の Application Data 送信から [`IDLE_LOSS_FRESHNESS`] 以上たっていれば
/// true を返す。まだ 1 度も送っていない経路は損失率が 0 なので false を
/// 返す (鮮度の判定をする必要がない)。
fn slot_is_idle(slot: &FairSlot, now_millis: u32) -> bool {
    let last_sent = slot.last_sent_ms.load(Ordering::Relaxed);
    if last_sent == 0 {
        return false;
    }
    u64::from(now_millis.wrapping_sub(last_sent)) >= IDLE_LOSS_FRESHNESS.as_millis()
}

/// 共有誤差 `error` を経路数 `paths` で正規化した 1 経路ぶんの補正量
///
/// 全経路が同じ共有誤差へ利得 k で反応すると閉ループ利得は n * k に
/// なる。経路ごとの補正量を k / n (`k` = 1) にすると、n 本ぶんの合計は
/// k * error に戻り、集約の利得は経路数に依らない。
fn normalized_error_share(error: u64, paths: u64) -> u64 {
    if paths == 0 {
        return 0;
    }
    error / paths
}

/// 前回の公開からの配送量と経過時間から、実測の配送レート (bytes/sec) を返す
///
/// 下方補正の入力には、ACK ごとの配送レート標本 (`RateSample.delivery_rate`)
/// ではなく、前回の ProbeBW サイクル境界からこの境界までに配送が確定した
/// バイト数を経過時間で割る。ACK 間隔のばらつきや損失で個々の標本が低く
/// 出ても、サイクル全体の配送量を使うことで、持続する配送不足と誤認しにくい。
///
/// `elapsed` が [`SHORTFALL_WINDOW_MIN`] 未満のときと、配送量の増分が
/// 0 のときは `None` を返す。どちらも 1 サイクルぶんのレートとして扱えない。
fn measured_delivery_rate(
    delivered: u64,
    previous_delivered: u64,
    elapsed: Duration,
) -> Option<u64> {
    let elapsed_micros = elapsed.as_micros();
    if elapsed_micros < SHORTFALL_WINDOW_MIN.as_micros() {
        return None;
    }
    let delta = delivered.saturating_sub(previous_delivered);
    if delta == 0 {
        return None;
    }
    // 1 秒あたりのバイト数へ換算する。u128 で計算し、極端に長い区間でも
    // 桁あふれしないようにする。
    let rate = u128::from(delta) * 1_000_000 / u128::from(elapsed_micros);
    Some(rate.min(u128::from(u64::MAX)) as u64)
}

/// 配送量基準の目標 `target_kib` を、損失率 `loss_permille` の下で配送し続ける
/// ワイヤ目標 (KiB/s) へ補正する
///
/// 配送量基準のアンカー `a` を損失率 `p` の下で維持するには、ワイヤ目標を
/// `100 / (100 - p)` 倍以上にする必要がある。ここではパーミル単位の `p` で
/// `1000 / (1000 - p)` 倍する。`p = 0` では積と商が同じ値になるため
/// 従来と厳密に同一の目標になる。`p` は [`LOSS_MAX_PERMILLE`] で飽和させ、
/// 分母が 0 になる `p = 1000` を扱わない。切り捨てるため、補正後の目標は
/// 必要量を最大 1 KiB/s 下回り得る。`p` の上限で倍率が 2 倍に抑えられ、
/// 誤差は目標の 1 KiB/s 以下なので、配送量への影響は無視できる。
fn inflated_wire_target_kib(target_kib: u64, loss_permille: u32) -> u64 {
    let loss_permille = u64::from(loss_permille.min(LOSS_MAX_PERMILLE));
    if loss_permille == 0 {
        return target_kib;
    }
    // u128 で計算し、上限のアンカーでも桁あふれしないようにする。
    let inflated =
        u128::from(target_kib) * u128::from(PERMILLE) / u128::from(PERMILLE - loss_permille);
    inflated.min(u128::from(u64::MAX)) as u64
}

/// 1 窓ぶんの送信数と損失検出数から損失率の EWMA を更新する (パーミル)
///
/// `current` は直前までの平滑化した損失率、`sent` は評価する窓の送信
/// パケット数、`lost` はそのうち損失検出されたパケット数である。`sent` が
/// 0 のときは除算せず、`current` をそのまま返す。観測値は
/// [`LOSS_MAX_PERMILLE`] で飽和させ、倍率の上限と分母の正値性を保つ。
fn smoothed_loss_permille(current: u32, lost: u32, sent: u32) -> u32 {
    // 0 除算を避ける。窓が空なら平滑化する観測が無い。
    if sent == 0 {
        return current.min(LOSS_MAX_PERMILLE);
    }
    let observed = (u64::from(lost) * PERMILLE / u64::from(sent)).min(PERMILLE);
    let weight = 1u64 << LOSS_EWMA_SHIFT;
    let blended = (u64::from(current.min(LOSS_MAX_PERMILLE)) * (weight - 1) + observed) / weight;
    blended.min(u64::from(LOSS_MAX_PERMILLE)) as u32
}

/// 自動推定の最小連続観測時間を経路数から返す
///
/// 2 経路では一時的な帯域変動の影響を抑えるため 2.5 秒観測し、
/// 3 経路以上では未結合で過ごす時間が公平性の比を上振れさせるため 1.5 秒に
/// 留める。観測区間では経路ごとの独立した BBRv3 が競合フローと帯域を分け合い、
/// 集約シェアが `n / (n + 1)` になる。公平な `1 / 2` との差は経路数が多いほど
/// 大きいため、経路数で観測時間を変える。
fn auto_anchor_observation_min(paths: usize) -> Duration {
    if paths <= 2 {
        AUTO_ANCHOR_TWO_PATH_MIN
    } else {
        AUTO_ANCHOR_MANY_PATH_MIN
    }
}

/// 配送レートの標本の中央値を返す
///
/// 自動推定でサイクルごとの平均から 1 つの代表値を得るために使う。
/// 平均ではなく中央値を使うのは、ProbeBW の UP フェーズや ACK の圧縮で
/// 一部のサイクルだけが大きく上振れしても、推定値を引っ張られないためである。
/// 偶数個のときは中央の 2 個の平均 (切り捨て) を使う。`values` が空なら
/// `None` を返す。保持するのは [`AUTO_ANCHOR_CYCLE_MEANS_CAPACITY`] 個までであり、
/// それより多い場合は先頭から [`AUTO_ANCHOR_CYCLE_MEANS_CAPACITY`] 個だけを使う。
fn median_rate(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    // no_std でも alloc を使わずに並べ替えられるよう、固定長配列へコピーして
    // 挿入ソートする。要素数は最大 32 個であり、これで十分である。
    let len = values.len().min(AUTO_ANCHOR_CYCLE_MEANS_CAPACITY);
    let mut sorted = [0u64; AUTO_ANCHOR_CYCLE_MEANS_CAPACITY];
    sorted[..len].copy_from_slice(&values[..len]);
    let sorted = &mut sorted[..len];
    for index in 1..len {
        let mut current = index;
        while current > 0 && sorted[current - 1] > sorted[current] {
            sorted.swap(current - 1, current);
            current -= 1;
        }
    }
    if len % 2 == 1 {
        Some(sorted[len / 2])
    } else {
        Some((sorted[len / 2 - 1] + sorted[len / 2]) / 2)
    }
}

/// 経路数 `paths` と配送レートの合計 `delivery_total_kib` からアンカーを計算する
///
/// 共有ボトルネックに競合フローが 1 本あるとき、経路 i の配送レートは
/// `d_i ≈ C / (n + 1)` である。単一パス相当の `C / 2` は
/// `anchor = (n + 1) * Σ d_i / (2 * n)` になる。整数演算では切り捨てる。
///
/// 経路数 0 では除算できないため `None` を返す。経路数は 1 以上であり、
/// 各配送レートも u32 に収まるため `u128` でも桁あふれしない。結果は
/// 共有スロットが扱える範囲に丸める。
fn estimate_anchor_kib(paths: u64, delivery_total_kib: u64) -> Option<u32> {
    if paths == 0 {
        return None;
    }
    let numerator = u128::from(delivery_total_kib) * u128::from(paths + 1);
    let denominator = u128::from(paths) * 2;
    let anchor_kib = numerator / denominator;
    Some(anchor_kib.clamp(u128::from(ANCHOR_MIN_KIB), u128::from(u32::MAX)) as u32)
}

/// bytes/sec を共有スロットの u32 表現 (KiB/s) へ変換する
///
/// 0 は未公開を表す番兵なので、正のレートは最低 1 KiB/s に切り上げる。
fn encode_rate(bytes_per_second: u64) -> u32 {
    if bytes_per_second == 0 {
        return 0;
    }
    (bytes_per_second / RATE_SCALE).clamp(1, u64::from(u32::MAX)) as u32
}

/// 1 パス分の公平結合状態
///
/// [`BbrV3`] が任意で保持する。ドロップ時に共有スロットを解放する。
pub(super) struct CoupledCoupling {
    /// パス間の共有状態
    shared: Arc<CoupledShared>,
    /// このパスに割り当てた共有状態のスロット
    slot: usize,
    /// 現在の連続観測区間を開始した時刻
    ///
    /// 最初の標本の時刻。標本が途切れたら [`AUTO_ANCHOR_OBSERVATION_GAP`] を
    /// 境界に区間をやり直すため、そのたびに更新する。最小連続観測時間と
    /// ウォームアップの判定にもこの時刻を使う。
    observation_started_at: Option<Timestamp>,
    /// 最後に標本を観測した時刻
    ///
    /// この時刻から [`AUTO_ANCHOR_OBSERVATION_GAP`] を超えて標本が途切れたら、
    /// それ以前の標本を捨てて観測区間をやり直す。
    last_sample_at: Option<Timestamp>,
    /// ウォームアップ後に観測した標本数
    sample_count: u32,
    /// 現在のサイクルで観測した配送レートの合計 (bytes/sec)
    cycle_sum: u64,
    /// 現在のサイクルで観測した標本数
    cycle_count: u32,
    /// 確定したサイクル数
    closed_cycles: u32,
    /// 確定したサイクル平均 (bytes/sec)
    ///
    /// 古い順に [`AUTO_ANCHOR_CYCLE_MEANS_CAPACITY`] 個まで保持し、その中央値を
    /// 推定に使う。
    cycle_means: [u64; AUTO_ANCHOR_CYCLE_MEANS_CAPACITY],
    /// 上記配列へ入れた値の数 (上限 [`AUTO_ANCHOR_CYCLE_MEANS_CAPACITY`])
    cycle_means_len: usize,
    /// 直近の配送レート標本 (リングバッファ)
    ///
    /// 頑健なアンカー推定だけが使う。観測区間の前半の低い標本を推定から
    /// 外すため、直近 [`AUTO_ANCHOR_RECENT_WINDOW`] の標本だけを保持する。
    recent_rates: [u64; AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY],
    /// 各直近標本を観測した時刻 (リングバッファ)
    recent_rate_times: [Timestamp; AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY],
    /// リングバッファの先頭 (最も古い標本)
    recent_rates_start: usize,
    /// リングバッファに入っている標本数
    recent_rates_len: usize,
    /// 直近標本を記録する間隔を数えるカウンタ
    recent_sample_counter: u32,
    /// 推定用の中央値を共有状態へ公開済みか
    ///
    /// 推定は全経路が公開し終えるまで確定しない。先に公開した経路が
    /// 次のサイクルで値を上書きすると、推定に使う時刻がずれて経路間の
    /// 比較が崩れるため、公開は 1 回だけにする。
    estimate_published: bool,
    /// 現在の損失率測定窓で送信した Application Data パケット数
    loss_window_sent: u32,
    /// 現在の損失率測定窓で損失検出した Application Data パケット数
    loss_window_lost: u32,
    /// 1 つ前の損失率測定窓で送信した Application Data パケット数
    ///
    /// 窓を評価する時点で 1 つ前の窓を使うのは、直前の窓の末尾のパケットが
    /// まだ in-flight で損失判定を受けていない可能性があるためである。
    previous_window_sent: u32,
    /// 1 つ前の損失率測定窓で損失検出した Application Data パケット数
    previous_window_lost: u32,
    /// 前回のサイクル境界で公開した累計配送バイト数と、その時刻
    ///
    /// 下方補正の入力になる実測の配送レートを、この点からの差分で求める。
    /// 最初の境界では差分が取れないため `None` である。
    last_publish_point: Option<(u64, Timestamp)>,
    /// 直近のサイクルで実測した配送レート (bytes/sec)
    ///
    /// 古い順に [`SHORTFALL_RATE_MEDIAN_CYCLES`] 個まで保持し、その中央値を
    /// 下方補正の入力にする。
    measured_rates: [u64; SHORTFALL_RATE_MEDIAN_CYCLES],
    /// 上記配列へ入れた値の数 (上限 [`SHORTFALL_RATE_MEDIAN_CYCLES`])
    measured_rates_len: usize,
    /// 前回のサイクル境界から観測した ACK 標本数
    window_ack_samples: u32,
    /// 前回のサイクル境界から観測したアプリケーション制限中の ACK 標本数
    ///
    /// アプリケーション制限中の区間は回線速度を表さないため、その区間の
    /// 実測配送レートは下方補正の入力に使わない。
    window_app_limited_samples: u32,
    /// 上方補正のキュー遅延を最後に評価した時刻
    ///
    /// ACK ごとにキュー遅延を読むため、経路あたり
    /// [`ANCHOR_UP_OBSERVATION_INTERVAL`] に 1 回だけ評価する。共有状態の
    /// 連続観測回数も同じ間隔で数えるため、経路間で評価時刻がそろわなくても
    /// 「3 回連続」が短時間に潰れない。
    last_upward_observation_at: Option<Timestamp>,
}

impl CoupledCoupling {
    /// 共有状態のスロットに紐づく結合状態を作成する
    fn new(shared: Arc<CoupledShared>, slot: usize) -> Self {
        Self {
            shared,
            slot,
            observation_started_at: None,
            last_sample_at: None,
            sample_count: 0,
            cycle_sum: 0,
            cycle_count: 0,
            closed_cycles: 0,
            cycle_means: [0; AUTO_ANCHOR_CYCLE_MEANS_CAPACITY],
            cycle_means_len: 0,
            recent_rates: [0; AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY],
            recent_rate_times: [Timestamp::from_micros(0); AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY],
            recent_rates_start: 0,
            recent_rates_len: 0,
            recent_sample_counter: 0,
            estimate_published: false,
            loss_window_sent: 0,
            loss_window_lost: 0,
            previous_window_sent: 0,
            previous_window_lost: 0,
            last_publish_point: None,
            measured_rates: [0; SHORTFALL_RATE_MEDIAN_CYCLES],
            measured_rates_len: 0,
            window_ack_samples: 0,
            window_app_limited_samples: 0,
            last_upward_observation_at: None,
        }
    }

    /// 送信パケット数を数え、測定窓が埋まったら損失率を更新する
    ///
    /// 呼び出し側はパケットを送信するたびに呼ぶ。損失率は経路のデータ
    /// パケットだけで測るため、Initial / Handshake 空間は数えない。
    /// 測定窓は [`LOSS_WINDOW_PACKETS`] パケットであり、埋まるたびに
    /// 1 つ前の窓の損失率を EWMA で平滑化して共有スロットへ公開する。
    /// 最後に送った時刻も記録し、アイドル経路の損失率を補正の判定から
    /// 除けるようにする。
    pub(super) fn on_packet_sent(&mut self, space: PacketNumberSpace, now: Timestamp) {
        if space != PacketNumberSpace::ApplicationData {
            return;
        }
        self.shared.slots[self.slot]
            .last_sent_ms
            .store((now.as_micros() / 1000) as u32, Ordering::Relaxed);
        self.loss_window_sent = self.loss_window_sent.saturating_add(1);
        if self.loss_window_sent < LOSS_WINDOW_PACKETS {
            return;
        }
        self.close_loss_window();
    }

    /// 損失検出数を数える
    ///
    /// 呼び出し側は損失検出のたびに呼ぶ。数えた値は `on_packet_sent` が
    /// 窓を閉じたときに評価される。スプリアス損失として後から ACK された
    /// パケットを差し引く処理はしない。損失率は平滑化され、対象の窓は
    /// 1 窓前なので、まれなスプリアス損失は補正結果へほとんど影響しない。
    pub(super) fn on_packet_lost(&mut self, space: PacketNumberSpace) {
        if space != PacketNumberSpace::ApplicationData {
            return;
        }
        self.loss_window_lost = self.loss_window_lost.saturating_add(1);
    }

    /// 測定窓を確定し、1 つ前の窓の損失率を EWMA で平滑化して公開する
    ///
    /// 評価するのは 1 つ前の窓である。直前の窓の末尾には、まだ損失判定を
    /// 受けていない in-flight のパケットが含まれるため、そのまま評価すると
    /// 損失率を小さく見積もる。
    fn close_loss_window(&mut self) {
        // 最初の窓は評価できる前の窓が無い。値は 0 (補正なし) のままにする。
        if self.previous_window_sent > 0 {
            let current = self.shared.slots[self.slot]
                .loss_permille
                .load(Ordering::Relaxed);
            let smoothed = smoothed_loss_permille(
                current,
                self.previous_window_lost,
                self.previous_window_sent,
            );
            self.shared.slots[self.slot]
                .loss_permille
                .store(smoothed, Ordering::Relaxed);
            tracing::debug!(
                slot = self.slot,
                loss_permille = smoothed,
                window_sent = self.previous_window_sent,
                window_lost = self.previous_window_lost,
                "fair path loss rate updated"
            );
        }
        // 現在の窓を次の評価対象へ送る。
        self.previous_window_sent = self.loss_window_sent;
        self.previous_window_lost = self.loss_window_lost;
        self.loss_window_sent = 0;
        self.loss_window_lost = 0;
    }

    /// 自動推定のために配送レートの標本を蓄積する
    ///
    /// 呼び出し側は ACK 処理のたびに呼ぶ。自動推定の待機中だけ数える。標本が
    /// [`AUTO_ANCHOR_OBSERVATION_GAP`] を超えて途切れたら、それ以前の標本を
    /// 捨てて観測区間をやり直す。観測区間の最初の [`AUTO_ANCHOR_WARMUP`] を
    /// 捨て、残りの標本を ProbeBW のサイクル境界ごとの平均にする。
    /// アプリケーション制限中の標本は送信側の都合で決まったレートであり回線
    /// 速度を表さないため使わない。
    ///
    /// 結合後の下方補正の入力には、この標本ではなくサイクル境界間の配送量から
    /// 求めた実測の配送レートを使う。ただし、その区間がアプリケーション制限中
    /// だったかを判定するために、待機中かどうかに関わらず標本数を数える。
    ///
    /// `now` は ACK を処理した時刻、`is_app_limited` は標本がアプリケーション
    /// 制限中かどうかである。
    pub(super) fn observe(
        &mut self,
        delivery_rate: Bandwidth,
        now: Timestamp,
        is_app_limited: bool,
    ) {
        // 下方補正の入力を測る区間にアプリケーション制限中の標本が混ざって
        // いないかを数える。実測の配送量はアプリケーションの送信量に従う
        // ため、制限中の区間を使うと過小使用と誤認する。
        self.window_ack_samples = self.window_ack_samples.saturating_add(1);
        if is_app_limited {
            self.window_app_limited_samples = self.window_app_limited_samples.saturating_add(1);
        }
        if !self.shared.is_estimate_pending() || self.estimate_published {
            return;
        }
        let rate = delivery_rate.as_bytes_per_second();
        if rate == 0 || is_app_limited {
            return;
        }
        match self.last_sample_at {
            Some(last) if now.saturating_duration_since(last) > AUTO_ANCHOR_OBSERVATION_GAP => {
                // 送信が止まった前後は別の観測区間として扱う。
                self.reset_observation(now);
            }
            Some(_) => {}
            None => {
                self.observation_started_at = Some(now);
            }
        }
        self.last_sample_at = Some(now);
        let Some(start) = self.observation_started_at else {
            return;
        };
        // Startup のランプと ProbeBW へ入る過渡は推定に使わない。
        if now.saturating_duration_since(start) < AUTO_ANCHOR_WARMUP {
            return;
        }
        self.sample_count = self.sample_count.saturating_add(1);
        self.cycle_sum = self.cycle_sum.saturating_add(rate);
        self.cycle_count = self.cycle_count.saturating_add(1);
        if self.shared.robust_anchor {
            self.record_recent_rate(rate, now);
        }
    }

    /// キュー遅延を上方補正のゲートへ渡す
    ///
    /// 呼び出し側は ACK 処理のたびに呼ぶ。`queue_delay` は経路の RTT 推定器の
    /// `smoothed_rtt - min_rtt`、`min_rtt` はその min_rtt である。経路あたり
    /// [`ANCHOR_UP_OBSERVATION_INTERVAL`] に 1 回だけ評価し、共有状態の
    /// 連続観測回数を短い間に何度も進めない。
    ///
    /// アプリケーション制限中の標本は、キュー遅延が小さくても回線に余裕が
    /// あることを意味しない。上方補正の根拠にしないため、ゲートを閉じて
    /// 連続回数をリセットする。
    pub(super) fn observe_queue_delay(
        &mut self,
        queue_delay: Duration,
        min_rtt: Duration,
        is_app_limited: bool,
        now: Timestamp,
    ) {
        // 競合フロー出現後の段階復帰だけを有効にした場合も、キュー遅延の
        // 観測自体は必要になる。
        if !self.shared.upward_correction && !self.shared.late_competing_recovery {
            return;
        }
        if let Some(last) = self.last_upward_observation_at
            && now.saturating_duration_since(last) < ANCHOR_UP_OBSERVATION_INTERVAL
        {
            return;
        }
        self.last_upward_observation_at = Some(now);
        if is_app_limited {
            self.shared.slots[self.slot]
                .queue_delay_ok
                .store(false, Ordering::Relaxed);
            self.shared.upward_observations.store(0, Ordering::Relaxed);
            return;
        }
        self.shared
            .observe_queue_delay(self.slot, queue_delay, min_rtt, now);
    }

    /// 直近窓の配送レート標本を記録する
    ///
    /// 8 標本に 1 個だけ記録し、[`AUTO_ANCHOR_RECENT_WINDOW`] より古い標本は
    /// 捨てる。固定長のリングバッファなので no_std でも動く。
    fn record_recent_rate(&mut self, rate: u64, now: Timestamp) {
        self.recent_sample_counter = self.recent_sample_counter.wrapping_add(1);
        if !self
            .recent_sample_counter
            .is_multiple_of(AUTO_ANCHOR_RECENT_SAMPLE_STRIDE)
        {
            return;
        }
        while self.recent_rates_len > 0 {
            let oldest = self.recent_rate_times[self.recent_rates_start];
            if now.saturating_duration_since(oldest) <= AUTO_ANCHOR_RECENT_WINDOW {
                break;
            }
            self.recent_rates_start =
                (self.recent_rates_start + 1) % AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY;
            self.recent_rates_len -= 1;
        }
        if self.recent_rates_len == AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY {
            self.recent_rates_start =
                (self.recent_rates_start + 1) % AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY;
            self.recent_rates_len -= 1;
        }
        let tail =
            (self.recent_rates_start + self.recent_rates_len) % AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY;
        self.recent_rates[tail] = rate;
        self.recent_rate_times[tail] = now;
        self.recent_rates_len += 1;
    }

    /// 観測状態をリセットして現在の時刻からやり直す
    fn reset_observation(&mut self, now: Timestamp) {
        self.observation_started_at = Some(now);
        self.last_sample_at = Some(now);
        self.sample_count = 0;
        self.cycle_sum = 0;
        self.cycle_count = 0;
        self.closed_cycles = 0;
        self.cycle_means = [0; AUTO_ANCHOR_CYCLE_MEANS_CAPACITY];
        self.cycle_means_len = 0;
        self.recent_rates = [0; AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY];
        self.recent_rate_times = [Timestamp::from_micros(0); AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY];
        self.recent_rates_start = 0;
        self.recent_rates_len = 0;
        self.recent_sample_counter = 0;
    }

    /// 現在のサイクルの配送レート平均を確定して履歴へ入れる
    ///
    /// 履歴が上限に達した後は、頑健な推定を無効にしていれば古い値を保持し、
    /// 追加を止める。有効なら最も古い値を捨てて直近のサイクル平均を保持する。
    fn close_cycle(&mut self) {
        if self.cycle_count == 0 {
            return;
        }
        let mean = self.cycle_sum / u64::from(self.cycle_count);
        if self.cycle_means_len < AUTO_ANCHOR_CYCLE_MEANS_CAPACITY {
            self.cycle_means[self.cycle_means_len] = mean;
            self.cycle_means_len += 1;
        } else if self.shared.robust_anchor {
            // 固定長の履歴なので、要素を詰めて末尾を空ける。
            for index in 1..AUTO_ANCHOR_CYCLE_MEANS_CAPACITY {
                self.cycle_means[index - 1] = self.cycle_means[index];
            }
            self.cycle_means[AUTO_ANCHOR_CYCLE_MEANS_CAPACITY - 1] = mean;
        }
        self.cycle_sum = 0;
        self.cycle_count = 0;
        self.closed_cycles = self.closed_cycles.saturating_add(1);
    }

    /// 確定したサイクル平均の中央値を返す
    fn median_cycle_mean(&self) -> Option<u64> {
        median_rate(&self.cycle_means[..self.cycle_means_len])
    }

    /// 直近 [`AUTO_ANCHOR_RECENT_WINDOW`] に観測した配送レート標本の中央値を返す
    ///
    /// 観測区間の前半 (起動のランプ) の標本を含めないため、既定の
    /// サイクル平均の中央値より現在の配送レートに近い。標本が無ければ
    /// サイクル平均の中央値へフォールバックする。
    fn recent_sample_median(&self) -> Option<u64> {
        if self.recent_rates_len == 0 {
            return None;
        }
        let mut values = [0u64; AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY];
        for (offset, value) in values.iter_mut().take(self.recent_rates_len).enumerate() {
            *value = self.recent_rates
                [(self.recent_rates_start + offset) % AUTO_ANCHOR_RECENT_SAMPLE_CAPACITY];
        }
        median_rate(&values[..self.recent_rates_len])
    }

    /// 観測が推定に使える状態かを返す
    ///
    /// 最小連続観測時間、標本数、サイクル数のすべてを満たし、中央値を計算
    /// できるときだけ true を返す。最後の標本から
    /// [`AUTO_ANCHOR_OBSERVATION_GAP`] を超えて離れている場合も false を返す。
    /// 送信が止まった後に古い観測で推定しないためであり、次の標本で観測区間が
    /// やり直される。
    fn observation_ready(&self, now: Timestamp) -> bool {
        let Some(start) = self.observation_started_at else {
            return false;
        };
        let Some(last) = self.last_sample_at else {
            return false;
        };
        if now.saturating_duration_since(last) > AUTO_ANCHOR_OBSERVATION_GAP {
            return false;
        }
        let paths = self.shared.active_path_count();
        if now.saturating_duration_since(start) < auto_anchor_observation_min(paths) {
            return false;
        }
        if self.sample_count < AUTO_ANCHOR_MIN_SAMPLES {
            return false;
        }
        let min_cycles = if self.shared.robust_anchor {
            AUTO_ANCHOR_ROBUST_MIN_CYCLES
        } else {
            AUTO_ANCHOR_MIN_CYCLES
        };
        if self.closed_cycles < min_cycles {
            return false;
        }
        if self.shared.robust_anchor && self.recent_sample_median().is_some() {
            return true;
        }
        self.median_cycle_mean().is_some()
    }

    /// 自分の操作帯域と配送レートを共有状態へ公開する
    ///
    /// 呼び出し側は ProbeBW のサイクル境界だけから呼ぶ。自動推定の待機中は
    /// 境界ごとに現在のサイクルの平均を確定し、条件を満たした境界で中央値を
    /// 1 回だけ公開する。全経路が公開し終えた時点でアンカーを 1 回だけ推定
    /// する。
    ///
    /// 結合後の公開には、`delivery_rate` (ACK ごとの配送レート標本) ではなく、
    /// 前回の境界からの配送量と経過時間から求めた実測の配送レートを使う。
    /// 実測値は直近 [`SHORTFALL_RATE_MEDIAN_CYCLES`] サイクルの中央値に平滑化
    /// してから公開し、下方補正の入力にする。`delivered` は BBRv3 が保持する
    /// 累計配送バイト数である。
    pub(super) fn publish(
        &mut self,
        bw: Bandwidth,
        delivery_rate: Bandwidth,
        delivered: u64,
        now: Timestamp,
    ) {
        // この区間の実測配送レートを求め、平滑化の履歴へ入れる。区間が
        // アプリケーション制限中だった場合や、配送量の増分が無い場合は
        // 履歴を更新せず前の平滑化値を維持する。
        if let Some(rate) = self.measured_rate(delivered, now) {
            let measured_kib = encode_rate(rate);
            if self.measured_rates_len < SHORTFALL_RATE_MEDIAN_CYCLES {
                self.measured_rates[self.measured_rates_len] = rate;
                self.measured_rates_len += 1;
            } else {
                // 最も古い値を捨てて新しい値を末尾へ入れる。要素数は 3 個
                // なので、シフトで十分である。
                for index in 1..SHORTFALL_RATE_MEDIAN_CYCLES {
                    self.measured_rates[index - 1] = self.measured_rates[index];
                }
                self.measured_rates[SHORTFALL_RATE_MEDIAN_CYCLES - 1] = rate;
            }
            let smoothed_kib = encode_rate(self.smoothed_measured_rate().unwrap_or(rate));
            // 配送レート標本 (RateSample) と実測値の差を診断できるよう、
            // 標本も同じログに残す。下方補正の入力には実測値だけを使う。
            tracing::debug!(
                slot = self.slot,
                sample_kib = encode_rate(delivery_rate.as_bytes_per_second()),
                measured_kib = measured_kib,
                smoothed_kib = smoothed_kib,
                samples = self.window_ack_samples,
                app_limited = self.window_app_limited_samples,
                "fair path delivery rate measured"
            );
        }
        self.last_publish_point = Some((delivered, now));
        self.window_ack_samples = 0;
        self.window_app_limited_samples = 0;

        if self.shared.is_estimate_pending() {
            self.publish_estimate(bw, now);
            return;
        }
        // 平滑化した実測値がまだ無い最初の境界だけ、渡された配送レート標本を
        // そのまま公開する。2 境界目以降は実測値の中央値を使う。
        let rate = self
            .smoothed_measured_rate()
            .unwrap_or_else(|| delivery_rate.as_bytes_per_second());
        // 下方補正の判定は共有状態が持つクールダウンを見る。共有状態は
        // 時刻を引数に取らないため、公開のたびにここでクールダウンを
        // 解除しておく。キュー遅延の観測が止まっても、公開だけで解除できる。
        self.shared
            .expire_cap_tier_cooldown((now.as_micros() / 1000) as u32);
        self.shared
            .publish(self.slot, bw, Bandwidth::from_bytes_per_second(rate));
    }

    /// 前回の境界からの配送量と経過時間から実測の配送レートを返す
    ///
    /// 前回の境界が無い場合、配送量の増分が無い場合、区間が短すぎる場合、
    /// 区間の ACK 標本の過半がアプリケーション制限中だった場合は `None` を
    /// 返す。呼び出し側は `None` のとき平滑化の履歴を更新しない。
    fn measured_rate(&self, delivered: u64, now: Timestamp) -> Option<u64> {
        let (previous_delivered, previous_at) = self.last_publish_point?;
        // アプリケーション制限中の区間は、アプリケーションの送信量に従う
        // ため回線速度を表さない。過半が制限中なら実測値を使わない。
        if self.window_ack_samples > 0
            && u64::from(self.window_app_limited_samples) * 2 > u64::from(self.window_ack_samples)
        {
            return None;
        }
        measured_delivery_rate(
            delivered,
            previous_delivered,
            now.saturating_duration_since(previous_at),
        )
    }

    /// 平滑化した実測配送レート (bytes/sec) を返す
    ///
    /// 直近 [`SHORTFALL_RATE_MEDIAN_CYCLES`] サイクルの中央値である。まだ
    /// 実測値が無ければ `None` を返す。
    fn smoothed_measured_rate(&self) -> Option<u64> {
        median_rate(&self.measured_rates[..self.measured_rates_len])
    }

    /// サイクルを区切り、条件を満たしたら推定用の中央値を 1 回だけ公開する
    ///
    /// 頑健なアンカー観測が有効なときは、確定に観測区間全体のサイクル平均の
    /// 中央値ではなく直近 1 秒の配送レート標本の中央値を使う。起動のランプの
    /// 途中の低い配送レートをアンカーに固定しないためである。標本を直接
    /// 使うため、サイクル境界の確定を待たない。
    fn publish_estimate(&mut self, bw: Bandwidth, now: Timestamp) {
        // 境界ごとに現在のサイクルの平均を確定する。サイクル途中の標本が
        // 次のサイクルへ混ざらないよう、境界で必ず区切る。
        self.close_cycle();
        if self.estimate_published {
            return;
        }
        if !self.observation_ready(now) {
            return;
        }
        let rate = if self.shared.robust_anchor {
            self.recent_sample_median()
                .or_else(|| self.median_cycle_mean())
        } else {
            self.median_cycle_mean()
        };
        let Some(rate) = rate else {
            return;
        };
        tracing::debug!(
            slot = self.slot,
            samples = self.sample_count,
            cycles = self.closed_cycles,
            median_kib = encode_rate(rate),
            recent_median_kib = self.recent_sample_median().map_or(0, encode_rate),
            elapsed_ms = self
                .observation_started_at
                .map_or(0, |start| now.saturating_duration_since(start).as_millis()),
            robust_anchor = self.shared.robust_anchor,
            "fair auto anchor observation"
        );
        // 全経路が公開し終えるまでアンカーは確定しない。公開は 1 回だけにする。
        self.estimate_published = true;
        self.shared
            .publish(self.slot, bw, Bandwidth::from_bytes_per_second(rate));
    }

    /// このパスに課す目標の pacing rate (bytes/sec) を返す
    ///
    /// アンカーが外部から与えられていても自動推定であっても、経路が 1 本の
    /// とき、公開前、自動推定が終わる前は None を返す。極端に小さい
    /// アンカーでは 0 を返すことがある。0 は「pacing をしない」を意味する
    /// ため、呼び出し側は 0 を上限として適用してはならない。
    ///
    pub(super) fn pacing_limit(&self) -> Option<u64> {
        self.shared.path_target_bytes_per_second(self.slot)
    }
}

impl Drop for CoupledCoupling {
    fn drop(&mut self) {
        self.shared.release(self.slot);
    }
}

impl fmt::Debug for CoupledCoupling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoupledCoupling")
            .field("slot", &self.slot)
            .field("anchor_kib", &self.shared.anchor_kib())
            .finish_non_exhaustive()
    }
}

/// アンカー結合 BBRv3 のファクトリ
///
/// 接続ごとに 1 つの共有状態を作り、その接続のパスへ配る。アンカーを外部から
/// 与える場合は単一パス相当の pacing (ワイヤ) レートを渡す。配送量で測った
/// 単一パス相当レートを渡す場合は、ワイヤ/配送量の比で換算した値を使う。
/// アンカーを指定しない場合は、連続した観測区間の配送レートから接続内で
/// 1 回だけ推定する。ACK 標本の間隔が 250 ms を超えたら観測をやり直し、
/// 最初の 400 ms とアプリケーション制限中の標本は使わない。最小連続観測時間は
/// 2 経路で 2.5 秒、3 経路以上で 1.5 秒であり、ウォームアップ後に標本を
/// 100 個以上必要とする。明示的に 0 を渡した場合は経路を結合しない。
///
/// 既定では直近 1 秒の配送レート標本の中央値をアンカー推定に使い、ProbeBW の
/// サイクルを 1 周以上必要とする。アンカー推定の頑健化を無効にすると、
/// 観測区間のサイクル平均の中央値を使い、4 周以上を必要とする。
///
/// [`BbrV3RobustEstimators::disabled`] を [`BalmFactory::with_options`] または
/// [`BalmFactory::with_robust_estimators`] に渡すと、BDP 用 min_rtt とアンカー
/// 推定の頑健化を無効にする。アンカーの上方補正などは個別に切り替えられる。
#[derive(Clone)]
pub struct BalmFactory {
    /// 単一パス相当の pacing (ワイヤ) レート (bytes/sec)。None なら自動推定する。
    anchor_bytes_per_second: Option<u64>,
    /// 接続単位の共有状態。明示的なアンカー 0 のときだけ None。
    shared: Option<Arc<CoupledShared>>,
    /// 推定の頑健化と上方補正の設定
    robustness: BbrV3RobustEstimators,
}

impl BalmFactory {
    /// 既定の推定と補正を使うアンカー結合ファクトリを作成する
    ///
    /// `anchor_bytes_per_second` が `Some(rate)` かつ `rate > 0` なら、その値を
    /// 単一パス相当レートとして使い、KiB/s へ切り上げて保持する。`None` なら
    /// 連続観測区間の配送レートから接続内で 1 回だけ推定する。`Some(0)` は
    /// 結合を無効にする。推定や補正を切り替える場合は [`BalmFactory::with_options`]
    /// を使う。
    pub fn new(anchor_bytes_per_second: Option<u64>) -> Self {
        Self::with_options(anchor_bytes_per_second, BbrV3RobustEstimators::default())
    }

    /// アンカーの与え方と推定および補正の設定からファクトリを作成する
    ///
    /// [`BalmFactory::with_options`] と同じである。
    pub fn with_robust_estimators(
        anchor_bytes_per_second: Option<u64>,
        robustness: BbrV3RobustEstimators,
    ) -> Self {
        Self::with_options(anchor_bytes_per_second, robustness)
    }

    /// アンカーの与え方と推定の頑健化設定を指定してファクトリを作成する
    pub fn with_options(
        anchor_bytes_per_second: Option<u64>,
        robustness: BbrV3RobustEstimators,
    ) -> Self {
        match anchor_bytes_per_second {
            Some(rate) if rate > 0 => {
                let anchor_kib = rate
                    .div_ceil(RATE_SCALE)
                    .min(u64::from(u32::MAX))
                    .max(u64::from(ANCHOR_MIN_KIB)) as u32;
                let shared =
                    CoupledShared::with_estimators(AnchorMode::Fixed, anchor_kib, robustness);
                Self {
                    anchor_bytes_per_second: Some(rate),
                    shared: Some(Arc::new(shared)),
                    robustness,
                }
            }
            // アンカー未指定は自動推定のモードである。共有状態をここで作り、
            // 接続の全パスが同じスロット群へ配送レートを公開できるようにする。
            None => Self {
                anchor_bytes_per_second: None,
                shared: Some(Arc::new(CoupledShared::with_estimators(
                    AnchorMode::Auto,
                    0,
                    robustness,
                ))),
                robustness,
            },
            // 明示的な 0 は結合の無効化として扱う。既存の BBRv3 と同じ挙動を
            // 保つため、共有状態を作らない。
            Some(_) => Self {
                anchor_bytes_per_second: None,
                shared: None,
                robustness,
            },
        }
    }

    /// 適用する推定の頑健化設定を返す
    pub fn robustness(&self) -> BbrV3RobustEstimators {
        self.robustness
    }
}

impl fmt::Debug for BalmFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BalmFactory")
            .field("anchor_bytes_per_second", &self.anchor_bytes_per_second)
            .field("robustness", &self.robustness)
            .finish_non_exhaustive()
    }
}

impl CongestionControlFactory for BalmFactory {
    type Controller = BbrV3;

    fn create(&self, max_datagram_size: u64) -> BbrV3 {
        // 明示的なアンカー 0 とスロット上限の場合は結合なし (既存の BBRv3 と
        // 同じ) で動作する。アンカー未指定 (自動推定) と外部指定は共有状態を
        // 作り、最初のサイクル境界を待つ。
        let registered = self.shared.as_ref().and_then(|shared| {
            shared.register().map(|slot| {
                // 同じ MTU の経路でも ProbeBW の待ち時間が一致しないよう、
                // 接続内の連番をシードへ混ぜる (RFC 9743 Section 7.10)。
                let seed_offset = shared.next_rng_seed();
                (CoupledCoupling::new(Arc::clone(shared), slot), seed_offset)
            })
        });
        // BDP 用 min_rtt の頑健化は結合の設定に従う。
        let config = super::BbrV3Config {
            robust_bdp_rtt: self.robustness.min_rtt,
            ..super::BbrV3Config::default()
        };
        match registered {
            Some((coupling, seed_offset)) => {
                let mut bbr = BbrV3::with_fair_config(max_datagram_size, Some(coupling), config);
                bbr.reseed_for_fair(seed_offset);
                bbr
            }
            None => BbrV3::with_fair_config(max_datagram_size, None, config),
        }
    }
}
