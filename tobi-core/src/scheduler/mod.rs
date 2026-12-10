// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! Multipath スケジューラー
//!
//! RFC 10069 はスケジューリングポリシーを規定しておらず実装依存としている。
//! 本モジュールは以下の 3 つの独立した trait を提供し、差し替え可能にする:
//!
//! - DataScheduler: 新規データの送信パス選択
//! - AckPathPolicy: PATH_ACK の送信パス選択
//! - RetransmissionPolicy: ロスト判定済みデータの再送パス選択
//!
//! 3 つの最適化目標が異なるため、同一ロジックに閉じ込めない:
//! - データ送信は throughput / arrival time を見る
//! - ACK は制御ループの短縮と RTT 推定の安定化を見る (RFC 10069 Section 5.4 /
//!   Section 5.5)
//! - 再送は回復の速さ、再順序の悪化、スプリアス再送の抑制を見る
//!
//! CongestionControlFactory パターンに合わせ generics で静的ディスパッチする。

pub mod ack_path;
pub mod data;
pub mod retransmission;

use alloc::vec::Vec;
use core::fmt::Debug;

use crate::path::state::PathState;
use crate::path::{PathId, PathStatus};
use crate::time::{Duration, Timestamp};

// ---------------------------------------------------------------------------
// パスメトリクス (スケジューラーと PathController が共有する読み取り専用ビュー)
// ---------------------------------------------------------------------------

/// スケジューラーと PathController が参照するパスごとのメトリクス
///
/// Path 構造体から必要な情報を抽出した読み取り専用スナップショット。
/// スケジューラーの trait メソッドに渡す Context 型の構成要素であり、
/// `PathController` にも `PathControlCtx` 経由で渡す。パスの重複判定のように
/// 4-tuple を比較する判断は `local_addr` と `remote_addr` を使う。片方だけでは
/// 同じ 4-tuple かどうかを判定できない。
///
/// 全フィールドが公開されており、利用者が構造体リテラルで構築できる。フィールド
/// の追加は利用者の構築コードと網羅的なパターンマッチに対する破壊的変更になる。
#[derive(Debug, Clone)]
pub struct PathMetrics {
    /// パス ID
    pub path_id: PathId,
    /// パス状態 (Active/Pending/Validating/Abandoning/Abandoned)
    pub state: PathState,
    /// パスの利用状態 (Available/Backup)
    pub status: PathStatus,
    /// ピアが PATH_STATUS で通知したパスの利用希望
    ///
    /// RFC 10069 Section 3.3: ピアは PATH_STATUS_AVAILABLE /
    /// PATH_STATUS_BACKUP で自身の希望を通知する。`None` は未通知 (未知) を表す。
    /// 送信パス選択では、ピアが Backup と指定したパスを、他にピアの希望する
    /// パスがある場合に候補から除外する ([`ScheduleCtx::has_peer_preferred_path`])。
    pub peer_status: Option<PathStatus>,
    /// 平滑化 RTT
    pub smoothed_rtt: Duration,
    /// 最小 RTT
    ///
    /// RTT サンプルを受信する前は 0 である (`RttEstimator::new` は
    /// `smoothed_rtt` に初期値を入れるが `min_rtt` は 0 のまま)。0 は未計測を
    /// 表すため、品質判定では `min_rtt` が 0 のパスを対象外にする。
    pub min_rtt: Duration,
    /// 最新 RTT サンプル
    pub latest_rtt: Duration,
    /// 送信可能バイト数 (輻輳ウィンドウ - 送信中バイト数)
    pub available_window: u64,
    /// 輻輳ウィンドウ (バイト)
    pub congestion_window: u64,
    /// 送信中バイト数
    pub bytes_in_flight: u64,
    /// 輻輳制限状態か (送信可能バイト数が 1 データグラム未満)
    pub is_congestion_limited: bool,
    /// Pacing rate (bytes/sec, None なら pacing なし)
    pub pacing_rate: Option<u64>,
    /// 輻輳制御の帯域推定 (bytes/sec)
    ///
    /// BBR などの配送レート推定を持つアルゴリズムだけが値を返す。
    /// スケジューラーは送信先の選択にこの値を使える。
    pub bandwidth_estimate: Option<u64>,
    /// 輻輳制御が観測した実測の配送レート (bytes/sec)
    ///
    /// [`bandwidth_estimate`](Self::bandwidth_estimate) が max_bw と短期値の
    /// 最小であるのに対し、こちらは直近の配送レート標本の平滑化値である。
    /// 推定の遅れが小さい代わりに、スケジューラーが配分を絞った経路では
    /// 回線速度より低く出る。配送レート推定を持たないアルゴリズムは None。
    pub delivery_rate_estimate: Option<u64>,
    /// パスごとの PMTU
    pub pmtu: u16,
    /// パスのローカルアドレス
    ///
    /// 4-tuple の一致判定に使う。ポートは I/O 層がパスに割り当てたソケットの
    /// ポートである。初期パスが使っているアドレスが通知されたときに、同じ
    /// 4-tuple の冗長なパスを開かないための比較に使う。
    pub local_addr: core::net::SocketAddr,
    /// パスのリモートアドレス
    ///
    /// 4-tuple の一致判定に使う。観測外部アドレスだけでは、同じクライアント
    /// 外部アドレスから異なるサーバーアドレスへ接続するパスを区別できない。
    /// migration でリモートアドレスが変わると新しい値になる。ローカルアドレス
    /// だけが変わる移行では変わらない。
    pub remote_addr: core::net::SocketAddr,
    /// パスが送信先として利用可能か
    ///
    /// Active 状態で、ピアの Connection ID が確定しているパスである。初期パスは
    /// ピアの Connection ID の有無によらず、Active なら利用可能とする。この
    /// フィールドは状態だけを表し、PMTU は含まない。通常データを送信できるかは
    /// [`PathMetrics::can_send_normal`] で判定する (RFC 9000 Section 14.2)。
    pub is_usable: bool,
    /// PTO 発火回数
    pub pto_count: u32,
    /// 配送時間推定 (スケジューラー向け)
    ///
    /// smoothed_rtt とは別に、ACK パスの影響を考慮した推定値。
    /// ACK パス変更直後は smoothed_rtt にフォールバックする。
    pub delivery_time_estimate: Duration,
    /// ACK 返送パスが直近で変更されたか
    pub ack_path_changed: bool,
    /// このパスの到達性が最後に確認できた時刻
    ///
    /// パケットの受信または送信パケットへの ACK のうち新しい方。keep-alive の
    /// PING 送信だけではそのパスが実際に通っていることを示さないため、
    /// 昇格前の到達性確認の要否はこの時刻で判定する。`None` はパス作成後に
    /// 一度も到達性を確認できていないことを表す。
    pub last_confirmed_at: Option<Timestamp>,
    /// パス単位の累積統計
    pub stats: crate::stats::PathStats,
}

// ---------------------------------------------------------------------------
// データスケジューラーの Context
// ---------------------------------------------------------------------------

/// データ送信パス選択の入力
pub struct ScheduleCtx<'a> {
    /// 送信先の候補にするパスのメトリクス
    ///
    /// 呼び出し元がこの送信機会にスキップしたパスは含まないことがある。例えば、
    /// pacing で今すぐ送れないパスや、生成枠が尽きたパスである。生成枠は、
    /// 輻輳ウィンドウの空きから、組み立ててまだ出力していない ack-eliciting な
    /// パケット (前の送信処理から持ち越したものを含む) の分を引いた残りである
    /// (パス検証のパケットに枠を譲った未出力のパケットがある間は 0)。未出力の
    /// 分は bytes in flight に入らないため、その分で尽きても
    /// `is_congestion_limited` には現れない。
    pub paths: &'a [PathMetrics],
    /// 他にピアの希望するパスがあるか
    ///
    /// 呼び出し元が、スキップする前の全パスから [`peer_preferred_path_exists`]
    /// で求めた値を渡す。`paths` から暗黙に求める経路は設けない。スキップした
    /// パスが `paths` に無くても、ピアの Backup 指定による除外を外さないためで
    /// ある。方針は [`ScheduleCtx::has_peer_preferred_path`] を参照。
    pub peer_preferred_path_exists: bool,
}

impl ScheduleCtx<'_> {
    /// 他にピアの希望するパスがあるかを返す
    ///
    /// true の場合、データスケジューラーはピアが PATH_STATUS_BACKUP で指定した
    /// パスを候補から外す ([`DataScheduler::select_path`] の契約)。
    ///
    /// RFC 10069 Section 3.3:
    ///
    /// > PATH_STATUS_BACKUP suggests that a path should only be used as backup,
    /// > i.e., that no traffic should be sent on that path if another path is
    /// > available and usable.
    ///
    /// ピアの希望するパスが輻輳制限などで今すぐ送れないだけなら、そのパスは
    /// すぐ後に送れるようになるため "available and usable" として数え、ピアが
    /// Backup と指定したパスへ新しいデータを送らない。今すぐ送れないことを理由に
    /// ピアが Backup と指定したパスへ送ると、輻輳ウィンドウを使い切るたびに送る
    /// ことになり、通常の転送の途中でも Backup の指定が破られる。数えるパスと
    /// 数えないパスの区別は [`peer_preferred_path_exists`] を参照。数えるパスが
    /// 無くなると false になり、ピアの Backup 指定による除外が外れる。どのパスへ
    /// 送るかは、その後もデータスケジューラーが選ぶ。
    ///
    /// 同節は、Available のパスで問題を検知して Backup のパスを使い始めた場合に、
    /// 自身のパス状態の通知を更新することを推奨している:
    ///
    /// > If an endpoint starts using a backup path because it has detected
    /// > issues on the paths marked as "available", it is RECOMMENDED to update
    /// > its own path state signaling such that the peer avoids using the broken
    /// > path.
    ///
    /// tobi は、応答が無いことを疑うパス (`pto_count` が
    /// [`SUSPECTED_UNRESPONSIVE_PTO_COUNT`] 以上) を数えなくなってピアが Backup と
    /// 指定したパスへ新しいデータを送り始めても、この通知の更新
    /// (PATH_STATUS_BACKUP の送信など) を行わない。この時点では応答が無いことを
    /// 疑っているだけでパスが壊れたとは確定しておらず、ACK が届けば `pto_count`
    /// が 0 に戻って元の選択に戻るためである。パス状態の通知はアプリの
    /// `set_path_status` と PathController に委ねる。
    ///
    /// 全パスがピアの Backup 指定の場合はローカルの判断で選ぶ (同節の "If all
    /// established paths are indicated as backup paths, no guidance is provided
    /// about which path should be used.")。ローカルで Backup にしたパスのうち、
    /// ピアが Backup と指定していないパスへは、Available のパスで送れないときに
    /// フォールバックする。
    ///
    /// この判断は RFC 10069 Section 3.3 の推奨に基づく実装の方針であり、仕様の
    /// 改訂や運用の知見により将来変更される可能性がある。
    pub fn has_peer_preferred_path(&self) -> bool {
        self.peer_preferred_path_exists
    }
}

/// 応答が無いことを疑う PTO の発火回数
///
/// `pto_count` がこの値以上のパスは、ピアの希望するパスとして数えない
/// ([`peer_preferred_path_exists`])。tobi-transport の `Connection` は、PTO が
/// この回数以上続いたパスについて、被疑パス以外のパスにも PING のプローブを
/// 送る。これは実装の選択である。
///
/// 値は、既定の再送ポリシー [`retransmission::SamePathThenCrossPath`] が元の
/// パスでの再送をやめる既定の閾値に揃える。再送ポリシーの閾値を
/// `SamePathThenCrossPath::with_pto_threshold` で変えた場合は揃わない。
/// RFC 10069 Section 5.7 は、PTO で遅れたパケットの内容を、輻輳ウィンドウが
/// 許す他のパスで再送できるとしているが、閾値は定めていない。この値は実装の
/// 方針であり、将来変更される可能性がある。
pub const SUSPECTED_UNRESPONSIVE_PTO_COUNT: u32 = retransmission::DEFAULT_PTO_THRESHOLD;

/// 他にピアの希望するパスがあるかを求める
///
/// [`ScheduleCtx::peer_preferred_path_exists`] に渡す値を求める。`paths` は
/// 呼び出し元がスキップする前の全パスのメトリクスである。
///
/// ピアの希望するパスは、`can_send_normal` を満たし、ローカルが Available、
/// かつピアが Backup と指定していないパスである。輻輳制限・pacing・バーストの
/// 上限・生成枠のような一時的に送れない状態は数える。次のパスは数えない。
///
/// - `uncounted` のパス: 呼び出し元が、待っても送れないと判断したパスを渡す。
///   ピアの Connection ID が未確定のパスは、送信を再開させるタイマーも ACK も
///   無く、ピアが新しい Connection ID を出すとも限らない (RFC 10069 Section 4.7
///   は PATH_CIDS_BLOCKED を受け取ったピアに何も求めない)。初期パスでは、この
///   状態が `PathMetrics` に現れない。DATAGRAM がそのパスの PMTU に収まらない
///   パスは、データグラムの大きさによるため、大きさを知らないこの関数では判断
///   できない。
/// - 確認済み PMTU が 1,200 バイト未満のパス: 通常の QUIC パケットを送れない
///   (RFC 9000 Section 14.2)。1,200 バイト未満の Available パスを理由に、
///   健全な Backup パスを候補から外さない。
/// - `pto_count` が [`SUSPECTED_UNRESPONSIVE_PTO_COUNT`] 以上のパス: 応答が
///   無いことを疑うパスである。数え続けると、ACK が届かず輻輳制限が続く間、
///   新しいデータが止まる。
///
/// どちらも RFC 10069 Section 3.3 の "available and usable" に当たらないと
/// みなす。この判断は実装の方針であり、将来変更される可能性がある。
pub fn peer_preferred_path_exists(paths: &[PathMetrics], uncounted: &[PathId]) -> bool {
    paths.iter().any(|p| {
        !uncounted.contains(&p.path_id)
            && p.pto_count < SUSPECTED_UNRESPONSIVE_PTO_COUNT
            && p.can_send_normal()
            && p.status == PathStatus::Available
            && p.peer_status != Some(PathStatus::Backup)
    })
}

impl PathMetrics {
    /// 通常データを送信できるパスかを返す
    ///
    /// `is_usable` が真で、確認済み PMTU が QUIC の最小 MTU (1,200 バイト)
    /// 以上である。RFC 9000 Section 14.2 により、PMTU が 1,200 バイト未満の
    /// 経路では PMTU プローブと `CONNECTION_CLOSE` 以外を送れない。
    /// [`crate::path::Path::can_send_normal`] と同じ判定である。
    pub fn can_send_normal(&self) -> bool {
        self.is_usable && self.pmtu >= crate::path::mtu::BASE_MTU
    }

    /// ピアの希望により送信対象から除外すべきかを返す
    ///
    /// `has_peer_preferred` が true (他にピアの希望するパスがある。
    /// [`ScheduleCtx::has_peer_preferred_path`]) の場合だけ、ピアが Backup と
    /// 指定したパスを除外する (RFC 10069 Section 3.3)。
    pub fn excluded_by_peer_preference(&self, has_peer_preferred: bool) -> bool {
        has_peer_preferred && self.peer_status == Some(PathStatus::Backup)
    }

    /// 応答が無いことを疑う PTO 回数に達していないかを返す
    ///
    /// `pto_count` が [`SUSPECTED_UNRESPONSIVE_PTO_COUNT`] 以上のパスは、
    /// 送信先の候補から外す判断に使う。PING プローブで到達性を確認し、ACK が
    /// 届いて `pto_count` が戻れば再び候補になる。
    pub fn is_responsive(&self) -> bool {
        self.pto_count < SUSPECTED_UNRESPONSIVE_PTO_COUNT
    }
}

// ---------------------------------------------------------------------------
// ACK パスポリシーの Context
// ---------------------------------------------------------------------------

/// ACK 送信パス選択の入力
pub struct AckCtx<'a> {
    /// 全パスのメトリクス
    pub paths: &'a [PathMetrics],
}

// ---------------------------------------------------------------------------
// 再送ポリシーの Context
// ---------------------------------------------------------------------------

/// ロスト理由
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossReason {
    /// パケット閾値によるロスト判定 (RFC 9002 Section 6.1.1)
    PacketThreshold,
    /// 時間閾値によるロスト判定 (RFC 9002 Section 6.1.2)
    TimeThreshold,
    /// PTO 満了 (RFC 9002 Section 6.2)
    Pto,
}

/// 再送対象のフレーム分類
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameClass {
    /// ストリームデータ
    StreamData,
    /// CRYPTO フレーム
    Crypto,
    /// 制御フレーム (MaxData, MaxStreamData 等)
    Control,
}

/// 再送の意思決定結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetxDecision {
    /// 元のパスで再送する
    SamePath,
    /// 指定パスにクロスパス再送する
    CrossPath(PathId),
    /// 元のパスに加え指定パスにも複製送信する
    Duplicate(PathId),
    /// 今は再送しない (usable パスなし、spurious リスク等)
    Defer,
}

/// 再送パス選択の入力
pub struct RetxCtx<'a> {
    /// 全パスのメトリクス
    pub paths: &'a [PathMetrics],
    /// ロスト理由
    pub loss_reason: LossReason,
    /// 再送対象のフレーム分類
    pub frame_class: FrameClass,
    /// 再送済み回数
    pub retransmission_count: u32,
}

// ---------------------------------------------------------------------------
// スケジューラー trait
// ---------------------------------------------------------------------------

/// データ送信パスの選択ポリシー
///
/// 送信機会ごとに新規データ/制御フレームの送信パスを選択する。
///
/// 呼び出し側は、応答のあるパスが 1 本でもある場合に、応答のないパス
/// ([`PathMetrics::is_responsive`] が false) を [`ScheduleCtx`] から除く。
/// 実装は渡された候補の中から選ぶ。
pub trait DataScheduler: Debug + Send {
    /// 送信パスを選択する
    ///
    /// 送信先の候補が無い場合は None を返す。tobi-transport の `Connection` は、
    /// 新しいデータの送信で None を受け取るとその送信処理を終え、次の送信機会に
    /// 選び直す。
    ///
    /// [`ScheduleCtx::has_peer_preferred_path`] が true の場合、ピアが Backup と
    /// 指定したパス ([`PathMetrics::excluded_by_peer_preference`] が true のパス)
    /// を選ばないこと (RFC 10069 Section 3.3)。外した後に候補が無ければ None を
    /// 返してよい。この値は `ctx.paths` から求め直さないこと。`ctx.paths` には
    /// 呼び出し元がスキップしたパスが含まれないことがあり、求め直すと除外が
    /// 外れることがある。
    /// `Connection` は、選ばれたパスがピアの Backup 指定かを検査しない。[`data`]
    /// の実装はすべてこの契約に従う。
    ///
    /// 確認済み PMTU が 1,200 バイト未満のパスは通常の QUIC パケットを送れない
    /// ため、候補にしないこと ([`PathMetrics::can_send_normal`], RFC 9000
    /// Section 14.2)。
    fn select_path(&mut self, ctx: &ScheduleCtx) -> Option<PathId>;

    /// 1 回の送信機会に選択する最大パス数を返す
    ///
    /// 既定は 1 で、[`Self::select_paths`] を呼ぶ必要が無いことを表す。
    /// 冗長送信のように複数パスを選ぶスケジューラーだけが 2 以上を返す。
    fn max_paths(&self) -> usize {
        1
    }

    /// 1 回の送信機会に使用する送信パスを複数選択する
    ///
    /// `max_paths` は呼び出し側が許容する最大件数。冗長送信のように同じ
    /// データを複数パスへ送るスケジューラーだけが 2 件以上を返す。既定実装は
    /// [`Self::select_path`] の結果を 1 件だけ返すため、既存のスケジューラーは
    /// 挙動が変わらない。
    ///
    /// 返すパスは重複を含まない。送信可能なパスがない場合は空を返す。
    /// 複製先のパスにも [`Self::select_path`] と同じく、ピアの Backup 指定による
    /// 除外を適用すること。
    fn select_paths(&mut self, ctx: &ScheduleCtx, max_paths: usize) -> Vec<PathId> {
        if max_paths == 0 {
            return Vec::new();
        }
        self.select_path(ctx).into_iter().collect()
    }
}

/// PATH_ACK 送信パスの選択ポリシー
///
/// PATH_ACK だけのパケットは輻輳制御の対象外である (RFC 10069 Section 5.5)。
/// ACK パスの選択は RTT 推定に直接影響するため、データスケジューラーとは独立に設計する。
pub trait AckPathPolicy: Debug + Send {
    /// ACK 送信パスを選択する
    ///
    /// `acked_path`: ACK 対象のパス (データを受信したパス)
    ///
    /// ACK だけのパケットを送るときに加えて、ほかのフレームのパケットに ACK を
    /// 同梱できるかを調べるときにも呼ばれる。調べた結果、ACK を送らないことが
    /// ある。状態を持つ実装は、この呼び出しが ACK の送信を意味すると仮定しては
    /// ならない。
    ///
    /// 確認済み PMTU が 1,200 バイト未満のパスは ACK も送れないため、返さない
    /// こと ([`PathMetrics::can_send_normal`], RFC 9000 Section 14.2)。返さな
    /// かった場合、`Connection` は ACK tracker の状態を保持して次の送信機会に
    /// 改めて選ぶ。
    fn select_ack_path(&mut self, ctx: &AckCtx, acked_path: PathId) -> Option<PathId>;
}

/// 再送パスの選択ポリシー
///
/// 新規データ送信の最適化 (throughput) ではなく、
/// 壊れた送信の修復 (回復の速さと副作用の少なさ) を扱う層。
/// RFC 10069 Section 5.6:
/// same-path / cross-path / duplicate のいずれも許容されるが詳細は実装依存。
pub trait RetransmissionPolicy: Debug + Send {
    /// 再送の意思決定を行う
    ///
    /// `original_path`: 元のデータを送信したパス
    /// `candidates`: 再送候補のパス ID 一覧 (通常送信可能なパス)
    ///
    /// 元パスが 1,200 バイト未満の PMTU で通常送信できない場合、そのパスを
    /// 再送先にしないこと ([`PathMetrics::can_send_normal`], RFC 9000
    /// Section 14.2)。
    fn decide_retx(
        &mut self,
        ctx: &RetxCtx,
        original_path: PathId,
        candidates: &[PathId],
    ) -> RetxDecision;
}

// ---------------------------------------------------------------------------
// スケジューラーファクトリ
// ---------------------------------------------------------------------------

/// スケジューラーの組み合わせを定義するファクトリ trait
///
/// CongestionControlFactory パターンに合わせ、Connection の型パラメータを
/// 1 つにまとめる。
pub trait SchedulerFactory: Debug + Send {
    /// データスケジューラーの型
    type Data: DataScheduler;
    /// ACK パスポリシーの型
    type Ack: AckPathPolicy;
    /// 再送ポリシーの型
    type Retx: RetransmissionPolicy;

    /// スケジューラーの組み合わせを生成する
    fn create(&self) -> MultipathScheduler<Self::Data, Self::Ack, Self::Retx>;
}

/// 3 つのスケジューラーを束ねる構造体
#[derive(Debug)]
pub struct MultipathScheduler<D: DataScheduler, A: AckPathPolicy, R: RetransmissionPolicy> {
    /// データ送信パスの選択
    pub data: D,
    /// ACK 送信パスの選択
    pub ack: A,
    /// 再送パスの選択
    pub retx: R,
}

// ---------------------------------------------------------------------------
// デフォルトスケジューラーファクトリ
// ---------------------------------------------------------------------------

/// デフォルトのスケジューラーファクトリ
///
/// - DataScheduler: MinRtt (最短 RTT パスを選択)
/// - AckPathPolicy: ShortestPathAck (最短 RTT パスに ACK を返す)
/// - RetransmissionPolicy: SamePathThenCrossPath (PTO 超過時のみクロスパス再送)
#[derive(Debug, Clone)]
pub struct DefaultSchedulerFactory;

impl SchedulerFactory for DefaultSchedulerFactory {
    type Data = data::MinRtt;
    type Ack = ack_path::ShortestPathAck;
    type Retx = retransmission::SamePathThenCrossPath;

    fn create(&self) -> MultipathScheduler<Self::Data, Self::Ack, Self::Retx> {
        MultipathScheduler {
            data: data::MinRtt,
            ack: ack_path::ShortestPathAck,
            retx: retransmission::SamePathThenCrossPath::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// 実行時選択
// ---------------------------------------------------------------------------

/// データ送信パスのスケジューラー実装の選択
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSchedulerKind {
    /// 最短 RTT のパスを選択する (既定)
    MinRtt,
    /// 完了時間推定が最小のパスを選択する
    MinCompletionTime,
    /// 遅いパスへの送信を抑制する BLEST-like スケジューラー
    BlestLike,
    /// 利用可能なパスへ順番に振り分けるラウンドロビン
    RoundRobin,
    /// パスごとの帯域推定に基づき、推定遅延が最小のパスを選ぶ
    RateAware,
    /// 帯域推定に比例した重みでパスへ振り分ける
    WeightedRoundRobin,
    /// 実測の配送レートに比例した重みでパスへ振り分ける
    ///
    /// [`WeightedRoundRobin`](Self::WeightedRoundRobin) の重みを、帯域推定
    /// (max_bw と短期値の最小) ではなく直近の配送レートの平滑化値にする。
    WeightedRoundRobinDeliveryRate,
    /// 先頭パケットの完了時刻が最小のパスを選ぶ BLEST 相当のスケジューラー
    Blest,
    /// 同じデータを複数パスへ重複送信する冗長スケジューラー
    ///
    /// `max_paths` は 1 回の送信機会に重複送信する最大パス数 (1 以上)。
    /// 1 の場合は通常の単一パス送信と同じになる。接続側にも上限があり、
    /// 実際に複製するパス数はその小さい方になる。
    Redundant {
        /// 1 回の送信機会に使用する最大パス数
        max_paths: u8,
    },
}

impl DataSchedulerKind {
    /// ログや観測に使う名前を返す
    pub fn name(self) -> &'static str {
        match self {
            Self::MinRtt => "min_rtt",
            Self::MinCompletionTime => "min_completion_time",
            Self::BlestLike => "blest_like",
            Self::RoundRobin => "round_robin",
            Self::RateAware => "rate_aware",
            Self::WeightedRoundRobin => "weighted_round_robin",
            Self::WeightedRoundRobinDeliveryRate => "weighted_round_robin_delivery_rate",
            Self::Blest => "blest",
            Self::Redundant { .. } => "redundant",
        }
    }
}

/// ACK 返送パスのポリシー実装の選択
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckPathPolicyKind {
    /// 最短 RTT のパスに ACK を返す (既定)
    ShortestPath,
    /// ACK 対象のデータを受信したパスに ACK を返す
    SamePath,
    /// ACK 返送パスを一定期間固定する
    Sticky,
}

impl AckPathPolicyKind {
    /// ログや観測に使う名前を返す
    pub fn name(self) -> &'static str {
        match self {
            Self::ShortestPath => "shortest_path",
            Self::SamePath => "same_path",
            Self::Sticky => "sticky",
        }
    }
}

/// 再送パスのポリシー実装の選択
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetransmissionPolicyKind {
    /// 元パスで再送し、PTO 超過時のみクロスパス再送する (既定)
    SamePathThenCrossPath,
    /// ロスト時は常に代替パスへクロスパス再送する
    CrossPathImmediate,
    /// 回復完了時間推定が最短のパスで再送する
    EarliestRecoveryPath,
    /// critical なデータのみ duplicate 再送を許可する
    SelectiveDuplicate,
}

impl RetransmissionPolicyKind {
    /// ログや観測に使う名前を返す
    pub fn name(self) -> &'static str {
        match self {
            Self::SamePathThenCrossPath => "same_path_then_cross_path",
            Self::CrossPathImmediate => "cross_path_immediate",
            Self::EarliestRecoveryPath => "earliest_recovery_path",
            Self::SelectiveDuplicate => "selective_duplicate",
        }
    }
}

/// スケジューラーの構成
///
/// データ送信パス選択 / ACK 返送パス / 再送パスの 3 つをまとめて指定する。
/// 既定値は `DefaultSchedulerFactory` と同じ組み合わせであり、
/// 既存の挙動を変えない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerConfig {
    /// データ送信パスの選択
    pub data: DataSchedulerKind,
    /// ACK 返送パスの選択
    pub ack: AckPathPolicyKind,
    /// 再送パスの選択
    pub retx: RetransmissionPolicyKind,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            data: DataSchedulerKind::MinRtt,
            ack: AckPathPolicyKind::ShortestPath,
            retx: RetransmissionPolicyKind::SamePathThenCrossPath,
        }
    }
}

impl SchedulerConfig {
    /// 構成に対応するスケジューラーファクトリを作る
    pub fn factory(self) -> SchedulerFactoryImpl {
        SchedulerFactoryImpl::new(self)
    }
}

/// 実行時に選択されたスケジューラーを生成するファクトリ
///
/// 各実装を enum で包み、`Connection` の型パラメータは
/// `SchedulerFactoryImpl` の 1 つに固定する。設定の組み合わせごとに
/// 型が増えないため、Sans I/O 層の静的ディスパッチを維持しつつ
/// 実行時に実装を選べる。
#[derive(Debug, Clone)]
pub struct SchedulerFactoryImpl {
    /// 選択された構成
    config: SchedulerConfig,
}

impl SchedulerFactoryImpl {
    /// 構成を指定してファクトリを作る
    pub fn new(config: SchedulerConfig) -> Self {
        Self { config }
    }

    /// 保持している構成を返す
    pub fn config(&self) -> SchedulerConfig {
        self.config
    }
}

impl SchedulerFactory for SchedulerFactoryImpl {
    type Data = DataSchedulerImpl;
    type Ack = AckPathPolicyImpl;
    type Retx = RetransmissionPolicyImpl;

    fn create(&self) -> MultipathScheduler<Self::Data, Self::Ack, Self::Retx> {
        let data = match self.config.data {
            DataSchedulerKind::MinRtt => DataSchedulerImpl::MinRtt(data::MinRtt),
            DataSchedulerKind::MinCompletionTime => {
                DataSchedulerImpl::MinCompletionTime(data::MinCompletionTime)
            }
            DataSchedulerKind::BlestLike => DataSchedulerImpl::BlestLike(data::BlestLike::new()),
            DataSchedulerKind::RoundRobin => DataSchedulerImpl::RoundRobin(data::RoundRobin::new()),
            DataSchedulerKind::RateAware => DataSchedulerImpl::RateAware(data::RateAware::new()),
            DataSchedulerKind::WeightedRoundRobin => {
                DataSchedulerImpl::WeightedRoundRobin(data::WeightedRoundRobin::new())
            }
            DataSchedulerKind::WeightedRoundRobinDeliveryRate => {
                DataSchedulerImpl::WeightedRoundRobinDeliveryRate(
                    data::WeightedRoundRobin::with_delivery_rate(),
                )
            }
            DataSchedulerKind::Blest => DataSchedulerImpl::Blest(data::Blest),
            DataSchedulerKind::Redundant { max_paths } => {
                DataSchedulerImpl::Redundant(data::Redundant::new(usize::from(max_paths.max(1))))
            }
        };
        let ack = match self.config.ack {
            AckPathPolicyKind::ShortestPath => {
                AckPathPolicyImpl::ShortestPath(ack_path::ShortestPathAck)
            }
            AckPathPolicyKind::SamePath => AckPathPolicyImpl::SamePath(ack_path::SamePathAck),
            AckPathPolicyKind::Sticky => AckPathPolicyImpl::Sticky(ack_path::StickyAckPath::new()),
        };
        let retx = match self.config.retx {
            RetransmissionPolicyKind::SamePathThenCrossPath => {
                RetransmissionPolicyImpl::SamePathThenCrossPath(
                    retransmission::SamePathThenCrossPath::new(),
                )
            }
            RetransmissionPolicyKind::CrossPathImmediate => {
                RetransmissionPolicyImpl::CrossPathImmediate(retransmission::CrossPathImmediate)
            }
            RetransmissionPolicyKind::EarliestRecoveryPath => {
                RetransmissionPolicyImpl::EarliestRecoveryPath(
                    retransmission::EarliestRecoveryPath::new(),
                )
            }
            RetransmissionPolicyKind::SelectiveDuplicate => {
                RetransmissionPolicyImpl::SelectiveDuplicate(
                    retransmission::SelectiveDuplicate::new(),
                )
            }
        };
        MultipathScheduler { data, ack, retx }
    }
}

/// 選択されたデータスケジューラー (enum ディスパッチ)
#[derive(Debug, Clone)]
pub enum DataSchedulerImpl {
    /// 最短 RTT のパスを選択する
    MinRtt(data::MinRtt),
    /// 完了時間推定が最小のパスを選択する
    MinCompletionTime(data::MinCompletionTime),
    /// 遅いパスへの送信を抑制する
    BlestLike(data::BlestLike),
    /// 利用可能なパスへ順番に振り分ける
    RoundRobin(data::RoundRobin),
    /// 帯域推定に基づいて推定遅延が最小のパスを選ぶ
    RateAware(data::RateAware),
    /// 帯域推定に比例した重みでパスへ振り分ける
    WeightedRoundRobin(data::WeightedRoundRobin),
    /// 実測の配送レートに比例した重みでパスへ振り分ける
    WeightedRoundRobinDeliveryRate(data::WeightedRoundRobin),
    /// 先頭パケットの完了時刻が最小のパスを選ぶ
    Blest(data::Blest),
    /// 同じデータを複数パスへ重複送信する
    Redundant(data::Redundant),
}

impl DataScheduler for DataSchedulerImpl {
    fn select_path(&mut self, ctx: &ScheduleCtx) -> Option<PathId> {
        match self {
            Self::MinRtt(scheduler) => scheduler.select_path(ctx),
            Self::MinCompletionTime(scheduler) => scheduler.select_path(ctx),
            Self::BlestLike(scheduler) => scheduler.select_path(ctx),
            Self::RoundRobin(scheduler) => scheduler.select_path(ctx),
            Self::RateAware(scheduler) => scheduler.select_path(ctx),
            Self::WeightedRoundRobin(scheduler) => scheduler.select_path(ctx),
            Self::WeightedRoundRobinDeliveryRate(scheduler) => scheduler.select_path(ctx),
            Self::Blest(scheduler) => scheduler.select_path(ctx),
            Self::Redundant(scheduler) => scheduler.select_path(ctx),
        }
    }

    fn max_paths(&self) -> usize {
        match self {
            Self::MinRtt(scheduler) => scheduler.max_paths(),
            Self::MinCompletionTime(scheduler) => scheduler.max_paths(),
            Self::BlestLike(scheduler) => scheduler.max_paths(),
            Self::RoundRobin(scheduler) => scheduler.max_paths(),
            Self::RateAware(scheduler) => scheduler.max_paths(),
            Self::WeightedRoundRobin(scheduler) => scheduler.max_paths(),
            Self::WeightedRoundRobinDeliveryRate(scheduler) => scheduler.max_paths(),
            Self::Blest(scheduler) => scheduler.max_paths(),
            Self::Redundant(scheduler) => scheduler.max_paths(),
        }
    }

    fn select_paths(&mut self, ctx: &ScheduleCtx, max_paths: usize) -> Vec<PathId> {
        match self {
            // 単一パスを選ぶ実装は既定実装のまま 1 件を返す
            Self::MinRtt(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::MinCompletionTime(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::BlestLike(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::RoundRobin(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::RateAware(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::WeightedRoundRobin(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::WeightedRoundRobinDeliveryRate(scheduler) => {
                scheduler.select_paths(ctx, max_paths)
            }
            Self::Blest(scheduler) => scheduler.select_paths(ctx, max_paths),
            Self::Redundant(scheduler) => scheduler.select_paths(ctx, max_paths),
        }
    }
}

/// 選択された ACK パスポリシー (enum ディスパッチ)
#[derive(Debug, Clone)]
pub enum AckPathPolicyImpl {
    /// 最短 RTT のパスに ACK を返す
    ShortestPath(ack_path::ShortestPathAck),
    /// ACK 対象のデータを受信したパスに返す
    SamePath(ack_path::SamePathAck),
    /// ACK 返送パスを固定する
    Sticky(ack_path::StickyAckPath),
}

impl AckPathPolicy for AckPathPolicyImpl {
    fn select_ack_path(&mut self, ctx: &AckCtx, acked_path: PathId) -> Option<PathId> {
        match self {
            Self::ShortestPath(policy) => policy.select_ack_path(ctx, acked_path),
            Self::SamePath(policy) => policy.select_ack_path(ctx, acked_path),
            Self::Sticky(policy) => policy.select_ack_path(ctx, acked_path),
        }
    }
}

/// 選択された再送ポリシー (enum ディスパッチ)
#[derive(Debug, Clone)]
pub enum RetransmissionPolicyImpl {
    /// 元パスで再送し、PTO 超過時のみクロスパス再送する
    SamePathThenCrossPath(retransmission::SamePathThenCrossPath),
    /// ロスト時は常に代替パスへクロスパス再送する
    CrossPathImmediate(retransmission::CrossPathImmediate),
    /// 回復完了時間推定が最短のパスで再送する
    EarliestRecoveryPath(retransmission::EarliestRecoveryPath),
    /// critical なデータのみ duplicate 再送を許可する
    SelectiveDuplicate(retransmission::SelectiveDuplicate),
}

impl RetransmissionPolicy for RetransmissionPolicyImpl {
    fn decide_retx(
        &mut self,
        ctx: &RetxCtx,
        original_path: PathId,
        candidates: &[PathId],
    ) -> RetxDecision {
        match self {
            Self::SamePathThenCrossPath(policy) => {
                policy.decide_retx(ctx, original_path, candidates)
            }
            Self::CrossPathImmediate(policy) => policy.decide_retx(ctx, original_path, candidates),
            Self::EarliestRecoveryPath(policy) => {
                policy.decide_retx(ctx, original_path, candidates)
            }
            Self::SelectiveDuplicate(policy) => policy.decide_retx(ctx, original_path, candidates),
        }
    }
}
