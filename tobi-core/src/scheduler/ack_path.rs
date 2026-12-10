// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! ACK パスポリシー実装
//!
//! PATH_ACK をどのパスで送信するかを決定する。
//! PATH_ACK だけのパケットは輻輳制御の対象外である (RFC 10069 Section 5.5)。
//! ACK パスの選択は RTT 推定に直接影響するため、データスケジューラーとは独立に設計する。

use alloc::vec::Vec;

use crate::path::PathId;

use super::{AckCtx, AckPathPolicy, PathMetrics};

/// 全パスの中で最後に到達性を確認できた時刻 (µs) を返す
fn newest_confirmed(paths: &[PathMetrics]) -> Option<u64> {
    paths
        .iter()
        .filter_map(|p| p.last_confirmed_at.map(|t| t.as_micros()))
        .max()
}

/// 最後の確認時刻が新しく、ACK 返送先として使えるかを返す
///
/// 確認からの経過が自分の smoothed_rtt の 3 倍 (最低 100 ms) を超えたパスは、
/// 到達性が古いとみなす。到達性が確認できていないパス (None) も古いとみなす。
fn is_fresh(p: &PathMetrics, newest: u64) -> bool {
    let Some(confirmed) = p.last_confirmed_at else {
        return false;
    };
    let threshold = p.smoothed_rtt.as_micros().saturating_mul(3).max(100_000);
    newest.saturating_sub(confirmed.as_micros()) <= threshold
}

/// ACK 返送先として最適なパスを選ぶ
///
/// 応答のある通常送信可能なパスを優先し、その中で到達性の確認が新しいパスを優先する。
/// 同条件なら最短 RTT を選ぶ。応答のあるパスが無ければ通常送信可能なパスへ戻す。
fn best_ack_path(ctx: &AckCtx) -> Option<PathId> {
    let newest = newest_confirmed(ctx.paths);
    let responsive: Vec<&PathMetrics> = ctx
        .paths
        .iter()
        .filter(|p| p.can_send_normal() && p.is_responsive())
        .collect();
    let fresh: Vec<&PathMetrics> = match newest {
        Some(newest) => responsive
            .iter()
            .copied()
            .filter(|p| is_fresh(p, newest))
            .collect(),
        None => responsive.clone(),
    };
    if let Some(best) = fresh.into_iter().min_by_key(|p| p.smoothed_rtt.as_micros()) {
        return Some(best.path_id);
    }
    if let Some(best) = responsive
        .into_iter()
        .min_by_key(|p| p.smoothed_rtt.as_micros())
    {
        return Some(best.path_id);
    }
    // 応答のあるパスが無ければ、最短 RTT の通常送信可能なパスへ返す
    ctx.paths
        .iter()
        .filter(|p| p.can_send_normal())
        .min_by_key(|p| p.smoothed_rtt.as_micros())
        .map(|p| p.path_id)
}

// ---------------------------------------------------------------------------
// SamePathAck: 受信パスと同じパスに ACK を返す
// ---------------------------------------------------------------------------

/// 受信パスと同じパスに PATH_ACK を返すポリシー
///
/// パスごとの往復対称性が高い環境で扱いやすい。
/// RTT サンプルが forward + return の同一パスの合成になるため推定が安定しやすい。
#[derive(Debug, Clone)]
pub struct SamePathAck;

impl AckPathPolicy for SamePathAck {
    fn select_ack_path(&mut self, ctx: &AckCtx, acked_path: PathId) -> Option<PathId> {
        // acked_path が通常送信可能で応答があり、到達性の確認も新しければ同じパスに返す
        if let Some(acked) = ctx
            .paths
            .iter()
            .find(|p| p.path_id == acked_path && p.can_send_normal() && p.is_responsive())
        {
            let newest = newest_confirmed(ctx.paths);
            if newest.is_none_or(|newest| is_fresh(acked, newest)) {
                return Some(acked_path);
            }
        }
        // 応答のない、または確認が古いパスに返しても届かないため、別のパスへ回す
        best_ack_path(ctx)
    }
}

// ---------------------------------------------------------------------------
// ShortestPathAck: 最短 RTT のパスに ACK を返す
// ---------------------------------------------------------------------------

/// 最短 RTT の通常送信可能なパスに PATH_ACK を返すポリシー
///
/// 制御ループを短縮し、特に satellite + terrestrial のような
/// 大きな RTT 差がある環境で効果的。
/// RFC 10069 Section 5.4 で例示される方向。
#[derive(Debug, Clone)]
pub struct ShortestPathAck;

impl AckPathPolicy for ShortestPathAck {
    fn select_ack_path(&mut self, ctx: &AckCtx, _acked_path: PathId) -> Option<PathId> {
        // 応答があり、到達性の確認が新しいパスを優先する。応答のない最短 RTT
        // パスへ返すと、そのパスが復旧するまでほかのパスの ACK も届かなくなる。
        best_ack_path(ctx)
    }
}

// ---------------------------------------------------------------------------
// StickyAckPath: ACK 返送パスを一定期間固定する
// ---------------------------------------------------------------------------

/// ACK 返送パスを固定し、RTT 推定を安定させるポリシー
///
/// RFC 10069 Section 5.5:
/// ACK スケジューリングが安定しているほど RTT 推定は収束しやすい。
///
/// 基本は最短 RTT の健全パスに ACK を返すが、頻繁に切り替えない。
/// 切り替えトリガー:
/// - 現在の ACK パスが Active でなくなった場合
/// - 現在の ACK パスの smoothed_rtt が他パスの RTT_SWITCH_RATIO 倍を超えた場合
/// - 現在の ACK パスで PTO が発生した場合
#[derive(Debug, Clone)]
pub struct StickyAckPath {
    /// 現在固定している ACK パス
    current_path: Option<PathId>,
    /// RTT 切り替え倍率 (現在の ACK パスの RTT がベストパスの N 倍を超えたら切り替え)
    rtt_switch_ratio: u64,
}

/// RTT 切り替え倍率のデフォルト値
const DEFAULT_RTT_SWITCH_RATIO: u64 = 3;

impl StickyAckPath {
    /// 新しい StickyAckPath を作成する
    pub fn new() -> Self {
        Self {
            current_path: None,
            rtt_switch_ratio: DEFAULT_RTT_SWITCH_RATIO,
        }
    }

    /// RTT 切り替え倍率を指定して作成する
    pub fn with_rtt_switch_ratio(ratio: u64) -> Self {
        Self {
            current_path: None,
            rtt_switch_ratio: ratio,
        }
    }

    /// 現在の固定パスが切り替え条件を満たすか判定する
    fn should_switch(&self, ctx: &AckCtx) -> bool {
        let Some(current) = self.current_path else {
            return true; // まだ固定パスがない
        };

        let Some(current_metrics) = ctx.paths.iter().find(|p| p.path_id == current) else {
            return true; // 現在のパスが存在しない
        };

        // 条件 1: 現在のパスが通常送信可能でない
        // (Active でない、または確認済み PMTU が 1,200 バイト未満)
        if !current_metrics.can_send_normal() {
            return true;
        }

        // 条件 2: 応答がない、または到達性の確認が古い
        if !current_metrics.is_responsive() {
            return true;
        }
        if let Some(newest) = newest_confirmed(ctx.paths)
            && !is_fresh(current_metrics, newest)
        {
            return true;
        }

        // 条件 3: PTO が発生している
        if current_metrics.pto_count > 0 {
            return true;
        }

        // 条件 3: 現在のパスの RTT がベストパスの N 倍を超えている
        if let Some(best) = ctx
            .paths
            .iter()
            .filter(|p| p.can_send_normal())
            .min_by_key(|p| p.smoothed_rtt)
            && best.path_id != current
            && current_metrics.smoothed_rtt.as_micros()
                > best
                    .smoothed_rtt
                    .as_micros()
                    .saturating_mul(self.rtt_switch_ratio)
        {
            return true;
        }

        false
    }

    /// ACK 返送先として最適なパスを選択する
    fn select_best(ctx: &AckCtx) -> Option<PathId> {
        best_ack_path(ctx)
    }
}

impl Default for StickyAckPath {
    fn default() -> Self {
        Self::new()
    }
}

impl AckPathPolicy for StickyAckPath {
    fn select_ack_path(&mut self, ctx: &AckCtx, _acked_path: PathId) -> Option<PathId> {
        if self.should_switch(ctx) {
            self.current_path = Self::select_best(ctx);
        }
        self.current_path
    }
}
