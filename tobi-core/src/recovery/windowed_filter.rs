// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! ラウンドベースのウィンドウ化最大フィルタ
//!
//! BBR が帯域推定 (max_bw) に使用する。ラウンドの経過でウィンドウを
//! 切り替える点が時間ベースのフィルタと異なる。
//!
//! ## 参考
//!
//! - draft-ietf-ccwg-bbr-07 Section 5.5.3 (max_bw フィルタ)

use alloc::collections::VecDeque;

// ---------------------------------------------------------------------------
// ラウンドベースのウィンドウ化最大フィルタ
// ---------------------------------------------------------------------------

/// ラウンドベースのウィンドウ化最大フィルタ
///
/// BBR の max_bw 追跡に使用する。N ラウンド以内の最大値を追跡する。
/// draft-ietf-ccwg-bbr-07 Section 5.5.3:
/// max_bw フィルタのウィンドウ長は 2 (現在と前の ProbeBW サイクル)。
///
/// draft-cardwell-iccrg-bbr-congestion-control-02 Section 4.5.3.2:
/// max_bw フィルタのウィンドウ長は 2。
#[derive(Debug, Clone)]
pub struct RoundBasedMaxFilter {
    /// ラウンドの昇順かつ値の降順に保持する最大値の候補
    samples: VecDeque<(u64, u64)>,
    /// ウィンドウ長 (ラウンド数)
    window_length: u64,
}

impl RoundBasedMaxFilter {
    /// 新しいフィルタを作成する
    pub fn new(window_length: u64) -> Self {
        Self {
            samples: VecDeque::new(),
            window_length,
        }
    }

    /// サンプルで更新する
    ///
    /// 現在ラウンドとの差がウィンドウ長未満のサンプルの最大値を保持する。
    /// `current_round` は単調非減少で渡すこと。
    pub fn update(&mut self, sample: u64, current_round: u64) {
        self.update_with_window_length(sample, current_round, self.window_length);
    }

    /// 呼び出しごとにウィンドウ長を指定してサンプルで更新する
    ///
    /// BBR の extra_acked フィルタは Startup 中と定常状態でウィンドウ長が
    /// 異なるため (draft-ietf-ccwg-bbr-07 Section 5.5.9)、ウィンドウ長を
    /// 呼び出し単位で渡せる必要がある。
    /// `current_round` は単調非減少で渡すこと。期限切れのサンプルは、後から
    /// ウィンドウ長を広げても復元しない。長さ 0 では今回のサンプルだけを保持する。
    pub fn update_with_window_length(
        &mut self,
        sample: u64,
        current_round: u64,
        window_length: u64,
    ) {
        // draft-ietf-ccwg-bbr-07 Section 5.5.3 の窓内最大値を保持する。
        // draft の改訂で期間が変わる可能性があるため、期限は呼び出し側から受け取る。
        // 最大値だけを覚えると、その期限切れ時に窓内の次点まで失ってしまう。
        while self
            .samples
            .front()
            .is_some_and(|&(round, _)| current_round.saturating_sub(round) >= window_length)
        {
            self.samples.pop_front();
        }
        // 新しいサンプル以上に古く、値も小さい候補は今後最大値にならない。
        while self
            .samples
            .back()
            .is_some_and(|&(_, value)| value <= sample)
        {
            self.samples.pop_back();
        }
        // 同じラウンドのより大きい候補が残っていれば、小さい値は不要。
        // 1 ラウンドに多数の ACK があっても、保持数はラウンド数で制限される。
        if self
            .samples
            .back()
            .is_none_or(|&(round, _)| round != current_round)
        {
            self.samples.push_back((current_round, sample));
        }
    }

    /// 現在の値を返す
    pub fn value(&self) -> Option<u64> {
        self.samples.front().map(|&(_, value)| value)
    }

    /// 値をリセットする
    pub fn reset(&mut self) {
        self.samples.clear();
    }
}
