// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! BBR 輻輳制御 共通基盤
//!
//! BBRv2 (draft-cardwell-iccrg-bbr-congestion-control-02) と
//! BBRv3 (draft-ietf-ccwg-bbr-07) で共有する型とモジュール。

use crate::time::Duration;

pub mod bandwidth;
pub mod bbrv2;
pub mod bbrv3;
pub mod delivery_rate;
pub(crate) mod rng;

pub use bandwidth::Bandwidth;
pub use bbrv2::{BbrV2, BbrV2Factory};
pub use bbrv3::balm::BalmFactory;
pub use bbrv3::{BbrV3, BbrV3Factory, BbrV3RobustEstimators};
pub use delivery_rate::{DeliveryRateEstimator, PacketDeliveryState, RateSample};

/// 初期の平滑化 RTT (RFC 9002 Section 5.3)
///
/// BBR の InitPacingRate は OnInit の時点でこの値を使って初期 pacing rate を
/// 設定する (draft-ietf-ccwg-bbr-07 Section 5.1)。
pub(crate) const INITIAL_SRTT: Duration = Duration::from_millis(333);

/// BBRv2 / BBRv3 の損失応答で保持する有限の帯域幅またはバイト数を返す。
fn retained_after_loss(value: u64) -> u64 {
    // 両ドラフトの Section 2.8 は保持率を 0.7 と定めている。今後の改訂で
    // 変わりうる。乗算を先に飽和させず、除算後の結果だけを u64 に戻す。
    // 7 / 10 は 1 以下のため、除算後の結果は元の値を超えない。
    (u128::from(value) * 7 / 10) as u64
}
