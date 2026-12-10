// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use tobi_core::path::controller::PathControlEvent;
use tobi_core::path::state::PathState;
use tobi_core::path::{PathId, PathStatus};
use tobi_core::scheduler::PathMetrics;
use tobi_core::stats::PathStats;

use crate::socket::SocketPool;

/// パス識別子
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathHandle {
    id: PathId,
}

impl PathHandle {
    pub fn new(id: PathId) -> Self {
        Self { id }
    }

    pub fn id(&self) -> u32 {
        self.id.0
    }

    pub fn raw(&self) -> PathId {
        self.id
    }
}

/// パスのスナップショット
#[derive(Debug, Clone)]
pub struct PathSnapshot {
    pub handle: PathHandle,
    pub state: PathState,
    pub status: PathStatus,
    /// ピアが PATH_STATUS で通知したパスの利用希望 (未通知なら `None`)
    pub peer_path_status: Option<PathStatus>,
    pub smoothed_rtt: std::time::Duration,
    pub min_rtt: std::time::Duration,
    pub latest_rtt: std::time::Duration,
    pub congestion_window: u64,
    pub bytes_in_flight: u64,
    pub pacing_rate: Option<u64>,
    /// 輻輳制御の帯域推定 (bytes/sec、推定を持たないアルゴリズムは None)
    pub bandwidth_estimate: Option<u64>,
    pub pmtu: u16,
    pub is_usable: bool,
    pub pto_count: u32,
    /// パス単位の累積統計
    pub stats: PathStats,
}

impl PathSnapshot {
    pub fn from_metrics(metrics: &PathMetrics) -> Self {
        Self {
            handle: PathHandle::new(metrics.path_id),
            state: metrics.state,
            status: metrics.status,
            peer_path_status: metrics.peer_status,
            smoothed_rtt: std::time::Duration::from_micros(metrics.smoothed_rtt.as_micros()),
            min_rtt: std::time::Duration::from_micros(metrics.min_rtt.as_micros()),
            latest_rtt: std::time::Duration::from_micros(metrics.latest_rtt.as_micros()),
            congestion_window: metrics.congestion_window,
            bytes_in_flight: metrics.bytes_in_flight,
            pacing_rate: metrics.pacing_rate,
            bandwidth_estimate: metrics.bandwidth_estimate,
            pmtu: metrics.pmtu,
            is_usable: metrics.is_usable,
            pto_count: metrics.pto_count,
            stats: metrics.stats,
        }
    }
}

/// ネットワーク変化イベント
///
/// インターフェースのアドレスは IP アドレスで表す。インターフェースのアドレスに
/// ポートは無い。IPv6 の link-local アドレスの scope ID は、インターフェース名
/// から求める。
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    /// インターフェースにアドレスが現れた
    InterfaceUp {
        /// インターフェース名
        name: String,
        /// インターフェースの IP アドレス
        addr: IpAddr,
    },
    /// インターフェースからアドレスが消えた
    InterfaceDown {
        /// インターフェース名
        name: String,
        /// インターフェースの IP アドレス
        addr: IpAddr,
    },
    /// インターフェースのアドレスが入れ替わった
    AddressChanged {
        /// インターフェース名
        name: String,
        /// 消えた IP アドレス
        old_addr: IpAddr,
        /// 現れた IP アドレス
        new_addr: IpAddr,
    },
}

/// インターフェースのアドレスと、そこで送受信するローカルアドレスの対応
///
/// PathController には、パスのローカルアドレスに使える値 (実際に送受信する
/// ソケットのポートを持つアドレス) を渡す。インターフェースが現れたときに
/// 解決した値を覚えておき、消えたときに同じ値を渡す。PathController は、
/// 現れたときと消えたときのアドレスが同じであることで、パスとの対応を取る。
#[derive(Debug, Default)]
pub(crate) struct InterfaceLocalAddrs {
    /// (インターフェース名, IP アドレス) から、PathController へ渡したローカル
    /// アドレスへの対応
    resolved: HashMap<(String, IpAddr), SocketAddr>,
}

impl InterfaceLocalAddrs {
    /// ネットワーク変化イベントを、PathController へ渡すイベントに変換する
    ///
    /// `remote` は、新しいパスの宛先 (初期パスのリモートアドレス) である。
    /// ソケットのローカルアドレスを取得できず、ポートを決められない場合は
    /// `None` を返す。パスのローカルアドレスに使える値が無いので、
    /// PathController へは通知しない。
    pub(crate) fn path_control_event(
        &mut self,
        pool: &SocketPool,
        remote: SocketAddr,
        event: NetworkEvent,
    ) -> Option<PathControlEvent> {
        match event {
            NetworkEvent::InterfaceUp { name, addr } => {
                let addr = self.resolve_up(pool, remote, &name, addr)?;
                Some(PathControlEvent::NetworkInterfaceUp { name, addr })
            }
            NetworkEvent::InterfaceDown { name, addr } => {
                let addr = self.resolve_down(pool, remote, &name, addr)?;
                Some(PathControlEvent::NetworkInterfaceDown { name, addr })
            }
            NetworkEvent::AddressChanged {
                name,
                old_addr,
                new_addr,
            } => {
                let old_addr = self.resolve_down(pool, remote, &name, old_addr)?;
                let new_addr = self.resolve_up(pool, remote, &name, new_addr)?;
                Some(PathControlEvent::NetworkAddressChanged {
                    name,
                    old_addr,
                    new_addr,
                })
            }
        }
    }

    /// 現れたアドレスのローカルアドレスを解決して覚える
    ///
    /// 既に覚えている場合は、その値を返す。消えたという通知を挟まずに同じ
    /// アドレスが現れた場合 (監視を有効にし直した場合など) に、PathController へ
    /// 前と違う値を渡さないためである。
    fn resolve_up(
        &mut self,
        pool: &SocketPool,
        remote: SocketAddr,
        name: &str,
        ip: IpAddr,
    ) -> Option<SocketAddr> {
        let key = (name.to_string(), ip);
        if let Some(addr) = self.resolved.get(&key) {
            return Some(*addr);
        }
        let addr = Self::resolve(pool, remote, name, ip)?;
        self.resolved.insert(key, addr);
        Some(addr)
    }

    /// 消えたアドレスのローカルアドレスを返し、対応を忘れる
    ///
    /// 現れたときの通知を受けていないアドレスは、今のソケットから解決する。
    fn resolve_down(
        &mut self,
        pool: &SocketPool,
        remote: SocketAddr,
        name: &str,
        ip: IpAddr,
    ) -> Option<SocketAddr> {
        self.resolved
            .remove(&(name.to_string(), ip))
            .or_else(|| Self::resolve(pool, remote, name, ip))
    }

    /// 今のソケットから、インターフェースの IP で送受信するローカルアドレスを作る
    fn resolve(
        pool: &SocketPool,
        remote: SocketAddr,
        name: &str,
        ip: IpAddr,
    ) -> Option<SocketAddr> {
        match pool.local_addr_for_interface(name, ip, remote) {
            Ok(addr) => Some(addr),
            Err(error) => {
                tracing::warn!(
                    "failed to resolve local address for interface {name} address {ip}: {error}"
                );
                None
            }
        }
    }
}

/// パス関連イベント
#[derive(Debug, Clone)]
pub enum PathEvent {
    Opened {
        path: PathHandle,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    },
    /// 自分から廃棄したパスが閉じた
    ///
    /// 通常は PATH_ABANDON を送った時点で通知し、その後もパスの状態を保持して、
    /// そのパス専用に用意したソケットも受信を続ける (RFC 10069 Section 3.4.3)。
    /// ソケットは、PATH_ABANDON の送信から 3 PTO (最初のピア応答を受けた場合は
    /// その受信から 3 PTO) 後のクリーンアップを処理した時点で、
    /// 他のパスと検証中の移行が使っていなければ解放する。PATH_ABANDON を送れないまま
    /// クリーンアップに達した場合は、その時点で通知し、ソケットも同時に解放する。
    /// ピアが廃棄したパスでは [`PathEvent::Abandoned`] を通知し、このイベントは
    /// 通知しない。
    Closed {
        path: PathHandle,
    },
    Validated {
        path: PathHandle,
    },
    /// ローカルのパス状態 (Available / Backup) が変わった
    StatusChanged {
        path: PathHandle,
        status: PathStatus,
    },
    /// ピアが PATH_STATUS で通知したパスの利用希望が変わった
    PeerStatusChanged {
        path: PathHandle,
        status: PathStatus,
    },
    /// パスの検証に失敗した
    ///
    /// preferred_address への移行検証の失敗と、パス検証のリトライ上限超過の
    /// 両方を表す。パスはこの後に閉じられる。
    ValidationFailed {
        path: PathHandle,
    },
    Abandoned {
        path: PathHandle,
        error_code: u64,
    },
    Blocked {
        maximum_path_id: u32,
    },
    /// ピアから観測された自分のアドレスを受信した
    /// (draft-ietf-quic-address-discovery-01)
    ObservedAddress {
        path: PathHandle,
        addr: SocketAddr,
    },
}

/// パス作成要求
///
/// `Connection::open_path()` に渡す追加パスのアドレス指定。
/// `local_addr` / `remote_addr` のいずれも `None` の場合、初期パスのアドレスが
/// そのまま使用される (Multipath の 4-tuple 変更なし)。
///
/// RFC 10069 Section 3.1 に基づき、I/O 層は指定されたアドレスで
/// 新パスのパケットを送受信する。片方のみを指定した場合、指定しなかった方は
/// 初期パスの値を継続使用する。
///
/// 追加パスを開く場合、クライアント側の接続では、`local_addr` の指定に応じて
/// 次のようにソケットを用意する。
///
/// - 具体的な IP と非 0 ポート: そのアドレスにバインドしたソケットを用意する
/// - ポート 0: 指定した IP に新しいソケットをバインドし、実際のポートは OS が
///   選ぶ (エフェメラルポート)。ポート 0 は bind の指定であり、パスの
///   アドレスにはならない
/// - unspecified IP (`0.0.0.0` / `::`) と非 0 ポート: 専用のソケットを用意せず、
///   宛先アドレスファミリで既存のソケットを選ぶ。実際の送信元アドレスが
///   指定値と一致しないことがある
/// - サーバー側の接続: `open_path` 自体が使用できない (常にエラー)
///
/// IPv4-mapped IPv6 アドレス (`::ffff:a.b.c.d`) は IPv4 アドレスへ正規化されず、
/// `IPV6_V6ONLY` を立てた IPv6 ソケットへのバインドになる。Linux ではこの
/// バインドが `EINVAL` で失敗するため、IPv4 のアドレスを指定すること。
///
/// 専用ソケットは `SO_REUSEADDR` と `SO_REUSEPORT` を設定せずに bind する。
/// wildcard の初期ソケットと同じポートに具体 IP を指定するなど、既存ソケットの
/// 受信範囲と重なる場合は `Error::Io` になる。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NewPath {
    /// 新パスのローカルアドレス (None の場合は初期パスのローカルアドレスを使用)
    pub local_addr: Option<SocketAddr>,
    /// 新パスのリモートアドレス (None の場合は初期パスのリモートアドレスを使用)
    pub remote_addr: Option<SocketAddr>,
}

impl NewPath {
    /// 初期パスのアドレスをそのまま使用するリクエストを作成する
    pub const fn inherit() -> Self {
        Self {
            local_addr: None,
            remote_addr: None,
        }
    }

    /// ローカル / リモート両方のアドレスを指定するリクエストを作成する
    pub const fn with_addrs(local_addr: SocketAddr, remote_addr: SocketAddr) -> Self {
        Self {
            local_addr: Some(local_addr),
            remote_addr: Some(remote_addr),
        }
    }

    /// ローカルアドレスだけを指定するリクエストを作成する
    ///
    /// リモートアドレスは初期パスの値を継続使用する。
    pub const fn with_local_addr(local_addr: SocketAddr) -> Self {
        Self {
            local_addr: Some(local_addr),
            remote_addr: None,
        }
    }

    /// リモートアドレスだけを指定するリクエストを作成する
    ///
    /// ローカルアドレスは初期パスの値を継続使用する。
    pub const fn with_remote_addr(remote_addr: SocketAddr) -> Self {
        Self {
            local_addr: None,
            remote_addr: Some(remote_addr),
        }
    }
}
