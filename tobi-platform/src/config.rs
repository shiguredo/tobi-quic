// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! 低水準 API のオプション設定
//!
//! `QuicServer::bind_with_config` / `QuicConnection::connect_with_config_and_bind`
//! のような低水準の入口は、任意の設定 (トレイトオブジェクトやオプション値) が
//! 増え続ける。位置引数で受けると追加のたびに全呼び出し元がコンパイル修正を
//! 強いられるため、`#[derive(Default)]` した構造体に集約する。
//!
//! 必須引数 (アドレス / TLS 設定 / `ConnectionConfig`) は位置引数のまま残す。
//! これらは接続の確立に不可欠で、`Option` 化すると必須性が読み取りにくくなる。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tobi_core::connection::ConnectionIdGenerator;
use tobi_core::connection::StatelessResetTokenGenerator;
use tobi_core::connection::{ConnectionCloseFormatter, ConnectionConfig, EndpointLimits};
use tobi_core::transport_params::TransportParams;
use tobi_qlog::QlogWriterFactory;
use tobi_rustls::session::VersionedSessionStore;

use crate::RetryConfig;

/// ハンドシェイク完了までの既定のタイムアウト
///
/// クライアントとサーバーの両方で使う。応答しないピアに対して接続処理が
/// 永遠に待ち続けないようにするための安全側の既定値である。
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// この UDP バックエンドで利用できる既定の接続設定を返す。
///
/// Windows では Multipath QUIC のトランスポートパラメーターを広告しない。
/// 他の項目は [`ConnectionConfig::default`] と同じ値を使う。
pub fn default_transport_config() -> ConnectionConfig {
    let mut config = ConnectionConfig::default();
    if cfg!(windows) {
        config.transport_params.initial_max_path_id = None;
    }
    config
}

/// Windows の単一パスで扱えない設定を接続・待ち受けの開始前に拒否する。
pub(crate) fn validate_socket_config(
    transport_params: &TransportParams,
    allow_dual_stack: bool,
) -> std::io::Result<()> {
    if cfg!(windows) {
        if transport_params.initial_max_path_id.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Multipath QUIC is not supported on Windows",
            ));
        }
        if allow_dual_stack {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "dual-stack sockets are not supported on Windows",
            ));
        }
    }
    Ok(())
}

/// UDP のバッチ I/O とオフロードの設定
///
/// Linux / Android では 1 回のシステムコールで複数データグラムを送受信する
/// `sendmmsg` / `recvmmsg` と、カーネルにデータグラムの分割と結合を任せる
/// GSO / GRO (`UDP_SEGMENT` / `UDP_GRO`) が使える。macOS / iOS には同等の
/// 機能がないため、ここで有効にしても従来の 1 データグラム 1 システムコールで
/// 動作する。
///
/// Linux / Android では両方を既定で有効にする。個別に無効にできる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpBatchConfig {
    /// `sendmmsg` / `recvmmsg` で複数データグラムをまとめて送受信する
    pub syscalls: bool,
    /// GSO / GRO を使う (送信の `UDP_SEGMENT` と受信の `UDP_GRO`)
    pub offload: bool,
    /// 1 回の `sendmmsg` / `recvmmsg` でまとめるデータグラム数の上限
    ///
    /// GSO で連結するセグメント数の上限にもなる。
    /// `recvmmsg` はこの数だけ 64 KiB の受信バッファを保持する。
    pub max_datagrams: usize,
    /// GSO で 1 回の送信にまとめる最大バイト数
    ///
    /// カーネルが `EMSGSIZE` を返さない範囲に収める。
    pub max_gso_bytes: usize,
}

impl Default for UdpBatchConfig {
    /// 対応プラットフォームで両方を有効にし、控えめな上限を設定する
    fn default() -> Self {
        Self {
            syscalls: crate::batch::SUPPORTED,
            offload: crate::batch::SUPPORTED,
            max_datagrams: 8,
            max_gso_bytes: 16 * 1024,
        }
    }
}

impl UdpBatchConfig {
    /// いずれかの機能を有効にしているか
    pub fn is_enabled(&self) -> bool {
        self.syscalls || self.offload
    }

    /// 設定値を検証する
    ///
    /// `max_datagrams` は受信バッファの保持数とまとめる件数の上限、
    /// `max_gso_bytes` は GSO で 1 回の送信に連結する合計バイト数の上限になる。
    /// どちらも 0 を許すと送受信が成立しない。
    /// 上限は GSO のセグメント数 (古いカーネルの `UDP_MAX_SEGMENTS` = 64 に合わせた
    /// 保守的な値) と、UDP ペイロードの最大長 (IPv4 で 65507 バイト) に合わせる。
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=64).contains(&self.max_datagrams) {
            return Err(format!(
                "max_datagrams must be in 1..=64, got {}",
                self.max_datagrams
            ));
        }
        if !(1..=65507).contains(&self.max_gso_bytes) {
            return Err(format!(
                "max_gso_bytes must be in 1..=65507, got {}",
                self.max_gso_bytes
            ));
        }
        Ok(())
    }
}

/// サーバーが広告する preferred_address の設定 (RFC 9000 Section 18.2)
///
/// サーバーはハンドシェイク応答の transport parameter で、クライアントに
/// 移行先のアドレスを通知できる。設定しない (BindOptions で `None`) 場合、
/// サーバーは preferred_address を広告しない。
///
/// アドレスファミリごとに広告するかどうかを選べる。広告しないファミリは
/// all-zero のアドレスとポートとして送信される (RFC 9000 Section 18.2)。
///
/// 広告するアドレスの指定方法は 2 つある。
///
/// - [`Self::new`]: IP とポートを指定する。ポートは 0 以外でなければならない。
///   初期ポートと異なるポートを指定した場合、そのローカルアドレスにも
///   バインドして同じ接続ルーターで受信する。バインドに失敗すると起動は
///   失敗する。
/// - [`Self::on_listen_port`]: IP だけを指定する。ポートは、サーバーが実際に
///   待ち受けているポートになる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreferredAddressConfig {
    /// IPv4 で広告するアドレス
    ipv4: Option<PreferredTarget>,
    /// IPv6 で広告するアドレス
    ipv6: Option<PreferredTarget>,
}

/// preferred_address で広告する 1 つのアドレスの指定
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreferredTarget {
    /// IP とポートを指定する
    Addr(SocketAddr),
    /// IP だけを指定し、ポートはサーバーが待ち受けているポートにする
    ListenPort(IpAddr),
}

impl PreferredTarget {
    /// 広告する IP アドレスを返す
    fn ip(self) -> IpAddr {
        match self {
            Self::Addr(addr) => addr.ip(),
            Self::ListenPort(ip) => ip,
        }
    }

    /// サーバーが待ち受けているポートを適用して、広告するアドレスを返す
    fn resolve(self, listen_port: u16) -> SocketAddr {
        match self {
            Self::Addr(addr) => addr,
            Self::ListenPort(ip) => SocketAddr::new(ip, listen_port),
        }
    }
}

/// 待ち受けポートを適用した後の preferred_address
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolvedPreferredAddress {
    /// IPv4 で広告するアドレス
    pub(crate) ipv4: Option<SocketAddr>,
    /// IPv6 で広告するアドレス
    pub(crate) ipv6: Option<SocketAddr>,
}

impl PreferredAddressConfig {
    /// IP とポートを指定して設定を作成する
    ///
    /// ポート 0 は指定できない ([`Self::validate`] がエラーにする)。サーバーが
    /// 待ち受けているポートを広告する場合は [`Self::on_listen_port`] を使う。
    pub fn new(ipv4: Option<SocketAddr>, ipv6: Option<SocketAddr>) -> Self {
        Self {
            ipv4: ipv4.map(PreferredTarget::Addr),
            ipv6: ipv6.map(PreferredTarget::Addr),
        }
    }

    /// IP だけを指定して設定を作成する
    ///
    /// 広告するポートは、サーバーが実際に待ち受けているポートになる。
    pub fn on_listen_port(ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> Self {
        Self {
            ipv4: ipv4.map(|ip| PreferredTarget::ListenPort(IpAddr::V4(ip))),
            ipv6: ipv6.map(|ip| PreferredTarget::ListenPort(IpAddr::V6(ip))),
        }
    }

    /// 設定値を検証する
    ///
    /// 両方 `None` の場合は広告するアドレスが無いためエラーにする。
    /// IPv4 の引数には IPv4、IPv6 の引数には IPv6 のアドレスを指定する必要が
    /// ある。unspecified アドレスとポート 0 は指定できない。
    pub fn validate(&self) -> Result<(), String> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err("preferred_address requires at least one address".into());
        }
        if let Some(target) = self.ipv4
            && target.ip().is_ipv6()
        {
            return Err(format!(
                "preferred_address IPv4 slot must be IPv4: {}",
                target.ip()
            ));
        }
        if let Some(target) = self.ipv6
            && target.ip().is_ipv4()
        {
            return Err(format!(
                "preferred_address IPv6 slot must be IPv6: {}",
                target.ip()
            ));
        }
        for target in [self.ipv4, self.ipv6].into_iter().flatten() {
            // unspecified アドレスを広告すると、クライアントが 0.0.0.0 / :: を
            // 接続先として解釈し、意図しないローカルサービスへ接続する可能性が
            // ある。広告しないアドレスファミリは `None` で表す。
            if target.ip().is_unspecified() {
                return Err(format!(
                    "preferred_address must not use an unspecified address: {}",
                    target.ip()
                ));
            }
            // RFC 9000 Section 18.2 は、all-zero のアドレスとポートで、その
            // アドレスファミリを提供しないことを表す。tobi のクライアントは、
            // ポートが 0 のアドレスを移行先に使わない。広告するアドレスの
            // ポートにはできない。
            if let PreferredTarget::Addr(addr) = target
                && addr.port() == 0
            {
                return Err(format!("preferred_address must not use port 0: {addr}"));
            }
        }
        Ok(())
    }

    /// サーバーが待ち受けているポートを適用して、広告するアドレスを確定する
    pub(crate) fn resolve(self, listen_port: u16) -> ResolvedPreferredAddress {
        ResolvedPreferredAddress {
            ipv4: self.ipv4.map(|target| target.resolve(listen_port)),
            ipv6: self.ipv6.map(|target| target.resolve(listen_port)),
        }
    }
}

/// `QuicServer::bind_with_config` のオプション設定
///
/// `Default` はハンドシェイクに [`DEFAULT_HANDSHAKE_TIMEOUT`] を設定し、
/// 対応プラットフォームでは UDP バッチ I/O を有効にする。
/// 必要な設定だけを代入して渡す:
///
/// ```ignore
/// let options = BindOptions {
///     qlog_factory: Some(factory),
///     ..Default::default()
/// };
/// ```
#[derive(Clone)]
pub struct BindOptions {
    /// QUIC バージョンごとの rustls サーバー設定
    ///
    /// `None` の場合は `tls_config` を全バージョンで共有する。どちらの場合も
    /// TLS 層はチケットを選択されたバージョンに束縛する (RFC 9369 Section 5)。
    pub versioned_tls_configs: Option<
        std::sync::Arc<std::collections::HashMap<u32, std::sync::Arc<rustls::ServerConfig>>>,
    >,
    /// UDP のバッチ I/O の設定。Linux / Android では既定で有効。`None` なら無効
    pub udp_batch: Option<UdpBatchConfig>,
    /// 特定アドレスへ bind した場合も別アドレスファミリの wildcard で待ち受ける
    ///
    /// 既定は `false` で、`0.0.0.0` / `::` を指定した場合だけデュアルスタックに
    /// なる。loopback や特定インターフェースを指定したサーバーの公開範囲を
    /// 意図せず広げないための opt-in。
    pub allow_dual_stack: bool,
    /// 初期ソケットと追加ソケットに `SO_REUSEPORT` を設定する
    ///
    /// 既定は `false`。同じアドレスとポートで複数のプロセスが待ち受けて、
    /// 受信を分散する場合だけ有効にする。有効にすると、同じ UID の別プロセスが
    /// `SO_REUSEPORT` で同じポートに bind できる。ポート 0 と組み合わせると、
    /// `SO_REUSEPORT` を設定したほかのソケットが使用中のポートが割り当たる
    /// ことがある。
    /// `SO_REUSEADDR` は設定しない。
    pub reuse_port: bool,
    /// 0-RTT のリプレイ検出フィルター (RFC 9001 Section 4.1.3)
    pub replay_filter: Option<Arc<dyn tobi_core::token::ReplayFilter>>,
    /// qlog writer のファクトリ。`None` なら qlog を出力しない
    ///
    /// qlog には接続 ID、アドレス、トランスポートパラメータ、CONNECTION_CLOSE の
    /// reason phrase が含まれる。reason phrase には `close_formatter` を適用した
    /// 値だけを記録する。出力先とローテーションは利用者が管理し、本番環境では
    /// 必要な期間だけ有効にする。書き込み失敗は接続処理に影響させない
    /// (`JsonSeqQlogWriter` は書き込みエラーを無視する)。
    pub qlog_factory: Option<Arc<dyn QlogWriterFactory>>,
    /// CONNECTION_CLOSE の reason phrase フォーマッタ。`None` なら reason をそのまま送る
    pub close_formatter: Option<Arc<dyn ConnectionCloseFormatter>>,
    /// Stateless Reset Token の生成器。`None` なら乱数で生成する (RFC 9000 Section 10.3.2)
    pub stateless_reset_generator: Option<Arc<dyn StatelessResetTokenGenerator>>,
    /// サーバー CID の生成器。`None` なら 8 バイトの乱数を生成する
    pub cid_generator: Option<Arc<dyn ConnectionIdGenerator>>,
    /// Retry によるアドレス検証の設定 (RFC 9000 Section 8.1.2)
    pub retry_config: Option<RetryConfig>,
    /// エンドポイントの接続数・ハンドシェイク数の上限
    pub endpoint_limits: EndpointLimits,
    /// accept キューの容量。`None` なら [`crate::DEFAULT_ACCEPT_QUEUE_CAPACITY`]
    pub accept_queue_capacity: Option<usize>,
    /// サーバーが広告する preferred_address (RFC 9000 Section 18.2)
    pub preferred_address: Option<PreferredAddressConfig>,
    /// NEW_TOKEN のトークン生成・検証に使うプロバイダ (RFC 9000 Section 8.1.3)
    ///
    /// 設定した場合、各接続で Initial のトークン検証とパス検証成功後の
    /// NEW_TOKEN 自動発行が有効になる。サーバー全体で同一のプロバイダを
    /// 共有するため `Arc` で渡す。
    pub token_provider: Option<Arc<dyn tobi_core::token::TokenProvider>>,
    /// ハンドシェイク完了までのタイムアウト。
    ///
    /// `None` ならタイムアウトしない。既定は [`DEFAULT_HANDSHAKE_TIMEOUT`]。
    /// 停滞したハンドシェイクで `accept()` が永久に待ち続けるのを防ぐ。
    /// 0 は起動時に拒否する。
    pub handshake_timeout: Option<Duration>,
}

impl Default for BindOptions {
    fn default() -> Self {
        Self {
            versioned_tls_configs: None,
            udp_batch: crate::batch::SUPPORTED.then(UdpBatchConfig::default),
            allow_dual_stack: false,
            reuse_port: false,
            replay_filter: None,
            qlog_factory: None,
            close_formatter: None,
            stateless_reset_generator: None,
            cid_generator: None,
            retry_config: None,
            endpoint_limits: EndpointLimits::default(),
            accept_queue_capacity: None,
            preferred_address: None,
            token_provider: None,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
        }
    }
}

/// `QuicConnection::connect_with_config_and_bind` のオプション設定
///
/// `Default` はハンドシェイクに [`DEFAULT_HANDSHAKE_TIMEOUT`] を設定し、
/// 対応プラットフォームでは UDP バッチ I/O を有効にする。
#[derive(Clone)]
pub struct ConnectOptions {
    /// QUIC バージョンごとに分離したクライアントセッションストア
    ///
    /// `None` の場合、QUIC v1 専用構成だけが rustls のセッションストアを使う。
    /// v2 を含む構成では再開を無効にする (RFC 9369 Section 5)。
    pub versioned_session_store: Option<Arc<VersionedSessionStore>>,
    /// 前回セッションで取得したピアの transport parameter。
    /// `Some` なら 0-RTT パケットを送信できる (RFC 9001 Section 4.6.1)
    pub early_peer_params: Option<TransportParams>,
    /// qlog writer のファクトリ。`None` なら qlog を出力しない
    pub qlog_factory: Option<Arc<dyn QlogWriterFactory>>,
    /// CONNECTION_CLOSE の reason phrase フォーマッタ。`None` なら reason をそのまま送る
    pub close_formatter: Option<Arc<dyn ConnectionCloseFormatter>>,
    /// クライアント自身の SCID の生成器。`None` なら 8 バイトの乱数を生成する
    pub cid_generator: Option<Arc<dyn ConnectionIdGenerator>>,
    /// UDP のバッチ I/O の設定。Linux / Android では既定で有効。`None` なら無効
    pub udp_batch: Option<UdpBatchConfig>,
    /// 前回接続で受信した NEW_TOKEN を Initial に載せるためのアドレストークン
    /// (RFC 9000 Section 8.1.3)
    ///
    /// `Some` の場合、Initial 送信前に transport の `set_address_token` を呼ぶ。
    /// サーバーがトークンを検証できればアドレス検証済みとして受理される。
    pub address_token: Option<Vec<u8>>,
    /// 特定アドレスへ bind した場合も別アドレスファミリの wildcard ソケットを
    /// 追加してよいか。既定は `false`。
    pub allow_dual_stack: bool,
    /// ハンドシェイク完了までのタイムアウト。
    ///
    /// `None` ならタイムアウトしない。既定は 10 秒で、応答しないサーバーに
    /// 対して接続処理が永遠に待ち続けるのを防ぐ。
    pub handshake_timeout: Option<Duration>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            versioned_session_store: None,
            early_peer_params: None,
            qlog_factory: None,
            close_formatter: None,
            cid_generator: None,
            udp_batch: crate::batch::SUPPORTED.then(UdpBatchConfig::default),
            address_token: None,
            allow_dual_stack: false,
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
        }
    }
}
