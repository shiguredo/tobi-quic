// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! QUIC バージョンごとのセッションチケットの隔離
//!
//! rustls の `ClientSessionStore` をラップし、保存された TLS 1.3 チケットの
//! 観測手段を提供する。チケットのバイト列表現は rustls が公開しないため、
//! 再開に必要な情報はストア内に保持したまま、ストア自体を次の `ClientConfig`
//! へ引き継ぐ方式をとる。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::NamedGroup;
use rustls::client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::ServerName;
use rustls::server::{ProducesTickets, StoresServerSessions};
use tobi_core::transport_params::TransportParams;

// 同じ鍵やストレージを使う TLS と QUIC のチケットも独立させる。
const SERVER_TICKET_DOMAIN: &[u8] = b"tobi-quic";

/// セッション値の先頭に付加する上限ヘッダのマジック
///
/// rustls が生成するセッション値の先頭は SNI の有無を表す 0 または 1 で
/// あり、このマジックと一致しない。
const SERVER_SESSION_HEADER_MAGIC: &[u8] = b"tobi-quic-tp";

/// 上限ヘッダの形式版
///
/// ヘッダの後ろに保存する項目を変更するときは値を上げる。読み出し側は
/// 形式版が一致した場合だけヘッダとして扱う。
const SERVER_SESSION_HEADER_VERSION: u8 = 1;

/// 上限ヘッダの長さ (マジック + 形式版 + 8 個の u64)
const SERVER_SESSION_HEADER_LEN: usize =
    SERVER_SESSION_HEADER_MAGIC.len() + 1 + 8 * std::mem::size_of::<u64>();

/// セッションチケットをメモリ内に保持するストア
///
/// 内部の保存先には rustls の `ClientSessionMemoryCache` を使う。複数の
/// `ClientConfig` で同一インスタンスを共有すると、プロセス内でセッションを
/// 再開できる。QUIC v1 だけを使う場合に限り、rustls の `Resumption` または
/// `ClientTlsConfig::with_session_store` に渡せる。
///
/// チケットのバイト列は取得できない。rustls はクライアントセッションの
/// バイト列表現 (チケットと再開用の鍵素材) を公開していないため、
/// プロセス再起動をまたいだ永続化はできない。
#[derive(Debug)]
pub struct SessionTicketStore {
    /// 実際の保存先
    inner: Arc<dyn ClientSessionStore>,
    /// 保存された TLS 1.3 チケットの累計
    tls13_tickets_received: AtomicUsize,
    /// 再開に使用された TLS 1.3 チケットの累計
    tls13_tickets_taken: AtomicUsize,
}

impl Default for SessionTicketStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTicketStore {
    /// 空のインメモリストアを作る
    pub fn new() -> Self {
        Self {
            inner: Arc::new(rustls::client::ClientSessionMemoryCache::new(256)),
            tls13_tickets_received: AtomicUsize::new(0),
            tls13_tickets_taken: AtomicUsize::new(0),
        }
    }

    /// これまでに保存された TLS 1.3 チケットの累計を返す
    ///
    /// セッション再開でチケットが取り出されても減らない。サーバーが複数の
    /// NewSessionTicket を送る場合は 1 接続で複数増えることがある。
    pub fn tls13_tickets_received(&self) -> usize {
        self.tls13_tickets_received.load(Ordering::Relaxed)
    }

    /// 再開に使用された TLS 1.3 チケットの累計を返す
    ///
    /// `take_tls13_ticket` がチケットを返した回数。別バージョンの接続で
    /// チケットが使われていないことの検証に使う。
    pub fn tls13_tickets_taken(&self) -> usize {
        self.tls13_tickets_taken.load(Ordering::Relaxed)
    }
}

impl ClientSessionStore for SessionTicketStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        // チケットのバイト列は rustls が公開していないため、保存された事実だけを
        // 数える。再開に必要な情報は inner のストアがそのまま保持する。
        self.tls13_tickets_received.fetch_add(1, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let ticket = self.inner.take_tls13_ticket(server_name);
        if ticket.is_some() {
            self.tls13_tickets_taken.fetch_add(1, Ordering::Relaxed);
        }
        ticket
    }
}

/// QUIC バージョンごとにセッションチケットストアを分離する管理型
///
/// RFC 9369 Section 5: TLS セッションチケットは発行した QUIC バージョンに
/// 固有であり、クライアントは別バージョンの接続でチケットを使用してはならない
/// (MUST)。本型はバージョンごとに独立した [`SessionTicketStore`] を保持し、
/// 接続試行時にそのバージョン専用のストアを返す。
///
/// [`crate::ClientTlsSession::with_versioned_session_store`] または
/// `ClientTlsConfig::with_versioned_session_store` に渡して使う。
#[derive(Debug)]
pub struct VersionedSessionStore {
    /// QUIC バージョン → そのバージョン専用のチケットストア
    ///
    /// 接続確立時にのみ参照する小さなマップで、保持時間も短い。チャネルで
    /// 単一所有者に集約するほどの競合が無いため `Mutex` を使う。
    stores: Mutex<HashMap<u32, Arc<SessionTicketStore>>>,
}

impl Default for VersionedSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl VersionedSessionStore {
    /// 空のバージョン分離ストアを作る
    pub fn new() -> Self {
        Self {
            stores: Mutex::new(HashMap::new()),
        }
    }

    // ストア自体は公開しない。別バージョンの rustls 設定に直接組み込めないようにする。
    pub(crate) fn store_for(&self, version: u32) -> Arc<SessionTicketStore> {
        // ロック保持中の panic で poison されても、保存済みのストアは
        // 引き続き利用できる。ここで panic すると、以後の接続試行がすべて
        // 巻き込まれるため、poison を回復して処理を継続する。
        let mut stores = self
            .stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            stores
                .entry(version)
                .or_insert_with(|| Arc::new(SessionTicketStore::new())),
        )
    }

    /// 全バージョンで保存された TLS 1.3 チケットの累計を返す
    pub fn tls13_tickets_received(&self) -> usize {
        self.stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .map(|store| store.tls13_tickets_received())
            .sum()
    }

    /// 指定したバージョンで保存された TLS 1.3 チケットの累計を返す
    pub fn tls13_tickets_received_for(&self, version: u32) -> usize {
        self.stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&version)
            .map_or(0, |store| store.tls13_tickets_received())
    }

    /// 指定したバージョンで再開のために取り出した TLS 1.3 チケットの累計を返す
    pub fn tls13_tickets_taken_for(&self, version: u32) -> usize {
        self.stores
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&version)
            .map_or(0, |store| store.tls13_tickets_taken())
    }
}

/// セッションチケットに保存するトランスポート上限
///
/// RFC 9000 Section 7.4.1 は、0-RTT を受理するサーバーが記憶した値より
/// 小さい上限を設定してはならない (MUST NOT) と定める。本型は同節が
/// 引き下げを禁じる 7 項目と、DATAGRAM を使う場合の
/// `max_datagram_frame_size` (RFC 9221 Section 3) だけを保持する。
///
/// 接続ごとに変わる接続 ID、トークン、`preferred_address` は含めない。
/// 比較はエンコード済みバイト列ではなく、デコードした値で行う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ServerTransportLimits {
    /// ピアが発行できる接続 ID 数の上限
    pub(crate) active_connection_id_limit: u64,
    /// 接続全体の受信データ量の上限
    pub(crate) initial_max_data: u64,
    /// ローカル開始の双方向ストリームの受信データ量の上限
    pub(crate) initial_max_stream_data_bidi_local: u64,
    /// リモート開始の双方向ストリームの受信データ量の上限
    pub(crate) initial_max_stream_data_bidi_remote: u64,
    /// 単方向ストリームの受信データ量の上限
    pub(crate) initial_max_stream_data_uni: u64,
    /// 同時に開ける双方向ストリーム数の上限
    pub(crate) initial_max_streams_bidi: u64,
    /// 同時に開ける単方向ストリーム数の上限
    pub(crate) initial_max_streams_uni: u64,
    /// DATAGRAM フレームの最大サイズ
    ///
    /// DATAGRAM を広告しない場合は 0 として扱う。受信できないことを
    /// 0 と同値に扱えば、0-RTT の受理判断に必要な比較が単純になる。
    pub(crate) max_datagram_frame_size: u64,
}

impl ServerTransportLimits {
    /// サーバーが広告するトランスポートパラメータから比較対象の上限を取り出す
    pub(crate) fn from_transport_params(params: &TransportParams) -> Self {
        Self {
            active_connection_id_limit: params.active_connection_id_limit,
            initial_max_data: params.initial_max_data,
            initial_max_stream_data_bidi_local: params.initial_max_stream_data_bidi_local,
            initial_max_stream_data_bidi_remote: params.initial_max_stream_data_bidi_remote,
            initial_max_stream_data_uni: params.initial_max_stream_data_uni,
            initial_max_streams_bidi: params.initial_max_streams_bidi,
            initial_max_streams_uni: params.initial_max_streams_uni,
            // RFC 9221 Section 3: パラメータを送らないことは、DATAGRAM を
            // 受信できないこと (0 と同じ) を意味する。
            max_datagram_frame_size: params.max_datagram_frame_size.unwrap_or(0),
        }
    }

    /// 保存した上限のいずれかが現在値より大きいかを返す
    ///
    /// 1 項目でも現在値より大きければ、0-RTT を受理してはならない。
    pub(crate) fn exceeds(&self, current: &Self) -> bool {
        self.active_connection_id_limit > current.active_connection_id_limit
            || self.initial_max_data > current.initial_max_data
            || self.initial_max_stream_data_bidi_local > current.initial_max_stream_data_bidi_local
            || self.initial_max_stream_data_bidi_remote
                > current.initial_max_stream_data_bidi_remote
            || self.initial_max_stream_data_uni > current.initial_max_stream_data_uni
            || self.initial_max_streams_bidi > current.initial_max_streams_bidi
            || self.initial_max_streams_uni > current.initial_max_streams_uni
            || self.max_datagram_frame_size > current.max_datagram_frame_size
    }

    /// 上限ヘッダの本体へ 8 個の u64 として書き出す
    fn encode(&self, buf: &mut Vec<u8>) {
        for value in self.values() {
            buf.extend_from_slice(&value.to_be_bytes());
        }
    }

    /// 上限ヘッダの本体から 8 個の u64 として読み出す
    fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != 8 * std::mem::size_of::<u64>() {
            return None;
        }
        let mut values = [0u64; 8];
        for (value, chunk) in values.iter_mut().zip(buf.chunks_exact(8)) {
            *value = u64::from_be_bytes(chunk.try_into().ok()?);
        }
        Some(Self {
            active_connection_id_limit: values[0],
            initial_max_data: values[1],
            initial_max_stream_data_bidi_local: values[2],
            initial_max_stream_data_bidi_remote: values[3],
            initial_max_stream_data_uni: values[4],
            initial_max_streams_bidi: values[5],
            initial_max_streams_uni: values[6],
            max_datagram_frame_size: values[7],
        })
    }

    /// ヘッダへ書き出す順序で上限を並べる
    fn values(&self) -> [u64; 8] {
        [
            self.active_connection_id_limit,
            self.initial_max_data,
            self.initial_max_stream_data_bidi_local,
            self.initial_max_stream_data_bidi_remote,
            self.initial_max_stream_data_uni,
            self.initial_max_streams_bidi,
            self.initial_max_streams_uni,
            self.max_datagram_frame_size,
        ]
    }
}

/// セッションチケットに保存された上限の照合結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerSessionLimits {
    /// チケット自体が保存されていない
    Missing,
    /// 上限ヘッダを持たない旧チケット
    ///
    /// 上限が不明なため、1-RTT の再開は許可し 0-RTT だけを拒否する。
    Unknown,
    /// 保存された上限
    Saved(ServerTransportLimits),
}

/// バージョン付きキーの前置を作る
///
/// ドメイン区切りと QUIC バージョンを前置し、TLS と QUIC、異なる QUIC
/// バージョンのチケットを相互に復元できないようにする。
fn versioned_key_prefix(version: [u8; 4]) -> Vec<u8> {
    [SERVER_TICKET_DOMAIN, &version].concat()
}

/// セッション値の先頭に上限ヘッダを付加する
fn attach_limits_header(value: &[u8], limits: ServerTransportLimits) -> Vec<u8> {
    let mut prefixed = Vec::new();
    prefixed.extend_from_slice(SERVER_SESSION_HEADER_MAGIC);
    prefixed.push(SERVER_SESSION_HEADER_VERSION);
    limits.encode(&mut prefixed);
    prefixed.extend_from_slice(value);
    prefixed
}

/// セッション値が上限ヘッダを持つかを返す
///
/// マジックと形式版の両方が一致した場合だけ真を返す。形式版が異なる値は
/// 将来の形式であり、この実装では解釈できないためヘッダとして扱わない。
fn has_limits_header(value: &[u8]) -> bool {
    value.len() >= SERVER_SESSION_HEADER_LEN
        && value.starts_with(SERVER_SESSION_HEADER_MAGIC)
        && value[SERVER_SESSION_HEADER_MAGIC.len()] == SERVER_SESSION_HEADER_VERSION
}

/// セッション値から上限ヘッダを取り除く
///
/// ヘッダを持たない旧チケットはそのまま返し、rustls が 1-RTT の PSK 再開を
/// 続けられるようにする。
fn strip_limits_header(value: &[u8]) -> &[u8] {
    if has_limits_header(value) {
        &value[SERVER_SESSION_HEADER_LEN..]
    } else {
        value
    }
}

/// セッション値の上限ヘッダを読む
fn read_limits_header(value: &[u8]) -> Option<ServerTransportLimits> {
    if !has_limits_header(value) {
        return None;
    }
    let body_start = SERVER_SESSION_HEADER_MAGIC.len() + 1;
    ServerTransportLimits::decode(&value[body_start..SERVER_SESSION_HEADER_LEN])
}

/// 発行済みチケットに保存した上限を読み出すためのハンドル
///
/// `VersionedServerSessions` と同じバージョン付きキーの前置を持ち、rustls が
/// チケットを取り出す前に保存値を読めるようにする。`take` は使わない。
/// rustls が後でチケットを取り出せなくなり、1-RTT の PSK 再開まで壊れるためである。
#[derive(Debug, Clone)]
pub(crate) struct ServerSessionStore {
    /// バージョン付きキーの前置
    key_prefix: Vec<u8>,
    /// バージョン付きキーの前置をする前の保存先
    inner: Arc<dyn StoresServerSessions>,
}

impl ServerSessionStore {
    /// ラップ前の保存先と QUIC バージョンから作る
    ///
    /// `inner` は `server_config_for_version` がラップする保存先と同じものを渡す。
    pub(crate) fn new(inner: Arc<dyn StoresServerSessions>, version: u32) -> Self {
        Self {
            key_prefix: versioned_key_prefix(version.to_be_bytes()),
            inner,
        }
    }

    /// チケットに保存された上限を返す
    ///
    /// 保存値がない場合は [`ServerSessionLimits::Missing`]、上限ヘッダを
    /// 持たない場合は [`ServerSessionLimits::Unknown`] を返す。
    pub(crate) fn saved_limits(&self, ticket: &[u8]) -> ServerSessionLimits {
        let key = [self.key_prefix.as_slice(), ticket].concat();
        let Some(value) = self.inner.get(&key) else {
            return ServerSessionLimits::Missing;
        };
        match read_limits_header(&value) {
            Some(limits) => ServerSessionLimits::Saved(limits),
            None => ServerSessionLimits::Unknown,
        }
    }
}

/// RFC 9369 Section 5 に従い、サーバーが発行するチケットを接続の QUIC バージョンに束縛する。
///
/// 呼び出し側の鍵、保存先、チケット無効化の設定は維持し、共有先でも別バージョンの
/// チケットを復元できないようにする。`limits` にはこの接続で広告する
/// トランスポート上限を渡す。復元できない場合は `None` を渡し、セッション値には
/// ヘッダを付加しない。
pub(crate) fn server_config_for_version(
    config: Arc<rustls::ServerConfig>,
    version: u32,
    limits: Option<ServerTransportLimits>,
) -> Arc<rustls::ServerConfig> {
    let mut config = (*config).clone();
    if config.session_storage.can_cache() {
        config.session_storage = Arc::new(VersionedServerSessions {
            key_prefix: versioned_key_prefix(version.to_be_bytes()),
            inner: config.session_storage,
            limits,
        });
    }
    if config.ticketer.enabled() {
        config.ticketer = Arc::new(VersionedServerTickets {
            version: version.to_be_bytes(),
            inner: config.ticketer,
        });
    }
    Arc::new(config)
}

#[derive(Debug)]
struct VersionedServerSessions {
    /// バージョン付きキーの前置 (ドメイン区切り + QUIC バージョン)
    key_prefix: Vec<u8>,
    inner: Arc<dyn StoresServerSessions>,
    /// この設定で広告する上限
    ///
    /// 復元できなかった場合は `None` とし、ヘッダを付加しない。その場合、
    /// 読み出し側は上限不明として 0-RTT だけを拒否する。
    limits: Option<ServerTransportLimits>,
}

impl VersionedServerSessions {
    /// バージョン付きキーへ変換する
    fn key(&self, key: &[u8]) -> Vec<u8> {
        [self.key_prefix.as_slice(), key].concat()
    }
}

impl StoresServerSessions for VersionedServerSessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let value = match self.limits {
            Some(limits) => attach_limits_header(&value, limits),
            None => value,
        };
        self.inner.put(self.key(&key), value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner
            .get(&self.key(key))
            .map(|value| strip_limits_header(&value).to_vec())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner
            .take(&self.key(key))
            .map(|value| strip_limits_header(&value).to_vec())
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

#[derive(Debug)]
struct VersionedServerTickets {
    version: [u8; 4],
    inner: Arc<dyn ProducesTickets>,
}

impl ProducesTickets for VersionedServerTickets {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn lifetime(&self) -> u32 {
        self.inner.lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        // バージョンも暗号化の対象にし、復号時に照合する。
        self.inner
            .encrypt(&[SERVER_TICKET_DOMAIN, &self.version, plain].concat())
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let plain = self.inner.decrypt(cipher)?;
        plain
            .strip_prefix(SERVER_TICKET_DOMAIN)?
            .strip_prefix(&self.version)
            .map(<[u8]>::to_vec)
    }
}
