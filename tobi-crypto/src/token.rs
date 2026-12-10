// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! アドレス検証トークン (RFC 9000 Section 8.1.3)
//!
//! `tobi_core::token::TokenProvider` の aws-lc-rs 実装。
//! アドレス情報は AES-256-GCM で暗号化し、第三者に平文で見せない。
//! RFC 10069 Section 3.1.3 SHOULD: 複数の検証済みアドレスを
//! 含むトークンを発行できる。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::aead;
use tobi_core::token::TokenProvider;
use zeroize::Zeroizing;

/// トークン形式のバージョン
///
/// 先頭 1 バイトに格納し、復号前に明示比較する。AAD の固定ラベルは将来の
/// 形式分離に備えており、形式の取り違え自体は明示比較で検出する。
const FORMAT_VERSION: u8 = 1;

/// 形式バージョンの長さ (バイト)
const FORMAT_VERSION_LEN: usize = 1;

/// 形式バージョンを格納した AAD
const FORMAT_VERSION_AAD: [u8; FORMAT_VERSION_LEN] = [FORMAT_VERSION];

/// nonce の長さ (バイト)
///
/// AES-GCM の 96 ビット nonce を使う。
const NONCE_LEN: usize = 12;

/// AES-256-GCM の認証タグ長 (バイト)
const TAG_LEN: usize = 16;

/// payload の固定部の長さ (バイト)
///
/// `issued_at` (8) + QUIC バージョン (4) + アドレス個数 (1)。
const PAYLOAD_HEADER_LEN: usize = 8 + 4 + 1;

/// payload の最小長 (バイト)
///
/// 固定部 + IPv4 アドレス 1 個 (1 + 4 + 2)。
const MIN_PAYLOAD_LEN: usize = PAYLOAD_HEADER_LEN + 7;

/// トークンの最小長 (バイト)
///
/// 形式バージョン (1) + nonce (12) + payload 最小長 (20) + 認証タグ (16)。
const MIN_TOKEN_LEN: usize = FORMAT_VERSION_LEN + NONCE_LEN + MIN_PAYLOAD_LEN + TAG_LEN;

/// トークンの最大長 (バイト)
///
/// 形式バージョン (1) + nonce (12) + payload 最大長 (8 + 4 + 1 + 19 × 8 = 165)
/// + 認証タグ (16) = 194。
const MAX_TOKEN_LEN: usize = FORMAT_VERSION_LEN + NONCE_LEN + MAX_PAYLOAD_LEN + TAG_LEN;

/// payload の最大長 (バイト)
///
/// 固定部 + IPv6 アドレス `HmacTokenProvider::MAX_ADDRS` 個 (1 + 16 + 2)。
const MAX_PAYLOAD_LEN: usize = PAYLOAD_HEADER_LEN + 19 * HmacTokenProvider::MAX_ADDRS;

/// 暗号鍵導出に使う HMAC のラベル
///
/// HMAC 鍵と AES-256-GCM の鍵を分離するために固定のラベルを付ける。
const ENCRYPTION_KEY_LABEL: &[u8] = b"tobi new token encryption key v1";

/// プロバイダごとの発行数の上限
///
/// 12 バイトのランダム nonce を発行ごとに生成するため、2^32 個発行時の
/// 誕生日衝突確率は約 N(N-1)/2^97 に収まる。上限に達したら新しい発行を
/// 停止し、衝突確率の増加を抑える。鍵をローテーションする場合は新しい
/// プロバイダを作る。
const MAX_ISSUED_TOKENS: u64 = 1 << 32;

/// AES-256-GCM ベースのトークンプロバイダ (デフォルト実装)
///
/// トークン形式:
///   version (1 byte, 形式バージョン 1)
///   || nonce (12 bytes, 発行ごとにランダム生成)
///   || AES-256-GCM の暗号文と認証タグ
///
/// AES-256-GCM の AAD は形式バージョン (1 バイト) である。
///
/// 暗号化する平文 (payload) は以下で、既存のトークンと同じ形式である:
///   issued_at (8 bytes, big-endian unix seconds)
///   || version (4 bytes, big-endian QUIC バージョン)
///   || count (1 byte, アドレス個数 1..=MAX_ADDRS)
///   || addr1 || addr2 || ... || addrN
///
/// 各 `addrX` は encode_addr() によって以下の形式でエンコードされる:
///   - IPv4: マーカー(1) + IP(4) + port(2) = 7 バイト
///   - IPv6: マーカー(1) + IP(16) + port(2) = 19 バイト
///
/// AES-256-GCM の鍵は、コンストラクタへ渡された 32 バイトの HMAC 鍵から
/// HMAC-SHA256 で `ENCRYPTION_KEY_LABEL` をラベルとして導出する。HMAC 鍵と
/// 暗号鍵は分離され、導出鍵は `Zeroizing` で保持して drop 時にゼロ化する。
///
/// 検証時は形式バージョンを確認し、nonce と暗号文を分離して復号した後、
/// 有効期限、発行バージョン、アドレス個数、アドレスの一致を確認する
/// (IP のみ比較、ポートは `with_port_binding` が true のときだけ比較)。
///
/// RFC 9369 Section 5: トークンは発行した QUIC バージョンに固有であり、
/// サーバーは別バージョンのトークンを受け入れてはならない (MUST)。
pub struct HmacTokenProvider {
    /// HMAC 鍵の元バイト列
    ///
    /// 暗号鍵の導出後は使わないが、利用者が渡した鍵素材を drop 時に
    /// ゼロ化するために `Zeroizing` で保持する。読み出しは行わない。
    _key_bytes: Zeroizing<[u8; 32]>,
    /// HMAC 鍵から導出した AES-256-GCM の鍵
    ///
    /// drop 時にゼロ化する。
    encryption_key: Zeroizing<[u8; 32]>,
    /// このプロバイダが発行したトークン数
    ///
    /// nonce 衝突の確率を抑えるため、`MAX_ISSUED_TOKENS` に達したら新しい
    /// 発行を停止する。`TokenProvider` は `&self` で共有されるため、
    /// 発行数の管理には atomic を使う。
    issued_tokens: AtomicU64,
    /// トークンの有効期間 (秒)
    lifetime_secs: u64,
    /// ポート番号もトークンの検証対象にするか
    ///
    /// 既定は false。NAT リバインディングでポートが変わってもトークンを
    /// 再利用できるようにする。NAT 配下の複数クライアントでトークンが
    /// 共有される範囲を狭めたい場合は true にする。
    bind_port: bool,
}

impl std::fmt::Debug for HmacTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 鍵をログや Debug 出力へ出さない
        f.debug_struct("HmacTokenProvider")
            .field("key", &"[REDACTED]")
            .field("encryption_key", &"[REDACTED]")
            .field("lifetime_secs", &self.lifetime_secs)
            .field("bind_port", &self.bind_port)
            .finish()
    }
}

impl HmacTokenProvider {
    /// トークンに格納できるアドレス数の上限
    ///
    /// Initial パケットに載せる NEW_TOKEN のサイズ影響を抑えるため 8 個まで
    /// とする。IPv6 × 8 でも新形式の最大長は 1 + 12 + (8 + 4 + 1 + 19 × 8) + 16
    /// = 194 バイトに収まり、1,200 バイトの Initial に載せられる。
    pub const MAX_ADDRS: usize = 8;

    /// 新しい HmacTokenProvider を作成する
    ///
    /// `key_bytes` は 32 バイトの HMAC 鍵。AES-256-GCM の鍵はこの鍵から
    /// HMAC-SHA256 で導出する。`lifetime_secs` はトークンの有効期間 (秒)。
    ///
    /// このプロバイダは `MAX_ISSUED_TOKENS` 個までトークンを発行する。
    /// 上限に達すると以後の `generate_token` / `generate_token_multi` は空の
    /// `Vec` を返す。
    ///
    /// 鍵をローテーションする場合は、新しいプロバイダを作成してサーバーを
    /// 再起動するか、旧プロバイダと新プロバイダを `lifetime_secs` 以上の期間
    /// 併用する。旧鍵で発行したトークンは有効期間を過ぎると検証に失敗する。
    pub fn new(key_bytes: &[u8; 32], lifetime_secs: u64) -> Self {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key_bytes);
        // HMAC 鍵と暗号鍵を分離するため、固定ラベルを付けた HMAC で
        // AES-256-GCM の鍵を導出する。
        let derived = aws_lc_rs::hmac::sign(&key, ENCRYPTION_KEY_LABEL);
        let mut encryption_key = Zeroizing::new([0u8; 32]);
        encryption_key.copy_from_slice(derived.as_ref());
        Self {
            _key_bytes: Zeroizing::new(*key_bytes),
            encryption_key,
            issued_tokens: AtomicU64::new(0),
            lifetime_secs,
            bind_port: false,
        }
    }

    /// トークンの検証にポート番号も含める
    ///
    /// 既定では IP のみを比較する。NAT 配下の複数クライアントが同じ IP を
    /// 共有する場合、あるクライアントが取得したトークンを別のクライアントが
    /// 再利用できる。これを狭めたい場合に true を指定する。ただし NAT の
    /// ポートリバインディングでトークンが無効になる。
    pub fn with_port_binding(mut self, bind_port: bool) -> Self {
        self.bind_port = bind_port;
        self
    }

    /// 導出済みの暗号鍵から AES-256-GCM の鍵を作る
    ///
    /// 鍵長は常に 32 バイトであるため失敗しない想定だが、失敗した場合は
    /// `None` を返し、呼び出し側はトークンを発行・検証しない。
    fn aead_key(&self) -> Option<aead::LessSafeKey> {
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &*self.encryption_key).ok()?;
        Some(aead::LessSafeKey::new(key))
    }

    fn encode_addr(addr: &SocketAddr) -> Vec<u8> {
        match addr {
            SocketAddr::V4(v4) => {
                let mut buf = vec![4u8]; // v4 マーカー
                buf.extend_from_slice(&v4.ip().octets());
                buf.extend_from_slice(&v4.port().to_be_bytes());
                buf
            }
            SocketAddr::V6(v6) => {
                let mut buf = vec![6u8]; // v6 マーカー
                buf.extend_from_slice(&v6.ip().octets());
                buf.extend_from_slice(&v6.port().to_be_bytes());
                buf
            }
        }
    }

    /// 検証対象とするアドレスをトークンに格納できる形に整形する
    ///
    /// `addrs` が `MAX_ADDRS` を超える場合は末尾 (より新しい) のアドレスを残す。
    fn trim_addrs(addrs: &[SocketAddr]) -> &[SocketAddr] {
        if addrs.len() > Self::MAX_ADDRS {
            &addrs[addrs.len() - Self::MAX_ADDRS..]
        } else {
            addrs
        }
    }

    fn encode_payload(issued_at: u64, version: u32, addrs: &[SocketAddr]) -> Vec<u8> {
        let trimmed = Self::trim_addrs(addrs);
        let mut payload = Vec::new();
        payload.extend_from_slice(&issued_at.to_be_bytes());
        payload.extend_from_slice(&version.to_be_bytes());
        payload.push(trimmed.len() as u8);
        for addr in trimmed {
            payload.extend_from_slice(&Self::encode_addr(addr));
        }
        payload
    }

    /// 復号した payload を検査して、トークンが有効かどうかを返す
    ///
    /// payload の長さ、有効期限、発行バージョン、アドレス個数、アドレスの
    /// 一致を確認する。payload の長さは個数と各アドレスの長さの合計に
    /// 一致しなければならない。
    fn validate_payload(&self, payload: &[u8], client_addr: &SocketAddr, version: u32) -> bool {
        if payload.len() < MIN_PAYLOAD_LEN || payload.len() > MAX_PAYLOAD_LEN {
            return false;
        }

        // 有効期限チェック
        let issued_at = u64::from_be_bytes(
            payload[..8]
                .try_into()
                .expect("payload length is at least 8 bytes"),
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // `lifetime_secs` が u64::MAX でも debug ビルドで overflow しないようにする。
        if now > issued_at.saturating_add(self.lifetime_secs) {
            return false;
        }

        // 発行バージョン (4 バイト)。別バージョン向けのトークンは受け入れない (MUST)。
        let token_version = u32::from_be_bytes(
            payload[8..12]
                .try_into()
                .expect("payload length is at least 12 bytes"),
        );
        if token_version != version {
            return false;
        }

        // count (1 バイト)
        let count = payload[12] as usize;
        if count == 0 || count > Self::MAX_ADDRS {
            return false;
        }

        let expected = Self::encode_addr(client_addr);
        let expected_marker = expected[0];
        let expected_ip_len: usize = match expected_marker {
            4 => 4,
            6 => 16,
            _ => return false,
        };

        // アドレス列を先頭から順に走査する。一致するアドレスがあっても
        // 途中で打ち切らず、個数と長さが payload 全体に一致することを確認する。
        let mut offset = PAYLOAD_HEADER_LEN;
        let mut matched = false;
        for _ in 0..count {
            if offset >= payload.len() {
                return false;
            }
            let marker = payload[offset];
            let addr_bytes = match marker {
                4 => 7,  // 1 + 4 + 2
                6 => 19, // 1 + 16 + 2
                _ => return false,
            };
            if offset + addr_bytes > payload.len() {
                return false;
            }
            if marker == expected_marker {
                if self.bind_port {
                    // ポート番号まで含めて一致することを要求する
                    matched |= payload[offset..offset + addr_bytes] == expected[..];
                } else {
                    // IP のみ比較 (ポートは無視、NAT 環境で変わるため)
                    let ip_start = offset + 1;
                    let ip_end = ip_start + expected_ip_len;
                    matched |= payload[ip_start..ip_end] == expected[1..1 + expected_ip_len];
                }
            }
            offset += addr_bytes;
        }
        matched && offset == payload.len()
    }
}

impl TokenProvider for HmacTokenProvider {
    fn generate_token(&self, client_addr: &SocketAddr, version: u32) -> Vec<u8> {
        self.generate_token_multi(std::slice::from_ref(client_addr), version)
    }

    fn generate_token_multi(&self, client_addrs: &[SocketAddr], version: u32) -> Vec<u8> {
        if client_addrs.is_empty() {
            return Vec::new();
        }

        // プロバイダごとの発行数の上限を確認し、上限未満なら 1 個消費する。上限に
        // 達している場合は nonce を生成せず、ゼロ nonce も使わずに空を返す。
        let acquired =
            self.issued_tokens
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |issued| {
                    (issued < MAX_ISSUED_TOKENS).then_some(issued + 1)
                });
        if acquired.is_err() {
            return Vec::new();
        }

        let Some(key) = self.aead_key() else {
            return Vec::new();
        };

        // nonce は発行ごとに暗号学的乱数で生成する。乱数取得に失敗した場合は
        // ゼロ nonce を使わずに空を返し、nonce の再利用を避ける。
        let mut nonce_bytes = [0u8; NONCE_LEN];
        if aws_lc_rs::rand::fill(&mut nonce_bytes).is_err() {
            return Vec::new();
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let payload = Self::encode_payload(now, version, client_addrs);
        let mut ciphertext = payload;
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
        if key
            .seal_in_place_append_tag(nonce, aead::Aad::from(FORMAT_VERSION_AAD), &mut ciphertext)
            .is_err()
        {
            return Vec::new();
        }

        let mut token = Vec::new();
        token.push(FORMAT_VERSION);
        token.extend_from_slice(&nonce_bytes);
        token.extend_from_slice(&ciphertext);
        token
    }

    fn validate_token(&self, token: &[u8], client_addr: &SocketAddr, version: u32) -> bool {
        if token.len() < MIN_TOKEN_LEN {
            return false;
        }

        // 形式バージョン。未知のバージョンは復号せずに拒否する。
        if token[0] != FORMAT_VERSION {
            return false;
        }

        if token.len() > MAX_TOKEN_LEN {
            return false;
        }

        let nonce_bytes: [u8; NONCE_LEN] =
            match token[FORMAT_VERSION_LEN..FORMAT_VERSION_LEN + NONCE_LEN].try_into() {
                Ok(bytes) => bytes,
                Err(_) => return false,
            };
        let Some(key) = self.aead_key() else {
            return false;
        };

        // 復号後の平文はスコープ終了時にゼロ化する。復号に失敗した場合は
        // 改ざん、切り詰め、異なる鍵、未知の形式バージョンのいずれかである。
        let mut ciphertext = Zeroizing::new(token[FORMAT_VERSION_LEN + NONCE_LEN..].to_vec());
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
        let plaintext =
            match key.open_in_place(nonce, aead::Aad::from(FORMAT_VERSION_AAD), &mut ciphertext) {
                Ok(plaintext) => plaintext,
                Err(_) => return false,
            };

        self.validate_payload(plaintext, client_addr, version)
    }
}
