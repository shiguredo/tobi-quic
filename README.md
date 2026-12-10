# tobi-quic

[![crates.io](https://img.shields.io/crates/v/tobi_quic.svg)](https://crates.io/crates/tobi_quic)
[![docs.rs](https://docs.rs/tobi_quic/badge.svg)](https://docs.rs/tobi_quic)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Discord](https://img.shields.io/badge/Discord-%235865F2.svg?logo=discord&logoColor=white)](https://discord.gg/shiguredo)

## 概要

tobi-quic は、Multipath QUIC (RFC 10069) に対応した Rust 製の QUIC ライブラリです。クライアントとしての利用が主な用途です。プロトコルエンジンは Sans I/O で実装し、ネットワーク I/O には [Tokio](https://tokio.rs/) を利用します。

## 特徴

- [QUIC](https://www.rfc-editor.org/rfc/rfc9000) のクライアントとサーバーに対応し、双方向ストリーム、単方向ストリーム、[DATAGRAM 拡張](https://www.rfc-editor.org/rfc/rfc9221) を利用可能
- [Multipath QUIC](https://www.rfc-editor.org/rfc/rfc10069) により 1 つの接続で複数のネットワークパスを利用
  - パスを切り替えて接続を維持し、複数のパスで同時に送信できます
  - 送信パスの選択に、tobi-quic が実装する MinRtt、MinCompletionTime、BlestLike、RoundRobin、RateAware、WeightedRoundRobin、WeightedRoundRobinDeliveryRate、Blest、Redundant の[スケジューラー](https://www.rfc-editor.org/rfc/rfc10069.html#section-5.5)を利用可能
  - ネットワークインターフェースの変化に応じたパスの管理に対応
  - パスごとに輻輳制御、損失検出、往復時間の推定を実施
- [セッション再開と 0-RTT](https://www.rfc-editor.org/rfc/rfc9001) により、再接続時にハンドシェイクの完了を待たずにデータを送信可能
- 輻輳制御に [NewReno](https://www.rfc-editor.org/rfc/rfc9002)、[CUBIC](https://www.rfc-editor.org/rfc/rfc9438)、[CUBACK](https://www.ietf.org/archive/id/draft-kazuho-ccwg-cuback-01.txt)、[BBRv2](https://datatracker.ietf.org/doc/draft-cardwell-iccrg-bbr-congestion-control/)、[BBRv3](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/)、[LIA](https://www.rfc-editor.org/rfc/rfc6356)、BALM を選択可能
  - BALM は BBR with Anchor-based Limits for Multipath の略称で、時雨堂独自の Multipath QUIC 向け結合輻輳制御
  - CUBACK、BBRv2、BBRv3 は Internet-Draft に基づく実装であり、仕様が変更される可能性があります
- [qlog](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) の出力と接続ごと、パスごとの統計の取得に対応
- [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114) と [WebTransport over HTTP/3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/) のクライアント / サーバー結線を提供

### 相互接続試験

QUIC、HTTP/3、WebTransport の相互接続試験を [Interop Test Runner](https://github.com/quic-interop/quic-interop-runner) で実施しています。Multipath QUIC (RFC 10069) は Runner の標準の試験区分にないため、独自に TESTCASE と合否判定を追加しています。

対向実装と TESTCASE ごとの結果は [tobi-quic の相互接続試験結果](https://tobi-quic-interop.shiguredo.app/) に掲載しています。

## 動作環境

- Rust 1.95 以降 (MSRV)
- Linux
- macOS
- iOS / iPadOS 18.0 以降 (arm64)
- Android (arm64、API レベル 24 以上)
- Windows x64 (MSVC)
  - Multipath QUIC は利用できない
  - デュアルスタック待ち受け、ネットワーク監視、サーバーの `preferred_address`、`SO_REUSEPORT` は利用できない

iOS / iPadOS と Android は arm64 のビルドを確認しており、複数パスを確立した状態での通信は未確認です。

`tobi_core` と `tobi_qlog` は `no_std` + `alloc` に対応しています。

## クレート一覧

| クレート | 説明 |
| --- | --- |
| `tobi_quic` | QUIC の公開 API |
| `tobi_http3` | HTTP/3 のクライアント / サーバー結線と共通 I/O |
| `tobi_webtransport` | WebTransport over HTTP/3 のクライアント / サーバー結線 |
| `tobi_platform` | Tokio によるネットワーク I/O |
| `tobi_transport` | Sans I/O の QUIC プロトコルエンジン |
| `tobi_core` | Sans I/O のフレーム、パケット、輻輳制御など (no_std + alloc) |
| `tobi_crypto` | パケット保護とトークンの処理 |
| `tobi_rustls` | rustls による TLS 統合 |
| `tobi_qlog` | Sans I/O の qlog 型とシリアライズ (no_std + alloc) |

`tobi_webtransport` は `tobi_http3` に依存し、HTTP/3 の制御ストリーム、QPACK ストリーム、QUIC I/O を共有します。どちらも Sans I/O の HTTP/3 / QPACK 実装である [shiguredo/http3-rs](https://github.com/shiguredo/http3-rs) を利用しています。

## インストール

```console
cargo add tobi_quic
cargo add tokio --features macros,rt-multi-thread,io-util,time
cargo add rustls@0.23 --no-default-features --features aws_lc_rs,std
```

`rustls` は `tobi_quic` が依存するバージョンと揃えてください。`cargo tree -d` で重複がないことを確認できます。

HTTP/3 と WebTransport を使う場合は、`tobi_http3` / `tobi_webtransport` と `shiguredo_http3` も追加します。`shiguredo_http3` は `tobi_http3` が依存する版と同じ版を指定してください。0-RTT のセッションチケットを保持する場合は `tobi_rustls` も追加します。

## 使い方

### クライアント

クライアントを起動し、接続先との双方向ストリームで通信します。

```rust
use std::sync::Arc;
use tobi_quic::{Client, ClientTlsConfig, Connect, IoConfig};

// サーバーと同じ ALPN を設定した rustls の ClientConfig を渡す
let client_tls = ClientTlsConfig::new(Arc::new(client_rustls));
let client = Client::builder()
    .with_tls(client_tls)
    .with_io(IoConfig::new("0.0.0.0:0".parse()?))
    .start()?;

// 接続先アドレスと証明書の検証に使うサーバー名を指定する
let connect = Connect::new("127.0.0.1:4433".parse()?, "localhost");
let conn = client.connect(connect).await?;

// 双方向ストリームを開き、データを送信して送信側を終了する
let (mut send, mut recv) = conn.open_bidirectional_stream_split().await?;
tokio::io::AsyncWriteExt::write_all(&mut send, b"hello").await?;
send.finish().await?;

// 受信結果の len は読み取ったバイト数、fin は最終サイズまで到達して
// 未読データが無いことを表す
let mut buf = [0u8; 1024];
let read = recv.receive(&mut buf).await?;
```

既定では接続の操作中に受信とタイマーを処理します。操作していない間も接続を進める場合は、background driver (`enable_background_driver`) を有効にします。

```rust
// アプリケーションが接続を操作していない間も受信とタイマーを処理する
conn.enable_background_driver().await?;
```

### サーバー

サーバーを起動し、接続と双方向ストリームを受け入れます。

```rust
use std::sync::Arc;
use tobi_quic::{IoConfig, Server, ServerTlsConfig};

// 証明書とクライアントと同じ ALPN を設定した rustls の ServerConfig を渡す
let server_tls = ServerTlsConfig::new(Arc::new(server_rustls));
let mut server = Server::builder()
    .with_tls(server_tls)
    .with_io(IoConfig::new("127.0.0.1:4433".parse()?))
    .start()?;

// 接続ごとにタスクを起動してストリームを受け入れる
loop {
    let conn = server.accept().await?;
    tokio::spawn(async move {
        if let Ok((mut send, mut recv)) = conn.accept_bidirectional_stream_split().await {
            // ストリームの読み書き
        }
    });
}
```

### Reliable Stream Reset

Reliable Stream Reset (部分信頼性付きストリームリセット) は、ストリームの先頭から指定した範囲の配送を保証してストリームをリセットする拡張です。受信側が対応を通知している必要があります。

```rust
use tokio::io::AsyncWriteExt;

// 受信側で tobi_quic::core::connection::ConnectionConfig の
// transport_params.reset_stream_at を有効にする
// 送信側はピアの対応を確認してからストリームを開く
if conn.peer_supports_reset_stream_at().await {
    let mut send = conn.open_send_stream().await?;
    send.write_all(b"header").await?;
    send.write_all(b"body").await?;
    // 先頭の 6 バイトの配送を保証してエラーコード 0x42 でリセットする
    send.reset_stream_at(0x42, 6).await?;
}
```

受信側は保証されたデータを読み切った後にリセットを受け取ります。

### Multipath

Multipath QUIC (RFC 10069) は、1 つの接続で複数のネットワークパスを利用する拡張です。既定で有効になり、両端が対応している場合はクライアントから追加パスを開けます。

```rust
use tobi_quic::NewPath;

// ローカルアドレスと接続先を指定して追加パスの検証を開始する
let path = conn
    .open_path(NewPath::with_addrs(local_addr, remote_addr))
    .await?;
// accept_path_event で PathEvent::Validated または ValidationFailed を確認する
```

追加パスの検証は非同期に行われます。既定の MinRtt スケジューラーは RTT が最短のパスを選び、設定によって複数のパスを同時に利用できます。

### 0-RTT

0-RTT は、以前の接続で受け取ったセッションチケットを使い、再接続時にハンドシェイクの完了を待たずにデータを送る機能です。送信する操作は、繰り返し実行されても問題のないものにしてください。セッションチケットの保持には `tobi_rustls` の `SessionTicketStore` を使います。初回接続からの全体の手順は [skills/tobi-quic/SKILL.md](skills/tobi-quic/SKILL.md) を参照してください。

```rust
use tobi_quic::Connect;
use tokio::io::AsyncWriteExt;

// クライアントの rustls 設定で enable_early_data を有効にし、
// ClientTlsConfig::with_session_store に SessionTicketStore を渡しておく
// 初回接続でピアの transport parameter を保存し、再接続でも同じ
// セッションチケットストアを使う。peer_transport_params() は
// Option<TransportParams> を返すため、未完了ならエラーにする
let connect = Connect::new(remote_addr, "localhost")
    .with_early_peer_params(previous_peer_params);
let conn = client.connect_early(connect).await?;

// ハンドシェイク中にストリームを開いてデータを送る
let mut send = conn.open_send_stream().await?;
send.write_all(b"request").await?;
send.finish().await?;
```

0-RTT の受理にはサーバー側の設定も必要です。0-RTT を有効にしたサーバーは、リプレイフィルターと `reset_stream_at` の広告が必須です。

```rust
use std::sync::Arc;
use std::time::Duration;
use tobi_quic::core::connection::ConnectionConfig;
use tobi_quic::token::TimeWindowReplayFilter;
use tobi_quic::{IoConfig, Server, ServerTlsConfig};

// 0-RTT を有効にする場合、QUIC のサーバーは max_early_data_size に 0xffffffff を設定する (0 は 0-RTT を無効にする)
server_rustls.max_early_data_size = u32::MAX;
let server_tls = ServerTlsConfig::new(Arc::new(server_rustls))
    .with_replay_filter(Arc::new(TimeWindowReplayFilter::new(Duration::from_secs(60))));

// 0-RTT データを受理するサーバーは再開接続でも reset_stream_at を広告する
let mut transport = ConnectionConfig::default();
// Windows は Multipath QUIC に対応していないため広告しない
if cfg!(windows) {
    transport.transport_params.initial_max_path_id = None;
}
transport.transport_params.reset_stream_at = true;

let mut server = Server::builder()
    .with_tls(server_tls)
    .with_io(IoConfig::new("127.0.0.1:4433".parse()?))
    .with_transport(transport)
    .start()?;
```

### qlog と統計

接続全体とパスごとの統計を取得できます。qlog は既定で無効です。qlog を出力するには、接続ごとに writer を作る実装を用意して、クライアントまたはサーバーのビルダーに設定します。

```rust
// Multipath QUIC: パスごとの統計
for path in conn.paths().await {
    println!("path {}: sent {}", path.handle.id(), path.stats.sent_packets);
}

// QUIC: 接続全体の統計
let stats = conn.stats().await;
println!("sent {} packets, lost {}", stats.sent_packets, stats.lost_packets);
```

qlog の出力方法は QUIC と Multipath QUIC で同じです。Multipath QUIC では 1-RTT パケットとパス単位のイベントに `path_id` が付き、QUIC では付きません。JSON-SEQ 形式で書き出せます。qlog には接続 ID やフレーム内容などの機微な情報が含まれるため、出力先と取り扱いに注意してください。

## 対応仕様

| 仕様 | 内容 |
| --- | --- |
| [RFC 6356](https://www.rfc-editor.org/rfc/rfc6356) | LIA によるマルチパス結合輻輳制御 |
| [RFC 7464](https://www.rfc-editor.org/rfc/rfc7464) | JSON-SEQ (qlog の出力形式) |
| [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899) | DPLPMTUD |
| [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) | QUIC トランスポートプロトコル |
| [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) | QUIC の TLS 1.3 統合 |
| [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002) | 損失検出と輻輳制御 |
| [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) | HTTP/3。外部クレートの `shiguredo_http3` が提供し、`tobi_http3` が QUIC へ結線する |
| [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) | QPACK。`shiguredo_http3` が提供する |
| [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221) | QUIC DATAGRAM 拡張 |
| [RFC 9287](https://www.rfc-editor.org/rfc/rfc9287) | Greasing the QUIC Bit |
| [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297) | HTTP Datagrams と Capsule Protocol。WebTransport over HTTP/3 の基盤 |
| [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368) | Compatible Version Negotiation for QUIC |
| [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369) | QUIC Version 2 |
| [RFC 9406](https://www.rfc-editor.org/rfc/rfc9406) | HyStart++ |
| [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438) | CUBIC |
| [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069) | Multipath QUIC 拡張 |
| [draft-ietf-webtrans-http3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/) | WebTransport over HTTP/3 (draft-02 / 07 / 14 / 15 / 16 / 17) |
| [draft-ietf-quic-ack-frequency-14](https://datatracker.ietf.org/doc/draft-ietf-quic-ack-frequency/) | ACK Frequency 拡張 |
| [draft-ietf-quic-reliable-stream-reset-11](https://datatracker.ietf.org/doc/draft-ietf-quic-reliable-stream-reset/) | 部分信頼性付きストリームリセット |
| [draft-ietf-quic-receive-ts-03](https://datatracker.ietf.org/doc/draft-ietf-quic-receive-ts/) | Receive Timestamps 拡張 |
| [draft-ietf-quic-address-discovery-01](https://datatracker.ietf.org/doc/draft-ietf-quic-address-discovery/) | Address Discovery 拡張 |
| [draft-ietf-quic-qlog-main-schema-15](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-main-schema/) | qlog メインスキーマ |
| [draft-ietf-quic-qlog-quic-events-14](https://datatracker.ietf.org/doc/draft-ietf-quic-qlog-quic-events/) | qlog QUIC イベント定義 |
| [draft-huitema-quic-qlog-multipath-00](https://datatracker.ietf.org/doc/draft-huitema-quic-qlog-multipath/) | qlog の Multipath 拡張 |
| [draft-cardwell-iccrg-bbr-congestion-control-02](https://datatracker.ietf.org/doc/draft-cardwell-iccrg-bbr-congestion-control/) | BBRv2 |
| [draft-ietf-ccwg-bbr-07](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/) | BBRv3 |
| [draft-kazuho-ccwg-cuback-01](https://www.ietf.org/archive/id/draft-kazuho-ccwg-cuback-01.txt) | CUBACK |

Internet-Draft に基づく項目は、仕様の変更に追随して実装を更新します。

## テストコードについて

ユニットテスト、プロパティベースドテスト、ファジング、相互接続テストのコードは公開していません。公開リポジトリ `shiguredo/tobi-quic` と crates.io の `.crate` のどちらにも、テスト本体とテスト用モジュールの宣言は含まれません。これらのコードは有償で提供しています。購入を検討する場合は、[時雨堂](https://shiguredo.jp) のウェブサイトに記載のメールアドレスまでお問い合わせください。

## ライセンス

Apache License 2.0

```text
Copyright 2026 Shiguredo Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```
