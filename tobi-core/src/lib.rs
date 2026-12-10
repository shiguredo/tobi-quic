// Copyright 2026 Shiguredo Inc.
// SPDX-License-Identifier: Apache-2.0

//! QUIC の Sans I/O な共通処理
//!
//! ソケットと時刻の取得を上位層へ委ね、バイト列の解析と状態遷移だけを扱う。
//! `tobi-transport` が接続状態機械を、`tobi-quic` が非同期 API を提供し、
//! 本クレートはその共通部分を担う。
//!
//! 主要なモジュールは次のとおり。
//!
//! - `frame`: QUIC フレームのデコードとエンコード
//! - `packet`: パケットヘッダーの解析と生成
//! - `recovery`: 損失検出と輻輳制御
//! - `path`: パス検証と MTU 探索
//! - `transport_params`: トランスポートパラメータの検証
//!
//! `no_std` と `alloc` で動作し、`unsafe` を使わない。

#![no_std]
// unsafe を使わないことを crate 全体で強制する。
#![forbid(unsafe_code)]
// 本番コードでは `.unwrap()` ではなく `.expect("MESSAGE")` を使う。
// テストコードは `cfg(test)` の間だけ許可する。
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[macro_use]
extern crate alloc;

pub mod connection;
pub mod connection_id;
pub mod error;
pub mod frame;
pub mod nonce;
pub mod packet;
pub mod path;
pub mod recovery;
pub mod role;
pub mod scheduler;
pub mod stats;
pub mod time;
pub mod token;
pub mod transport_params;
pub mod varint;
