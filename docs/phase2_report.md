# Phase 2 実装報告：複数ファイル対応と Verified Search の堅牢化

## 1. 目的

FSPVDsse の Verified Search を複数ファイルに拡張し、以下を確認する。

- 同一 keyword に複数ファイルが登録された場合の署名集約・検証の正確性
- 検索結果の順序変更、欠落、改竄、別 keyword 混入などに対する検証失敗の確認
- 既存 FDSSE 機能の回帰がないこと

## 2. 変更ファイル一覧

### Rust クライアント（ssefs）

| ファイル | 変更理由 |
|---------|---------|
| `ssefs/src/verif/verify.rs` | BLS aggregate signature の検証を `Signature::verify` から `Signature::aggregate_verify` に修正。個別メッセージ m_i を使った正しい集約署名検証を実装。`compute_individual_messages_with_indices` を追加し、Cloud が任意の順序で結果を返しても正しい i の対応で検証可能にした。空の検索結果の扱いを明確化。 |
| `ssefs/src/verif/verify.rs`（テスト） | 必須テスト（1ファイル、2ファイル、10ファイル以上、順序変更、1件欠落、ID改変、署名改変、別keyword混入、署名テーブル欠落、再起動後検証、空結果）を追加。 |
| `ssefs/src/verif/params.rs` | `aggregate_mi` に `#[allow(dead_code)]` を付与。論文の `m = Σ m_i mod q` は監査・ログ用途で残し、実際の検証には個別メッセージを使用することを明示。 |
| `ssefs/src/server_api.rs` | `SearchResult` に `indices: Vec<u64>` フィールドを追加。 |
| `ssefs/src/myfs.rs` | 空の検索結果では検証をスキップするよう修正。`compute_individual_messages_with_indices` を使い、サーバーから返された `indices` があればそれを優先する。 |
| `ssefs/src/forward_privacy_test.rs` | `rsa` crate の API 変更に伴うコンパイルエラーを修正（`PrivateKeyParts`, `PublicKeyParts` の import 追加）。`test_client_forward_server_backward` の比較インデックスが 1 つずれていたバグを修正。 |

### Go サーバー（tests）

| ファイル | 変更理由 |
|---------|---------|
| `tests/server.go` | `SearchResult` に `Indices` を追加。`searchHandler` で各ヒットの追加順序 `i` を `indices` に含めて返すよう修正。`NewServerWithStores` を追加し、テスト用に任意の `IndexStore`/`SigStore` を注入可能にした。`statHandler` の `Blksize`/`Rdev` キャストを修正。 |
| `tests/indexstore.go` | テスト用インメモリ実装 `MemoryIndexStore` を追加。 |
| `tests/sigstore.go` | テスト用インメモリ実装 `MemorySigStore` を追加。 |
| `tests/server_test.go` | Go 側の HTTP ハンドラレベル統合テストを新規追加。1ファイル、10ファイル、署名欠落、順序変更の検証を実施。 |
| `tests/forward_privacy_server_test.go` | `TestClientForwardAndServerBackward` の比較インデックスのずれを修正。 |
| `tests/go.mod`, `tests/go.sum` | `go mod tidy` 実行により `blst` の依存が解決。 |

## 3. 主要な修正点

### 3.1 BLS Aggregate Verification の修正

Phase 1 までの実装では、集約署名に対して `Signature::verify(pk, m, σ)` を呼んでいた。これは単一メッセージ用であり、複数ファイルの場合 `H(m_1 + m_2) ≠ H(m_1) + H(m_2)` となるため検証に失敗していた。

修正後は `Signature::aggregate_verify` を使用し、各エントリの個別メッセージ `m_i` と公開鍵 `pk` のペアを渡すことで、標準の BLS 集約署名検証を正しく行う。

### 3.2 検索結果順序の対応（indices の追加）

論文では `i` は keyword に対する追加順序であり、検索結果の配列添字ではない。Cloud が結果を任意の順序で返しても、各 path_token に対応する `i` が正しければ検証できる必要がある。

そこで `SearchResult` に `indices` を追加し、サーバーは各 path_token とともに対応する `i` を返す。クライアントは `indices` を使って `m_i` を計算する。

`indices` が空の場合（旧サーバーとの互換性）は、従来どおり `path_tokens[k]` が `i = counter - k` に対応するとしてフォールバックする。

### 3.3 空の検索結果の扱い

空の検索結果に対しては集約署名が存在しないため、検証をスキップして成功扱いとする。FSPVDsse では Cloud が何も返さない場合、検証対象がないものとして受理する。

### 3.4 既存 FDSSE テストのバグ修正

`test_client_forward_server_backward`（Rust/Go 両方）では、backward して `forward_states[i]` と比較していたが、`forward_states[i] = ST_{i+1}` なので、backward 1 ステップで得られる `ST_i` と比較すべきだった。インデックスを 1 つずらして修正した。

## 4. テスト結果

### Rust ユニットテスト

```bash
cd /var/share-file/Documents/kenkyuu/LinuxFUSE/ssefs
cargo test --bin ssefs
```

結果：

```
running 26 tests
...
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

FSPVDsse 関連の 11 テストはすべてパスした。

### Go サーバーテスト

```bash
cd /var/share-file/Documents/kenkyuu/LinuxFUSE/tests
go test ./...
```

結果：

```
ok  	tests	2.767s
```

`server_test.go` では以下を検証した。

- `TestSearchSingleEntry`: 1 エントリの検索・集約署名検証
- `TestSearchMultipleEntries`: 10 エントリの集約署名検証
- `TestSearchMissingSignature`: 署名テーブル欠落時に aggregate_signature が空になる
- `TestSearchReversedOrder`: 返却順を入れ替えても indices が正しく返され検証可能

## 5. 論文との整合性・実装上の仮定

### 5.1 整合性

- 文書ID `id_i`、追加順序 `i`、署名位置 `pos_i = F(tag_w, id_i || i)`、署名 `σ_i = Sign(sk, m_i)`、メッセージ `m_i = id_i * r_i mod q`、乱数 `r_i = R(s_w || i)` は論文の定義に従っている。
- BLS 署名の集約は `blst` ライブラリの `AggregateSignature::aggregate`（Rust）/ `P2Aggregate.Aggregate`（Go）を使用し、署名点の加算を正しく実装している。
- 検証は `Signature::aggregate_verify`（Rust）/ `P2Affine.AggregateVerify`（Go）を使用し、集約署名と個別メッセージの対応を検証している。

### 5.2 実装上の仮定・未対応事項

- **集約メッセージ `m = Σ m_i mod q`**: 論文では Auditor が `m` を使って検証する記述があるが、標準の BLS では `H(m_1 + m_2) ≠ H(m_1) + H(m_2)` となるため、実際の検証には個別メッセージ `m_i` を使用している。`compute_m` / `aggregate_mi` は監査・ログ用途で残しているが、現状の検証パスでは使用していない。論文が独自の homomorphic hash-to-curve を仮定している場合は、その実装が必要。
- **既存ファイル（署名なし）**: Phase 1 以前に作成されたファイルには FSPVDsse 署名が付与されていない。これらが含まれるディレクトリを検索すると、集約署名が不完全となり検証に失敗する。新規作成されたファイルのみが正常に検証される。これは仕様通り（署名欠落は検証失敗）だが、ユーザーには「新規ファイルでテストする」ことを推奨する。
- **削除・rename**: Phase 2 の範囲外として対象外とする。Phase 3 で拡張予定。
- **FDSSE 削除用の二重運用**: 対象外。

## 6. Phase 3 に進む前の残課題

1. **削除処理への対応**: ファイル削除時に署名テーブルから対応する署名を削除・無効化し、削除後の検索結果で検証が正しく失敗することを確認する。
2. **rename 処理への対応**: `rename` 時に新しい keyword に対して署名を生成し、旧署名を無効化する。検索結果が整合的であることを確認する。
3. **既存署名なしファイルの移行（必要に応じて）**: 既存ファイルに対しても FSPVDsse 署名を付与する仕組みを検討する。ただし、これは FDSSE の更新履歴と整合させる必要があり、慎重に設計する。
4. **Auditor 検証の完全対応**: 論文の `m = Σ m_i mod q` を使った検証を、標準の BLS で正しく実装する方法（pairing レベルでの検証）を検討する。必要に応じて `blst` の Pairing API を直接使用する。
5. **統合テストの自動化**: FUSE マウントを含む end-to-end の自動テストスクリプトを整備し、実際のファイル作成→検索→検証の流れを CI で実行できるようにする。
6. **パフォーマンス測定**: 複数ファイル時のサーバー側集約署名生成とクライアント側検証のオーバーヘッドを計測する。
