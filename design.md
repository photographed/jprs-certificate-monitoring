# JPRSサーバー証明書 失効インシデント 検知・監視 設計

作成日: 2026-12-14
対象インシデント: JPRSサーバー証明書発行サービス 証明書シリアル番号問題による一斉失効
失効実施: **2026-12-19（土）0:00**（本日から残り5日）

---

## 1. インシデント要約と「検知」の定義

STS社（セコムトラストシステムズ）の IA が生成した証明書シリアル番号が CA/Browser Forum BR 要件を満たさず、対象証明書が **2026-12-19 に一斉失効** する。

重要なのは、これは **有効期限切れ（expiry）ではなく失効（revocation）** であること。
→ 一般的な「SSL有効期限監視」では事前に引っかからない。別の判定軸が要る。

### 失効対象の判定条件（AND）

| # | 条件 | 取得方法 |
|---|------|----------|
| 1 | 発行者が JPRS / セコムトラストシステムズ の IA | TLS証明書の `issuer`（CN/O）を確認 |
| 2 | 発行日時 `notBefore` が **2026-11-05 23:00 JST より前** | TLS証明書の `valid_from` を JST比較 |
| 3 | まだ有効期間内（未失効・未期限切れ） | `valid_to` と現在時刻、OCSP/CRL |

### 補足: 自動更新される顧客は除外してよい

- ACME対応版 + **ARI対応クライアント** 利用中 → JPRSのARI通知で自動更新される
- **危ないのは「従来版」または「ACMEだがARI非対応クライアント」の顧客**
- スキャナの価値 = この「自動更新されない対象」を能動的に炙り出すこと

---

## 2. 検知の2フェーズ

| フェーズ | 期間 | 見る対象 | 目的 |
|---------|------|---------|------|
| Phase A: 事前検知 | 今〜12/19 0:00 | issuer + notBefore で「対象証明書か」を能動判定 | 入れ替え漏れの顧客を先回りで洗い出す（本命） |
| Phase B: 障害検知 | 12/19 0:00〜 | OCSP=revoked / TLSハンドシェイク失敗 / 証明書エラー | 実際に壊れたサイトを即時検知 |

Phase A は「まだ壊れていないが壊れる予定」を見る → 標準ツールでは不可、カスタム判定が必須。
Phase B は「壊れた」を見る → New Relic 標準の証明書/HTTPチェックでも検知可能。

---

## 3. 全体アーキテクチャ（推奨: ハイブリッド）

```
┌────────────────────┐     判定結果(Event)     ┌──────────────────────┐
│  証明書スキャナ      │ ───────────────────▶ │     New Relic         │
│  (Node.js / 定期実行)│   Event API / Metric API │  - NRDB(カスタムEvent) │
│                     │                        │  - ダッシュボード       │
│  入力: 顧客ドメイン一覧│                        │  - NRQLアラート        │
│  処理: TLS取得→判定   │                        └──────────┬───────────┘
│  (issuer/notBefore/  │                                   │ 通知
│   OCSP)             │                        ┌──────────▼───────────┐
└────────────────────┘                        │ Slack / メール / PagerDuty│
                                               └──────────────────────┘

補完: 重要な少数ドメインは New Relic Synthetic モニターでも常時監視（Phase B の保険）
```

### なぜこの分離か
- 判定ロジック（TLS生取得・JST日時比較・OCSP問い合わせ）は New Relic 標準機能では表現しきれない → 外部スキャナに持たせる
- New Relic は「蓄積・可視化・通知」に専念 → 得意分野
- スキャナ単体でも即日、顧客への一次案内に使える（New Relic なしでも価値がある）

---

## 4. 証明書スキャナ 設計

### 入力
- 顧客ドメイン一覧（CSV等）: `domain, port(既定443), customer_id, 契約種別(従来版/ACME), 備考`
- ※ドメイン一覧が手元にあるかが前提。なければサンプルで開始。

### 処理フロー（1ドメインあたり）
1. `tls.connect(host, port, { servername: host })` で接続
2. `socket.getPeerCertificate(true)` で証明書チェーン取得
3. 判定:
   - issuer が JPRS/セコムIA か（文字列マッチ。実際の issuer CN/O はサンプル取得して確定させる）
   - `valid_from` を JST に変換し `2026-11-05 23:00 JST` と比較
   - `valid_to` と現在時刻で有効期間内か
4. （任意）OCSP 問い合わせで revoked か確認（Phase B用）
5. 判定結果を1レコードに整形

### 出力レコード（スキーマ）
```
domain, port, issuer_o, issuer_cn, serial,
valid_from(ISO,JST), valid_to(ISO,JST),
affected(bool),              # 条件1&2&3を満たすか
hours_until_revocation,      # 12/19 0:00までの残り時間
ocsp_status(good/revoked/unknown/-),
tls_error(接続/ハンドシェイク失敗時),
customer_id, checked_at
```

### 実装上の注意
- 名前ベースバーチャルホスト対策で **SNI（servername）必須**
- タイムアウト・リトライを設定（1ドメインが詰まって全体が止まらないように）
- 並列数を絞る（相手サイトへの礼儀・レート）
- JST 固定で日時比較（サーバのTZに依存させない）
- issuer 判定は「サンプル証明書で実際の issuer 文字列を確認してから」確定する（憶測でマッチさせない）
- OCSP は失効前は good が返るので Phase A では issuer+notBefore 判定が主、OCSP は Phase B の確証用

---

## 5. New Relic 設計

### 5-1. カスタムイベント（Event API）
- イベントタイプ: `CertRevocationRisk`
- 属性: スキャナ出力レコードと同じ（`affected`, `hours_until_revocation`, `ocsp_status`, `customer_id` 等）
- スキャナが定期実行のたびに全ドメイン分を投入（最新状態を上書きで追える）

### 5-2. ダッシュボード（例）
- 影響ありドメイン数（`SELECT uniqueCount(domain) FROM CertRevocationRisk WHERE affected = true SINCE 1 hour ago`）
- 影響あり一覧テーブル（domain, customer_id, valid_from, hours_until_revocation）
- 契約種別別の内訳（従来版が要注意）
- Phase B: `ocsp_status = 'revoked'` / `tls_error IS NOT NULL` の件数推移

### 5-3. NRQLアラート
- Phase A: `affected=true` のドメインが1件以上 → 入れ替え未完として通知
- 期限接近: `hours_until_revocation < 48` かつ `affected=true` → エスカレーション
- Phase B: `ocsp_status='revoked'` or `tls_error` 検知 → 即時障害通知

### 5-4. 標準 Synthetic モニター（補完）
- 重要顧客の少数ドメインに「証明書チェック」「HTTP(S)」モニターを設定
- 失効後の実エラー（証明書エラーでHTTP失敗）を Phase B の保険として拾う
- スクリプト型モニター（Node.js）なら issuer/notBefore 判定も載せられるが、多数ドメインは外部スキャナの方が管理しやすい

---

## 6. 顧客向け運用フロー（想定）

1. スキャナで全顧客ドメインを巡回 → 影響あり一覧を抽出
2. ダッシュボードで影響あり件数・顧客を把握
3. 影響ありの顧客に個別案内（証明書入れ替え依頼、JPRSの手順へ誘導）
   - 特に「従来版」「ACMEだがARI非対応」の顧客を優先
4. 入れ替え完了後、スキャナ再実行で `affected=false` に落ちたことを確認（クローズ条件）
5. 12/19 0:00 以降は Phase B で revoked/エラーを監視、取りこぼし顧客を即救済

---

## 7. 制約・前提・未確定事項

- [ ] 顧客ドメイン一覧の有無（スキャナ入力）
- [x] セコムIA / JPRS の **実際の issuer 文字列**（CN/O）→ 確定済み（2026-12-14, JPRS公開の中間CA証明書 subject より）
  - `issuer.O = "Japan Registry Services Co., Ltd."`
  - `issuer.CN` = `JPRS Domain Validation Authority - G4` / `JPRS Organization Validation Authority - G4` / `JPRS DV RSA CA 2024 G1` / `JPRS OV RSA CA 2024 G1`
  - ルート（SECOM Trust Systems）はリーフの issuer には現れないため判定に使わない
- [ ] New Relic のアカウント種別・Event API / Synthetic 利用可否
- [ ] OCSP 判定を Phase A から入れるか（失効前は good のため必須ではない）
- [ ] 通知先（Slack / メール / PagerDuty 等）
- [ ] スキャナの実行基盤（cron / コンテナ / Lambda 等）と実行間隔

---

## 8. 実装ロードマップ（残り5日想定・実装する場合）

| 優先 | 項目 | 目的 |
|------|------|------|
| P0 | スキャナ本体（issuer+notBefore判定、一覧出力） | 即日、影響顧客の洗い出し |
| P0 | issuer文字列の確定（サンプル取得） | 誤判定防止 |
| P1 | New Relic Event API 投入＋ダッシュボード | 可視化・共有 |
| P1 | NRQLアラート（affected>0 / 期限接近） | 入れ替え漏れ通知 |
| P2 | OCSP判定・Phase B監視 | 失効後の実障害検知（実装済み: `--ocsp`、純NodeでRFC6960） |
| P2 | Synthetic モニター（重要ドメイン） | 保険 |

---

## 9. まとめ

- 今回は「失効」なので **issuer + 発行日時（2026-11-05 23:00 JST より前）** で判定する独自ロジックが核。
- New Relic は単体で事前検知はできないが、**外部スキャナ → Event API → ダッシュボード/アラート** のハイブリッドで「顧客向けの先回り検知」が十分作れる。
- 最速で効くのは **スキャナ単体**。それを New Relic に載せれば継続監視＋失効後の障害検知まで一本化できる。
