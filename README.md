# jprs-certificate-monitoring

JPRS／セコムトラストシステムズ のサーバー証明書シリアル番号インシデント（**2026-12-19 一斉失効**）で、**失効対象の証明書を使っている顧客ドメインを先回りで洗い出す**ためのスキャナです。

- 失効対象の判定: **発行者が JPRS/セコムIA** かつ **発行日時(`notBefore`)が 2026-11-05 23:00 JST より前** かつ **現在有効**
- Node.js 組み込みモジュールのみ（**依存パッケージなし**）。`npm install` 不要。
- そのまま顧客向けの一次案内に使え、New Relic に投入すればダッシュボード／アラート化できます。
- 背景と全体設計は [design.md](design.md) を参照。

> ⚠️ これは「有効期限切れ」ではなく「失効（revocation）」の検知です。一般的なSSL期限監視では事前に引っかからないため、issuer と発行日時で判定します。

## 必要環境

- Node.js 16 以上（開発確認は v24）

## 使い方

ドメインを直接指定:

```bash
node src/scan.js example.jp www.example.co.jp
```

一覧ファイルから（CSV/テキスト）:

```bash
node src/scan.js -i domains.csv --json out.json --csv out.csv
```

影響ありのみ表示:

```bash
node src/scan.js -i domains.csv --affected-only
```

ヘルプ:

```bash
node src/scan.js -h
```

### オプション

| オプション | 説明 | 既定 |
|---|---|---|
| `-i, --input <file>` | ドメイン一覧ファイル（CSV/テキスト） | - |
| `--concurrency <n>` | 同時接続数 | 10 |
| `--timeout <ms>` | 1接続のタイムアウト | 8000 |
| `--json <file>` | 結果を JSON 出力 | - |
| `--csv <file>` | 結果を CSV 出力 | - |
| `--affected-only` | 影響あり/失効済みのみ標準出力に表示 | off |
| `--ocsp` | OCSPで失効状態(good/revoked/unknown)を確認 | off |
| `--send-newrelic` | 結果を New Relic Event API に投入 | off |

引数で渡したドメインと `--input` の内容は両方チェックされます。

## 入力ファイル形式

列は `domain,port,customer_id,plan,note`。`port` は省略可（既定 443）、`#` 始まりの行と空行は無視、先頭の `domain,...` ヘッダ行は任意です。サンプルは [domains.example.csv](domains.example.csv)。

```csv
example.jp,443,CUST-001,従来版,
www.example.co.jp,,CUST-002,ACME(ARI非対応),優先対応
```

## 出力

標準出力に判定サマリ（`[失効対象]` / `[対象外]` / `[エラー]`）、`--json` / `--csv` でレコードを保存します。主なフィールド:

| フィールド | 意味 |
|---|---|
| `domain`, `port`, `customer_id`, `plan` | 入力 |
| `status` | `affected` / `ok` / `error` |
| `status` | `affected`(失効対象) / `revoked`(失効済み) / `ok` / `error` |
| `affected` | 失効対象なら `true` |
| `issuer_o`, `issuer_cn` | 証明書の発行者 |
| `serial` | シリアル番号 |
| `valid_from`, `valid_to` | 有効期間（JST） |
| `hours_until_revocation` | 失効(2026-12-19 0:00 JST)までの残り時間 |
| `ocsp_status` | `--ocsp`時: `good` / `revoked` / `unknown` |
| `ocsp_revocation_time`, `ocsp_revocation_reason` | 失効済みの場合の失効日時・理由 |
| `tls_authorized`, `tls_error` | TLS検証結果・接続エラー |
| `reason` | 判定理由 |

失効対象が1件以上あってもプロセスは正常終了します（CSV/JSONで一覧を確認してください）。

## New Relic 連携

結果を Event API に投入してダッシュボード／NRQLアラート化できます（イベントタイプ `CertRevocationRisk`）。

```bash
export NEW_RELIC_ACCOUNT_ID=xxxxxxx
export NEW_RELIC_INSERT_KEY=NRII-xxxxxxxx
export NEW_RELIC_REGION=us        # or eu
node src/scan.js -i domains.csv --send-newrelic
```

NRQL 例:

```sql
-- 影響ありドメイン数
SELECT uniqueCount(domain) FROM CertRevocationRisk WHERE affected = true SINCE 1 hour ago
-- 影響あり一覧
SELECT latest(customerId), latest(validFrom), latest(hoursUntilRevocation)
FROM CertRevocationRisk WHERE affected = true FACET domain SINCE 1 day ago
```

アラート例: `SELECT uniqueCount(domain) FROM CertRevocationRisk WHERE affected = true` が 0 より大きいとき通知。

## OCSP 失効確認（Phase B）

`--ocsp` を付けると、証明書の AIA に記載された OCSP レスポンダへ直接問い合わせ、実際の失効状態を確認します。**失効実施後（2026-12-19〜）の実失効検知**に有効です。

```bash
node src/scan.js -i domains.csv --ocsp --json out.json
```

- 発行者証明書は TLS ハンドシェイクのチェーンから取得するため、別途用意は不要です。
- 結果は `ocsp_status` に `good` / `revoked` / `unknown` で入ります。`revoked` の場合は `status=revoked` となり `ocsp_revocation_time` / `ocsp_revocation_reason` も記録します。
- OCSP リクエスト生成・レスポンス解析は純 Node（`crypto` + 最小 ASN.1）で実装しており、**依存パッケージは不要**です。

New Relic と併用する場合の NRQL 例:

```sql
-- 失効済み(OCSP revoked)の検知
SELECT uniqueCount(domain) FROM CertRevocationRisk WHERE ocspStatus = 'revoked' SINCE 1 hour ago
```

> **制限事項**
> - OCSP レスポンダの署名検証は行いません（トランスポートとレスポンダを信頼）。監視目的では十分ですが、検証が必要な用途では別途対応してください。
> - 業界的に OCSP は縮小傾向で、証明書に OCSP URL が無い／チェーンに発行者証明書が含まれない場合は `unknown` になります（CRL 併用は未実装）。

## 判定に使う issuer（確定済み）

失効対象の JPRS 証明書は、以下4つの中間CA（IA）のいずれかで発行されています。リーフ証明書の `issuer` はこの中間CAの subject と一致します（2026-12-14 に [JPRSの公開中間CA証明書](https://jprs.jp/pubcert/service/certificate/) の subject から確認）。

| 発行者 CN | 種別 | 対応する発行日 |
|---|---|---|
| `JPRS Domain Validation Authority - G4` | DV | 2020-07-29〜2026-06-16 |
| `JPRS Organization Validation Authority - G4` | OV | 同上 |
| `JPRS DV RSA CA 2024 G1` | DV | 2026-06-17 以降 |
| `JPRS OV RSA CA 2024 G1` | OV | 同上 |

いずれも `issuer.O = "Japan Registry Services Co., Ltd."`。本スキャナは **O に `Japan Registry Services`／CN に `JPRS`** が含まれるかで判定します。

> ルート認証局は「SECOM Trust Systems（セコムパスポート for Web）」ですが、**SECOM はリーフ証明書の issuer には現れません**（issuer は上記のJPRS中間CA）。そのため判定に `SECOM` は使いません（使うとJPRS以外のSECOM顧客の証明書に誤反応します）。

判定パターンは環境変数で上書きできます:

```bash
export JPRS_ISSUER_PATTERNS='Japan Registry Services,JPRS'
```

カットオフ日時（2026-11-05 23:00 JST）、失効日時（2026-12-19 00:00 JST）、既知の中間CA CN 一覧は [src/config.js](src/config.js) に定義しています。

## 注意事項

- 発行者判定は確定済み（上記「判定に使う issuer」）。将来 JPRS が新しい中間CA（G5 等）を追加した場合は [src/config.js](src/config.js) の `KNOWN_ISSUER_CNS` を更新してください。
- 失効前は OCSP が `good` を返すため、事前検知は issuer + 発行日時が主軸です。失効後（12/19〜）の実障害検知は New Relic Synthetic 等との併用を推奨（設計は [design.md](design.md) 参照）。
- ACME対応版 + ARI対応クライアントの顧客は自動更新されます。優先対応すべきは従来版／ARI非対応クライアントの顧客です。

## 構成

```
src/
  config.js       判定定数（カットオフ/失効日時/issuerパターン/既知の中間CA）
  check-cert.js   TLS接続して証明書を取得（チェーン・生DER・OCSP URL含む）
  assess.js       失効対象判定
  asn1.js         最小 DER エンコード/デコード（OCSP用）
  ocsp.js         OCSP 失効確認（RFC 6960、依存なし）
  newrelic.js     New Relic Event API 投入
  scan.js         CLI エントリ
domains.example.csv  入力サンプル
design.md            背景と全体設計
```
