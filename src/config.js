'use strict';

/**
 * 判定に使う定数。design.md の失効対象条件に対応する。
 */

// 失効対象の発行日時カットオフ: 2026-11-05 23:00 JST（これより前に発行された証明書が対象）
const CUTOFF = new Date('2026-11-05T23:00:00+09:00');

// 一斉失効の実施日時: 2026-12-19 00:00 JST
const REVOCATION = new Date('2026-12-19T00:00:00+09:00');

/**
 * 失効対象 JPRS 証明書を発行する中間CA（IA）の CN。
 * リーフ証明書の issuer.CN はこのいずれかになる。
 * 2026-12-14 に JPRS 公開の中間CA証明書 subject から確認。
 * https://jprs.jp/pubcert/service/certificate/
 */
const KNOWN_ISSUER_CNS = [
  'JPRS Domain Validation Authority - G4', // 発行日 2020-07-29〜2026-06-16 (DV)
  'JPRS Organization Validation Authority - G4', // 同 (OV)
  'JPRS DV RSA CA 2024 G1', // 発行日 2026-06-17 以降 (DV)
  'JPRS OV RSA CA 2024 G1', // 同 (OV)
];

/**
 * issuer を「JPRS の IA（上記中間CA）」と判定する正規表現。
 *
 * 確定済み（2026-12-14, JPRS公開の中間CA証明書 subject より）:
 *   issuer.O  = "Japan Registry Services Co., Ltd."
 *   issuer.CN = KNOWN_ISSUER_CNS のいずれか
 * ルート認証局（SECOM Trust Systems）はリーフ証明書の issuer には現れないため、
 * 判定に "SECOM" は使わない（使うと他のSECOM顧客の証明書に誤反応する）。
 *
 * 環境変数 JPRS_ISSUER_PATTERNS（カンマ区切り）で上書き可能。
 */
const DEFAULT_ISSUER_PATTERNS = [/Japan Registry Services/i, /\bJPRS\b/i];

function loadIssuerPatterns() {
  const env = process.env.JPRS_ISSUER_PATTERNS;
  if (!env) return DEFAULT_ISSUER_PATTERNS;
  return env
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => new RegExp(s, 'i'));
}

module.exports = {
  CUTOFF,
  REVOCATION,
  KNOWN_ISSUER_CNS,
  DEFAULT_ISSUER_PATTERNS,
  ISSUER_PATTERNS: loadIssuerPatterns(),
};
