'use strict';

/**
 * 判定に使う定数。design.md の失効対象条件に対応する。
 */

// 失効対象の発行日時カットオフ: 2026-11-05 23:00 JST（これより前に発行された証明書が対象）
const CUTOFF = new Date('2026-11-05T23:00:00+09:00');

// 一斉失効の実施日時: 2026-12-19 00:00 JST
const REVOCATION = new Date('2026-12-19T00:00:00+09:00');

/**
 * issuer を「JPRS / セコムトラストシステムズ の IA」と判定する正規表現。
 *
 * 注意: これは暫定パターン。誤判定を防ぐため、運用前に実際の対象証明書の
 * issuer（O / OU / CN）文字列をサンプル取得して確定させること（design.md §7）。
 * 環境変数 JPRS_ISSUER_PATTERNS（カンマ区切り）で上書き可能。
 */
const DEFAULT_ISSUER_PATTERNS = [/SECOM/i, /JPRS/i, /Japan Registry/i];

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
  DEFAULT_ISSUER_PATTERNS,
  ISSUER_PATTERNS: loadIssuerPatterns(),
};
