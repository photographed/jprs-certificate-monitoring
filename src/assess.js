'use strict';

const { CUTOFF, REVOCATION, ISSUER_PATTERNS } = require('./config');

/** 日付を JST 文字列（YYYY-MM-DDTHH:mm:ss+09:00）に整形 */
function toJst(d) {
  if (!d || isNaN(d.getTime())) return '';
  return d.toLocaleString('sv-SE', { timeZone: 'Asia/Tokyo' }).replace(' ', 'T') + '+09:00';
}

/** issuer オブジェクトを人が読める文字列に */
function issuerString(issuer) {
  if (!issuer) return '';
  return [issuer.O, issuer.OU, issuer.CN].filter(Boolean).join(' / ');
}

/** issuer が JPRS/セコムIA に一致するか */
function matchesIssuer(issuer, patterns) {
  const haystack = issuerString(issuer) + ' ' + JSON.stringify(issuer || {});
  return patterns.some((re) => re.test(haystack));
}

/**
 * TLS取得結果を失効対象判定レコードに変換する。
 *
 * affected = issuer一致 AND 発行日時<カットオフ AND 現在有効
 *
 * @param {{domain:string, port:number, customer_id?:string, plan?:string}} entry
 * @param {{cert?:object, authorized?:boolean, authorizationError?:string|null, error?:string}} probe
 * @param {Date} now
 */
function assess(entry, probe, now = new Date()) {
  const base = {
    domain: entry.domain,
    port: entry.port,
    customer_id: entry.customer_id || '',
    plan: entry.plan || '',
    checked_at: now.toISOString(),
    hours_until_revocation: Math.round(((REVOCATION.getTime() - now.getTime()) / 3600000) * 100) / 100,
  };

  if (probe.error) {
    return {
      ...base,
      status: 'error',
      affected: false,
      issuer_match: false,
      tls_error: probe.error,
      reason: `接続/TLSエラー: ${probe.error}`,
    };
  }

  const cert = probe.cert;
  const issuer = cert.issuer || {};
  const validFrom = new Date(cert.valid_from);
  const validTo = new Date(cert.valid_to);

  const issuerMatch = matchesIssuer(issuer, ISSUER_PATTERNS);
  const beforeCutoff = validFrom.getTime() < CUTOFF.getTime();
  const currentlyValid = now.getTime() >= validFrom.getTime() && now.getTime() <= validTo.getTime();
  const affected = issuerMatch && beforeCutoff && currentlyValid;

  let reason;
  if (!issuerMatch) {
    reason = '対象外の発行者（JPRS/セコムIA ではない）';
  } else if (!beforeCutoff) {
    reason = `発行日時がカットオフ(${toJst(CUTOFF)})以降のため対象外`;
  } else if (!currentlyValid) {
    reason = '有効期間外（期限切れ／未発効）';
  } else {
    reason = '失効対象: 発行者一致 かつ 発行日時がカットオフ前 かつ 現在有効';
  }

  return {
    ...base,
    status: affected ? 'affected' : 'ok',
    affected,
    issuer_match: issuerMatch,
    issuer_o: issuer.O || '',
    issuer_cn: issuer.CN || '',
    serial: cert.serialNumber || '',
    valid_from: toJst(validFrom),
    valid_to: toJst(validTo),
    tls_authorized: probe.authorized === true,
    tls_authorization_error: probe.authorizationError || null,
    tls_error: null,
    reason,
  };
}

module.exports = { assess, toJst, issuerString, matchesIssuer };
