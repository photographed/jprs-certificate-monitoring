'use strict';

const https = require('https');
const zlib = require('zlib');

/**
 * New Relic Event API にカスタムイベントを投入する。
 * 必要な環境変数:
 *   NEW_RELIC_ACCOUNT_ID   アカウントID
 *   NEW_RELIC_INSERT_KEY   Insights Insert Key (Api-Key)
 *   NEW_RELIC_REGION       'us'(既定) または 'eu'
 *
 * @param {object[]} events eventType を含むイベント配列
 * @returns {Promise<{status:number, body:string}>}
 */
function postEvents(events) {
  const accountId = process.env.NEW_RELIC_ACCOUNT_ID;
  const insertKey = process.env.NEW_RELIC_INSERT_KEY;
  const region = (process.env.NEW_RELIC_REGION || 'us').toLowerCase();

  if (!accountId || !insertKey) {
    return Promise.reject(
      new Error('NEW_RELIC_ACCOUNT_ID と NEW_RELIC_INSERT_KEY が未設定です')
    );
  }

  const hostname =
    region === 'eu' ? 'insights-collector.eu01.nr-data.net' : 'insights-collector.newrelic.com';

  const payload = Buffer.from(JSON.stringify(events));
  const gzipped = zlib.gzipSync(payload);

  const options = {
    hostname,
    path: `/v1/accounts/${accountId}/events`,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Api-Key': insertKey,
      'Content-Encoding': 'gzip',
      'Content-Length': gzipped.length,
    },
  };

  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => {
        if (res.statusCode && res.statusCode < 300) {
          resolve({ status: res.statusCode, body: data });
        } else {
          reject(new Error(`New Relic Event API ${res.statusCode}: ${data}`));
        }
      });
    });
    req.on('error', reject);
    req.write(gzipped);
    req.end();
  });
}

/** 判定レコードを CertRevocationRisk イベントに変換 */
function toEvent(record) {
  return {
    eventType: 'CertRevocationRisk',
    domain: record.domain,
    port: record.port,
    customerId: record.customer_id,
    plan: record.plan,
    status: record.status,
    affected: record.affected,
    issuerMatch: record.issuer_match,
    issuerO: record.issuer_o || '',
    issuerCn: record.issuer_cn || '',
    serial: record.serial || '',
    validFrom: record.valid_from || '',
    validTo: record.valid_to || '',
    hoursUntilRevocation: record.hours_until_revocation,
    ocspStatus: record.ocsp_status || '',
    ocspRevocationTime: record.ocsp_revocation_time || '',
    ocspRevocationReason: record.ocsp_revocation_reason || '',
    tlsAuthorized: record.tls_authorized === true,
    tlsError: record.tls_error || '',
    reason: record.reason,
  };
}

module.exports = { postEvents, toEvent };
