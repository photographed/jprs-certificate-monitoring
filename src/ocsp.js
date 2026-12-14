'use strict';

/**
 * OCSP による証明書失効確認（RFC 6960）。依存なし（crypto + 最小ASN.1）。
 *
 * 用途: Phase B（2026-12-19 の一斉失効以降）に、証明書が実際に revoked に
 * なったかをレスポンダへ直接問い合わせて検知する。
 *
 * 制限: レスポンダ署名の検証は行わない（トランスポートとレスポンダを信頼）。
 *       監視目的では十分だが、検証が必要な用途では別途対応すること。
 */

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const { URL } = require('url');
const { readTLV, readChildren, enc } = require('./asn1');

// AlgorithmIdentifier for SHA-1 (OID 1.3.14.3.2.26) + NULL
const SHA1_ALGID = Buffer.from([0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);

function sha1(buf) {
  return crypto.createHash('sha1').update(buf).digest();
}

/** 証明書DERから subjectのName DER / 公開鍵バイト / serialのTLV を取り出す */
function parseCert(der) {
  const cert = readTLV(der, 0); // Certificate ::= SEQUENCE
  const tbs = readChildren(cert)[0]; // tbsCertificate ::= SEQUENCE
  const kids = readChildren(tbs);
  let i = 0;
  if (kids[0] && kids[0].tag === 0xa0) i = 1; // optional version [0]
  const serialNode = kids[i]; // serialNumber INTEGER
  const subjectNode = kids[i + 4]; // subject Name
  const spkiNode = kids[i + 5]; // subjectPublicKeyInfo
  const spkiKids = readChildren(spkiNode);
  const bitString = spkiKids[1]; // subjectPublicKey BIT STRING
  const pubKeyBytes = bitString.content.slice(1); // 先頭の unused-bits バイトを除く
  return {
    subjectDer: subjectNode.raw,
    pubKeyBytes,
    serialTLV: serialNode.raw,
  };
}

/** リーフ証明書と発行者証明書から OCSP リクエスト(DER)を作る */
function buildOcspRequest(leafDer, issuerDer) {
  const leaf = parseCert(leafDer);
  const issuer = parseCert(issuerDer);
  const issuerNameHash = sha1(issuer.subjectDer);
  const issuerKeyHash = sha1(issuer.pubKeyBytes);

  const certId = enc(
    0x30,
    Buffer.concat([
      SHA1_ALGID,
      enc(0x04, issuerNameHash), // issuerNameHash OCTET STRING
      enc(0x04, issuerKeyHash), // issuerKeyHash OCTET STRING
      leaf.serialTLV, // serialNumber INTEGER（リーフからそのまま）
    ])
  );
  const request = enc(0x30, certId); // Request
  const requestList = enc(0x30, request); // requestList SEQUENCE OF Request
  const tbsRequest = enc(0x30, requestList); // TBSRequest
  return enc(0x30, tbsRequest); // OCSPRequest
}

/** GeneralizedTime(YYYYMMDDHHMMSSZ) を ISO 文字列に */
function parseGeneralizedTime(buf) {
  const s = buf.toString('ascii');
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/.exec(s);
  if (!m) return s;
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
}

const REASON_NAMES = {
  0: 'unspecified',
  1: 'keyCompromise',
  2: 'cACompromise',
  3: 'affiliationChanged',
  4: 'superseded',
  5: 'cessationOfOperation',
  6: 'certificateHold',
  8: 'removeFromCRL',
  9: 'privilegeWithdrawn',
  10: 'aACompromise',
};

/** OCSP レスポンス(DER)を解析して certStatus を取り出す */
function parseOcspResponse(der) {
  const resp = readTLV(der, 0);
  const kids = readChildren(resp);
  const responseStatus = kids[0].content[0]; // 0 = successful
  if (responseStatus !== 0) {
    return { status: 'unknown', responseStatus };
  }
  const responseBytes = readChildren(kids[1])[0]; // [0] EXPLICIT -> ResponseBytes
  const rbKids = readChildren(responseBytes); // [responseType OID, response OCTET STRING]
  const basic = readTLV(rbKids[1].content, 0); // BasicOCSPResponse
  const tbsResponseData = readChildren(basic)[0]; // ResponseData
  const tbsKids = readChildren(tbsResponseData);
  const responses = tbsKids.find((k) => k.tag === 0x30); // SEQUENCE OF SingleResponse
  const single = readChildren(responses)[0]; // 先頭の SingleResponse
  const singleKids = readChildren(single);
  const certStatus = singleKids[1]; // CertStatus

  if (certStatus.tag === 0x80) {
    return { status: 'good' };
  }
  if (certStatus.tag === 0xa1) {
    // revoked [1] IMPLICIT RevokedInfo
    const ri = readChildren(certStatus);
    const revocationTime = parseGeneralizedTime(ri[0].content);
    let reason = null;
    const reasonNode = ri.find((k) => k.tag === 0xa0); // [0] EXPLICIT CRLReason
    if (reasonNode) {
      const code = readTLV(reasonNode.content, 0).content[0];
      reason = REASON_NAMES[code] != null ? `${code}:${REASON_NAMES[code]}` : String(code);
    }
    return { status: 'revoked', revocationTime, revocationReason: reason };
  }
  return { status: 'unknown' };
}

/** OCSP レスポンダへ POST */
function postOcsp(ocspUrl, requestDer, timeoutMs) {
  const u = new URL(ocspUrl);
  const lib = u.protocol === 'https:' ? https : http;
  const options = {
    method: 'POST',
    hostname: u.hostname,
    port: u.port || (u.protocol === 'https:' ? 443 : 80),
    path: (u.pathname || '/') + (u.search || ''),
    headers: {
      'Content-Type': 'application/ocsp-request',
      Accept: 'application/ocsp-response',
      'Content-Length': requestDer.length,
    },
    timeout: timeoutMs,
  };
  return new Promise((resolve, reject) => {
    const req = lib.request(options, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        if (res.statusCode !== 200) {
          return reject(new Error(`OCSP HTTP ${res.statusCode}`));
        }
        resolve(Buffer.concat(chunks));
      });
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error(`OCSP timeout after ${timeoutMs}ms`)));
    req.write(requestDer);
    req.end();
  });
}

/** 証明書の AIA から OCSP レスポンダ URL を取り出す */
function extractOcspUrl(cert) {
  const ia = cert && cert.infoAccess;
  if (!ia) return null;
  for (const key of Object.keys(ia)) {
    if (/ocsp/i.test(key)) {
      const v = ia[key];
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return null;
}

/**
 * 詳細付きピア証明書(getPeerCertificate(true)の戻り値)に対して
 * OCSP で失効状態を確認する。
 * @returns {Promise<{ocsp_status:'good'|'revoked'|'unknown', ocsp_url?:string,
 *   ocsp_revocation_time?:string|null, ocsp_revocation_reason?:string|null, ocsp_error?:string}>}
 */
async function checkRevocation(peerCert, timeoutMs = 8000) {
  try {
    if (!peerCert || !peerCert.raw) {
      return { ocsp_status: 'unknown', ocsp_error: 'certificate raw unavailable' };
    }
    const issuer = peerCert.issuerCertificate;
    if (!issuer || !issuer.raw || issuer === peerCert) {
      return { ocsp_status: 'unknown', ocsp_error: 'issuer certificate not in chain' };
    }
    const ocspUrl = extractOcspUrl(peerCert);
    if (!ocspUrl) {
      return { ocsp_status: 'unknown', ocsp_error: 'no OCSP responder URL in certificate' };
    }
    const reqDer = buildOcspRequest(peerCert.raw, issuer.raw);
    const respDer = await postOcsp(ocspUrl, reqDer, timeoutMs);
    const parsed = parseOcspResponse(respDer);
    return {
      ocsp_status: parsed.status,
      ocsp_url: ocspUrl,
      ocsp_revocation_time: parsed.revocationTime || null,
      ocsp_revocation_reason: parsed.revocationReason || null,
    };
  } catch (e) {
    return { ocsp_status: 'unknown', ocsp_error: e && e.message ? e.message : String(e) };
  }
}

module.exports = {
  checkRevocation,
  buildOcspRequest,
  parseOcspResponse,
  extractOcspUrl,
  parseCert,
};
