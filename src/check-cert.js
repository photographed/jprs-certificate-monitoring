'use strict';

const tls = require('tls');

/**
 * 1ドメインにTLS接続し、提示されたサーバ証明書を取得する。
 *
 * rejectUnauthorized:false にして、期限切れ/失効済みの証明書でも
 * 中身を検査できるようにする（検証自体は authorized で別途取得）。
 *
 * @param {string} host
 * @param {number} port
 * @param {number} timeoutMs
 * @returns {Promise<{cert?:object, authorized?:boolean, authorizationError?:string|null, error?:string}>}
 */
function fetchCertificate(host, port, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => {
      if (settled) return;
      settled = true;
      resolve(r);
    };

    const socket = tls.connect(
      {
        host,
        port,
        servername: host, // SNI: 名前ベースのバーチャルホスト対策で必須
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        // detailed=true: raw(DER) / issuerCertificate(チェーン) / infoAccess(OCSP URL) を得る
        const cert = socket.getPeerCertificate(true);
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError
          ? String(socket.authorizationError)
          : null;
        try {
          socket.end();
        } catch (_) {
          /* noop */
        }
        if (!cert || Object.keys(cert).length === 0) {
          return done({ error: 'no certificate returned' });
        }
        done({ cert, authorized, authorizationError });
      }
    );

    socket.setTimeout(timeoutMs);
    socket.on('timeout', () => {
      try {
        socket.destroy();
      } catch (_) {
        /* noop */
      }
      done({ error: `timeout after ${timeoutMs}ms` });
    });
    socket.on('error', (e) => done({ error: e && e.message ? e.message : String(e) }));
  });
}

module.exports = { fetchCertificate };
