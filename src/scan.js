#!/usr/bin/env node
'use strict';

/**
 * JPRS/セコム 証明書失効インシデント 影響チェックスキャナ
 *
 * 顧客ドメイン一覧をTLS巡回し、issuer と 発行日時(notBefore) から
 * 「2026-12-19 失効対象の証明書か」を判定して一覧出力する。
 *
 * 依存なし（Node.js 組み込みモジュールのみ）。
 */

const fs = require('fs');
const path = require('path');

const { fetchCertificate } = require('./check-cert');
const { assess } = require('./assess');
const { checkRevocation } = require('./ocsp');
const { REVOCATION } = require('./config');

function printHelp() {
  console.log(`
jprs-cert-scan — JPRS/セコム証明書 失効対象チェック

使い方:
  node src/scan.js [options] [domain ...]

オプション:
  -i, --input <file>     ドメイン一覧ファイル(CSV/テキスト)。列: domain,port,customer_id,plan,note
      --concurrency <n>  同時接続数 (既定 10)
      --timeout <ms>     1接続のタイムアウト (既定 8000)
      --json <file>      結果を JSON で出力
      --csv <file>       結果を CSV で出力
      --affected-only    影響あり/失効済みのみ標準出力に表示
      --ocsp             OCSPで失効状態(good/revoked/unknown)を確認
                         (失効後(12/19〜)の実失効検知に有効)
      --send-newrelic    結果を New Relic Event API に投入
                         (NEW_RELIC_ACCOUNT_ID / NEW_RELIC_INSERT_KEY が必要)
  -h, --help             このヘルプ

例:
  node src/scan.js example.jp www.example.co.jp
  node src/scan.js -i domains.csv --json out.json --affected-only
`);
}

function parseArgs(argv) {
  const opts = {
    input: null,
    concurrency: 10,
    timeout: 8000,
    json: null,
    csv: null,
    affectedOnly: false,
    sendNewRelic: false,
    ocsp: false,
    domains: [],
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '-h':
      case '--help':
        opts.help = true;
        break;
      case '-i':
      case '--input':
        opts.input = argv[++i];
        break;
      case '--concurrency':
        opts.concurrency = Math.max(1, parseInt(argv[++i], 10) || 10);
        break;
      case '--timeout':
        opts.timeout = Math.max(1000, parseInt(argv[++i], 10) || 8000);
        break;
      case '--json':
        opts.json = argv[++i];
        break;
      case '--csv':
        opts.csv = argv[++i];
        break;
      case '--affected-only':
        opts.affectedOnly = true;
        break;
      case '--ocsp':
        opts.ocsp = true;
        break;
      case '--send-newrelic':
        opts.sendNewRelic = true;
        break;
      default:
        if (a.startsWith('-')) {
          console.error(`不明なオプション: ${a}`);
          process.exit(2);
        }
        opts.domains.push(a);
    }
  }
  return opts;
}

/** ファイルからドメイン定義を読む（CSV/テキスト、#はコメント、header行は任意） */
function readDomainsFile(file) {
  const text = fs.readFileSync(file, 'utf8');
  const entries = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const cols = line.split(',').map((c) => c.trim());
    if (cols[0].toLowerCase() === 'domain') continue; // header
    entries.push(toEntry(cols[0], cols[1], cols[2], cols[3]));
  }
  return entries;
}

function toEntry(domain, port, customer_id, plan) {
  return {
    domain,
    port: port ? parseInt(port, 10) || 443 : 443,
    customer_id: customer_id || '',
    plan: plan || '',
  };
}

/** 同時実行数を制限して非同期タスクを流す */
async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let next = 0;
  async function run() {
    while (true) {
      const idx = next++;
      if (idx >= items.length) return;
      results[idx] = await worker(items[idx], idx);
    }
  }
  const runners = [];
  for (let i = 0; i < Math.min(concurrency, items.length); i++) runners.push(run());
  await Promise.all(runners);
  return results;
}

function toCsv(records) {
  const cols = [
    'domain', 'port', 'customer_id', 'plan', 'status', 'affected',
    'issuer_o', 'issuer_cn', 'serial', 'valid_from', 'valid_to',
    'hours_until_revocation', 'ocsp_status', 'ocsp_revocation_time',
    'ocsp_revocation_reason', 'tls_authorized', 'tls_error', 'reason', 'checked_at',
  ];
  const esc = (v) => {
    const s = v === null || v === undefined ? '' : String(v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const lines = [cols.join(',')];
  for (const r of records) lines.push(cols.map((c) => esc(r[c])).join(','));
  return lines.join('\n') + '\n';
}

function printTable(records, affectedOnly) {
  const rows = affectedOnly
    ? records.filter((r) => r.affected || r.status === 'revoked')
    : records;
  const isTty = process.stdout.isTTY;
  const red = (s) => (isTty ? `\x1b[31m${s}\x1b[0m` : s);
  const yellow = (s) => (isTty ? `\x1b[33m${s}\x1b[0m` : s);
  const green = (s) => (isTty ? `\x1b[32m${s}\x1b[0m` : s);

  for (const r of rows) {
    let tag;
    if (r.status === 'revoked') tag = red('[失効済み]');
    else if (r.status === 'affected') tag = red('[失効対象]');
    else if (r.status === 'error') tag = yellow('[エラー]  ');
    else tag = green('[対象外]  ');
    const ocsp = r.ocsp_status ? ` ocsp=${r.ocsp_status}` : '';
    const extra =
      r.status === 'error'
        ? r.reason
        : `issuer=${r.issuer_o || '-'} / from=${r.valid_from || '-'}${ocsp} — ${r.reason}`;
    console.log(`${tag} ${r.domain}:${r.port}  ${extra}`);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  let entries = [];
  if (opts.input) entries = entries.concat(readDomainsFile(opts.input));
  entries = entries.concat(opts.domains.map((d) => toEntry(d)));

  if (entries.length === 0) {
    console.error('対象ドメインがありません。--input か引数でドメインを指定してください。(-h でヘルプ)');
    process.exit(2);
  }

  const now = new Date();
  console.error(
    `対象 ${entries.length} 件を巡回 (同時 ${opts.concurrency} / タイムアウト ${opts.timeout}ms)。` +
      ` 失効予定: ${REVOCATION.toLocaleString('sv-SE', { timeZone: 'Asia/Tokyo' })} JST\n`
  );

  const records = await runPool(entries, opts.concurrency, async (entry) => {
    const probe = await fetchCertificate(entry.domain, entry.port, opts.timeout);
    const record = assess(entry, probe, now);
    if (opts.ocsp && !record.tls_error) {
      const o = await checkRevocation(probe.cert, opts.timeout);
      Object.assign(record, o);
      if (o.ocsp_status === 'revoked') {
        record.status = 'revoked';
        record.revoked = true;
        record.reason =
          `失効確認(OCSP revoked` +
          (o.ocsp_revocation_time ? `, time=${o.ocsp_revocation_time}` : '') +
          (o.ocsp_revocation_reason ? `, reason=${o.ocsp_revocation_reason}` : '') +
          `)`;
      }
    }
    return record;
  });

  printTable(records, opts.affectedOnly);

  const affected = records.filter((r) => r.affected);
  const revoked = records.filter((r) => r.status === 'revoked');
  const errors = records.filter((r) => r.status === 'error');
  console.error(
    `\n集計: 失効対象 ${affected.length} / 失効済み ${revoked.length} / エラー ${errors.length} / 全 ${records.length} 件`
  );

  if (opts.json) {
    fs.mkdirSync(path.dirname(path.resolve(opts.json)), { recursive: true });
    fs.writeFileSync(opts.json, JSON.stringify(records, null, 2));
    console.error(`JSON を書き出し: ${opts.json}`);
  }
  if (opts.csv) {
    fs.mkdirSync(path.dirname(path.resolve(opts.csv)), { recursive: true });
    fs.writeFileSync(opts.csv, toCsv(records));
    console.error(`CSV を書き出し: ${opts.csv}`);
  }

  if (opts.sendNewRelic) {
    const { postEvents, toEvent } = require('./newrelic');
    try {
      const res = await postEvents(records.map(toEvent));
      console.error(`New Relic へ投入: ${records.length} 件 (status ${res.status})`);
    } catch (e) {
      console.error(`New Relic 投入に失敗: ${e.message}`);
      process.exitCode = 1;
    }
  }

  // 失効対象があれば非ゼロ終了（cron/CIでの検知に利用可）
  if (affected.length > 0) process.exitCode = process.exitCode || 0;
}

main().catch((e) => {
  console.error(e && e.stack ? e.stack : String(e));
  process.exit(1);
});
