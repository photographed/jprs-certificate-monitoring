'use strict';

/**
 * 最小限の DER (ASN.1) エンコード/デコード。
 * OCSP リクエスト生成とレスポンス解析に必要な範囲のみ。依存なし。
 */

/** 長さフィールドを読む */
function readLength(buf, pos) {
  const first = buf[pos];
  pos += 1;
  if (first < 0x80) return { length: first, pos };
  const numBytes = first & 0x7f;
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    length = length * 256 + buf[pos];
    pos += 1;
  }
  return { length, pos };
}

/**
 * 1つの TLV(Tag-Length-Value) を読む。
 * raw は buf 内の該当TLV全体のスライス。
 */
function readTLV(buf, offset = 0) {
  const tag = buf[offset];
  const { length, pos } = readLength(buf, offset + 1);
  const contentOffset = pos;
  const end = contentOffset + length;
  return {
    tag,
    length,
    contentOffset,
    end,
    content: buf.slice(contentOffset, end),
    raw: buf.slice(offset, end),
  };
}

/** 構造型(constructed)ノードの子要素を列挙する */
function readChildren(node) {
  const buf = node.content;
  const children = [];
  let offset = 0;
  while (offset < buf.length) {
    const child = readTLV(buf, offset);
    children.push(child);
    offset = child.end;
  }
  return children;
}

/** 長さを DER 形式でエンコード */
function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** tag + length + content を結合して TLV を作る */
function enc(tag, content) {
  return Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);
}

module.exports = { readTLV, readChildren, enc, encodeLength };
