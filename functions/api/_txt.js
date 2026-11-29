/*
 * TXT record data as a verifier sees it.
 *
 * DNS-over-HTTPS JSON answers differ per resolver. Cloudflare returns RFC 1035
 * presentation format: one or more quoted character-strings ("a" "b") with
 * escapes, \DDD for a byte in decimal (a tab is \009, a non-breaking space
 * \194\160) and \X for X itself (\" and \\). Google returns the text already
 * decoded. Read naively, Cloudflare's form turns a tab between DMARC tags
 * (allowed by RFC 7489) into the four characters "\009" and the tag after it
 * into an unknown one.
 *
 * The strings of one record are joined without a separator (RFC 7208 §3.3,
 * RFC 7489 §6.4), then the bytes are read as UTF-8. Data that does not start
 * with a quote is taken as already decoded.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Presentation-format TXT data (or already-decoded text) → the record's text. */
export function txtText(data) {
  const s = String(data ?? '').trim();
  if (!s.startsWith('"')) return s;
  const bytes = [];
  let inString = false;
  for (let i = 0; i < s.length; ) {
    const c = s[i];
    if (!inString) {
      // Between strings: only the opening quote of the next one matters.
      if (c === '"') inString = true;
      i++;
    } else if (c === '"') {
      inString = false;
      i++;
    } else if (c === '\\' && i + 1 < s.length) {
      const ddd = s.slice(i + 1, i + 4);
      if (/^\d{3}$/.test(ddd) && Number(ddd) <= 255) {
        bytes.push(Number(ddd));
        i += 4;
      } else {
        const ch = String.fromCodePoint(s.codePointAt(i + 1));
        bytes.push(...encoder.encode(ch));
        i += 1 + ch.length;
      }
    } else {
      const ch = String.fromCodePoint(s.codePointAt(i));
      bytes.push(...encoder.encode(ch));
      i += ch.length;
    }
  }
  return decoder.decode(Uint8Array.from(bytes));
}
