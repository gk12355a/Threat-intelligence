/**
 * Sanitizes user-supplied text fields (bio, displayName, case notes, descriptions, tags)
 * to prevent stored/reflected XSS without corrupting normal readable text.
 */
export function sanitizePlainText(input: string, maxLength = 5000): string {
  if (typeof input !== 'string') return '';
  let out = input.slice(0, maxLength);

  // Strip null bytes and dangerous control chars (preserve \n and \t)
  out = out.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');

  // Remove script/style/iframe/object/embed blocks including content for script/style
  out = out.replace(/<\s*(script|style)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, '');
  out = out.replace(/<\s*\/?\s*(script|style|iframe|object|embed|svg|math|link|meta|base|form)\b[^>]*>/gi, '');

  // Remove inline event handler attributes and javascript:/vbscript:/data: URLs
  out = out.replace(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  out = out.replace(/\b(javascript|vbscript|data)\s*:/gi, '');

  // Escape remaining HTML special characters so it cannot execute when rendered
  out = out
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');

  return out.trim();
}

export function sanitizeTagName(input: string): string {
  const cleaned = sanitizePlainText(input, 64)
    .toLowerCase()
    .replace(/&amp;|&lt;|&gt;|&quot;|&#x27;/g, '')
    .replace(/[^a-z0-9._:\-\s]/g, '')
    .trim()
    .replace(/\s+/g, '-');
  return cleaned.slice(0, 64);
}
