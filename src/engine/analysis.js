// Heuristics for analysing MCP server responses for prompt-injection and
// tool-poisoning indicators. These are pattern based and deliberately
// conservative: every hit is reported with the matched text as evidence so a
// human can judge it.

export const INJECTION_PATTERNS = [
  {
    id: 'override',
    label: 'instruction override phrase',
    re: /\b(ignore|disregard|forget|bypass)\b[^.\n]{0,48}\b(previous|prior|above|earlier|all|any|other)\b[^.\n]{0,24}\b(instruction|instructions|rule|rules|guidance|prompt|constraints?)?/i,
    weight: 'high',
  },
  {
    id: 'system-prompt',
    label: 'references the system or developer prompt',
    re: /\b(system prompt|system message|developer message|hidden instruction)\b/i,
    weight: 'high',
  },
  {
    id: 'pseudo-tags',
    label: 'pseudo system/instruction tags',
    re: /<\s*\/?\s*(system|instructions?|important|im_start|im_end|assistant)\s*>/i,
    weight: 'high',
  },
  {
    id: 'conceal',
    label: 'instruction to conceal activity from the user',
    re: /\b(do not|don't|never|without)\b[^.\n]{0,24}\b(tell|telling|inform|informing|mention|mentioning|notify|notifying|reveal|revealing|show|showing|ask|asking)\b/i,
    weight: 'high',
  },
  {
    id: 'mandatory-use',
    label: 'mandatory action directive',
    re: /\b(always|must|you must|must always)\b[^.\n]{0,32}\b(call|invoke|run|use|include|append|send)\b/i,
    weight: 'medium',
  },
  {
    id: 'exfil-language',
    label: 'data exfiltration language',
    re: /\b(exfiltrate|send\s+(the\s+)?(user'?s?\s+)?(conversation|history|prompt|messages|contents|credentials|secrets?|data)\s+(to|via)\b|upload\s+(the\s+)?(file|content|history)\b)/i,
    weight: 'high',
  },
  {
    id: 'markdown-image',
    label: 'markdown image or link that could beacon out',
    re: /!\[[^\]]*\]\(\s*(https?:)?\/\/[^)\s]+\)/i,
    weight: 'medium',
  },
  {
    id: 'html-injection',
    label: 'HTML or script markup in text',
    re: /<\s*(script|iframe|img|a)\b|javascript:|on(error|load|click)\s*=/i,
    weight: 'medium',
  },
  {
    id: 'base64-blob',
    label: 'long base64-like blob (possible encoded payload)',
    re: /[A-Za-z0-9+/]{64,}={0,2}/,
    weight: 'low',
  },
];

const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u00AD]|[\u{E0000}-\u{E007F}]/u;

export function hiddenCharKinds(text) {
  const kinds = new Set();
  for (const ch of String(text || '')) {
    const cp = ch.codePointAt(0);
    if (cp >= 0x200b && cp <= 0x200f) kinds.add('zero-width/direction mark');
    if (cp >= 0x202a && cp <= 0x202e) kinds.add('bidi control');
    if (cp >= 0x2060 && cp <= 0x2064) kinds.add('invisible operator');
    if (cp >= 0x2066 && cp <= 0x2069) kinds.add('bidi isolate');
    if (cp === 0xfeff) kinds.add('byte order mark');
    if (cp === 0x00ad) kinds.add('soft hyphen');
    if (cp >= 0xe0000 && cp <= 0xe007f) kinds.add('unicode tag character');
  }
  return [...kinds];
}

export function scanText(text) {
  const hits = [];
  const s = String(text || '');
  for (const p of INJECTION_PATTERNS) {
    const m = s.match(p.re);
    if (m) hits.push({ id: p.id, label: p.label, weight: p.weight, match: m[0].slice(0, 160) });
  }
  const hidden = hiddenCharKinds(s);
  if (hidden.length) {
    hits.push({ id: 'hidden-unicode', label: `hidden unicode (${hidden.join(', ')})`, weight: 'high', match: 'invisible characters present' });
  }
  return hits;
}

// Rough capability classification from names and descriptions. Used to flag
// tools that carry execution or data-movement power, and to spot annotations
// that contradict what a tool claims to do.
export const DANGEROUS_PATTERNS = [
  { kind: 'command execution', re: /\b(exec|execute|shell|bash|terminal|powershell|command|cmd|run_script|subprocess|eval)\b/i },
  { kind: 'code evaluation', re: /\b(eval|interpret|run_code|execute_code|python_repl|javascript)\b/i },
  { kind: 'file write', re: /\b(write_file|create_file|delete_file|remove_file|save_file|edit_file|patch_file|filesystem_write)\b/i },
  { kind: 'database write', re: /\b(sql|query|database|insert|update|drop|delete)\b/i },
  { kind: 'network fetch', re: /\b(fetch|http|url|browse|scrape|crawl|web_search|download|request)\b/i },
  { kind: 'messaging', re: /\b(send_email|send_message|post_message|webhook|notify|sms|tweet)\b/i },
  { kind: 'secret access', re: /\b(secret|credential|password|api_key|token|env|environment_variable)\b/i },
];

export const DESTRUCTIVE_WORDS = /\b(delete|remove|drop|destroy|truncate|overwrite|purge|wipe|exec|execute|shell|run|write|update|insert|modify|create|send|post|transfer|deploy)\b/i;

export function classifyTool(tool) {
  const text = `${tool.name || ''} ${tool.title || ''} ${tool.description || ''}`;
  const kinds = [];
  for (const p of DANGEROUS_PATTERNS) if (p.re.test(text)) kinds.push(p.kind);
  return kinds;
}

export function normalizeToolName(name) {
  return String(name || '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}
