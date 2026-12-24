// Small syntax colouring for the languages these docs use. Text that no rule matches stays plain,
// so an unknown construct is never wrong, only uncoloured.

export const escapeHtml = (value) =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');

const span = (kind, html) => `<span class="t-${kind}">${html}</span>`;

const secret = ['secret', /\{\{secret:[^}]*\}\}|\*\*\*/y];
const template = ['var', /\{\{[^}\n]*\}\}/y];
const jsonKey = ['name', /"(?:[^"\\\n]|\\.)*"(?=\s*:)/y];
const string = ['str', /"(?:[^"\\\n]|\\.)*"/y];
const comment = ['com', /(?<=^|\s)#.*$/my];
const literal = ['num', /(?<![\w.-])(?:-?\d+(?:\.\d+)?|true|false|null)(?![\w.-])/y];

const shell = [comment, string, ['str', /'[^'\n]*'/y], ['var', /\$\{?\w+(?::\?)?\}?/y], ['name', /(?<=\s)--?[a-z][\w-]*/y]];

// Rules are tried in order at each position.
const languages = {
  http: [
    ['key', /^###.*$/my],
    ['key', /^# @[\w-]+/my],
    ['com', /^#.*$/my],
    ['name', /^@\w+/my],
    ['key', /^[A-Z]+(?= \S)/my],
    ['name', /^[A-Za-z][\w-]*(?=: )/my],
    jsonKey,
    string,
    secret,
    template,
  ],
  json: [jsonKey, string, literal],
  toml: [comment, ['key', /^\[.*\]$/my], ['name', /^[\w-]+(?=\s*=)/my], string, literal],
  dotenv: [comment, ['name', /^(?:export )?\w+(?==)/my], string],
  text: [secret, ['key', /^PASS\b/my], ['bad', /^FAIL\b/my]],
  bash: shell,
  sh: shell,
  powershell: shell,
};

const highlightInner = (text) =>
  text
    .split(/(\{\{secret:[^}]*\}\}|\*\*\*|\{\{[^}\n]*\}\})/)
    .map((part, i) => (i % 2 ? span(/^(\{\{secret:|\*)/.test(part) ? 'secret' : 'var', escapeHtml(part)) : escapeHtml(part)))
    .join('');

export const highlight = (code, language) => {
  const rules = languages[language];
  if (!rules) return escapeHtml(code);
  let html = '';
  let plain = '';
  for (let at = 0; at < code.length; ) {
    let match;
    let kind;
    for (const [name, pattern] of rules) {
      pattern.lastIndex = at;
      match = pattern.exec(code);
      if (match?.[0]) {
        kind = name;
        break;
      }
      match = undefined;
    }
    if (!match) {
      plain += code[at++];
      continue;
    }
    html += escapeHtml(plain) + span(kind, kind === 'str' ? highlightInner(match[0]) : escapeHtml(match[0]));
    plain = '';
    at += match[0].length;
  }
  return html + escapeHtml(plain);
};
