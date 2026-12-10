<script setup>
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import logs from './examples/logs.txt?raw'
import events from './examples/events.jsonl?raw'
import customer from './examples/customer.json?raw'
import billing from './examples/billing.yaml?raw'
import shop from './examples/shop.sql?raw'
import listedExample from './examples/values.yaml?raw'

// Invented data, one example per format; shop.sql is a MySQL dump.
const EXAMPLES = { text: logs, jsonl: events, json: customer, yaml: billing, sql: shop }
function loadExample(format) {
  text.value = EXAMPLES[format]
  opts.format = format
  if (format === 'sql') opts.sql_dialect = 'mysql'
}
const FORMATS = [['text', 'Text and logs'], ['jsonl', 'JSON Lines'], ['json', 'JSON'], ['yaml', 'YAML'], ['sql', 'SQL']]
const DIALECTS = ['ansi', 'postgres', 'mysql', 'sqlite']
const REPLACE = [['synthetic', 'Synthetic values'], ['placeholder', 'Placeholders'], ['indexed', 'Indexed placeholders'],
  ['hash', 'Hash tokens']]
const CASES = [['none', 'As written'], ['lower', 'Lower case'], ['title', 'Title Case']]
const CODECS = { url: 'URL-encoded', base64: 'Base64', json_string: 'JSON string', html_entities: 'HTML entities',
  yaml_scalar: 'YAML scalar', sql_string: 'SQL string', sql_comment: 'SQL comment' }
const COLORS = { email: '#f2c72e', ipv4: '#4fc3e6', ipv6: '#4fc3e6', phone_number: '#f08bc0', date_of_birth: '#8fd86c',
  payment_card: '#f59e4c', iban: '#f59e4c', ssn: '#b394f0', person_name: '#f59c9c', first_name: '#f59c9c',
  last_name: '#f59c9c', postal_address: '#7fd9be', credential: '#9aa8f5' }

const opts = reactive({ format: 'text', sql_dialect: 'mysql', replace: 'synthetic', credentials: false, mask_keys: false,
  locale: 'en', ner: '', ner_case: 'none', values: '', values_mode: 'atop', values_match: 'exact' })
// Settings persist in this browser. The text and the custom values do not: they hold PII, and localStorage keeps it on
// disk in the clear. A reload shows the example of the saved format.
const STORE = 'nonny-explorer'
const saved = (() => { try { return JSON.parse(localStorage.getItem(STORE)) ?? {} } catch { return {} } })()
for (const [k, v] of Object.entries(saved.opts ?? {})) {
  if (k in opts && k !== 'values' && typeof v === typeof opts[k]) opts[k] = v
}
const text = ref(EXAMPLES[opts.format] ?? EXAMPLES.text)
const mode = ref(saved.mode === 'masked' ? 'masked' : 'clear')
const advanced = ref(saved.advanced === true)
watch([opts, mode, advanced], () => localStorage.setItem(STORE,
  JSON.stringify({ opts: { ...opts, values: undefined }, mode: mode.value, advanced: advanced.value })))
// Listed values alone: the engine skips the catalog's credential patterns and NER
const onlyListed = computed(() => opts.values.trim() !== '' && opts.values_mode === 'only')
const result = ref({ segments: [], findings: [], notes: [], warnings: [] })
const models = ref(null)
const busy = ref(false)
const error = ref(null)
const hover = ref(null)
const picked = ref(null)
const copied = ref('') // which copy button was last clicked: 'text' or 'command'
const backdrop = ref(null)
const view = ref(null)
let timer, ctrl, scrollTop = 0

const color = (f) => COLORS[f.category] || '#c9cfd8'
const where = (f) => f.path.length ? f.path.map((c) => CODECS[c] || c).join(' › ') : 'In the text'
const focus = computed(() => hover.value ?? picked.value)
const detail = computed(() => result.value.findings[focus.value])
const unresolved = computed(() => result.value.findings.filter((f) => f.unresolved).length)
// The highlights only line up with the textarea when they were computed for the text it holds now.
const shown = computed(() => {
  const segs = result.value.segments
  return segs.map((s) => s.clear ?? s).join('') === text.value ? segs : [text.value]
})
const output = computed(() => shown.value.map((s) => s.masked ?? s).join(''))
// The nonny command for the selected options, with only the flags that differ from the CLI's defaults.
const command = computed(() => {
  const o = opts, a = ['nonny mask']
  if (o.format !== 'text') a.push(`--format ${o.format}`)
  if (o.format === 'sql') a.push(`--sql-dialect ${o.sql_dialect}`)
  if (o.replace !== 'synthetic') a.push(`--replace ${o.replace}`)
  if (o.locale !== 'en') a.push(`--locale ${o.locale}`)
  if (o.credentials && !onlyListed.value) a.push('--credentials')
  if (o.mask_keys) a.push('--mask-keys')
  if (o.ner && !onlyListed.value) a.push(`--ner ${o.ner}`)
  if (o.ner && !onlyListed.value && o.ner_case !== 'none') a.push(`--ner-case ${o.ner_case}`)
  if (o.values.trim()) a.push('--values values.yaml')
  if (o.values.trim() && o.values_mode !== 'atop') a.push(`--values-mode ${o.values_mode}`)
  if (o.values.trim() && o.values_match !== 'exact') a.push(`--values-match ${o.values_match}`)
  return [...a, `input.${o.format === 'text' ? 'log' : o.format}`].join(' ')
})
const alerts = computed(() => {
  const n = {}
  for (const a of [...result.value.notes, ...result.value.warnings]) n[a] = (n[a] || 0) + 1
  return Object.entries(n).map(([a, k]) => (k > 1 ? `${a} (${k} times)` : a))
})

watch([text, opts], () => { clearTimeout(timer); timer = setTimeout(run, 150) }, { immediate: true })
// The case each model scored best with in bench/names (see README, Person names); as written for models not measured.
watch(() => opts.ner, (m) => { opts.ner_case = m.includes('_trf') ? 'title' : m.includes('_md') ? 'lower' : 'none' })

async function run() {
  ctrl?.abort()
  ctrl = new AbortController()
  busy.value = true
  try {
    const r = await fetch('/api/mask', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: text.value, ...opts }), signal: ctrl.signal })
    const data = await r.json()
    if (!r.ok) throw new Error(data.error)
    result.value = data
    error.value = null
    if (picked.value >= data.findings.length) picked.value = null
  } catch (e) {
    if (e.name === 'AbortError') return
    result.value = { segments: [], findings: [], notes: [], warnings: [] }  // not the previous settings' findings
    // A refusal or a bad request comes back as JSON with its reason; no answer, or not JSON, means no engine.
    error.value = e instanceof SyntaxError || e instanceof TypeError ? 'The engine is not running. Start it with make up.' : e.message
  }
  busy.value = false
}

function markClass(s) {
  const fs = s.ids.map((i) => result.value.findings[i])
  return { bad: fs.some((f) => f?.unresolved), on: s.ids.includes(focus.value) }
}
const markStyle = (s) => ({ '--hl': color(result.value.findings[s.ids[0]] || {}) })

function syncScroll(e) {
  scrollTop = e.target.scrollTop
  if (backdrop.value) backdrop.value.scrollTop = scrollTop
}

watch(mode, async () => {
  await nextTick()
  const el = mode.value === 'clear' ? document.querySelector('.pane textarea') : view.value
  if (el) el.scrollTop = scrollTop
})

async function copy(value, what) {
  await navigator.clipboard.writeText(value)
  copied.value = what
  setTimeout(() => (copied.value = ''), 1500)
}

// The masked view is read only, so a paste anywhere replaces the input and shows it masked.
function onPaste(e) {
  if (mode.value !== 'masked') return
  e.preventDefault()
  text.value = e.clipboardData.getData('text/plain')
}
onMounted(async () => {
  window.addEventListener('paste', onPaste)
  models.value = await fetch('/api/ner').then((r) => r.json()).then((d) => d.models).catch(() => [])
  const keep = saved.opts && (saved.opts.ner === '' || models.value.includes(saved.opts.ner))
  if (!keep) opts.ner = models.value[0] || ''
})
onUnmounted(() => window.removeEventListener('paste', onPaste))
</script>

<template>
  <header class="bar">
    <h1><b>nonny</b> explorer</h1>
    <div class="cli" role="group" aria-label="Command line">
      <code><template v-for="(w, i) in command.split(' ')" :key="i">{{ i ? ' ' : '' }}<span v-if="w.startsWith('--')" class="flag">{{ w }}</span><template v-else>{{ w }}</template></template></code>
      <button class="ghost" @click="copy(command, 'command')">{{ copied === 'command' ? 'Copied' : 'Copy command' }}</button>
    </div>
  </header>
  <div class="alerts" role="alert" v-if="error || alerts.length">
    <p v-if="error">{{ error }}</p>
    <p v-for="a in alerts" :key="a">{{ a }}</p>
  </div>

  <main class="grid">
    <aside class="side">
      <fieldset>
        <legend>Format</legend>
        <div v-for="[v, l] in FORMATS" :key="v" class="fmt">
          <label class="opt"><input type="radio" v-model="opts.format" :value="v" />{{ l }}</label>
          <button class="example" @click="loadExample(v)" :disabled="text === EXAMPLES[v] && opts.format === v"
                  :aria-label="`Load the ${l} example`">example</button>
        </div>
        <label v-if="opts.format === 'sql'" class="sub">Dialect
          <select v-model="opts.sql_dialect"><option v-for="d in DIALECTS" :key="d">{{ d }}</option></select>
        </label>      </fieldset>
      <fieldset>
        <legend>Replace with</legend>
        <label v-for="[v, l] in REPLACE" :key="v" class="opt"><input type="radio" v-model="opts.replace" :value="v" />{{ l }}</label>
        <label class="sub">Names and addresses
          <select v-model="opts.locale"><option value="en">English</option><option value="fr">French</option><option value="de">German</option></select>
        </label>
      </fieldset>
      <fieldset>
        <legend>Also look for</legend>
        <label class="opt"><input type="checkbox" v-model="opts.credentials" :disabled="onlyListed" />Credentials</label>
        <label class="opt"><input type="checkbox" v-model="opts.mask_keys" />PII in JSON and YAML keys</label>
      </fieldset>
      <details class="advanced" :open="advanced" @toggle="advanced = $event.target.open">
        <summary>Advanced options</summary>
        <fieldset :disabled="onlyListed">
          <legend>NER model
            <button type="button" class="info" aria-label="About the NER model" aria-describedby="ner-info">i</button>
            <span class="bubble" id="ner-info" role="tooltip">Finds person names in free text with a spaCy model, as in
              "Brent Lovelace called back". Without it, names are found only in named fields such as "first_name".</span>
          </legend>
          <template v-if="models?.length">
            <label class="sub">
              <select v-model="opts.ner" aria-label="NER model"><option value="">Off</option><option v-for="m in models" :key="m">{{ m }}</option></select>
            </label>
            <label v-if="opts.ner" class="sub">Case the model sees
              <select v-model="opts.ner_case"><option v-for="[v, l] in CASES" :key="v" :value="v">{{ l }}</option></select>
            </label>
          </template>
          <p v-else-if="models" class="note">To find names, run the server with a Python that has spaCy and a model. See Web UI in the README.</p>
        </fieldset>
        <fieldset class="listed">
          <legend class="fmt">
            <span>Custom values
              <button type="button" class="info" aria-label="About custom values" aria-describedby="values-info">i</button>
              <span class="bubble" id="values-info" role="tooltip">Specific values to mask, such as the names, addresses or IDs
                of known customers, listed by category in YAML or JSON. They are found in every layer, encoded or not.</span>
            </span>
            <button class="example" @click="opts.values = listedExample; opts.values_match = 'fuzzy'"
                    :disabled="opts.values === listedExample && opts.values_match === 'fuzzy'" aria-label="Load the custom values example">example</button>
          </legend>
          <textarea v-model="opts.values" spellcheck="false" rows="5" aria-label="Values to mask, by category, in YAML or JSON"
                    placeholder="person_name:&#10;  - Jane Doe&#10;postal_address:&#10;  - 12 rue Jean Dupont, Paris"></textarea>
          <template v-if="opts.values.trim()">
            <div class="sub">
              <span><label for="values-match">Match</label>
                <button type="button" class="info" aria-label="About matching" aria-describedby="match-info">i</button>
                <span class="bubble" id="match-info" role="tooltip">Exact finds a value only as written. Fuzzy ignores case,
                  accents, whitespace, line breaks and commas, so "lea dubois" also finds "Léa DUBOIS". Either way, a value
                  matches whole words only.</span></span>
              <select id="values-match" v-model="opts.values_match"><option value="exact">Exact</option><option value="fuzzy">Fuzzy</option></select>
            </div>
            <div class="sub">
              <span><label for="values-mode">Mask</label>
                <button type="button" class="info" aria-label="About what to mask" aria-describedby="mode-info">i</button>
                <span class="bubble" id="mode-info" role="tooltip">With the catalog masks your values as well as the emails,
                  cards, IP addresses and other PII that the catalog and the NER model find. Only these masks your values and
                  nothing else: catalog patterns, credentials and the NER model are skipped.</span></span>
              <select id="values-mode" v-model="opts.values_mode"><option value="atop">With the catalog</option><option value="only">Only these</option></select>
            </div>
          </template>
        </fieldset>
      </details>
    </aside>

    <section class="editor">
      <div class="head">
        <h2>{{ mode === 'clear' ? 'Your text' : 'Masked output' }}</h2>
        <span class="hint" v-if="mode === 'masked'">Read only. Paste to replace the text.</span>
        <div class="toggle" role="radiogroup" aria-label="View">
          <label :class="{ sel: mode === 'clear' }"><input type="radio" v-model="mode" value="clear" />Cleartext</label>
          <label :class="{ sel: mode === 'masked' }"><input type="radio" v-model="mode" value="masked" />Masked</label>
        </div>
        <button class="ghost" @click="copy(mode === 'clear' ? text : output, 'text')" :disabled="!text">{{ copied === 'text' ? 'Copied' : mode === 'clear' ? 'Copy text' : 'Copy masked' }}</button>
      </div>
      <div class="pane" :class="mode">
        <template v-if="mode === 'clear'">
          <div class="layer backdrop" ref="backdrop" aria-hidden="true"><template v-for="(s, i) in shown" :key="i"><mark v-if="s.ids" :class="markClass(s)" :style="markStyle(s)">{{ s.clear }}</mark><template v-else>{{ s }}</template></template>{{ '\n' }}</div>
          <textarea class="layer" v-model="text" @scroll="syncScroll" spellcheck="false" autofocus
                    aria-label="Text to mask" placeholder="Paste logs, JSON, YAML or SQL here."></textarea>
        </template>
        <pre v-else class="layer view" ref="view" tabindex="0" aria-label="Masked output" @scroll="scrollTop = $event.target.scrollTop"><template v-for="(s, i) in shown" :key="i"><mark v-if="s.ids" :class="markClass(s)" :style="markStyle(s)" @mouseenter="hover = s.ids[0]" @mouseleave="hover = null" @click="picked = s.ids[0]" :title="s.clear">{{ s.masked }}</mark><template v-else>{{ s }}</template></template></pre>
      </div>
    </section>

    <aside class="findings">
      <div class="head">
        <h2>Findings</h2>
        <span class="count">{{ result.findings.length }} found<template v-if="unresolved">, <em>{{ unresolved }} not replaced</em></template></span>
        <span class="busy" v-if="busy">Updating…</span>
      </div>
      <p class="empty" v-if="!result.findings.length">{{ error ? 'No findings: see the error at the top.' : text ? 'No personal data found with these settings.' : 'Findings appear here as you type.' }}</p>
      <ol class="list">
        <li v-for="(f, i) in result.findings" :key="i">
          <button :class="{ on: focus === i, bad: f.unresolved }" :style="{ '--hl': color(f) }"
                  @mouseenter="hover = i" @mouseleave="hover = null" @focus="hover = i" @blur="hover = null"
                  @click="picked = picked === i ? null : i">
            <span class="cat"><i></i>{{ f.category.replaceAll('_', ' ') }}<small>{{ where(f) }}</small></span>
            <code class="val">{{ f.value }}</code>
            <code class="rep" v-if="!f.unresolved">{{ f.replacement }}</code>
            <span class="why" v-else>{{ f.unresolved }}</span>
          </button>
        </li>
      </ol>
      <div class="detail">
        <template v-if="detail">
          <template v-if="detail.pattern === 'ner'">
            <h3>Model <code>{{ opts.ner }}</code></h3>
            <p>The spaCy model tagged this as a person's name. No catalog pattern or validator is involved.</p>
          </template>
          <template v-else-if="detail.pattern === 'values'">
            <h3>Custom value</h3>
            <p>{{ opts.values_match === 'fuzzy' ? 'A value from your custom values, found ignoring case, accents, whitespace, line breaks and commas.'
                  : 'A value from your custom values, found as written.' }}</p>
          </template>
          <template v-else>
            <h3>Pattern <code>{{ detail.pattern }}</code></h3>
            <pre class="regex">{{ detail.regex }}</pre>
            <p v-if="detail.validator">Each match is checked by the <code>{{ detail.validator }}</code> validator.</p>
          </template>
          <p>Found at level {{ detail.level }}<template v-if="detail.level">, inside {{ where(detail) }}</template>.</p>
        </template>
        <p v-else class="empty">Point at a finding to see the pattern or model that found it.</p>
      </div>
    </aside>
  </main>
</template>

<style>
:root {
  --fog: #e9edf2;
  --paper: #fbfcfd;
  --ink: #18202d;
  --slate: #5a6577;
  --rule: #cbd3de;
  --stamp: #2f3fc8;
  --alarm: #c8322b;
  --mono: ui-monospace, 'JetBrains Mono', 'SF Mono', Menlo, Consolas, monospace;
  color: var(--ink);
  background: var(--fog);
  font: 15px/1.5 system-ui, -apple-system, 'Segoe UI', sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; }
#app { display: flex; flex-direction: column; height: 100vh; }
button, select, input { font: inherit; color: inherit; }
:focus-visible { outline: 2px solid var(--stamp); outline-offset: 2px; }
code, pre { font-family: var(--mono); }

.bar { display: flex; align-items: center; gap: 24px; padding: 10px 20px; border-bottom: 1px solid var(--rule); background: var(--paper); }
.bar h1 { flex: none; margin: 0; font-size: 18px; font-weight: 400; color: var(--slate); letter-spacing: -0.01em; }
.bar h1 b { color: var(--ink); font-weight: 700; }

.toggle { display: flex; margin-left: auto; padding: 2px; border-radius: 8px; background: var(--fog); border: 1px solid var(--rule); }
.toggle label { position: relative; padding: 2px 14px; border-radius: 6px; cursor: pointer; color: var(--slate); font-size: 13px; font-weight: 600; }
.toggle + .ghost { margin-left: 0; }
.toggle input { position: absolute; opacity: 0; inset: 0; cursor: pointer; }
.toggle label:has(:focus-visible) { outline: 2px solid var(--stamp); outline-offset: 1px; }
.toggle .sel { background: var(--paper); color: var(--ink); box-shadow: 0 1px 2px rgba(24, 32, 45, 0.15); }
.toggle .sel:last-child { background: var(--stamp); color: #fff; }

.grid { flex: 1; min-height: 0; display: grid; grid-template-columns: 248px minmax(0, 1fr) 340px; }
.side { padding: 16px 18px; border-right: 1px solid var(--rule); overflow: auto; }
fieldset { min-width: 0; border: 0; padding: 0; margin: 0 0 20px; }
legend { padding: 0; margin-bottom: 6px; font-weight: 700; font-size: 13px; color: var(--slate); }
.opt { display: flex; gap: 8px; align-items: center; padding: 3px 0; cursor: pointer; }
.opt input { accent-color: var(--stamp); margin: 0; }
.sub { position: relative; display: grid; gap: 2px; margin-top: 8px; font-size: 13px; color: var(--slate); }
.sub select { padding: 4px 6px; border: 1px solid var(--rule); border-radius: 6px; background: var(--paper); }
fieldset:disabled, .opt:has(:disabled) { opacity: 0.5; }
.advanced summary { margin-bottom: 12px; font-size: 13px; font-weight: 700; color: var(--slate); cursor: pointer; }
.advanced fieldset { position: relative; }
.info { display: inline-grid; place-items: center; width: 15px; height: 15px; margin-left: 4px; vertical-align: 1px;
  padding: 0; border: 1px solid currentColor; border-radius: 50%; background: none; font: italic 700 10px/1 Georgia, serif; cursor: help; }
.info:hover, .info:focus-visible { color: var(--stamp); outline: none; }
.bubble { display: none; position: absolute; top: 22px; left: 0; right: 0; z-index: 5; padding: 8px 10px; border-radius: 6px;
  background: #26292e; color: #e4e6ea; font-size: 12px; font-weight: 400; line-height: 1.45; box-shadow: 0 4px 12px rgba(24, 32, 45, 0.25); }
.info:hover + .bubble, .info:focus + .bubble { display: block; }
.sub .bubble { top: auto; bottom: calc(100% + 4px); } /* last in the sidebar: open upward, not below the fold */
.listed textarea { display: block; width: 100%; padding: 6px 8px; border: 1px solid var(--rule); border-radius: 6px; background: var(--paper);
  font: 12px/1.5 var(--mono); resize: vertical; }

.editor { display: flex; flex-direction: column; min-width: 0; padding: 12px 16px 16px; }
.head { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }
h2 { margin: 0; font-size: 15px; }
.hint, .count { font-size: 13px; color: var(--slate); }
.count em { color: var(--alarm); font-style: normal; font-weight: 600; }
.ghost { margin-left: auto; padding: 3px 10px; border: 1px solid var(--rule); border-radius: 6px; background: var(--paper); cursor: pointer; font-size: 13px; }
.ghost:hover:not(:disabled) { border-color: var(--slate); }
.ghost:disabled { color: var(--slate); cursor: default; opacity: 0.6; }
.fmt { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
legend.fmt { width: 100%; }
.example { flex: none; padding: 1px 9px; font-weight: 400; border: 1px solid color-mix(in srgb, var(--stamp) 35%, var(--paper)); border-radius: 999px;
  background: color-mix(in srgb, var(--stamp) 8%, var(--paper)); color: var(--stamp); font-size: 12px; line-height: 1.4; cursor: pointer; }
.example:hover:not(:disabled) { background: var(--stamp); border-color: var(--stamp); color: #fff; }
.example:disabled { background: var(--fog); border-color: var(--rule); color: var(--slate); cursor: default; }

.pane { position: relative; flex: 1; min-height: 240px; border: 1px solid var(--rule); border-radius: 8px; background: var(--paper); overflow: hidden; }
.pane.masked { border-color: var(--stamp); box-shadow: inset 4px 0 0 var(--stamp); }
.layer { position: absolute; inset: 0; margin: 0; padding: 14px 16px; border: 0; font: 14px/1.7 var(--mono); tab-size: 4;
  white-space: pre-wrap; overflow-wrap: anywhere; overflow-y: auto; scrollbar-gutter: stable; }
textarea.layer { resize: none; background: transparent; color: var(--ink); caret-color: var(--ink); outline: none; }
.backdrop { color: transparent; overflow: hidden; }
mark { color: inherit; border-radius: 2px; }
.backdrop mark { background: linear-gradient(transparent 12%, color-mix(in srgb, var(--hl) 60%, transparent) 12%, color-mix(in srgb, var(--hl) 60%, transparent) 92%, transparent 92%); }
.backdrop mark.bad { background: none; box-shadow: inset 0 -2px 0 var(--alarm); }
.backdrop mark.on { outline: 2px solid var(--ink); }
.view { color: var(--ink); outline-offset: -2px; }
.view mark { padding: 1px 0; cursor: pointer; background: linear-gradient(color-mix(in srgb, var(--hl) 38%, var(--paper)), color-mix(in srgb, var(--hl) 38%, var(--paper))) no-repeat left / 100% 100%;
  box-shadow: inset 0 -2px 0 var(--hl); animation: tape 0.24s ease-out both; }
.view mark.bad { background: none; box-shadow: inset 0 -2px 0 var(--alarm); text-decoration: line-through wavy var(--alarm); }
.view mark.on { outline: 2px solid var(--ink); }
@keyframes tape { from { background-size: 0% 100%; } }
.alerts { padding: 8px 20px; border-bottom: 1px solid color-mix(in srgb, var(--alarm) 35%, var(--paper));
  box-shadow: inset 4px 0 0 var(--alarm); background: color-mix(in srgb, var(--alarm) 10%, var(--paper)); font-weight: 600; }
.alerts p { margin: 2px 0; }

.findings { display: flex; flex-direction: column; min-height: 0; padding: 12px 16px 16px; border-left: 1px solid var(--rule); background: var(--paper); }
.list { flex: 1; overflow: auto; margin: 0 -6px; padding: 0 6px; list-style: none; }
.list button { display: grid; gap: 1px; width: 100%; margin-bottom: 6px; padding: 7px 10px 8px; text-align: left; border: 1px solid var(--rule); border-radius: 6px; background: var(--paper); cursor: pointer; }
.list button:hover, .list button.on { border-color: var(--ink); }
.list button.bad { border-left: 3px solid var(--alarm); }
.cat { display: flex; align-items: center; gap: 7px; font-weight: 600; font-size: 13px; }
.cat i { width: 10px; height: 10px; border-radius: 2px; background: var(--hl); flex: none; }
.cat small { margin-left: auto; font-weight: 400; color: var(--slate); }
.val, .rep { font-size: 13px; overflow-wrap: anywhere; }
.rep { color: var(--stamp); }
.rep::before { content: '⟶ '; color: var(--slate); }
.why { font-size: 13px; color: var(--alarm); }
.empty { color: var(--slate); font-size: 14px; }
.note { margin: 0; font-size: 13px; color: var(--slate); }
.busy { margin-left: auto; font-size: 13px; color: var(--slate); animation: appear 0s 0.4s both; }
@keyframes appear { from { visibility: hidden; } }
.detail { margin-top: 8px; padding-top: 10px; border-top: 1px solid var(--rule); font-size: 13px; }
.detail h3 { margin: 0 0 6px; font-size: 13px; }
.detail p { margin: 6px 0 0; color: var(--slate); }
.regex { margin: 0; padding: 8px 10px; max-height: 140px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere; background: var(--fog); border-radius: 6px; color: var(--ink); }

.cli { --gold: #e5b73b; flex: 1; min-width: 0; display: flex; align-items: center; gap: 12px; padding: 5px 6px 5px 14px; border-radius: 8px; background: #26292e; color: #e4e6ea; }
.cli code { flex: 1; min-width: 0; overflow-x: auto; white-space: nowrap; font: 700 13px/1.5 var(--mono); user-select: all; }
.cli code::before { content: '\276F'; margin-right: 0.6em; color: var(--gold); }
.cli code::after { content: ''; display: inline-block; width: 0.6em; height: 1.15em; margin-left: 0.15em; vertical-align: -0.2em;
  background: var(--gold); animation: blink 1s steps(1) infinite; }
@keyframes blink { 50% { opacity: 0; } }
.cli .flag { color: var(--gold); }
.cli ::selection { background: var(--gold); color: #26292e; }
.cli .ghost { background: transparent; border-color: #4a4f58; color: inherit; }
.cli .ghost:hover { border-color: var(--gold); color: var(--gold); }
.cli :focus-visible { outline-color: var(--gold); }

@media (max-width: 1000px) {
  #app { height: auto; }
  .grid { grid-template-columns: 1fr; }
  .side { display: flex; flex-wrap: wrap; gap: 0 28px; border-right: 0; border-bottom: 1px solid var(--rule); }
  .pane { min-height: 50vh; }
  .findings { border-left: 0; border-top: 1px solid var(--rule); }
}
@media (prefers-reduced-motion: reduce) {
  .view mark, .cli code::after { animation: none; }
}
</style>
