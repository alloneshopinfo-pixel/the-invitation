'use strict'
// 経営者つながり名鑑：合言葉で暗号文を復号し、一覧・詳細を表示する
// 掲載データはすべて textContent で挿入し、innerHTML は使わない

const $ = s => document.querySelector(s)
const SVGNS = 'http://www.w3.org/2000/svg'
function el(tag, text, cls) {
  const n = document.createElement(tag)
  if (text != null && text !== '') n.textContent = text
  if (cls) n.className = cls
  return n
}
function svgIcon(paths, cls = 'ico') {
  const s = document.createElementNS(SVGNS, 'svg')
  s.setAttribute('viewBox', '0 0 24 24')
  s.setAttribute('aria-hidden', 'true')
  s.setAttribute('class', cls)
  for (const d of paths) {
    const p = document.createElementNS(SVGNS, 'path')
    p.setAttribute('d', d)
    s.append(p)
  }
  return s
}
const ICONS = {
  hp: ['M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18Z', 'M3.5 12h17', 'M12 3c2.4 2.6 3.5 5.6 3.5 9s-1.1 6.4-3.5 9c-2.4-2.6-3.5-5.6-3.5-9S9.6 5.6 12 3Z'],
  instagram: ['M7.5 3.5h9a4 4 0 0 1 4 4v9a4 4 0 0 1-4 4h-9a4 4 0 0 1-4-4v-9a4 4 0 0 1 4-4Z', 'M12 8.3a3.7 3.7 0 1 0 0 7.4a3.7 3.7 0 1 0 0-7.4Z', 'M17 7h.01'],
  x: ['M4.5 4h4.2l10.8 16h-4.2Z', 'M19 4l-6.1 7', 'M11.1 13L5 20'],
  facebook: ['M14 21v-7.5h2.8l.5-3.3H14V8.1c0-1 .4-1.6 1.7-1.6h1.8V3.6c-.6-.1-1.6-.2-2.6-.2c-2.6 0-4.2 1.5-4.2 4.3v2.5H8v3.3h2.7V21'],
  youtube: ['M3.6 7.6c.2-1.4 1.2-2.3 2.6-2.4C8 5 10 5 12 5s4 0 5.8.2c1.4.1 2.4 1 2.6 2.4c.2 1.5.3 2.9.3 4.4s-.1 2.9-.3 4.4c-.2 1.4-1.2 2.3-2.6 2.4C16 19 14 19 12 19s-4 0-5.8-.2c-1.4-.1-2.4-1-2.6-2.4c-.2-1.5-.3-2.9-.3-4.4s.1-2.9.3-4.4Z', 'M10 9.2l4.8 2.8l-4.8 2.8Z'],
  tiktok: ['M14 3.5v11a3.6 3.6 0 1 1-3.6-3.6', 'M14 3.5c.4 2.8 2.2 4.5 5 4.7'],
  link: ['M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1', 'M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1'],
}
function iconKey(label) {
  const k = label.normalize('NFKC').toLowerCase().replace(/\s/g, '')
  if (['hp', 'web', 'website', 'homepage', 'ホームページ', 'サイト', '公式サイト'].includes(k)) return 'hp'
  if (k === 'twitter' || k === 'x' || k === 'x(twitter)') return 'x'
  return ICONS[k] ? k : 'link'
}

const gate = $('#gate'), directory = $('#directory'), form = $('#gate-form'), pass = $('#pass')
$('#pass-show').addEventListener('change', e => { pass.classList.toggle('masked', !e.target.checked); pass.focus() })
const submit = $('#gate-submit'), errorEl = $('#error'), env = $('#env'), seal = $('#seal')
const SUBMIT_LABEL = submit.textContent
const tabs = $('#tabs'), cards = $('#cards'), count = $('#count'), search = $('#search')
const news = $('#news'), newsList = $('#news-list')
const NEWS_MAX = 5
const region = $('#region'), regionWrap = $('#region-wrap')
const dialog = $('#detail'), sheet = dialog.querySelector('.sheet'), article = $('#article'), cta = $('#cta')
const panel = $('#panel'), panelSheet = panel.querySelector('.panel-sheet')
const message = $('#message'), copyBtn = $('#copy'), copyStatus = $('#copy-status'), lineBtn = $('#line')

const SITE_NAME = $('#gate-title').textContent
const STORAGE_KEY = 'meikan-key:' + location.pathname
const ITERATIONS = Number($('#payload').dataset.iterations) || 600000
const reduced = () => matchMedia('(prefers-reduced-motion: reduce)').matches
const wide = () => matchMedia('(min-width: 720px)').matches

let data = null, category = '', generation = 0, current = null, proofMode = false

const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0))
function toB64(u8) { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s) }
function forget() { try { sessionStorage.removeItem(STORAGE_KEY) } catch {} }

/* ---------- 合言葉と復号 ---------- */
async function unlock(passphrase, savedKey) {
  const attempt = ++generation
  submit.disabled = true
  submit.textContent = '確認しています…'
  errorEl.textContent = ''
  if (!savedKey) gate.classList.add('is-checking')
  try {
    if (!window.crypto || !crypto.subtle) throw new Error('insecure')
    const bytes = fromB64($('#payload').content.textContent.trim())
    // 先頭76バイト＝合言葉で包んだサイト鍵（salt16・iv12・鍵32＋tag16）、その後ろ＝iv12＋暗号化した名簿
    let raw, plain
    try {
      if (savedKey) raw = fromB64(savedKey)
      else {
        const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveBits'])
        const kek = await crypto.subtle.importKey('raw', await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes.slice(0, 16), iterations: ITERATIONS }, material, 256), 'AES-GCM', false, ['decrypt'])
        raw = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(16, 28) }, kek, bytes.slice(28, 76)))
      }
      const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(76, 88) }, key, bytes.subarray(88))
    } catch {
      forget()
      showGate()
      errorEl.textContent = savedKey ? '合言葉が変わりました。新しい合言葉を入力してください。' : '合言葉が違います'
      if (!savedKey && !reduced()) {
        // 封筒が小さく震え、封蝋が赤く一度脈打つ
        env.animate([{ transform: 'translateX(0)' }, { transform: 'translateX(-7px) rotate(-1deg)' }, { transform: 'translateX(6px) rotate(.8deg)' }, { transform: 'translateX(-3px)' }, { transform: 'translateX(0)' }], { duration: 420, easing: 'ease-out' })
        seal.animate([{ filter: 'drop-shadow(0 0 0 rgba(255,80,80,0))' }, { filter: 'drop-shadow(0 0 16px rgba(255,90,90,.95))' }, { filter: 'drop-shadow(0 0 0 rgba(255,80,80,0))' }], { duration: 700, easing: 'ease-out' })
      }
      pass.focus()
      return
    }
    if (attempt !== generation) return
    data = JSON.parse(new TextDecoder().decode(plain))
    try { sessionStorage.setItem(STORAGE_KEY, toB64(raw)) } catch {}
    if (!savedKey && !reduced()) {
      // 開封：封蝋が割れ、ふたが開き、招待状がせり上がる（style.css の .is-opening）
      gate.classList.remove('is-checking')
      gate.classList.add('is-opening')
      submit.textContent = SUBMIT_LABEL
      await new Promise(r => setTimeout(r, 2150))
      if (attempt !== generation) return
    }
    openDirectory()
  } catch {
    showGate()
    errorEl.textContent = '読み込めませんでした。https:// のページとして開き直してください。'
  } finally {
    submit.disabled = false
    submit.textContent = SUBMIT_LABEL
    gate.classList.remove('is-checking')
  }
}

function showGate() {
  gate.classList.remove('is-checking', 'is-opening')
  directory.hidden = true
  gate.hidden = false
  document.body.classList.remove('is-restoring')
}

function openDirectory() {
  region.replaceChildren(new Option('すべて', ''))
  const regions = [...new Set(data.members.map(m => m.region).filter(Boolean))]
  for (const r of regions) region.add(new Option(r, r))
  regionWrap.hidden = regions.length === 0
  category = ''
  search.value = ''
  gate.hidden = true
  gate.classList.remove('is-checking', 'is-opening')
  directory.hidden = false
  document.body.classList.remove('is-restoring')
  window.scrollTo(0, 0)
  render({ enter: true })
  if (!reduced()) directory.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 600, easing: 'ease-out' })
  requestAnimationFrame(moveBar)
  $('#brand-name').focus({ preventScroll: true })
}

function lock() {
  generation++
  forget()
  if (dialog.open) dialog.close()
  article.replaceChildren()
  for (const n of [cards, tabs, region, count]) n.replaceChildren()
  data = null
  category = ''
  search.value = pass.value = errorEl.textContent = ''
  showGate()
  window.scrollTo(0, 0)
  pass.focus()
}

form.addEventListener('submit', e => {
  e.preventDefault()
  const v = pass.value
  if (!v) { errorEl.textContent = '合言葉を入力してください'; pass.focus(); return }
  pass.value = ''
  unlock(v)
})
$('#lock').addEventListener('click', lock)
window.addEventListener('pageshow', e => { if (e.persisted) lock() })

/* ---------- 一覧 ---------- */
const allIndustries = m => [m.industry, ...(m.secondary || [])]
const norm = s => (s || '').normalize('NFKC').toLowerCase().replace(/\s/g, '')
function colorClass(id) { let h = 0; for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0; return 'c' + (h % 6) }

function avatar(m, cls) {
  const wrap = el('span', '', 'av ' + colorClass(m.id) + (cls ? ' ' + cls : ''))
  if (m.icon) {
    const img = el('img')
    img.src = m.icon
    img.alt = m.name + 'さんのアイコン'
    img.decoding = 'async'
    wrap.append(img)
  } else {
    wrap.textContent = Array.from(m.name)[0]
    wrap.setAttribute('aria-hidden', 'true')
  }
  return wrap
}

function filtered() {
  const q = norm(search.value)
  return data.members.filter(m =>
    (!region.value || region.value === m.region) &&
    (!q || [m.name, m.kana, m.occupation, m.company, m.role, m.region, m.hometown, m.industry, ...(m.secondary || []), m.business, m.wants, m.animal || "",
      ...m.strengths, ...(m.hobbies || []), ...(m.communities || [])].some(s => norm(s).includes(q))))
}

const tabBar = el('i', '', 'tab-bar')
tabBar.setAttribute('aria-hidden', 'true')
// 選択中のタブの下へ、金の下線をすべらせる
function moveBar() {
  const on = tabs.querySelector('[aria-pressed="true"]')
  if (!on) return
  tabBar.style.width = on.offsetWidth + 'px'
  tabBar.style.transform = `translate(${on.offsetLeft}px, ${on.offsetTop + on.offsetHeight - tabBar.offsetHeight - 1}px)`
}
window.addEventListener('resize', () => { if (data) moveBar() })

function renderTabs(list) {
  const keep = document.activeElement && tabs.contains(document.activeElement) ? document.activeElement.dataset.key : null
  tabs.replaceChildren()
  for (const k of ['', ...data.industries]) {
    if (k && !data.members.some(m => allIndustries(m).includes(k))) continue // 掲載0人の業種は出さない
    const n = k ? list.filter(m => allIndustries(m).includes(k)).length : list.length
    const b = el('button', k || 'すべて', 'tab' + (n ? '' : ' is-empty'))
    b.type = 'button'
    b.dataset.key = k
    b.append(el('span', String(n), 'tab-n'))
    b.setAttribute('aria-pressed', String(category === k))
    b.setAttribute('aria-label', `${k || 'すべて'}（${n}人）`)
    b.addEventListener('click', () => {
      category = k
      render({ flip: true })
      const on = tabs.querySelector('[aria-pressed="true"]')
      on.focus({ preventScroll: true })
      on.scrollIntoView({ behavior: reduced() ? 'auto' : 'smooth', inline: 'center', block: 'nearest' })
    })
    tabs.append(b)
  }
  tabs.append(tabBar)
  moveBar()
  if (keep != null) tabs.querySelector(`[data-key="${CSS.escape(keep)}"]`)?.focus({ preventScroll: true })
}

// 職種 ｜ 会社名・役職
function jobLine(m, tag, cls) {
  const cr = [m.company, m.role].filter(Boolean).join('　')
  if (!m.occupation && !cr) return null
  const n = el(tag, '', cls)
  if (m.occupation) n.append(el('span', m.occupation, 'occ'))
  if (cr) n.append(el('span', (m.occupation ? '　｜　' : '') + cr, 'nowrap-soft'))
  return n
}
// お住まい・出身地（地名は途中で改行しない）
function placeLine(m, tag, cls) {
  if (!m.region && !m.hometown) return null
  const n = el(tag, '', cls)
  if (m.region) n.append(el('span', 'お住まい　' + m.region, 'nowrap'))
  if (m.hometown) n.append(el('span', (m.region ? '　／　' : '') + '出身　' + m.hometown, 'nowrap'))
  return n
}
// アニメーションの完了を待つ（画面が裏にあり止まっている場合も一定時間で進める）
const settle = (anim, ms) => Promise.race([anim.finished.catch(() => {}), new Promise(r => setTimeout(r, ms))])

function card(m, i) {
  const li = el('li', '', 'item')
  li.dataset.id = m.id
  const b = el('button', '', 'card')
  b.type = 'button'
  const inner = el('span', '', 'card-in')
  const no = el('span', String(i + 1).padStart(2, '0'), 'no')
  no.setAttribute('aria-hidden', 'true')
  const body = el('span', '', 'card-body')
  body.append(
    el('span', [m.industry, ...(m.secondary || [])].join('・'), 'ind'),
    el('span', m.name, 'nm'),
  )
  const job = jobLine(m, 'span', 'co')
  if (job) body.append(job)
  const place = placeLine(m, 'span', 'pl')
  if (place) body.append(place)
  body.append(el('span', m.business.replace(/\s*\n+\s*/g, ''), 'bz'))
  inner.append(no, body, avatar(m))
  b.append(inner)
  b.style.setProperty('--sheen', (0.55 + Math.min(i, 10) * 0.12).toFixed(2) + 's')
  b.addEventListener('click', () => openDetail(m))
  li.append(b)
  return li
}

/* ---------- ニュース（登録日のある方を新しい順に） ---------- */
const fmtDate = d => d.replace(/-/g, '.')
function renderNews(enter) {
  const items = data.members.filter(m => /^\d{4}-\d{2}-\d{2}$/.test(m.registeredAt || ''))
    .sort((a, b) => b.registeredAt.localeCompare(a.registeredAt) || a.order - b.order).slice(0, NEWS_MAX)
  // 絞り込み・検索中は一覧に集中できるよう隠す
  const filtering = !!(category || region.value || search.value.trim())
  news.hidden = !items.length || filtering || proofMode
  if (news.hidden) return
  newsList.replaceChildren(...items.map((m, i) => {
    const li = el('li', '', 'news-item')
    const b = el('button', '', 'news-card')
    b.type = 'button'
    const head = el('span', '', 'news-head')
    const date = el('time', fmtDate(m.registeredAt), 'news-date')
    date.dateTime = m.registeredAt
    head.append(date, el('span', 'NEW', 'news-new'))
    const body = el('span', '', 'news-body')
    body.append(head, el('span', m.name + 'さんが加わりました', 'news-nm'))
    const job = jobLine(m, 'span', 'co')
    if (job) body.append(job)
    body.append(el('span', m.business.replace(/\s*\n+\s*/g, ''), 'bz'))
    b.append(avatar(m), body)
    b.addEventListener('click', () => openDetail(m))
    li.append(b)
    if (enter && !reduced()) li.animate([{ opacity: 0, transform: 'translateY(14px)' }, { opacity: 1, transform: 'none' }],
      { duration: 620, delay: 120 + i * 110, easing: 'cubic-bezier(.22,.61,.36,1)', fill: 'backwards' })
    return li
  }))
}

function render({ enter = false, flip = false } = {}) {
  renderNews(enter)
  const list = filtered()
  renderTabs(list)
  const shown = list.filter(m => !category || allIndustries(m).includes(category))
  count.textContent = shown.length ? `${shown.length}名を表示中` : '該当する方がいません。条件を変えてお試しください。'
  const before = new Map([...cards.children].map(c => [c.dataset.id, c.getBoundingClientRect()]))
  cards.classList.toggle('is-enter', enter)
  cards.replaceChildren(...shown.map((m, i) => card(m, i)))
  if (reduced()) return
  ;[...cards.children].forEach((c, i) => {
    const from = flip && before.get(c.dataset.id)
    if (from) {
      const to = c.getBoundingClientRect()
      const dx = from.left - to.left, dy = from.top - to.top
      if (dx || dy) c.animate([{ transform: `translate(${dx}px,${dy}px)` }, { transform: 'none' }], { duration: 420, easing: 'cubic-bezier(.22,.61,.36,1)' })
    } else if (enter) {
      // 席札が1枚ずつ配られる
      c.animate([{ opacity: 0, transform: 'translate(48px,-26px) rotate(7deg)' }, { opacity: 1, transform: 'rotate(-.6deg)', offset: .75 }, { opacity: 1, transform: 'none' }],
        { duration: 760, delay: 150 + Math.min(i, 10) * 120, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'backwards' })
    } else if (flip) {
      c.animate([{ opacity: 0, transform: 'translateY(10px)' }, { opacity: 1, transform: 'none' }],
        { duration: 480, delay: Math.min(i, 10) * 45, easing: 'cubic-bezier(.22,.61,.36,1)', fill: 'backwards' })
    }
  })
}

let searchTimer
search.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => render({ flip: true }), 120) })
region.addEventListener('change', () => render({ flip: true }))

/* ---------- 詳細 ---------- */
const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII']
function section(title, ...nodes) {
  const s = el('section', '', 'd-sec')
  const h = el('h3')
  const n = el('i', ROMAN[article.querySelectorAll('.d-sec').length + section.count++] + '.')
  n.setAttribute('aria-hidden', 'true')
  h.append(n, title)
  s.append(h, ...nodes)
  return s
}
section.count = 0
function ornament() { const r = el('p', '◆', 'rule'); r.setAttribute('aria-hidden', 'true'); return r }

function openDetail(m) {
  current = m
  hidePanel(true)
  section.count = 0
  article.replaceChildren()
  const head = el('header', '', 'd-head')
  const title = el('h2', m.name)
  title.id = 'person'
  const to = el('p', 'Introducing', 'd-to')
  to.setAttribute('aria-hidden', 'true')
  head.append(avatar(m, 'av-lg'), to, el('p', allIndustries(m).join('・'), 'd-ind'), title)
  if (m.kana) head.append(el('p', m.kana, 'd-kana'))
  const job = jobLine(m, 'p', 'd-co')
  if (job) head.append(job)
  const place = placeLine(m, 'p', 'd-pl')
  if (place) head.append(place)
  head.append(ornament())

  const paras = m.business.split(/\n\s*\n/).map(t => el('p', t.trim())).filter(p => p.textContent)
  // その他の画像（最大3枚）は事業内容の下に。スマホは横にめくる、PCは並べて表示
  if (m.photos?.length) {
    const box = el('div', '', 'd-photos' + (m.photos.length === 1 ? ' is-single' : ''))
    box.setAttribute('role', 'group')
    box.setAttribute('aria-label', `${m.name}さんの写真（${m.photos.length}枚）`)
    m.photos.forEach((src, i) => {
      const img = el('img')
      img.src = src
      img.alt = `${m.name}さんの写真 ${i + 1}`
      img.decoding = 'async'
      box.append(img)
    })
    paras.push(box)
  }
  const parts = [head, section('事業内容', ...paras)]
  if (m.strengths.length) {
    const ul = el('ul')
    for (const s of m.strengths) ul.append(el('li', s))
    parts.push(section('強み・提供できること', ul))
  }
  if (m.wants) parts.push(section('つながりたい方（紹介してほしい方）', el('p', m.wants)))
  const tags = list => { const ul = el('ul', '', 'tags'); for (const t of list) ul.append(el('li', t)); return ul }
  if (m.hobbies?.length) parts.push(section('特技・趣味', tags(m.hobbies)))
  if (m.animal) parts.push(section('動物占い', el('p', m.animal)))
  if (m.communities?.length) {
    const ul = el('ul')
    for (const c of m.communities) ul.append(el('li', c))
    parts.push(section('所属コミュニティ・経営者団体', ul))
  }
  const links = Object.entries(m.links || {}).filter(([, u]) => /^https?:\/\//i.test(u))
  if (links.length) {
    const box = el('div', '', 'links')
    for (const [label, url] of links) {
      const a = el('a', '', 'link')
      a.href = url
      a.target = '_blank'
      a.rel = 'noopener noreferrer'
      a.append(svgIcon(ICONS[iconKey(label)]), el('span', label))
      a.setAttribute('aria-label', label + '（新しいタブで開きます）')
      box.append(a)
    }
    parts.push(section('HP・SNS', box))
  }
  const sig = el('p', '— introduced by 代表', 'sig')
  sig.setAttribute('aria-hidden', 'true')
  parts.push(sig)
  article.replaceChildren(...parts)
  article.scrollTop = 0
  dialog.showModal()
  if (!proofMode && m.viewId) recordView(m.viewId, head)
  article.focus({ preventScroll: true })
  if (!reduced()) {
    // PC：手紙が下から起き上がる／スマホ：下からせり上がる
    sheet.animate(wide()
      ? [{ opacity: 0, transform: 'perspective(1200px) rotateX(-24deg) translateY(30px)' }, { opacity: 1, transform: 'none' }]
      : [{ transform: 'translateY(100%)' }, { transform: 'none' }],
    { duration: wide() ? 560 : 480, easing: 'cubic-bezier(.22,.61,.36,1)' })
  }
}

let closing = false
function closeDetail() {
  if (proofMode) return // 本人確認用ページは閉じない（名簿の一覧はないため）
  if (!dialog.open || closing) return
  if (reduced()) { dialog.close(); return }
  closing = true
  dialog.classList.add('is-closing')
  const a = sheet.animate(wide()
    ? [{ opacity: 1, transform: 'none' }, { opacity: 0, transform: 'translateY(10px) scale(.985)' }]
    : [{ transform: 'none' }, { transform: 'translateY(100%)' }],
  { duration: 240, easing: 'cubic-bezier(.4,0,1,1)' })
  settle(a, 320).then(() => { if (dialog.open) dialog.close() })
}
dialog.addEventListener('close', () => {
  // 本人確認用ページは閉じない（Esc を続けて押したときなども開き直す）
  if (proofMode) { dialog.showModal(); return }
  closing = false
  dialog.classList.remove('is-closing')
  hidePanel(true)
  article.replaceChildren()
  current = null
})
$('#close').addEventListener('click', closeDetail)
dialog.addEventListener('cancel', e => {
  e.preventDefault()
  if (!panel.hidden) hidePanel()
  else closeDetail()
})
// パネルが開いているときの Esc はパネルだけを閉じる
dialog.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !panel.hidden) { e.preventDefault(); e.stopPropagation(); hidePanel() }
})
dialog.addEventListener('click', e => { if (e.target === dialog) closeDetail() })

/* ---------- この人とつながりたい ---------- */
function buildMessage(m) {
  const target = (m.company ? m.company + 'の' : '') + m.name + 'さん'
  return data.message.replaceAll('{site}', SITE_NAME).replaceAll('{target}', target)
}

$('#connect').addEventListener('click', () => {
  if (!current) return
  message.value = buildMessage(current)
  copyStatus.textContent = ''
  if (data.lineReady) {
    lineBtn.href = data.line
    lineBtn.removeAttribute('aria-disabled')
    lineBtn.textContent = 'LINEを開く'
  } else {
    lineBtn.removeAttribute('href')
    lineBtn.setAttribute('aria-disabled', 'true')
    lineBtn.textContent = 'LINEを開く（URL未設定）'
  }
  panel.hidden = false
  article.inert = true
  cta.inert = true
  if (!reduced()) {
    panel.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 220, easing: 'ease-out' })
    panelSheet.animate([{ transform: 'translateY(100%)' }, { transform: 'none' }], { duration: 380, easing: 'cubic-bezier(.22,.61,.36,1)' })
  }
  copyBtn.focus()
})

function hidePanel(instant = false) {
  if (panel.hidden) return
  const done = () => {
    if (panel.hidden) return
    panel.getAnimations().forEach(a => a.cancel())
    panel.hidden = true
    article.inert = false
    cta.inert = false
    if (!instant) $('#connect').focus()
  }
  if (instant || reduced()) return done()
  panelSheet.animate([{ transform: 'none' }, { transform: 'translateY(100%)' }], { duration: 220, easing: 'cubic-bezier(.4,0,1,1)' })
  settle(panel.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 220, fill: 'forwards' }), 300).then(done)
}
$('#back').addEventListener('click', () => hidePanel())
panel.addEventListener('click', e => { if (e.target === panel) hidePanel() })

copyBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(message.value)
    copyStatus.textContent = 'コピーしました。LINEを開いて貼り付けてください。'
    copyBtn.classList.add('is-done')
    setTimeout(() => copyBtn.classList.remove('is-done'), 1600)
  } catch {
    message.focus()
    message.select()
    message.setSelectionRange(0, message.value.length)
    let ok = false
    try { ok = document.execCommand('copy') } catch {}
    if (ok) { window.getSelection()?.removeAllRanges(); copyBtn.focus() }
    copyStatus.textContent = ok ? 'コピーしました。LINEを開いて貼り付けてください。' : '文面を選択しました。長押し（またはCtrl+C）でコピーしてください。'
  }
})
lineBtn.addEventListener('click', e => { if (lineBtn.getAttribute('aria-disabled') === 'true') e.preventDefault() })

/* ---------- 本人確認用URL（#p=鍵）：その人のプロフィールだけを開く ---------- */
// 鍵は URL の # 以降にあり、サーバーには送られない。開けるのはその人の分の暗号文だけ

const fromB64url = s => fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4))
async function openProof(keyText) {
  try {
    if (!window.crypto || !crypto.subtle) throw new Error('insecure')
    const raw = fromB64url(keyText)
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', raw))
    const tag = Array.from(hash.slice(0, 8), b => b.toString(16).padStart(2, '0')).join('')
    const table = JSON.parse($('#profiles').content.textContent.trim() || '{}')
    if (!Object.prototype.hasOwnProperty.call(table, tag)) throw new Error('notfound')
    const bytes = fromB64(table[tag])
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12) }, key, bytes.subarray(12))
    const p = JSON.parse(new TextDecoder().decode(plain))
    data = { members: [p.member], industries: [], line: p.line, lineReady: p.lineReady, message: '' }
    proofMode = true
    document.body.classList.add('is-proof')
    gate.hidden = true
    directory.hidden = true
    document.body.classList.remove('is-restoring')
    const pl = $('#proof-line')
    if (p.lineReady) pl.href = p.line
    else { pl.removeAttribute('href'); pl.setAttribute('aria-disabled', 'true') }
    $('#proof-note').hidden = false
    document.title = `${p.member.name}さん（ご本人確認） ｜ ${SITE_NAME}`
    openDetail(p.member)
  } catch {
    showGate()
    errorEl.textContent = 'このURLでは開けませんでした。お手数ですが代表にお問い合わせください。'
  }
}
$('#proof-line').addEventListener('click', e => { if ($('#proof-line').getAttribute('aria-disabled') === 'true') e.preventDefault() })

/* ---------- 起動：本人確認用URL／同じタブで解除済みなら入力を省略 ---------- */
// すでにページを開いているタブで本人確認用URLを開いたときも、読み込み直して表示する
window.addEventListener('hashchange', () => { if (/^#p=/.test(location.hash)) location.reload() })
const proofKey = location.hash.match(/^#p=([A-Za-z0-9_-]{22})$/)
let saved = null
try { saved = sessionStorage.getItem(STORAGE_KEY) } catch {}
if (proofKey) {
  document.body.classList.add('is-restoring')
  openProof(proofKey[1])
} else if (saved) {
  document.body.classList.add('is-restoring')
  unlock('', saved)
}

// 詳細を表示した時だけ1回。通信エラー時に自動再送して二重計上しない。
async function recordView(id, head) {
  const label = el('p', '閲覧回数　…', 'd-views')
  label.setAttribute('aria-live', 'polite')
  head.lastElementChild.before(label)
  try {
    const response = await fetch('https://hatu-meikan-views.all-one-shop-info.workers.dev/view', {
      method: 'POST', body: id, credentials: 'omit', referrerPolicy: 'no-referrer',
      redirect: 'error', keepalive: true, signal: AbortSignal.timeout(8000)
    })
    if (!response.ok) throw Error()
    const { count } = await response.json()
    if (!Number.isSafeInteger(count) || count < 1) throw Error()
    label.replaceChildren('閲覧回数　', el('strong', count.toLocaleString('ja-JP')), ' 回')
  } catch {
    label.textContent = '閲覧回数を取得できませんでした'
  }
}
