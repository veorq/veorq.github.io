// Run before the stylesheet so a saved choice applies on the first paint.
const systemTheme = matchMedia('(prefers-color-scheme: dark)');
let theme;
try {
  const saved = localStorage.getItem('theme');
  const legacy = localStorage.getItem('themeIndex');
  if (saved === 'dark' || saved === 'light') theme = saved;
  else if (['1', '3', '6', '10'].includes(legacy)) theme = 'dark';
  else if (['0', '2', '4', '5', '9'].includes(legacy)) theme = 'light';
} catch {
  // Private browsing may disable storage.
}

function applyTheme() {
  const mode = theme || (systemTheme.matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = mode;
  const button = document.querySelector('.theme-toggle');
  if (button) {
    button.textContent = mode === 'dark' ? '☀ Light' : '◐ Dark';
    button.setAttribute('aria-label', mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
    button.hidden = false;
  }
}
applyTheme();
systemTheme.addEventListener('change', applyTheme);

document.addEventListener('DOMContentLoaded', () => {
  applyTheme();
  const button = document.querySelector('.theme-toggle');
  button?.addEventListener('click', () => {
    theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme();
    try {
      localStorage.setItem('theme', theme);
    } catch {
      // The choice still applies on this page.
    }
  });

  document.addEventListener('keydown', event => {
    if (event.key.toLowerCase() === 't' && !event.repeat && !event.metaKey &&
        !event.ctrlKey && !event.altKey && !document.querySelector('dialog[open]') &&
        !event.target.closest('input,textarea,select,[contenteditable]')) button?.click();
  });

  const incipitSearch = document.querySelector('#incipit-search');
  incipitSearch?.addEventListener('input', () => {
    const query = incipitSearch.value.trim().toLocaleLowerCase();
    document.querySelectorAll('.incipit-index li').forEach(item => {
      item.hidden = !item.textContent.toLocaleLowerCase().includes(query);
    });
  });

  const backToIndex = document.querySelector('.back-to-index');
  const incipitIndex = document.querySelector('#incipit-index');
  if (backToIndex && incipitIndex) {
    backToIndex.classList.add('observed');
    new IntersectionObserver(([entry]) => {
      backToIndex.classList.toggle('visible', !entry.isIntersecting);
    }).observe(incipitIndex);
  }

  if (!button || !document.querySelector('.site-footer')) return;
  const search = document.createElement('button');
  search.type = 'button';
  search.className = 'search-toggle';
  search.setAttribute('aria-label', 'Search pages and books');
  search.setAttribute('aria-haspopup', 'dialog');
  search.innerHTML = '<svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="10" cy="10" r="7"/><path d="M15 15l6 6"/></svg>';
  button.before(search);
  const dialog = document.body.appendChild(document.createElement('dialog'));
  dialog.className = 'command-palette';
  dialog.setAttribute('aria-labelledby', 'search-title');
  dialog.innerHTML = '<form method="dialog" class="command-box"><div class="search-heading"><label id="search-title" for="command-search">Search</label><button type="button" aria-label="Close search">×</button></div><input id="command-search" type="search" autocomplete="off" placeholder="Search pages and books…"><div class="command-results"></div><small><kbd>↑</kbd><kbd>↓</kbd> move · <kbd>Enter</kbd> open · <kbd>Esc</kbd> close</small></form>';
  const commands = [['Home','index.html'],['Research','papers.html'],['Talks','talks.html'],['Events','conferences.html'],['Favorites','favorites.html'],['Incipits','incipits.html'],['Plaintext editor','plaintext/'],['BLAKE3 visualizer','b3viz/'],["Murphy’s laws",'murphy.html']];
  commands.push(
    ['Serious Cryptography, 2nd ed.', 'https://nostarch.com/serious-cryptography-2nd-edition'],
    ['La Cryptographie Déchiffrée', 'https://www.dunod.com/sciences-techniques/cryptographie-dechiffree-une-introduction-pratique-au-chiffrement-moderne'],
    ['Crypto Dictionary', 'https://www.crypto-dictionary.com'],
    ['Serious Cryptography', 'https://www.amazon.com/Serious-Cryptography-Practical-Introduction-Encryption/dp/1593278268'],
    ['The Hash Function BLAKE', 'blake/book/index.html'],
    ['The Ninth Berth', 't9b/index.html'],
    ['Cripto', 'cripto/index.html'],
    ['Glitches', 'glitches/index.html'],
    ['Petit Pingouin', 'http://petitpingou.in'],
  );
  document.querySelectorAll('#incipits h3[id]').forEach(h => commands.push([h.textContent.trim(),`incipits.html#${h.id}`]));
  const input = dialog.querySelector('input');
  const results = dialog.querySelector('.command-results');
  const normalize = text => text.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
  let selected=0, visible=[];
  const render = () => {
    const query=normalize(input.value.trim());
    visible=commands.filter(([name]) => normalize(name).includes(query)).slice(0,8);
    selected=Math.min(selected,Math.max(visible.length-1,0));
    results.innerHTML=visible.map(([name,url],i)=>`<a href="${url}"${i===selected?' class="selected"':''}>${name}</a>`).join('')||'<p>No matches</p>';
  };
  const open = () => { selected=0; input.value=''; render(); dialog.showModal(); input.focus(); };
  search.addEventListener('click', open);
  dialog.querySelector('button').addEventListener('click', () => dialog.close());
  input.addEventListener('input', () => { selected = 0; render(); });
  input.addEventListener('keydown',event => {
    if ((event.key==='ArrowDown'||event.key==='ArrowUp') && visible.length) { event.preventDefault(); selected=(selected+(event.key==='ArrowDown'?1:-1)+visible.length)%visible.length; render(); }
    if (event.key==='Enter'&&visible[selected]) { event.preventDefault(); location.href=visible[selected][1]; }
  });
  dialog.addEventListener('click',event => { if (event.target === dialog || event.target.closest('a')) dialog.close(); });
  document.addEventListener('keydown',event => {
    const typing=/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
    if ((event.key==='/'&&!typing)||((event.metaKey||event.ctrlKey)&&event.key.toLowerCase()==='k')) { event.preventDefault(); dialog.open?dialog.close():open(); }
  });
});
