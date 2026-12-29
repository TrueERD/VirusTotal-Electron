'use strict';

const byId = id => document.getElementById(id);
const button = name => document.querySelector('[data-action="' + name + '"]');
const query = byId('query');
const { command, onState, onNotice, onFind } = window.desktop;

for (const el of document.querySelectorAll('button')) {
  if (el.title) el.setAttribute('aria-label', el.title);
  el.addEventListener('click', () => {
    const action = el.dataset.action;
    command(action, action === 'prev' || action === 'next' ? query.value : undefined);
  });
}

query.addEventListener('input', () => command('query', query.value));
query.addEventListener('keydown', event => {
  if (event.key === 'Enter') command(event.shiftKey ? 'prev' : 'next', query.value);
});
onFind(() => {
  query.focus();
  query.select();
  if (query.value) command('query', query.value);
});

function explain(error) {
  if (error === 'HTTP 429') return ['Слишком много запросов', 'VirusTotal ограничил частоту запросов. Попробуй позже.'];
  if (error === 'HTTP 403' || error === 'HTTP 401') return ['Доступ ограничен', 'Сервис отклонил запрос. Проверь доступ к VirusTotal в браузере.'];
  if (error.startsWith('HTTP')) return ['VirusTotal не ответил как ожидалось', 'Вернись на главную или попробуй открыть страницу позже.'];
  if (/CERT|SSL|TLS/.test(error)) return ['Не удалось проверить соединение', 'Проверь дату, время и настройки сети. Защищённое соединение с VirusTotal установить не удалось.'];
  if (error === 'RENDERER_STOPPED') return ['Страница закрылась', 'Загрузи страницу VirusTotal ещё раз.'];
  return ['Нет связи с VirusTotal', 'Проверь подключение к интернету и попробуй открыть страницу ещё раз.'];
}

onState(state => {
  button('back').disabled = !state.back;
  button('forward').disabled = !state.forward;
  button('find').disabled = button('copy').disabled = !state.ready;
  button('find').classList.toggle('active', state.finding);
  for (const el of document.querySelectorAll('[data-action="browser"]')) el.disabled = !state.canOpen;
  byId('findbar').hidden = !state.finding;
  byId('count').textContent = state.matches;
  byId('progress').hidden = !state.loading;
  byId('loading').hidden = state.ready || !!state.error;
  byId('error').hidden = !state.error;
  if (state.error) {
    const [summary, detail] = explain(state.error);
    byId('summary').textContent = summary;
    byId('detail').textContent = detail;
    byId('reason').textContent = state.error;
  }
});

let timeout;
onNotice(message => {
  clearTimeout(timeout);
  byId('host').textContent = message;
  timeout = setTimeout(() => { byId('host').textContent = 'www.virustotal.com'; }, 2500);
});
